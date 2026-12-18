from __future__ import annotations

import asyncio
from pathlib import Path

from fastapi import APIRouter, Body, HTTPException, Request
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import BaseModel

from adgate import __version__
from adgate.endpoints import ad_ready, build_endpoints
from adgate.domestic import read_status, update as update_domestic_routes
from adgate.store import mask_settings
from adgate.vpn import aggregate_routes
from adgate.source_routes import conditional
from adgate.route_analysis import analyze
from adgate.vpn_runtime import match_route, runtime_status
from adgate.validate import (
    SettingsError,
    assert_unique_listeners,
    clean_ad,
    clean_access,
    clean_frp,
    clean_local_username,
    clean_portal,
    clean_proxy,
    clean_web,
    clean_vpn,
)

router = APIRouter()
STATIC_DIR = Path(__file__).resolve().parent / "static"
CLIENT_FILE = Path(__file__).resolve().parents[2] / "client" / "adgate_client.py"
CLEANERS = {
    "proxy": clean_proxy,
    "web": clean_web,
    "ad": clean_ad,
    "frp": clean_frp,
    "portal": clean_portal,
    "vpn": clean_vpn,
    "access": clean_access,
}


class LoginIn(BaseModel):
    username: str = ""
    password: str = ""


class LocalUserIn(BaseModel):
    username: str = ""
    password: str = ""


def _bearer(request: Request) -> str:
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        return header[7:].strip()
    return ""


def require_admin(request: Request) -> str:
    username = request.app.state.store.admin_for_token(_bearer(request))
    if not username:
        raise HTTPException(status_code=401, detail="请先登录")
    return username


def _optional_admin(request: Request) -> str | None:
    return request.app.state.store.admin_for_token(_bearer(request))


def _save(request: Request, name: str, patch: dict) -> dict:
    store = request.app.state.store
    current = store.all_settings()
    try:
        current[name] = CLEANERS[name](patch, current[name])
        if name == "vpn" and runtime_status(request.app.state.vpn.path):
            cfg = current[name]
            if (int(cfg["port"]), cfg["protocol"], cfg["network"]) != (1194, "udp", "10.77.0.0/24"):
                raise SettingsError("端口、协议和地址池需要同步更改 Docker 映射及转发规则")
        assert_unique_listeners(current)
    except SettingsError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    store.save_section(name, current[name])
    return current


def _request_host(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-host", "")
    if forwarded:
        return forwarded.split(",")[0].strip().split(":")[0]
    return request.url.hostname or ""


@router.get("/healthz")
def healthz() -> dict:
    return {"ok": True, "version": __version__}


@router.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html", headers={"Cache-Control": "no-cache"})


@router.get("/portal")
def portal() -> FileResponse:
    return FileResponse(STATIC_DIR / "portal.html", headers={"Cache-Control": "no-cache"})


@router.post("/api/login")
def login(body: LoginIn, request: Request) -> dict:
    store = request.app.state.store
    if not body.username or not body.password or not store.verify_admin(body.username, body.password):
        raise HTTPException(status_code=401, detail="用户名或密码不正确")
    return {"token": store.create_token(body.username), "username": body.username}


@router.post("/api/logout")
def logout(request: Request) -> dict:
    request.app.state.store.delete_token(_bearer(request))
    return {"ok": True}


@router.get("/api/me")
def me(request: Request) -> dict:
    username = require_admin(request)
    return {"username": username, "version": __version__}


@router.get("/api/overview")
def overview(request: Request) -> dict:
    require_admin(request)
    settings = request.app.state.store.all_settings()
    frp = request.app.state.frp
    return {
        "version": __version__,
        "auth_mode": settings["proxy"]["auth_mode"],
        "ad_ready": ad_ready(settings["ad"]),
        "proxy": request.app.state.supervisor.status(),
        "frp": frp.status(),
        "vpn": request.app.state.vpn.status(),
        "dns": request.app.state.dns_proxy.status(),
        "endpoints": build_endpoints(settings, _request_host(request), frp.running()),
        "active": request.app.state.sessions.active(),
    }


@router.get("/api/settings")
def get_settings(request: Request) -> dict:
    require_admin(request)
    return mask_settings(request.app.state.store.all_settings())


@router.get("/api/vpn/domestic-routes")
def domestic_routes_status(request: Request) -> dict:
    require_admin(request)
    status = read_status(request.app.state.data_dir)
    vpn = request.app.state.store.section("vpn")
    status["configured_count"] = len(vpn.get("domestic_routes", "").splitlines())
    status["effective_count"] = len(aggregate_routes(
        vpn.get("domestic_routes", ""), int(vpn.get("domestic_route_prefix", 16))
    ))
    return status


async def wait_vpn(manager):
    if manager.last_error:
        raise HTTPException(500, "配置生成失败：" + manager.last_error)
    for _ in range(60):
        status = await asyncio.to_thread(runtime_status, manager.path)
        if not status or status["applied"]:
            return
        await asyncio.sleep(.25)
    raise HTTPException(503, "配置已保存，未确认 OpenVPN 加载成功，请检查 VPN 日志")


@router.post("/api/vpn/routes/preview")
def preview_vpn_routes(request: Request, body: dict = Body(...)) -> dict:
    require_admin(request)
    current = request.app.state.store.section("vpn")
    try:
        normalized = clean_vpn(body, current)
    except SettingsError as exc:
        raise HTTPException(400, str(exc)) from exc
    return analyze(normalized)


@router.get("/api/vpn/match")
def vpn_match(request: Request, ip: str, source: str = "") -> dict:
    require_admin(request)
    manager = request.app.state.vpn
    if not manager.store.section("vpn")["enabled"]:
        raise HTTPException(409, "VPN 未启用")
    try:
        cfg = manager.store.section("vpn")
        if cfg.get("source_routes_enabled") and not source.strip():
            raise HTTPException(400, "已启用来源条件路由，请输入来源 IPv4")
        extra = "\n".join(conditional(cfg, source.strip()))
        result = match_route(manager.config_path.read_text() + "\n" + extra, ip.strip())
        result["conditional"] = bool(extra and match_route(extra, ip.strip())["rule"] != "默认路由")
        return result
    except ValueError as exc:
        raise HTTPException(400, "请输入有效的 IPv4 地址") from exc


@router.post("/api/vpn/domestic-routes/update")
async def update_domestic(request: Request) -> dict:
    require_admin(request)
    try:
        result = await asyncio.to_thread(update_domestic_routes, request.app.state.data_dir)
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"更新国内网段失败：{exc}") from exc


    await wait_vpn(request.app.state.vpn)
    return result


@router.put("/api/settings/{name}")
async def put_settings(name: str, request: Request, body: dict = Body(...)) -> dict:
    require_admin(request)
    if name not in CLEANERS:
        raise HTTPException(status_code=404, detail="没有这个设置项")
    _save(request, name, body)
    if name in {"proxy", "web"}:
        await request.app.state.supervisor.apply()
        if request.app.state.store.section("frp")["enabled"]:
            await request.app.state.frp.apply()
    elif name == "frp":
        await request.app.state.frp.apply()
    elif name == "vpn":
        await asyncio.to_thread(request.app.state.vpn.apply)
        await request.app.state.dns_proxy.restart()
        await wait_vpn(request.app.state.vpn)
        if request.app.state.store.section("frp")["enabled"]:
            await request.app.state.frp.apply()
    elif name == "access":
        await asyncio.to_thread(request.app.state.vpn.apply)
    return {
        "ok": True,
        "settings": mask_settings(request.app.state.store.all_settings()),
        "proxy": request.app.state.supervisor.status(),
        "frp": request.app.state.frp.status(),
        "vpn": request.app.state.vpn.status(),
    }


@router.post("/api/ad/probe")
async def probe_ad(request: Request) -> dict:
    require_admin(request)
    result = await asyncio.to_thread(request.app.state.auth.probe_directory)
    return {"ok": result.ok, "message": result.message}


@router.post("/api/ad/test")
async def test_ad(body: LoginIn, request: Request) -> dict:
    require_admin(request)
    result = await asyncio.to_thread(request.app.state.auth.test_login, body.username, body.password)
    return {"ok": result.ok, "message": result.message}


@router.get("/api/local-users")
def list_users(request: Request) -> dict:
    require_admin(request)
    return {"users": request.app.state.store.list_local_users()}


@router.post("/api/local-users")
def create_user(body: LocalUserIn, request: Request) -> dict:
    require_admin(request)
    try:
        username = clean_local_username(body.username)
    except SettingsError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if len(body.password) < 8:
        raise HTTPException(status_code=400, detail="本地账户密码至少 8 位")
    request.app.state.store.upsert_local_user(username, body.password)
    return {"users": request.app.state.store.list_local_users()}


@router.delete("/api/local-users/{username}")
def delete_user(username: str, request: Request) -> dict:
    require_admin(request)
    try:
        clean_local_username(username)
    except SettingsError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    request.app.state.store.delete_local_user(username)
    return {"users": request.app.state.store.list_local_users()}


@router.get("/api/sessions")
def sessions(request: Request) -> dict:
    require_admin(request)
    return {"sessions": request.app.state.sessions.active()}


@router.get("/api/logs")
def logs(request: Request, limit: int = 100) -> dict:
    require_admin(request)
    return {"logs": request.app.state.store.recent_logs(limit)}


@router.get("/api/public/info")
def public_info(request: Request) -> dict:
    store = request.app.state.store
    if not store.section("portal")["enabled"]:
        raise HTTPException(status_code=404, detail="接入门户已关闭")
    portal = store.section("portal")
    settings = store.all_settings()
    vpn = request.app.state.vpn
    return {
        "title": portal["title"],
        "notice": portal["notice"],
        "auth_mode": settings["proxy"]["auth_mode"],
        "endpoints": build_endpoints(settings, _request_host(request), request.app.state.frp.running()),
        "vpn": _vpn_public(settings, _request_host(request), vpn.status()),
    }


def _vpn_public(settings: dict, request_host: str, status: dict) -> dict:
    vpn = settings["vpn"]
    frp = settings["frp"]
    via_frp = bool(frp.get("enabled") and frp.get("expose_vpn"))
    host = (frp.get("public_host") or frp.get("server_addr")) if via_frp else (vpn.get("host") or request_host)
    port = int(frp["remote_vpn_port"] if via_frp else vpn["port"])
    return {
        "enabled": bool(vpn["enabled"]), "ready": bool(status["running"]), "host": host,
        "port": port, "protocol": vpn["protocol"], "download": "/download/adgate.ovpn",
    }


@router.get("/api/vpn/status")
def vpn_status(request: Request) -> dict:
    require_admin(request)
    return request.app.state.vpn.status()


@router.get("/download/adgate.ovpn")
def download_vpn(request: Request) -> PlainTextResponse:
    allowed = request.app.state.store.section("portal")["enabled"] or _optional_admin(request)
    if not allowed:
        raise HTTPException(status_code=404, detail="VPN 配置下载已关闭")
    settings = request.app.state.store.all_settings()
    if not settings["vpn"]["enabled"]:
        raise HTTPException(status_code=404, detail="VPN 未启用")
    public = _vpn_public(settings, _request_host(request), request.app.state.vpn.status())
    if not public["host"]:
        raise HTTPException(status_code=400, detail="还没有配置 VPN 对外地址")
    profile = request.app.state.vpn.client_profile(public["host"], public["port"])
    return PlainTextResponse(
        profile,
        media_type="application/x-openvpn-profile",
        headers={"Content-Disposition": 'attachment; filename="adgate.ovpn"'},
    )


@router.get("/download/adgate-client.py")
def download_client(request: Request) -> FileResponse:
    allowed = request.app.state.store.section("portal")["enabled"] or _optional_admin(request)
    if not allowed:
        raise HTTPException(status_code=404, detail="客户端下载已关闭")
    if not CLIENT_FILE.is_file():
        raise HTTPException(status_code=404, detail="服务器上没有客户端文件")
    return FileResponse(CLIENT_FILE, filename="adgate-client.py", media_type="text/x-python")


class EgressIn(BaseModel):
    interface: str


def _egress_command(payload: dict) -> dict:
    import json
    import socket
    try:
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(10)
            client.connect("/control/egress.sock")
            client.sendall(json.dumps(payload).encode() + b"\n")
            result = json.loads(client.makefile("rb").readline(65536))
    except (OSError, ValueError) as exc:
        raise HTTPException(503, "出口服务不可用。默认使用系统路由，如需选择网卡，请按 README 启用 egress 服务。") from exc
    if result.get("error") and (payload or "options" not in result):
        raise HTTPException(400, result["error"])
    return result


@router.get("/api/egress")
def egress_status(request: Request) -> dict:
    require_admin(request)
    return _egress_command({})


@router.put("/api/egress")
def save_egress(request: Request, body: EgressIn) -> dict:
    require_admin(request)
    if len(body.interface) > 15:
        raise HTTPException(400, "网卡名称过长")
    return _egress_command({"interface": body.interface})


@router.get("/api/traffic")
def traffic_status(request: Request) -> dict:
    require_admin(request)
    snapshot = request.app.state.traffic.snapshot
    if not snapshot:
        raise HTTPException(503, "正在初始化流量采样，请稍后刷新")
    active = snapshot["active"]
    logs = []
    for row in request.app.state.store.recent_logs(200):
        if row["status"] == "active":
            if row["session_id"] in active:
                continue
            row["status_text"] = "状态未知"
            row["duration_seconds"] = None
        logs.append(row)
    return {**snapshot, "active": list(active.values()), "logs": logs}
