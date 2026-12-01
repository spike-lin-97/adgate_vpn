from __future__ import annotations

import asyncio
from pathlib import Path

from fastapi import APIRouter, Body, HTTPException, Request
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import BaseModel

from adgate import __version__
from adgate.endpoints import ad_ready, build_endpoints
from adgate.store import mask_settings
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
        "endpoints": build_endpoints(settings, _request_host(request), frp.running()),
        "active": request.app.state.sessions.active(),
    }


@router.get("/api/settings")
def get_settings(request: Request) -> dict:
    require_admin(request)
    return mask_settings(request.app.state.store.all_settings())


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
