from __future__ import annotations


def _command(host: str, port: int, proto: str) -> str:
    upstream = "socks5" if proto == "socks5h" else proto
    return (
        f"python3 adgate-client.py --server {host} --port {port} "
        f"--upstream {upstream} --username 你的AD用户名"
    )


def _item(item_id: str, title: str, host: str, port: int, proto: str, scope: str, ready: bool = True) -> dict:
    return {
        "id": item_id,
        "title": title,
        "scope": scope,
        "host": host,
        "port": port,
        "proto": proto,
        "ready": ready,
        "link": f"adgate://{host}:{port}?proto={proto}",
        "proxy": f"{proto}://{host}:{port}",
        "command": _command(host, port, proto),
    }


def build_endpoints(settings: dict, request_host: str, frp_running: bool) -> dict:
    proxy = settings["proxy"]
    frp = settings["frp"]
    direct_host = proxy.get("advertise_host") or request_host or "服务器IP"
    public_host = frp.get("public_host") or frp.get("server_addr") or ""
    direct = []
    if proxy.get("socks_enabled"):
        direct.append(_item("socks", "SOCKS5 直连", direct_host, int(proxy["socks_port"]), "socks5", "内网或直连"))
    if proxy.get("socks5h_enabled"):
        direct.append(_item(
            "socks5h", "SOCKS5H 专用入口", direct_host, int(proxy.get("socks5h_port", 1081)),
            "socks5h", "独立监听，域名由 AdGate 解析",
        ))
    if proxy.get("http_enabled"):
        direct.append(_item("http", "HTTP 代理直连", direct_host, int(proxy["http_port"]), "http", "内网或直连"))
    public = []
    if frp.get("enabled") and public_host:
        if frp.get("expose_socks") and proxy.get("socks_enabled"):
            public.append(
                _item(
                    "socks-frp",
                    "SOCKS5 穿透",
                    public_host,
                    int(frp["remote_socks_port"]),
                    "socks5",
                    "经 frps 的公网地址",
                    ready=frp_running,
                )
            )
        if frp.get("expose_socks5h") and proxy.get("socks5h_enabled"):
            public.append(
                _item(
                    "socks5h-frp",
                    "SOCKS5H 穿透",
                    public_host,
                    int(frp.get("remote_socks5h_port", 16081)),
                    "socks5h",
                    "经 frps 的公网地址，域名由 AdGate 解析",
                    ready=frp_running,
                )
            )
        if frp.get("expose_http") and proxy.get("http_enabled"):
            public.append(
                _item(
                    "http-frp",
                    "HTTP 穿透",
                    public_host,
                    int(frp["remote_http_port"]),
                    "http",
                    "经 frps 的公网地址",
                    ready=frp_running,
                )
            )
    return {
        "direct": direct,
        "public": public,
        "download": "/download/adgate-client.py",
        "portal": "/portal",
        "auth_hint": "用 AD 账户和密码连接。链接和下载的软件里都不含密码。",
    }


def ad_ready(cfg: dict) -> bool:
    if not cfg.get("server"):
        return False
    if cfg.get("domain") or cfg.get("netbios"):
        return True
    return bool(cfg.get("bind_dn") and cfg.get("base_dn") and cfg.get("bind_password"))
