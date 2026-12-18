from __future__ import annotations

import ipaddress
import re

HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
)
LOCAL_USER_RE = re.compile(r"^[A-Za-z0-9._@\\-]{1,64}$")


class SettingsError(ValueError):
    pass


def as_bool(value: object, name: str) -> bool:
    if isinstance(value, bool):
        return value
    raise SettingsError(f"{name} 需要是布尔值")


def as_port(value: object, name: str) -> int:
    try:
        port = int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        raise SettingsError(f"{name} 不是有效端口") from None
    if port < 1 or port > 65535:
        raise SettingsError(f"{name} 需要在 1 到 65535 之间")
    return port


def as_text(value: object, name: str, max_len: int, *, allow_empty: bool = True) -> str:
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise SettingsError(f"{name} 需要是字符串")
    text = value.strip()
    if any(ord(ch) < 32 for ch in text):
        raise SettingsError(f"{name} 不能包含控制字符")
    if not allow_empty and not text:
        raise SettingsError(f"{name} 不能为空")
    if len(text) > max_len:
        raise SettingsError(f"{name} 过长")
    return text


def as_multiline_text(value: object, name: str, max_len: int) -> str:
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise SettingsError(f"{name} 需要是字符串")
    text = value.replace("\r\n", "\n").replace("\r", "\n").strip()
    if any(ord(ch) < 32 and ch not in {"\n", "\t"} for ch in text):
        raise SettingsError(f"{name} 不能包含控制字符")
    if len(text) > max_len:
        raise SettingsError(f"{name} 过长")
    return text


def valid_host(value: str, *, allow_any: bool = False) -> bool:
    if allow_any and value in {"0.0.0.0", "::"}:
        return True
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return bool(HOST_RE.match(value))


def require_host(value: object, name: str, *, allow_empty: bool = False, allow_any: bool = False) -> str:
    text = as_text(value, name, 253, allow_empty=allow_empty)
    if not text and allow_empty:
        return ""
    if not valid_host(text, allow_any=allow_any):
        raise SettingsError(f"{name} 不是有效的主机名或 IP")
    return text


def _take(data: dict, current: dict, key: str, cast):
    if key in data:
        current[key] = cast(data[key])


def clean_proxy(data: dict, current: dict) -> dict:
    out = dict(current)

    def mode(value: object) -> str:
        text = as_text(value, "认证方式", 16, allow_empty=False)
        if text not in {"ldap", "local"}:
            raise SettingsError("认证方式只能是 ldap 或 local")
        return text

    _take(data, out, "auth_mode", mode)
    _take(data, out, "advertise_host", lambda v: require_host(v, "对外地址", allow_empty=True))
    _take(data, out, "socks_enabled", lambda v: as_bool(v, "SOCKS 开关"))
    _take(data, out, "http_enabled", lambda v: as_bool(v, "HTTP 开关"))
    _take(data, out, "socks_host", lambda v: require_host(v, "SOCKS 监听地址", allow_any=True))
    _take(data, out, "http_host", lambda v: require_host(v, "HTTP 监听地址", allow_any=True))
    _take(data, out, "socks_port", lambda v: as_port(v, "SOCKS 端口"))
    _take(data, out, "http_port", lambda v: as_port(v, "HTTP 端口"))
    _take(data, out, "socks5h_enabled", lambda v: as_bool(v, "SOCKS5H 开关"))
    _take(data, out, "socks5h_host", lambda v: require_host(v, "SOCKS5H 监听地址", allow_any=True))
    _take(data, out, "socks5h_port", lambda v: as_port(v, "SOCKS5H 端口"))
    if "socks5h_dns_upstreams" in data:
        text = as_multiline_text(data["socks5h_dns_upstreams"], "SOCKS5H DNS", 1000)
        upstreams = []
        for value in text.splitlines():
            value = value.strip()
            if not value or value.startswith("#"):
                continue
            try:
                address = ipaddress.ip_address(value)
            except ValueError:
                raise SettingsError(f"SOCKS5H DNS 不是有效 IP：{value}") from None
            if address.version != 4:
                raise SettingsError("SOCKS5H DNS 目前只支持 IPv4")
            upstreams.append(str(address))
        out["socks5h_dns_upstreams"] = "\n".join(dict.fromkeys(upstreams))
    listeners = [
        ("SOCKS", out["socks_enabled"], out["socks_host"], out["socks_port"]),
        ("SOCKS5H", out["socks5h_enabled"], out["socks5h_host"], out["socks5h_port"]),
        ("HTTP", out["http_enabled"], out["http_host"], out["http_port"]),
    ]
    for index, left in enumerate(listeners):
        for right in listeners[index + 1:]:
            if left[1] and right[1] and left[3] == right[3] and _hosts_overlap(left[2], right[2]):
                raise SettingsError(f"{left[0]} 和 {right[0]} 不能监听同一个地址和端口")
    return out


def clean_web(data: dict, current: dict) -> dict:
    out = dict(current)
    _take(data, out, "host", lambda v: require_host(v, "后台监听地址", allow_any=True))
    _take(data, out, "port", lambda v: as_port(v, "后台端口"))
    return out


def clean_ad(data: dict, current: dict) -> dict:
    out = dict(current)
    _take(data, out, "server", lambda v: as_text(v, "域控地址", 300))
    _take(data, out, "start_tls", lambda v: as_bool(v, "StartTLS"))
    _take(data, out, "verify_cert", lambda v: as_bool(v, "校验证书"))
    if "connect_timeout" in data:
        try:
            timeout = int(data["connect_timeout"])
        except (TypeError, ValueError):
            raise SettingsError("连接超时不是整数") from None
        if timeout < 2 or timeout > 60:
            raise SettingsError("连接超时需要在 2 到 60 秒之间")
        out["connect_timeout"] = timeout
    _take(data, out, "domain", lambda v: as_text(v, "AD 域名", 253))
    _take(data, out, "netbios", lambda v: as_text(v, "NetBIOS 域名", 15))
    _take(data, out, "base_dn", lambda v: as_text(v, "Base DN", 400))
    _take(data, out, "bind_dn", lambda v: as_text(v, "服务账户 DN", 400))
    if "user_filter" in data:
        filt = as_text(data["user_filter"], "用户过滤器", 400, allow_empty=False)
        if "{username}" not in filt:
            raise SettingsError("用户过滤器必须包含 {username}")
        out["user_filter"] = filt
    if data.get("bind_password"):
        out["bind_password"] = as_text(data["bind_password"], "服务账户密码", 256, allow_empty=False)
    if out["server"]:
        from adgate.auth import parse_ldap_target

        try:
            parse_ldap_target(out["server"])
        except ValueError as exc:
            raise SettingsError(str(exc)) from exc
    return out


def clean_frp(data: dict, current: dict) -> dict:
    out = dict(current)
    _take(data, out, "enabled", lambda v: as_bool(v, "穿透开关"))
    _take(data, out, "binary", lambda v: as_text(v, "frpc 路径", 300, allow_empty=False))
    _take(data, out, "server_addr", lambda v: require_host(v, "frps 地址", allow_empty=True))
    _take(data, out, "server_port", lambda v: as_port(v, "frps 端口"))
    _take(data, out, "public_host", lambda v: require_host(v, "公网访问地址", allow_empty=True))
    _take(data, out, "tls", lambda v: as_bool(v, "TLS"))
    _take(data, out, "expose_socks", lambda v: as_bool(v, "穿透 SOCKS"))
    _take(data, out, "expose_socks5h", lambda v: as_bool(v, "穿透 SOCKS5H"))
    _take(data, out, "expose_http", lambda v: as_bool(v, "穿透 HTTP"))
    _take(data, out, "expose_admin", lambda v: as_bool(v, "穿透后台"))
    _take(data, out, "expose_vpn", lambda v: as_bool(v, "穿透 VPN"))
    _take(data, out, "remote_socks_port", lambda v: as_port(v, "SOCKS 远程端口"))
    _take(data, out, "remote_socks5h_port", lambda v: as_port(v, "SOCKS5H 远程端口"))
    _take(data, out, "remote_http_port", lambda v: as_port(v, "HTTP 远程端口"))
    _take(data, out, "remote_admin_port", lambda v: as_port(v, "后台远程端口"))
    _take(data, out, "remote_vpn_port", lambda v: as_port(v, "VPN 远程端口"))
    if data.get("token"):
        out["token"] = as_text(data["token"], "frps 令牌", 256, allow_empty=False)
    if out["enabled"]:
        if not out["server_addr"]:
            raise SettingsError("启用穿透时需要填写 frps 地址")
        if not out["token"]:
            raise SettingsError("启用穿透时需要填写 frps 令牌")
        exposed = [name for name, flag in (
            ("SOCKS", out["expose_socks"]),
            ("SOCKS5H", out["expose_socks5h"]),
            ("HTTP", out["expose_http"]),
            ("后台", out["expose_admin"]),
            ("VPN", out["expose_vpn"]),
        ) if flag]
        if not exposed:
            raise SettingsError("启用穿透时至少选择一个端口")
        remotes = []
        if out["expose_socks"]:
            remotes.append(out["remote_socks_port"])
        if out["expose_socks5h"]:
            remotes.append(out["remote_socks5h_port"])
        if out["expose_http"]:
            remotes.append(out["remote_http_port"])
        if out["expose_admin"]:
            remotes.append(out["remote_admin_port"])
        if out["expose_vpn"]:
            remotes.append(out["remote_vpn_port"])
        if len(remotes) != len(set(remotes)):
            raise SettingsError("穿透的远程端口不能重复")
    return out


def clean_vpn(data: dict, current: dict) -> dict:
    out = dict(current)
    _take(data, out, "enabled", lambda v: as_bool(v, "VPN 开关"))
    _take(data, out, "source_routes_enabled", lambda v: as_bool(v, "来源条件路由"))
    _take(data, out, "binary", lambda v: as_text(v, "OpenVPN 路径", 300, allow_empty=False))
    _take(data, out, "host", lambda v: require_host(v, "VPN 对外地址", allow_empty=True))
    _take(data, out, "port", lambda v: as_port(v, "VPN 端口"))
    _take(data, out, "dns", lambda v: require_host(v, "VPN DNS", allow_empty=True))
    _take(data, out, "full_tunnel", lambda v: as_bool(v, "全局流量"))
    _take(data, out, "smart_dns", lambda v: as_bool(v, "智能 DNS"))
    _take(data, out, "dns_internal_domains", lambda v: as_multiline_text(v, "公司 DNS 域名", 4000))
    _take(data, out, "dns_public_upstreams", lambda v: as_multiline_text(v, "公共 DNS", 4000))
    if "routing_mode" in data:
        mode = as_text(data["routing_mode"], "VPN 路由策略", 32, allow_empty=False)
        if mode not in {"full", "company", "overseas"}:
            raise SettingsError("VPN 路由策略只能是 full、company 或 overseas")
        out["routing_mode"] = mode
        out["full_tunnel"] = mode != "company"
    elif "full_tunnel" in data:
        out["routing_mode"] = "full" if out["full_tunnel"] else "company"
    if "domestic_route_prefix" in data:
        try:
            prefix = int(data["domestic_route_prefix"])
        except (TypeError, ValueError):
            raise SettingsError("国内路由聚合前缀不是有效数字") from None
        if prefix < 12 or prefix > 24:
            raise SettingsError("国内路由聚合前缀需要在 /12 到 /24 之间")
        out["domestic_route_prefix"] = prefix
    for key, label in (
        ("source_local", "来源 IP 或网段"),
        ("source_targets", "目标内网网段"),
        ("routes", "VPN 公司网段"),
        ("domestic_routes", "VPN 国内网段"),
        ("local_bypass_routes", "VPN 自定义本地直连网段"),
    ):
      if key in data:
        text = as_multiline_text(data[key], label, 120000)
        routes = []
        for line in text.splitlines():
            value = line.strip()
            if not value or value.startswith("#"):
                continue
            try:
                parsed = ipaddress.ip_network(value, strict=True)
            except ValueError:
                raise SettingsError(f"VPN 分流网段无效：{value}") from None
            if parsed.version != 4:
                raise SettingsError("VPN 分流网段目前只支持 IPv4")
            routes.append(str(parsed))
        out[key] = "\n".join(routes)
    if "protocol" in data:
        protocol = as_text(data["protocol"], "VPN 协议", 8, allow_empty=False)
        if protocol not in {"tcp", "udp"}:
            raise SettingsError("VPN 协议只能是 tcp 或 udp")
        out["protocol"] = protocol
    if "network" in data:
        network = as_text(data["network"], "VPN 地址池", 43, allow_empty=False)
        try:
            parsed = ipaddress.ip_network(network, strict=True)
        except ValueError:
            raise SettingsError("VPN 地址池不是有效网段") from None
        if parsed.version != 4 or parsed.prefixlen > 29 or parsed.prefixlen < 16:
            raise SettingsError("VPN 地址池需要是 /16 到 /29 的 IPv4 网段")
        out["network"] = str(parsed)
    for key in ("source_local", "source_targets"):
        entries = out.get(key, "").splitlines()
        if out.get("source_routes_enabled") and not entries:
            raise SettingsError("启用来源条件路由需要填写来源段和目标内网段")
        if len(entries) > 128:
            raise SettingsError("来源和目标分别最多支持 128 条")
        if key == "source_targets":
            private = [ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
            for value in entries:
                target = ipaddress.IPv4Network(value)
                if not any(target.subnet_of(net) for net in private):
                    raise SettingsError("目标必须是 IPv4 私有网段")
                if target.overlaps(ipaddress.IPv4Network(out["network"])):
                    raise SettingsError("目标不能与 VPN 地址池重叠")
    return out


def clean_access(data: dict, current: dict) -> dict:
    out = dict(current)
    _take(data, out, "user_enabled", lambda v: as_bool(v, "用户控制开关"))
    _take(data, out, "target_enabled", lambda v: as_bool(v, "目标控制开关"))
    for key, label in (("user_mode", "用户规则模式"), ("target_mode", "目标规则模式")):
        if key in data:
            mode = as_text(data[key], label, 16, allow_empty=False)
            if mode not in {"blacklist", "whitelist"}:
                raise SettingsError(f"{label}只能是 blacklist 或 whitelist")
            out[key] = mode
    _take(data, out, "users", lambda v: as_multiline_text(v, "用户规则", 20000))
    _take(data, out, "targets", lambda v: as_multiline_text(v, "目标规则", 40000))
    if out["user_enabled"] and not any(line.strip() for line in out["users"].splitlines()):
        raise SettingsError("启用用户控制前至少填写一条用户规则")
    if out["target_enabled"] and not any(line.strip() for line in out["targets"].splitlines()):
        raise SettingsError("启用目标控制前至少填写一条目标规则")
    return out


def clean_portal(data: dict, current: dict) -> dict:
    out = dict(current)
    _take(data, out, "enabled", lambda v: as_bool(v, "门户开关"))
    _take(data, out, "title", lambda v: as_text(v, "门户标题", 80, allow_empty=False))
    _take(data, out, "notice", lambda v: as_text(v, "门户说明", 400))
    return out


def assert_unique_listeners(settings: dict) -> None:
    proxy = settings["proxy"]
    web = settings["web"]
    binds: list[tuple[str, int, str]] = [(web["host"], int(web["port"]), "后台")]
    if proxy["socks_enabled"]:
        binds.append((proxy["socks_host"], int(proxy["socks_port"]), "SOCKS"))
    if proxy.get("socks5h_enabled"):
        binds.append((proxy.get("socks5h_host", "0.0.0.0"), int(proxy.get("socks5h_port", 1081)), "SOCKS5H"))
    if proxy["http_enabled"]:
        binds.append((proxy["http_host"], int(proxy["http_port"]), "HTTP"))
    vpn = settings.get("vpn", {})
    if vpn.get("enabled"):
        binds.append(("0.0.0.0", int(vpn["port"]), "VPN"))
    for i, left in enumerate(binds):
        for right in binds[i + 1 :]:
            if left[1] == right[1] and _hosts_overlap(left[0], right[0]):
                raise SettingsError(f"{left[2]} 和 {right[2]} 的监听端口冲突")


def _hosts_overlap(left: str, right: str) -> bool:
    if left == right:
        return True
    any_addr = {"0.0.0.0", "::"}
    return left in any_addr or right in any_addr


def clean_local_username(value: object) -> str:
    text = as_text(value, "用户名", 64, allow_empty=False)
    if not LOCAL_USER_RE.match(text):
        raise SettingsError("本地用户名只能包含字母、数字、点、下划线、横线和 @")
    return text
