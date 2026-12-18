"""Static checks and previews for VPN routing rules."""
from ipaddress import IPv4Network, collapse_addresses


def parse(text):
    networks = []
    for line in (text or "").splitlines():
        value = line.strip()
        if not value or value.startswith("#"):
            continue
        try:
            networks.append(IPv4Network(value))
        except ValueError:
            continue
    return list(collapse_addresses(networks))


def _overlap_findings(networks, label):
    findings = []
    for index, first in enumerate(networks):
        for second in networks[index + 1:]:
            if first.overlaps(second):
                findings.append({
                    "level": "warn",
                    "kind": "overlap",
                    "message": f"{label} 中 {first} 与 {second} 重叠",
                })
    return findings


def routing_mode(cfg):
    """Return the effective client routing mode used by the VPN renderer."""
    return cfg.get("routing_mode") or ("full" if cfg.get("full_tunnel") else "company")


def strategy_summary(cfg):
    mode = routing_mode(cfg)
    summaries = {
        "company": {
            "label": "仅公司内网走 VPN",
            "default": "本地直连",
            "vpn": "公司内网网段",
            "local": "其他地址",
            "detail": "客户端只接收公司内网路由，其余流量继续使用当前网络。",
        },
        "overseas": {
            "label": "海外走 VPN，国内直连",
            "default": "VPN",
            "vpn": "海外地址和公司内网",
            "local": "自动识别的国内网段和自定义直连网段",
            "detail": "客户端默认把流量送入 VPN，再用国内网段和自定义网段回到本地网关。",
        },
        "full": {
            "label": "全部流量走 VPN",
            "default": "VPN",
            "vpn": "所有 IPv4 地址",
            "local": "无（除非启用来源条件路由）",
            "detail": "客户端使用 VPN 作为默认出口，适合统一从服务器访问外部网络。",
        },
    }
    result = dict(summaries.get(mode, summaries["company"]))
    result["mode"] = mode
    return result


def analyze(cfg):
    routes = parse(cfg.get("routes"))
    bypass = parse(cfg.get("local_bypass_routes"))
    source_local = parse(cfg.get("source_local"))
    source_targets = parse(cfg.get("source_targets"))
    pool = IPv4Network(cfg.get("network") or "10.77.0.0/24")
    mode = routing_mode(cfg)
    has_explicit_mode = "routing_mode" in cfg or "full_tunnel" in cfg
    active_routes = routes if mode == "company" else []
    active_bypass = bypass if mode == "overseas" else []
    findings = []

    findings.extend(_overlap_findings(source_targets, "目标内网"))
    findings.extend(_overlap_findings(active_bypass, "本地直连"))
    findings.extend(_overlap_findings(active_routes, "公司内网"))

    if has_explicit_mode and mode != "company" and routes:
        findings.append({
            "level": "info",
            "kind": "inactive",
            "message": "已填写公司内网网段，但当前模式不会使用它。切换到“仅公司内网走 VPN”后才会生效。",
        })
    if has_explicit_mode and mode != "overseas" and bypass:
        findings.append({
            "level": "info",
            "kind": "inactive",
            "message": "已填写自定义本地直连网段，但当前模式不会使用它。切换到“海外走 VPN，国内直连”后才会生效。",
        })

    for target in source_targets:
        if target.overlaps(pool):
            findings.append({
                "level": "error",
                "kind": "pool",
                "message": f"目标 {target} 与 VPN 地址池 {pool} 重叠",
            })
        for net in bypass:
            if target.overlaps(net):
                findings.append({
                    "level": "warn",
                    "kind": "priority",
                    "message": f"目标 {target} 与本地直连 {net} 重叠，来源条件路由优先",
                })

    for net in active_routes:
        for local in active_bypass:
            if net.overlaps(local):
                findings.append({
                    "level": "warn",
                    "kind": "overlap",
                    "message": f"公司内网 {net} 与本地直连 {local} 重叠",
                })

    return {
        "counts": {
            "routes": len(routes),
            "bypass": len(bypass),
            "source_local": len(source_local),
            "source_targets": len(source_targets),
        },
        "active_counts": {
            "routes": len(active_routes),
            "bypass": len(active_bypass),
        },
        "findings": findings,
        "source_routes_enabled": bool(cfg.get("source_routes_enabled")),
        "strategy": strategy_summary(cfg),
    }
