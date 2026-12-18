"""Single writer for the AdGate IPv4 policy. No TCP listener or Docker API."""
import json
import os
from pathlib import Path
import re
import shlex
import socket
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
import random
import struct
import ipaddress

CONFIG = Path("/state/config.json")
SOCKET = Path("/control/egress.sock")
SOURCE = str(ipaddress.IPv4Address(os.getenv("ADGATE_CONTAINER_IP", "172.30.250.2")))
LAN = os.getenv("ADGATE_LAN", "").strip()
if LAN:
    network = ipaddress.IPv4Network(LAN)
    if network.prefixlen == 0:
        raise ValueError("ADGATE_LAN 不能是默认路由")
    LAN = str(network)
TABLE = "30137"
MARK = "0x4000000"
MASK = MARK + "/" + MARK
RULE = ["pref", TABLE, "fwmark", MASK, "lookup", TABLE]
IPT = ["iptables", "-w", "2", "-t", "mangle"]


def run(*args):
    proc = subprocess.run(args, capture_output=True, text=True, timeout=4)
    if proc.returncode:
        raise RuntimeError(proc.stderr.strip()[:200] or "路由命令失败")
    return proc.stdout


def ip(*args):
    return json.loads(run("ip", "-j", "-4", *args))


def dns_servers(dev):
    try:
        directory = os.getenv("ADGATE_DNS_DIR")
        if directory:
            path = Path(directory) / "dns.json"
            if time.time() - path.stat().st_mtime > 90:
                return []
            output = "\n".join(json.loads(path.read_text())[dev])
        else:
            output = run("nmcli", "-m", "multiline", "-g", "IP4.DNS", "device", "show", dev)
    except (RuntimeError, OSError, KeyError, TypeError, ValueError, subprocess.TimeoutExpired):
        return []
    result = []
    for line in output.splitlines():
        value = re.sub(r"^IP4\.DNS(?:\[\d+\])?:", "", line).strip()
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            continue
        if address.version == 4 and str(address) not in result:
            result.append(str(address))
    return result


def options():
    result = {}
    for route in sorted(ip("route", "show", "default"), key=lambda r: r.get("metric", 0)):
        dev = route.get("dev", "")
        if dev in result or not route.get("gateway") or not re.fullmatch(r"[a-zA-Z0-9][\w.-]{0,14}", dev):
            continue
        link = ip("addr", "show", "dev", dev)[0]
        addresses = [a["local"] for a in link["addr_info"] if a["scope"] == "global"]
        if addresses and "LOWER_UP" in link["flags"]:
            result[dev] = dict(
                name=dev,
                address=addresses[0],
                gateway=route["gateway"],
                dns=dns_servers(dev),
            )
    return result


PROBE_TTL = 25
_probe_cache = {"at": 0.0, "value": None}


def _bind_device(sock, dev):
    sock.setsockopt(socket.SOL_SOCKET, 25, (dev + "\0").encode())


def _tcp_probe(host, port, source, dev):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(2)
    try:
        sock.bind((source, 0))
        _bind_device(sock, dev)
        started = time.monotonic()
        sock.connect((host, port))
        return True, round((time.monotonic() - started) * 1000)
    finally:
        sock.close()


def _dns_probe(server, source, dev, host="example.com"):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(2)
    try:
        sock.bind((source, 0))
        _bind_device(sock, dev)
        ident = random.randint(0, 65535)
        header = struct.pack(">HHHHHH", ident, 0x0100, 1, 0, 0, 0)
        question = b"".join(bytes([len(part)]) + part.encode() for part in host.split(".")) + b"\x00" + struct.pack(">HH", 1, 1)
        sock.sendto(header + question, (server, 53))
        data, _ = sock.recvfrom(512)
        return len(data) > 12
    finally:
        sock.close()


def _neighbor_reachable(dev, gateway):
    try:
        rows = ip("neigh", "show", "dev", dev)
    except RuntimeError:
        return False
    return any(row.get("dst") == gateway and row.get("state") in ("REACHABLE", "STALE", "DELAY", "PERMANENT", "NOARP") for row in rows)


def probe(entry):
    source = entry["address"]
    result = {"gateway": False, "internet": False, "dns": False, "latency_ms": None}
    with ThreadPoolExecutor(max_workers=3) as pool:
        dev = entry["name"]
        internet_future = pool.submit(_tcp_probe, "1.1.1.1", 443, source, dev)
        dns = entry.get("dns") or []
        dns_future = pool.submit(_dns_probe, dns[0], source, dev) if dns else None
        neighbor_future = pool.submit(_neighbor_reachable, dev, entry["gateway"])
        try:
            internet, latency = internet_future.result()
            result.update(internet=internet, latency_ms=latency if internet else None)
        except Exception:
            pass
        try:
            result["dns"] = bool(dns_future and dns_future.result())
        except Exception:
            pass
        try:
            neighbor = bool(neighbor_future.result())
        except Exception:
            neighbor = False
        result["gateway"] = bool(neighbor or result["internet"] or result["dns"])
    return result


def cached_probe(entry):
    now = time.monotonic()
    if entry == _probe_cache.get("entry") and now - _probe_cache["at"] < PROBE_TTL:
        return _probe_cache["value"]
    value = probe(entry)
    _probe_cache.update(at=now, entry=entry, value=value)
    return value


def tag(bridge, label="adgate-egress"):
    return ["-s", SOURCE + "/32", "-i", bridge, "-m", "conntrack", "--ctdir", "ORIGINAL",
            "-m", "comment", "--comment", label, "-j", "MARK", "--set-xmark", MASK]


def reconcile(name, choices):
    if name and name not in choices:
        raise ValueError("所选网卡不可用或缺少 IPv4 网关，请检查链路")
    bridge = ip("route", "get", SOURCE)[0]["dev"]
    if not re.fullmatch(r"br-[a-f0-9]{12}", bridge):
        raise RuntimeError("等待 AdGate 容器网桥")
    tags = []
    for line in run(*IPT, "-S", "PREROUTING").splitlines():
        parts = shlex.split(line)[2:]
        if "-i" in parts:
            dev = parts[parts.index("-i") + 1]
            if parts == tag(dev):
                tags.append(parts)
    rules = [r for r in ip("rule") if r.get("priority") == int(TABLE) or r.get("fwmark") == MARK]
    if rules and (len(rules) != 1 or any(str(rules[0].get(k)) != v for k,v in
            dict(priority=TABLE, table=TABLE, fwmark=MARK, fwmask=MARK, src="all").items())):
        raise RuntimeError("策略路由优先级或标记冲突")
    routes = {r["dst"]: r for r in ip("route", "show", "table", "all") if str(r.get("table")) == TABLE}
    if set(routes) - {"default", LAN} or (LAN in routes and routes[LAN].get("type") != "throw"):
        raise RuntimeError("30137 路由表中存在其他配置")
    if (routes or rules or tags) and not CONFIG.with_suffix(".owned").exists():
        raise RuntimeError("30137 路由表已被使用")
    if name:
        gateway = choices[name]["gateway"]
        CONFIG.with_suffix(".owned").touch()
        if LAN and LAN not in routes:
            run("ip", "route", "add", "throw", LAN, "table", TABLE)
        default = routes.get("default", {})
        if (default.get("dev"), default.get("gateway")) != (name, gateway):
            run("ip", "route", "replace", "default", "via", gateway, "dev", name, "table", TABLE)
        if not rules:
            run("ip", "rule", "add", *RULE)
        if tag(bridge) not in tags:
            run(*IPT, "-A", "PREROUTING", *tag(bridge))
        else:
            tags.remove(tag(bridge))
    for old in tags:
        run(*IPT, "-D", "PREROUTING", *old)
    if not name:
        if rules:
            run("ip", "rule", "del", *RULE)
        for dst in ("default", LAN):
            if dst and dst in routes:
                run("ip", "route", "del", dst, "table", TABLE)
    args = ["from", SOURCE, "iif", bridge]
    if name:
        args += ["mark", MARK]
    actual = ip("route", "get", "1.1.1.1", *args)[0]
    if name and (actual["dev"] != name or actual.get("gateway") != gateway):
        raise RuntimeError("出口路由校验失败")
    return actual["dev"]


def handle(request):
    old = json.loads(CONFIG.read_text())["interface"]
    choices = options()
    name = request.get("interface", old)
    if not isinstance(name, str) or (name != old and name and name not in choices):
        raise ValueError("请从当前可用网卡中选择")
    result = dict(interface=old, options=list(choices.values()))
    try:
        active = reconcile(name, choices)
        result["lan"] = LAN
        probe_result = cached_probe(choices[active]) if active in choices else None
        if name != old:
            tmp = CONFIG.with_suffix(".tmp")
            tmp.write_text(json.dumps(dict(interface=name)))
            tmp.replace(CONFIG)
        return dict(
            result,
            interface=name,
            active=active,
            dns=choices.get(active, {}).get("dns", []),
            probe=probe_result,
        )
    except Exception as exc:
        if name != old:
            reconcile(old, choices)
        return dict(result, error=str(exc))


def main():
    if not CONFIG.exists():
        CONFIG.write_text(json.dumps(dict(interface="")))
    SOCKET.unlink(missing_ok=True)
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(str(SOCKET))
        SOCKET.chmod(0o600)
        os.chown(SOCKET, 1000, 1000)
        server.listen(8)
        server.settimeout(10)
        previous = None
        while True:
            try:
                result = handle({})
                if result != previous:
                    print(result)
                    previous = result
            except Exception as exc:
                print("恢复出口失败", exc)
            try:
                conn, _ = server.accept()
            except TimeoutError:
                continue
            with conn:
                conn.settimeout(6)
                try:
                    request = json.loads(conn.makefile("rb").readline(256))
                    result = handle(request)
                except Exception as exc:
                    result = dict(error=str(exc))
                try:
                    conn.sendall(json.dumps(result).encode() + b"\n")
                except OSError:
                    pass


if __name__ == "__main__":
    main()
