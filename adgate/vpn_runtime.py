"""Supervise OpenVPN inside its existing network namespace."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import signal
import subprocess
import time

STATE = Path("/control/vpn-state.json")


def digest(config):
    return hashlib.sha256(config).hexdigest()


def latest_push(lines):
    """Only count a complete, successful PUSH_REPLY from one peer."""
    batches = {}
    latest = None
    for line in lines:
        if " SENT CONTROL " not in line or "'PUSH_REPLY," not in line:
            continue
        peer, reply = line[20:].split(" SENT CONTROL ", 1)
        if not reply.rstrip().endswith("(status=1)"):
            batches.pop(peer, None)
            continue
        count = reply.count(" net_gateway")
        if peer in batches:
            count += batches.pop(peer)
        elif "push-continuation 1" in reply:
            continue
        if "push-continuation 2" in reply:
            batches[peer] = count
        else:
            latest = {"count": count, "time": line[:19]}
    return latest


def match_route(config, address):
    target = ipaddress.IPv4Address(address)
    default = 'push "redirect-gateway ' in config
    hits = []
    for line in config.splitlines():
        if line.startswith('push "route '):
            fields = line.rstrip('"').split()
            net = ipaddress.IPv4Network(fields[2] + "/" + fields[3])
            if target in net:
                hits.append((net.prefixlen, fields[-1] != "net_gateway", str(net)))
        elif line.startswith("server "):
            _, addr, mask = line.split()
            net = ipaddress.IPv4Network(addr + "/" + mask)
            if target in net:
                hits.append((net.prefixlen, True, str(net)))
    _, vpn, rule = max(hits, default=(-1, default, "默认路由"))
    return {"vpn": vpn, "rule": rule}


def runtime_status(path):
    if not os.getenv("ADGATE_MANAGED_VPN"):
        return {}
    result = {"managed": True, "applied": False, "last_push": None}
    try:
        config = (path / "server.conf").read_bytes()
        state = json.loads(STATE.read_text())
        if state["hash"] != digest(config):
            return result
        if state.get("disabled"):
            return dict(result, applied=True, disabled=True)
        pid = state["pid"]
        if Path(f"/proc/{pid}/comm").read_text().strip() != "openvpn":
            return result
        with (path / "openvpn.log").open("rb") as log:
            log.seek(max(state["offset"], log.seek(0, 2) - 2_000_000))
            lines = log.read().decode(errors="replace").splitlines()
        return dict(result, applied=True, last_push=latest_push(lines))
    except (OSError, ValueError, KeyError):
        return result


def publish(**data):
    temp = STATE.with_suffix(".tmp")
    temp.write_text(json.dumps(data))
    temp.replace(STATE)


def main():
    path = Path("/data/openvpn")
    config = path / "server.conf"
    snapshot = Path("/run/adgate-server.conf")
    stopping = False

    def stop(*_):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    while not stopping:
        raw = config.read_bytes()
        if raw.startswith(b"# adgate-disabled"):
            publish(hash=digest(raw), disabled=True)
            while not stopping and config.read_bytes() == raw:
                time.sleep(.5)
            continue
        snapshot.write_bytes(raw)
        log = path / "openvpn.log"
        log.touch(exist_ok=True)
        status = path / "status.log"
        status.write_bytes(b"")
        for file in (log, status):
            os.chown(file, 1000, 1000)
            file.chmod(0o600)
        offset = log.stat().st_size
        proc = subprocess.Popen(["openvpn", "--config", str(snapshot)])
        try:
            with log.open("rb") as stream:
                stream.seek(offset)
                ready = False
                deadline = time.monotonic() + 15
                while not stopping and config.read_bytes() == raw:
                    if proc.poll() is not None:
                        raise RuntimeError("OpenVPN exited, check openvpn.log")
                    if not ready:
                        if b"Initialization Sequence Completed" in stream.read():
                            publish(hash=digest(raw), pid=proc.pid, offset=offset)
                            ready = True
                        elif time.monotonic() > deadline:
                            raise RuntimeError("OpenVPN startup timed out")
                    time.sleep(.4)
        finally:
            STATE.unlink(missing_ok=True)
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=6)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


if __name__ == "__main__":
    main()
