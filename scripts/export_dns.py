"""Export only per-interface DNS addresses from NetworkManager on the host."""
import argparse
import json
import os
from pathlib import Path
import socket
import tempfile
import time

from egress import dns_servers


def export(directory):
    directory.mkdir(mode=0o755, parents=True, exist_ok=True)
    entries = {dev: servers for _, dev in socket.if_nameindex() if (servers := dns_servers(dev))}
    with tempfile.NamedTemporaryFile("w", dir=directory, delete=False) as tmp:
        json.dump(entries, tmp)
        os.fchmod(tmp.fileno(), 0o644)
    os.replace(tmp.name, directory / "dns.json")
    return bool(entries)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--watch", action="store_true")
    args = parser.parse_args()
    directory = Path(__file__).resolve().parents[1] / "runtime"
    while True:
        if not export(directory):
            print("没有读到网卡 DNS，请检查 nmcli 和 NetworkManager", flush=True)
            if not args.watch:
                raise SystemExit(1)
        if not args.watch:
            break
        time.sleep(30)
