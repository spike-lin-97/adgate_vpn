from __future__ import annotations

import argparse
import ipaddress
import json
import time
import urllib.request
from pathlib import Path

from adgate.store import Store
from adgate.vpn import VpnManager

DEFAULT_SOURCE = "https://ftp.apnic.net/stats/apnic/delegated-apnic-latest"


def parse_apnic_cn_ipv4(text: str) -> list[str]:
    networks = []
    for line in text.splitlines():
        parts = line.split("|")
        offset = 1 if len(parts) >= 8 and parts[0].isdigit() else 0
        if len(parts) < offset + 7:
            continue
        if parts[offset] != "apnic" or parts[offset + 1] != "CN" or parts[offset + 2] != "ipv4":
            continue
        if parts[offset + 6] not in {"allocated", "assigned"}:
            continue
        start = ipaddress.IPv4Address(parts[offset + 3])
        end = ipaddress.IPv4Address(int(start) + int(parts[offset + 4]) - 1)
        networks.extend(ipaddress.summarize_address_range(start, end))
    return [str(network) for network in ipaddress.collapse_addresses(networks)]


def update(data_dir: Path, source: str = DEFAULT_SOURCE) -> dict:
    request = urllib.request.Request(source, headers={"User-Agent": "AdGate/0.1"})
    with urllib.request.urlopen(request, timeout=30) as response:
        raw = response.read(16 * 1024 * 1024)
    routes = parse_apnic_cn_ipv4(raw.decode("utf-8", "replace"))
    if len(routes) < 100:
        raise ValueError(f"APNIC 国内 IPv4 数据异常，仅解析到 {len(routes)} 条")
    store = Store(data_dir / "adgate.db")
    vpn = store.section("vpn")
    vpn["domestic_routes"] = "\n".join(routes)
    store.save_section("vpn", vpn)
    manager = VpnManager(store, data_dir)
    manager.apply()
    if manager.last_error:
        raise RuntimeError(manager.last_error)
    status = {"source": source, "updated_at": int(time.time()), "count": len(routes), "error": ""}
    path = data_dir / "domestic_routes_status.json"
    path.write_text(json.dumps(status, ensure_ascii=False), encoding="utf-8")
    path.chmod(0o600)
    return status


def read_status(data_dir: Path) -> dict:
    try:
        return json.loads((data_dir / "domestic_routes_status.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"source": DEFAULT_SOURCE, "updated_at": 0, "count": 0, "error": "尚未更新"}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--data-dir", required=True, type=Path)
    parser.add_argument("--source", default=DEFAULT_SOURCE)
    args = parser.parse_args()
    print(json.dumps(update(args.data_dir, args.source), ensure_ascii=False))


if __name__ == "__main__":
    main()
