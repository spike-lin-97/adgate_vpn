from __future__ import annotations

import argparse
import os
import time
from pathlib import Path

from adgate.store import Store


def _session_id() -> str:
    return "vpn:" + ":".join(
        os.environ.get(name, "") for name in ("common_name", "trusted_ip", "trusted_port")
    )


def _number(name: str) -> int:
    try:
        return int(os.environ.get(name, "0"))
    except ValueError:
        return 0


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--data-dir", required=True)
    parser.add_argument("action", choices=("connect", "disconnect"))
    args = parser.parse_args()

    try:
        store = Store(Path(args.data_dir) / "adgate.db")
        session_id = _session_id()
        if args.action == "connect":
            store.start_external_log({
                "id": session_id,
                "username": os.environ.get("username") or os.environ.get("common_name") or "unknown",
                "proto": "openvpn",
                "client": os.environ.get("trusted_ip") or "unknown",
                "target": os.environ.get("ifconfig_pool_remote_ip") or "vpn",
                "started_at": _number("time_unix") or int(time.time()),
            })
        else:
            store.finish_external_log(
                session_id,
                _number("bytes_received"),
                _number("bytes_sent"),
            )
    except Exception:
        # Logging must never reject or disconnect a valid VPN client.
        pass


if __name__ == "__main__":
    main()
