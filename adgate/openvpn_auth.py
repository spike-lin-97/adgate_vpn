from __future__ import annotations

import argparse
import os
import secrets
import time
from pathlib import Path

from adgate.auth import AuthService
from adgate.store import Store


def read_credentials(path: Path) -> tuple[str, str]:
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    username = lines[0].strip() if lines else ""
    password = lines[1] if len(lines) > 1 else ""
    return username, password


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--data-dir", required=True)
    parser.add_argument("credentials")
    args = parser.parse_args()
    username, password = read_credentials(Path(args.credentials))
    client_ip = os.environ.get("untrusted_ip") or "openvpn"
    service = AuthService(Store(Path(args.data_dir) / "adgate.db"))
    result = service.test_login(username, password)
    if not result.ok:
        service.store.insert_log(
            {
                "id": secrets.token_hex(8),
                "username": username or "unknown",
                "proto": "openvpn",
                "client": client_ip,
                "target": "authentication",
                "started_at": time.time(),
                "bytes_up": 0,
                "bytes_down": 0,
            },
            "auth_failed",
        )
    raise SystemExit(0 if result.ok else 1)


if __name__ == "__main__":
    main()
