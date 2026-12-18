from __future__ import annotations

import secrets
import threading
import time

from adgate.store import Store


class SessionBook:
    def __init__(self, store: Store):
        self.store = store
        self._active: dict[str, dict] = {}
        self._lock = threading.Lock()

    def open(self, username: str, proto: str, client: str, target: str) -> str:
        session_id = secrets.token_hex(8)
        with self._lock:
            self._active[session_id] = {
                "id": session_id,
                "username": username,
                "proto": proto,
                "client": client,
                "target": target,
                "started_at": time.time(),
                "bytes_up": 0,
                "bytes_down": 0,
            }
        return session_id

    def add(self, session_id: str, direction: str, size: int) -> None:
        with self._lock:
            row = self._active.get(session_id)
            if row is None:
                return
            key = "bytes_up" if direction == "up" else "bytes_down"
            row[key] += size

    def close(self, session_id: str, status: str = "closed") -> None:
        with self._lock:
            row = self._active.pop(session_id, None)
        if row is not None:
            self.store.insert_log(row, status)

    def record_failure(self, username: str, proto: str, client: str, target: str, status: str) -> None:
        self.store.insert_log(
            {
                "id": secrets.token_hex(8),
                "username": username,
                "proto": proto,
                "client": client,
                "target": target,
                "started_at": time.time(),
                "bytes_up": 0,
                "bytes_down": 0,
            },
            status,
        )

    def active(self) -> list[dict]:
        with self._lock:
            rows = list(self._active.values())
        rows.sort(key=lambda item: item["started_at"], reverse=True)
        return [
            {
                **row,
                "started_at": int(row["started_at"]),
                "duration_seconds": max(0, int(time.time() - row["started_at"])),
                "bytes_up": int(row["bytes_up"]),
                "bytes_down": int(row["bytes_down"]),
            }
            for row in rows
        ]
