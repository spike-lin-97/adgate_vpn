from __future__ import annotations

import json
import os
import secrets
import sqlite3
import threading
import time
from pathlib import Path

from adgate.passwords import DUMMY_HASH, hash_password, new_token, token_digest, verify_password

DEFAULTS: dict[str, dict] = {
    "proxy": {
        "auth_mode": "ldap",
        "advertise_host": "",
        "socks_enabled": True,
        "socks_host": "0.0.0.0",
        "socks_port": 1080,
        "http_enabled": True,
        "http_host": "0.0.0.0",
        "http_port": 8088,
    },
    "web": {
        "host": "0.0.0.0",
        "port": 8090,
    },
    "ad": {
        "server": "",
        "start_tls": False,
        "verify_cert": True,
        "connect_timeout": 8,
        "domain": "",
        "netbios": "",
        "base_dn": "",
        "user_filter": "(&(objectCategory=person)(objectClass=user)(|(sAMAccountName={username})(userPrincipalName={username})))",
        "bind_dn": "",
        "bind_password": "",
    },
    "frp": {
        "enabled": False,
        "binary": "frpc",
        "server_addr": "",
        "server_port": 7000,
        "token": "",
        "public_host": "",
        "tls": True,
        "expose_socks": True,
        "expose_http": True,
        "expose_admin": False,
        "expose_vpn": False,
        "remote_socks_port": 16080,
        "remote_http_port": 18088,
        "remote_admin_port": 18090,
        "remote_vpn_port": 1194,
    },
    "vpn": {
        "enabled": True,
        "binary": "/usr/sbin/openvpn",
        "host": "",
        "port": 1194,
        "protocol": "tcp",
        "network": "10.44.0.0/24",
        "dns": "",
        "full_tunnel": True,
        "routes": "",
    },
    "access": {
        "user_enabled": False,
        "user_mode": "blacklist",
        "users": "",
        "target_enabled": False,
        "target_mode": "blacklist",
        "targets": "",
    },
    "portal": {
        "enabled": True,
        "title": "AdGate 接入",
        "notice": "使用公司 AD 账户和密码连接。不要把密码写进链接、脚本或聊天记录。",
    },
}

SECRET_FIELDS = {
    "ad": ("bind_password",),
    "frp": ("token",),
}


class Store:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init()
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def _init(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS kv (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS admins (
                username TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS tokens (
                token_hash TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                expires_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS local_users (
                username TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1
            );
            CREATE TABLE IF NOT EXISTS conn_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                username TEXT NOT NULL,
                proto TEXT NOT NULL,
                client TEXT NOT NULL,
                target TEXT NOT NULL,
                started_at INTEGER NOT NULL,
                closed_at INTEGER NOT NULL,
                bytes_up INTEGER NOT NULL DEFAULT 0,
                bytes_down INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL
            );
            """
        )
        for key, value in DEFAULTS.items():
            row = self._conn.execute("SELECT 1 FROM kv WHERE key = ?", (key,)).fetchone()
            if row is None:
                self._conn.execute(
                    "INSERT INTO kv(key, value) VALUES (?, ?)",
                    (key, json.dumps(value, ensure_ascii=False)),
                )
        self._conn.commit()

    def all_settings(self) -> dict:
        with self._lock:
            rows = self._conn.execute("SELECT key, value FROM kv").fetchall()
        found = {row["key"]: json.loads(row["value"]) for row in rows}
        merged = {}
        for key, value in DEFAULTS.items():
            current = dict(value)
            current.update(found.get(key, {}))
            merged[key] = current
        return merged

    def section(self, name: str) -> dict:
        return self.all_settings()[name]

    def save_section(self, name: str, value: dict) -> None:
        payload = json.dumps(value, ensure_ascii=False)
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO kv(key, value) VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """,
                (name, payload),
            )
            self._conn.commit()

    def ensure_admin(self, username: str, password: str | None) -> str | None:
        with self._lock:
            row = self._conn.execute("SELECT username FROM admins LIMIT 1").fetchone()
            if row is not None:
                return None
            plain = password or secrets.token_urlsafe(12)
            self._conn.execute(
                "INSERT INTO admins(username, password_hash) VALUES (?, ?)",
                (username, hash_password(plain)),
            )
            self._conn.commit()
            return plain

    def verify_admin(self, username: str, password: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT password_hash FROM admins WHERE username = ?",
                (username,),
            ).fetchone()
        if row is None:
            verify_password(password, DUMMY_HASH)
            return False
        return verify_password(password, row["password_hash"])

    def create_token(self, username: str, ttl: int = 12 * 3600) -> str:
        token = new_token()
        expires = int(time.time()) + ttl
        with self._lock:
            self._conn.execute("DELETE FROM tokens WHERE expires_at < ?", (int(time.time()),))
            self._conn.execute(
                "INSERT INTO tokens(token_hash, username, expires_at) VALUES (?, ?, ?)",
                (token_digest(token), username, expires),
            )
            self._conn.commit()
        return token

    def admin_for_token(self, token: str) -> str | None:
        if not token:
            return None
        now = int(time.time())
        with self._lock:
            row = self._conn.execute(
                "SELECT username, expires_at FROM tokens WHERE token_hash = ?",
                (token_digest(token),),
            ).fetchone()
            if row is None:
                return None
            if row["expires_at"] < now:
                self._conn.execute("DELETE FROM tokens WHERE token_hash = ?", (token_digest(token),))
                self._conn.commit()
                return None
            return str(row["username"])

    def delete_token(self, token: str) -> None:
        if not token:
            return
        with self._lock:
            self._conn.execute("DELETE FROM tokens WHERE token_hash = ?", (token_digest(token),))
            self._conn.commit()

    def list_local_users(self) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT username, enabled FROM local_users ORDER BY username"
            ).fetchall()
        return [{"username": row["username"], "enabled": bool(row["enabled"])} for row in rows]

    def upsert_local_user(self, username: str, password: str) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO local_users(username, password_hash, enabled) VALUES (?, ?, 1)
                ON CONFLICT(username) DO UPDATE SET password_hash = excluded.password_hash, enabled = 1
                """,
                (username, hash_password(password)),
            )
            self._conn.commit()

    def delete_local_user(self, username: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM local_users WHERE username = ?", (username,))
            self._conn.commit()
            return cur.rowcount > 0

    def local_password_hash(self, username: str) -> str | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT password_hash, enabled FROM local_users WHERE username = ?",
                (username,),
            ).fetchone()
        if row is None or not row["enabled"]:
            return None
        return str(row["password_hash"])

    def insert_log(self, row: dict, status: str) -> None:
        now = int(time.time())
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO conn_logs(
                    session_id, username, proto, client, target,
                    started_at, closed_at, bytes_up, bytes_down, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    row["id"],
                    row["username"],
                    row["proto"],
                    row["client"],
                    row["target"],
                    int(row["started_at"]),
                    now,
                    int(row["bytes_up"]),
                    int(row["bytes_down"]),
                    status,
                ),
            )
            self._conn.execute(
                """
                DELETE FROM conn_logs
                WHERE id NOT IN (SELECT id FROM conn_logs ORDER BY id DESC LIMIT 5000)
                """
            )
            self._conn.commit()

    def start_external_log(self, row: dict) -> None:
        now = int(time.time())
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO conn_logs(
                    session_id, username, proto, client, target,
                    started_at, closed_at, bytes_up, bytes_down, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0, 'active')
                """,
                (
                    row["id"], row["username"], row["proto"], row["client"], row["target"],
                    int(row.get("started_at") or now), now,
                ),
            )
            self._conn.commit()

    def finish_external_log(self, session_id: str, bytes_up: int, bytes_down: int) -> bool:
        now = int(time.time())
        with self._lock:
            row = self._conn.execute(
                """
                SELECT id FROM conn_logs
                WHERE session_id = ? AND status = 'active'
                ORDER BY id DESC LIMIT 1
                """,
                (session_id,),
            ).fetchone()
            if row is None:
                return False
            self._conn.execute(
                """
                UPDATE conn_logs
                SET closed_at = ?, bytes_up = ?, bytes_down = ?, status = 'closed'
                WHERE id = ?
                """,
                (now, int(bytes_up), int(bytes_down), row["id"]),
            )
            self._conn.commit()
            return True

    def recent_logs(self, limit: int = 100) -> list[dict]:
        limit = max(1, min(int(limit), 500))
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM conn_logs ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]


def mask_settings(settings: dict) -> dict:
    masked = json.loads(json.dumps(settings))
    for section, keys in SECRET_FIELDS.items():
        block = masked.setdefault(section, {})
        for key in keys:
            present = bool(block.get(key))
            block[f"{key}_set"] = present
            block[key] = ""
    return masked
