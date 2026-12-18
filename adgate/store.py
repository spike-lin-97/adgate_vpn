from __future__ import annotations

from adgate import traffic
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
        "socks5h_enabled": False,
        "socks5h_host": "0.0.0.0",
        "socks5h_port": 1081,
        "socks5h_dns_upstreams": "",
        "http_enabled": True,
        "http_host": "0.0.0.0",
        "http_port": 8088,
    },
    "web": {
        "host": "0.0.0.0",
        "port": 8000,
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
        "expose_socks5h": False,
        "expose_http": True,
        "expose_admin": False,
        "expose_vpn": False,
        "remote_socks_port": 16080,
        "remote_socks5h_port": 16081,
        "remote_http_port": 18088,
        "remote_admin_port": 18090,
        "remote_vpn_port": 1194,
    },
    "vpn": {
        "enabled": True,
        "binary": "/usr/sbin/openvpn",
        "host": "",
        "port": 1194,
        "protocol": "udp" if os.getenv("ADGATE_MANAGED_VPN") else "tcp",
        "network": "10.77.0.0/24",
        "dns": "",
        "full_tunnel": True,
        "routes": "",
        "routing_mode": "full",
        "domestic_routes": "",
        "domestic_route_prefix": 16,
        "local_bypass_routes": "",
        "source_routes_enabled": False,
        "source_local": "",
        "source_targets": "",
        "smart_dns": True,
        "dns_proxy_port": 1053,
        "dns_internal_domains": "",
        "dns_public_upstreams": "223.5.5.5\n1.1.1.1",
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
        "enabled": False,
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
        traffic.initialize(self._conn)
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
            plain = password or secrets.token_urlsafe(24)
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
                DELETE FROM conn_logs WHERE status != 'active' AND id <=
                (SELECT id FROM conn_logs ORDER BY id DESC LIMIT 1 OFFSET 5000)
                """
            )
            traffic.account(self._conn, row["id"], row["username"], int(row["bytes_up"]),
                            int(row["bytes_down"]), now, final=True)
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
                SELECT id,username FROM conn_logs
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
            traffic.account(self._conn, "vpn-log:"+str(row["id"]), row["username"],
                            int(bytes_up), int(bytes_down), now, final=True)
            self._conn.commit()
            return True

    def recent_logs(self, limit: int = 100) -> list[dict]:
        limit = max(1, min(int(limit), 500))
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM conn_logs ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        result = []
        proto_labels = {"openvpn": "VPN", "socks5": "SOCKS5", "http": "HTTP 代理"}
        status_labels = {
            "active": "在线",
            "closed": "正常断开",
            "rejected": "认证失败",
            "policy_denied": "策略拒绝",
            "timeout": "连接超时",
            "refused": "目标拒绝",
            "unreachable": "目标不可达",
        }
        now = int(time.time())
        for source in rows:
            row = dict(source)
            end = now if row["status"] == "active" else int(row["closed_at"])
            row["duration_seconds"] = max(0, end - int(row["started_at"]))
            row["total_bytes"] = int(row["bytes_up"]) + int(row["bytes_down"])
            row["proto_text"] = proto_labels.get(row["proto"], row["proto"])
            row["status_text"] = status_labels.get(row["status"], row["status"])
            result.append(row)
        return result


def mask_settings(settings: dict) -> dict:
    masked = json.loads(json.dumps(settings))
    for section, keys in SECRET_FIELDS.items():
        block = masked.setdefault(section, {})
        for key in keys:
            present = bool(block.get(key))
            block[f"{key}_set"] = present
            block[key] = ""
    if "vpn" in masked and "domestic_routes" in masked["vpn"]:
        routes = str(masked["vpn"].get("domestic_routes") or "")
        masked["vpn"]["domestic_routes_count"] = len(routes.splitlines()) if routes else 0
        masked["vpn"]["domestic_routes"] = ""
    return masked
