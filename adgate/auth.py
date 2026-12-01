from __future__ import annotations

import logging
import ssl
import threading
import time
from dataclasses import dataclass

from ldap3 import BASE, Connection, NONE, Server, SUBTREE, Tls
from ldap3.utils.conv import escape_filter_chars

from adgate.passwords import DUMMY_HASH, verify_password
from adgate.store import Store

logger = logging.getLogger("adgate.auth")


def parse_ldap_target(server: str) -> tuple[str, int | None, bool]:
    raw = server.strip()
    if not raw:
        raise ValueError("域控地址不能为空")
    use_ssl = False
    if "://" in raw:
        scheme, raw = raw.split("://", 1)
        scheme = scheme.lower()
        if scheme == "ldaps":
            use_ssl = True
        elif scheme != "ldap":
            raise ValueError("域控地址需要以 ldap:// 或 ldaps:// 开头，或直接填写主机名")
    raw = raw.split("/", 1)[0].strip()
    if not raw:
        raise ValueError("域控地址不能为空")
    if raw.startswith("["):
        if "]" not in raw:
            raise ValueError("IPv6 域控地址缺少右括号")
        host, rest = raw[1:].split("]", 1)
        port = int(rest[1:]) if rest.startswith(":") and rest[1:] else None
    elif raw.count(":") == 1:
        host, port_text = raw.split(":")
        port = int(port_text)
    elif ":" in raw:
        raise ValueError("域控地址端口无法识别，IPv6 请写成 [地址]:端口")
    else:
        host, port = raw, None
    if not host:
        raise ValueError("域控地址不能为空")
    if port is not None and (port < 1 or port > 65535):
        raise ValueError("域控端口无效")
    return host, port, use_ssl


def sam_account(username: str) -> str:
    name = username.strip()
    if "\\" in name:
        name = name.split("\\", 1)[1]
    if "@" in name:
        name = name.split("@", 1)[0]
    return name


def direct_identity(username: str, cfg: dict) -> str | None:
    """返回一次绑定要用的身份。None 表示改走服务账户搜索。"""
    raw = username.strip()
    if not raw:
        return None
    if "@" in raw or "\\" in raw or raw.lower().startswith("cn="):
        return raw
    if cfg.get("bind_dn") and cfg.get("base_dn"):
        return None
    sam = sam_account(raw)
    if cfg.get("domain"):
        return f"{sam}@{cfg['domain']}"
    if cfg.get("netbios"):
        return f"{cfg['netbios']}\\{sam}"
    return None


@dataclass
class AuthResult:
    ok: bool
    message: str


class FailureLimiter:
    def __init__(self, max_fails: int = 8, window: int = 300, lock_seconds: int = 600):
        self.max_fails = max_fails
        self.window = window
        self.lock_seconds = lock_seconds
        self._fails: dict[str, list[float]] = {}
        self._blocked_until: dict[str, float] = {}
        self._lock = threading.Lock()

    def blocked(self, ip: str) -> bool:
        now = time.time()
        with self._lock:
            return self._blocked_until.get(ip, 0) > now

    def fail(self, ip: str) -> None:
        now = time.time()
        with self._lock:
            recent = [stamp for stamp in self._fails.get(ip, []) if now - stamp < self.window]
            recent.append(now)
            self._fails[ip] = recent
            if len(recent) >= self.max_fails:
                self._blocked_until[ip] = now + self.lock_seconds
                self._fails[ip] = []

    def success(self, ip: str) -> None:
        with self._lock:
            self._fails.pop(ip, None)
            self._blocked_until.pop(ip, None)


class LdapAuthenticator:
    """每次登录只对用户做一次绑定，避免多次失败把 AD 账户锁住。"""

    def verify(self, username: str, password: str, cfg: dict) -> AuthResult:
        if not username.strip() or not password:
            return AuthResult(False, "请输入账户和密码")
        if not cfg.get("server"):
            return AuthResult(False, "还没有配置域控地址")
        try:
            host, port, use_ssl = parse_ldap_target(cfg["server"])
        except ValueError as exc:
            return AuthResult(False, str(exc))
        try:
            server = self._server(host, port, use_ssl, cfg)
            identity = direct_identity(username, cfg)
            if identity is None and not (cfg.get("bind_dn") and cfg.get("base_dn")):
                return AuthResult(False, "请配置 AD 域名、NetBIOS 域名，或服务账户和 Base DN")
            if identity is None:
                found, detail = self._search_dn(server, cfg, sam_account(username))
                if not found:
                    return AuthResult(False, detail)
                identity = found
            return self._bind_user(server, cfg, identity, password)
        except Exception:
            logger.warning("ldap verify failed", exc_info=False)
            return AuthResult(False, "连接域控失败")

    def probe(self, cfg: dict) -> AuthResult:
        if not cfg.get("server"):
            return AuthResult(False, "还没有配置域控地址")
        try:
            host, port, use_ssl = parse_ldap_target(cfg["server"])
            server = self._server(host, port, use_ssl, cfg)
            if cfg.get("bind_dn"):
                if not cfg.get("bind_password"):
                    return AuthResult(False, "已填写服务账户，但还没有密码")
                conn = self._connect(server, cfg, cfg["bind_dn"], cfg["bind_password"])
                try:
                    if not self._open_and_bind(conn, server, cfg):
                        return AuthResult(False, self._bind_message(conn))
                    if cfg.get("base_dn"):
                        conn.search(cfg["base_dn"], "(objectClass=*)", search_scope=BASE, attributes=["objectClass"])
                        if not conn.result or conn.result.get("description") not in {"success", "sizeLimitExceeded"}:
                            return AuthResult(False, "服务账户已绑定，但无法读取 Base DN")
                    return AuthResult(True, "服务账户绑定成功")
                finally:
                    conn.unbind()
            conn = self._connect(server, cfg, None, None)
            try:
                conn.open()
                if conn.closed:
                    return AuthResult(False, "无法连接域控")
                if cfg.get("start_tls") and not server.ssl:
                    if not conn.start_tls():
                        return AuthResult(False, "StartTLS 失败")
            finally:
                conn.unbind()
            return AuthResult(True, "已连上域控。未配置服务账户时，将用用户名直接绑定一次。")
        except Exception:
            logger.warning("ldap probe failed", exc_info=False)
            return AuthResult(False, "连接域控失败")

    def _server(self, host: str, port: int | None, use_ssl: bool, cfg: dict) -> Server:
        tls = Tls(validate=ssl.CERT_REQUIRED if cfg.get("verify_cert", True) else ssl.CERT_NONE)
        return Server(
            host,
            port=port or (636 if use_ssl else 389),
            use_ssl=use_ssl,
            tls=tls,
            get_info=NONE,
            connect_timeout=int(cfg.get("connect_timeout") or 8),
        )

    def _connect(self, server: Server, cfg: dict, user: str | None, password: str | None) -> Connection:
        return Connection(
            server,
            user=user,
            password=password,
            auto_bind=False,
            receive_timeout=int(cfg.get("connect_timeout") or 8),
            raise_exceptions=False,
        )

    def _open_and_bind(self, conn: Connection, server: Server, cfg: dict) -> bool:
        conn.open()
        if conn.closed:
            return False
        if cfg.get("start_tls") and not server.ssl:
            if not conn.start_tls():
                return False
        return bool(conn.bind())

    def _search_dn(self, server: Server, cfg: dict, sam: str) -> tuple[str | None, str]:
        if not cfg.get("bind_password"):
            return None, "服务账户还没有密码"
        conn = self._connect(server, cfg, cfg["bind_dn"], cfg["bind_password"])
        try:
            if not self._open_and_bind(conn, server, cfg):
                return None, "服务账户绑定失败，请检查 DN 和密码"
            filt = str(cfg["user_filter"]).replace("{username}", escape_filter_chars(sam))
            conn.search(
                cfg["base_dn"],
                filt,
                search_scope=SUBTREE,
                attributes=["sAMAccountName"],
                size_limit=2,
            )
            entries = list(conn.entries)
            description = str((conn.result or {}).get("description") or "")
        finally:
            conn.unbind()
        if description not in {"success", "sizeLimitExceeded"} and not entries:
            return None, "搜索账户失败"
        if len(entries) == 1:
            return entries[0].entry_dn, ""
        if not entries:
            return None, "AD 中没有找到这个账户"
        return None, "AD 中匹配到多个账户，请收窄用户过滤器"

    def _bind_user(self, server: Server, cfg: dict, identity: str, password: str) -> AuthResult:
        conn = self._connect(server, cfg, identity, password)
        try:
            if self._open_and_bind(conn, server, cfg):
                return AuthResult(True, "认证成功")
            return AuthResult(False, self._bind_message(conn))
        finally:
            conn.unbind()

    def _bind_message(self, conn: Connection) -> str:
        description = ""
        if conn.result:
            description = str(conn.result.get("description") or "")
        if description == "invalidCredentials":
            return "账户或密码不正确"
        if description in {"success", ""}:
            return "认证失败"
        return "认证失败"


class AuthService:
    def __init__(self, store: Store):
        self.store = store
        from adgate.access import AccessPolicy

        self.access = AccessPolicy(store)
        self.ldap = LdapAuthenticator()
        self.limiter = FailureLimiter()

    async def allow(self, username: str, password: str, client_ip: str) -> bool:
        if not self.access.user_allowed(username):
            logger.info("auth access denied user=%s ip=%s", username, client_ip)
            return False
        if self.limiter.blocked(client_ip):
            logger.info("auth temporarily blocked ip=%s", client_ip)
            return False
        mode = self.store.section("proxy")["auth_mode"]
        if mode == "local":
            ok = self._local_ok(username, password)
            message = "ok" if ok else "local-reject"
        else:
            import asyncio

            result = await asyncio.to_thread(
                self.ldap.verify, username, password, self.store.section("ad")
            )
            ok = result.ok
            message = result.message
        if ok:
            self.limiter.success(client_ip)
            return True
        self.limiter.fail(client_ip)
        logger.info("auth failed user=%s ip=%s reason=%s", username, client_ip, message)
        return False

    def _local_ok(self, username: str, password: str) -> bool:
        if not password:
            return False
        stored = self.store.local_password_hash(username)
        if stored is None:
            verify_password(password, DUMMY_HASH)
            return False
        return verify_password(password, stored)

    def test_login(self, username: str, password: str) -> AuthResult:
        if not self.access.user_allowed(username):
            return AuthResult(False, "账户已被访问控制策略拒绝")
        mode = self.store.section("proxy")["auth_mode"]
        if mode == "local":
            if self._local_ok(username, password):
                return AuthResult(True, "本地账户认证成功")
            return AuthResult(False, "本地账户或密码不正确")
        return self.ldap.verify(username, password, self.store.section("ad"))

    def probe_directory(self) -> AuthResult:
        if self.store.section("proxy")["auth_mode"] == "local":
            return AuthResult(True, "当前认证方式是本地账户，不会连接 AD")
        return self.ldap.probe(self.store.section("ad"))
