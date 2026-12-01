from __future__ import annotations

import asyncio
import logging

from adgate.auth import AuthService
from adgate.access import AccessPolicy
from adgate.proxy.http_proxy import start_http_server
from adgate.proxy.socks5 import start_socks_server
from adgate.sessions import SessionBook
from adgate.store import Store

logger = logging.getLogger("adgate.proxy")


class ProxySupervisor:
    def __init__(self, store: Store, auth: AuthService, sessions: SessionBook):
        self.store = store
        self.auth = auth
        self.sessions = sessions
        self.access = AccessPolicy(store)
        self._socks: asyncio.Server | None = None
        self._http: asyncio.Server | None = None
        self._errors = {"socks": "", "http": ""}
        self._lock = asyncio.Lock()

    async def apply(self) -> None:
        async with self._lock:
            await self._close(self._socks)
            await self._close(self._http)
            self._socks = None
            self._http = None
            self._errors = {"socks": "", "http": ""}
            cfg = self.store.section("proxy")
            if cfg["socks_enabled"]:
                self._socks = await self._listen("socks", cfg["socks_host"], int(cfg["socks_port"]), start_socks_server)
            if cfg["http_enabled"]:
                self._http = await self._listen("http", cfg["http_host"], int(cfg["http_port"]), start_http_server)

    async def stop(self) -> None:
        async with self._lock:
            await self._close(self._socks)
            await self._close(self._http)
            self._socks = None
            self._http = None

    async def _listen(self, name: str, host: str, port: int, starter) -> asyncio.Server | None:
        try:
            server = await starter(host, port, self.auth.allow, self.sessions, self.access.target_allowed)
        except OSError as exc:
            self._errors[name] = f"无法监听 {host}:{port}（{exc.strerror or exc.__class__.__name__}）"
            logger.error("%s listen failed: %s", name, self._errors[name])
            return None
        bound = self._bound(server)
        logger.info("%s listening on %s", name, bound)
        return server

    async def _close(self, server: asyncio.Server | None) -> None:
        if server is None:
            return
        server.close()
        try:
            await asyncio.wait_for(server.wait_closed(), timeout=1)
        except asyncio.TimeoutError:
            pass

    def status(self) -> dict:
        cfg = self.store.section("proxy")
        return {
            "auth_mode": cfg["auth_mode"],
            "socks": self._one("socks", cfg["socks_enabled"], cfg["socks_host"], int(cfg["socks_port"]), self._socks),
            "http": self._one("http", cfg["http_enabled"], cfg["http_host"], int(cfg["http_port"]), self._http),
        }

    def _one(self, name: str, enabled: bool, host: str, port: int, server: asyncio.Server | None) -> dict:
        bound = self._bound(server)
        return {
            "enabled": enabled,
            "running": server is not None,
            "configured": f"{host}:{port}",
            "bound": bound,
            "error": self._errors.get(name, ""),
        }

    def _bound(self, server: asyncio.Server | None) -> str:
        if server is None or not server.sockets:
            return ""
        sockname = server.sockets[0].getsockname()
        return f"{sockname[0]}:{sockname[1]}"
