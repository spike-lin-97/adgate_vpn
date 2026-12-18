from __future__ import annotations

import asyncio
import logging
import os
import tempfile
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from adgate.auth import AuthService
from adgate.dns_proxy import DnsProxyManager
from adgate.frp import FrpManager
from adgate.proxy.supervisor import ProxySupervisor
from adgate.sessions import SessionBook
from adgate.store import Store
from adgate.traffic import Traffic
from adgate.vpn import VpnManager
from adgate.web.routes import router

logger = logging.getLogger("adgate")
STATIC_DIR = Path(__file__).resolve().parent / "web" / "static"


def default_data_dir() -> Path:
    env = os.environ.get("ADGATE_DATA_DIR")
    if env:
        return Path(env)
    return Path(__file__).resolve().parent.parent / "data"


def create_app(
    data_dir: str | Path | None = None,
    *,
    admin_user: str | None = None,
    admin_password: str | None = None,
) -> FastAPI:
    data = Path(data_dir) if data_dir is not None else default_data_dir()
    data.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(data, 0o700)
    except OSError:
        pass
    store = Store(data / "adgate.db")
    username = admin_user or os.environ.get("ADGATE_ADMIN_USER") or "admin"
    supplied = admin_password if admin_password is not None else os.environ.get("ADGATE_ADMIN_PASSWORD")
    created = store.ensure_admin(username, supplied or None)
    if created and not supplied:
        secret = data / "initial_admin_password.txt"
        # Use a private temporary file and replace any stale file without following symlinks.
        with tempfile.NamedTemporaryFile("w", dir=data, encoding="utf-8", delete=False) as tmp:
            tmp.write(f"username={username}\npassword={created}\n")
        os.replace(tmp.name, secret)

    auth = AuthService(store)
    sessions = SessionBook(store)
    supervisor = ProxySupervisor(store, auth, sessions)
    frp = FrpManager(store, data)
    vpn = VpnManager(store, data)
    dns_proxy = DnsProxyManager(store)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        await app.state.supervisor.apply()
        await app.state.dns_proxy.start()
        await asyncio.to_thread(app.state.vpn.apply)
        await app.state.frp.apply()
        sampler = asyncio.create_task(app.state.traffic.run())
        try:
            yield
        finally:
            sampler.cancel()
            await asyncio.gather(sampler, return_exceptions=True)
        await app.state.frp.stop()
        await app.state.dns_proxy.stop()
        await app.state.supervisor.stop()

    app = FastAPI(title="AdGate", lifespan=lifespan)
    app.state.store = store
    app.state.auth = auth
    app.state.sessions = sessions
    app.state.traffic = Traffic(store, sessions, vpn)
    app.state.supervisor = supervisor
    app.state.frp = frp
    app.state.vpn = vpn
    app.state.dns_proxy = dns_proxy
    app.state.data_dir = data
    app.state.initial_admin_password = created
    app.state.admin_password_generated = bool(created and not supplied)
    app.include_router(router)
    app.mount("/assets", StaticFiles(directory=STATIC_DIR), name="assets")
    return app
