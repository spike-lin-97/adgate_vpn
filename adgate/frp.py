from __future__ import annotations

import asyncio
import logging
import os
import shutil
from collections import deque
from pathlib import Path

from adgate.store import Store

logger = logging.getLogger("adgate.frp")


def toml_string(value: str) -> str:
    escaped = str(value).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def local_ip(host: str) -> str:
    if host in {"0.0.0.0", "::", ""}:
        return "127.0.0.1"
    return host


def render_toml(settings: dict, *, mask_token: bool = False) -> str:
    frp = settings["frp"]
    proxy = settings["proxy"]
    web = settings["web"]
    vpn = settings["vpn"]
    token = frp.get("token") or ""
    if mask_token and token:
        token = "********"
    lines = [
        "# 由 AdGate 生成。在后台保存穿透设置时会覆盖本文件。",
        f"serverAddr = {toml_string(frp.get('server_addr') or '')}",
        f"serverPort = {int(frp.get('server_port') or 7000)}",
        "loginFailExit = false",
        'log.level = "info"',
        "log.disablePrintColor = true",
        'auth.method = "token"',
        f"auth.token = {toml_string(token)}",
        f"transport.tls.enable = {'true' if frp.get('tls', True) else 'false'}",
        "",
    ]

    def add(name: str, host: str, port: int, remote_port: int, proxy_type: str = "tcp") -> None:
        lines.extend(
            [
                "[[proxies]]",
                f"name = {toml_string(name)}",
                f"type = {toml_string(proxy_type)}",
                f"localIP = {toml_string(local_ip(host))}",
                f"localPort = {int(port)}",
                f"remotePort = {int(remote_port)}",
                "",
            ]
        )

    if frp.get("expose_socks") and proxy.get("socks_enabled"):
        add("adgate-socks", proxy["socks_host"], int(proxy["socks_port"]), int(frp["remote_socks_port"]))
    if frp.get("expose_socks5h") and proxy.get("socks5h_enabled"):
        add(
            "adgate-socks5h", proxy.get("socks5h_host", "0.0.0.0"), int(proxy.get("socks5h_port", 1081)),
            int(frp.get("remote_socks5h_port", 16081)),
        )
    if frp.get("expose_http") and proxy.get("http_enabled"):
        add("adgate-http", proxy["http_host"], int(proxy["http_port"]), int(frp["remote_http_port"]))
    if frp.get("expose_admin"):
        add("adgate-admin", web["host"], int(web["port"]), int(frp["remote_admin_port"]))
    if frp.get("expose_vpn") and vpn.get("enabled"):
        add("adgate-vpn", "127.0.0.1", int(vpn["port"]), int(frp["remote_vpn_port"]), vpn["protocol"])
    return "\n".join(lines).rstrip() + "\n"


def resolve_binary(path: str) -> str | None:
    candidate = Path(path)
    if candidate.is_file() and os.access(candidate, os.X_OK):
        return str(candidate)
    return shutil.which(path)


class FrpManager:
    def __init__(self, store: Store, data_dir: Path):
        self.store = store
        self.data_dir = Path(data_dir)
        self.path = self.data_dir / "frpc.toml"
        self.proc: asyncio.subprocess.Process | None = None
        self.log_lines: deque[str] = deque(maxlen=200)
        self.last_error = ""
        self._reader: asyncio.Task | None = None
        self._lock = asyncio.Lock()

    def preview(self) -> str:
        return render_toml(self.store.all_settings(), mask_token=True)

    def running(self) -> bool:
        return self.proc is not None and self.proc.returncode is None

    def status(self) -> dict:
        cfg = self.store.section("frp")
        return {
            "enabled": bool(cfg["enabled"]),
            "running": self.running(),
            "pid": self.proc.pid if self.running() and self.proc else None,
            "binary": resolve_binary(cfg["binary"]) or "",
            "binary_configured": cfg["binary"],
            "last_error": self.last_error,
            "log_tail": list(self.log_lines)[-40:],
            "config_preview": self.preview(),
            "config_path": str(self.path),
        }

    async def apply(self) -> None:
        async with self._lock:
            await self._stop_unlocked()
            cfg = self.store.section("frp")
            self.last_error = ""
            if not cfg["enabled"]:
                return
            binary = resolve_binary(cfg["binary"])
            if binary is None:
                self.last_error = f"找不到可执行文件 {cfg['binary']}。可运行 scripts/install_frpc.sh 安装官方 frpc。"
                return
            text = render_toml(self.store.all_settings(), mask_token=False)
            if "[[proxies]]" not in text:
                self.last_error = "没有可穿透的端口。请确认对应代理已开启。"
                return
            self.path.write_text(text, encoding="utf-8")
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass
            self.log_lines.clear()
            self.proc = await asyncio.create_subprocess_exec(
                binary,
                "-c",
                str(self.path),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            self._reader = asyncio.create_task(self._read(self.proc))
            logger.info("frpc started pid=%s", self.proc.pid)

    async def stop(self) -> None:
        async with self._lock:
            await self._stop_unlocked()

    async def _stop_unlocked(self) -> None:
        proc = self.proc
        self.proc = None
        if proc is not None and proc.returncode is None:
            proc.terminate()
            try:
                await asyncio.wait_for(proc.wait(), timeout=5)
            except asyncio.TimeoutError:
                proc.kill()
                await proc.wait()
        if self._reader is not None:
            try:
                await asyncio.wait_for(self._reader, timeout=2)
            except asyncio.TimeoutError:
                self._reader.cancel()
            self._reader = None

    async def _read(self, proc: asyncio.subprocess.Process) -> None:
        assert proc.stdout is not None
        while True:
            line = await proc.stdout.readline()
            if not line:
                break
            text = line.decode("utf-8", "replace").rstrip()
            self.log_lines.append(text)
            logger.info("frpc %s", text)
        code = await proc.wait()
        if code not in {0, None} and self.last_error == "":
            self.last_error = f"frpc 已退出，代码 {code}"
