from __future__ import annotations

import asyncio
import base64
import logging
from urllib.parse import urlsplit

from adgate.proxy.socks5 import _reject_target, peer_of
from adgate.sessions import SessionBook

logger = logging.getLogger("adgate.http")


async def _read_head(reader: asyncio.StreamReader, limit: int = 65536) -> tuple[bytes, bytes]:
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        if len(buf) > limit:
            raise ValueError("headers too large")
        chunk = await reader.read(4096)
        if not chunk:
            raise asyncio.IncompleteReadError(bytes(buf), None)
        buf += chunk
    head, rest = bytes(buf).split(b"\r\n\r\n", 1)
    return head, rest


def _header_map(lines: list[str]) -> list[tuple[str, str]]:
    items = []
    for line in lines:
        if not line or ":" not in line:
            continue
        name, value = line.split(":", 1)
        items.append((name.strip(), value.strip()))
    return items


def _basic(headers: list[tuple[str, str]]) -> tuple[str, str] | None:
    for name, value in headers:
        if name.lower() != "proxy-authorization":
            continue
        if not value.lower().startswith("basic "):
            return None
        try:
            raw = base64.b64decode(value.split(None, 1)[1].strip(), validate=True)
            text = raw.decode("utf-8")
            username, password = text.split(":", 1)
        except (ValueError, UnicodeError, IndexError):
            return None
        return username, password
    return None


def _split_host_port(target: str, default: int) -> tuple[str, int]:
    try:
        if target.startswith("["):
            host, port_text = target[1:].split("]:", 1)
            return host, int(port_text)
        if ":" in target:
            host, port_text = target.rsplit(":", 1)
            if port_text.isdigit() and host:
                return host, int(port_text)
    except ValueError:
        return target, default
    return target, default


async def _send(writer: asyncio.StreamWriter, status: int, reason: str, body: bytes = b"", authenticate: bool = False) -> None:
    lines = [
        f"HTTP/1.1 {status} {reason}",
        "Server: AdGate",
        f"Content-Length: {len(body)}",
        "Connection: close",
    ]
    if authenticate:
        lines.append('Proxy-Authenticate: Basic realm="AdGate"')
    if body:
        lines.append("Content-Type: text/plain; charset=utf-8")
    writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("utf-8") + body)
    await writer.drain()


async def handle_http(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, authenticate, sessions: SessionBook, target_allowed=lambda _username, _host, _port: True) -> None:
    client_ip = peer_of(writer)
    try:
        try:
            head, rest = await _read_head(reader)
            text = head.decode("iso-8859-1")
        except (asyncio.IncompleteReadError, UnicodeError, ValueError):
            return
        lines = text.split("\r\n")
        parts = lines[0].split(" ")
        if len(parts) != 3:
            await _send(writer, 400, "Bad Request", "请求行无效".encode())
            return
        method, target, version = parts
        headers = _header_map(lines[1:])
        creds = _basic(headers)
        if creds is None or not creds[0] or not creds[1] or not await authenticate(creds[0], creds[1], client_ip):
            await _send(writer, 407, "Proxy Authentication Required", "需要 AD 账户和密码".encode(), authenticate=True)
            return
        username = creds[0]

        if method.upper() == "CONNECT":
            host, port = _split_host_port(target, 443)
            label = f"{host}:{port}"
            if _reject_target(host, port):
                await _send(writer, 403, "Forbidden", "目标地址无效".encode())
                sessions.record_failure(username, "http", client_ip, label, "rejected")
                return
            if not target_allowed(username, host, port):
                await _send(writer, 403, "Forbidden", "目标被访问控制策略拒绝".encode())
                sessions.record_failure(username, "http", client_ip, label, "policy_denied")
                return
            await _tunnel(reader, writer, sessions, username, client_ip, host, port, label, rest)
            return

        parts_url = urlsplit(target)
        if parts_url.scheme not in {"http"} or not parts_url.hostname:
            await _send(writer, 400, "Bad Request", "请使用绝对地址，或用 CONNECT 建立隧道".encode())
            return
        host = parts_url.hostname
        port = parts_url.port or 80
        path = parts_url.path or "/"
        if parts_url.query:
            path = f"{path}?{parts_url.query}"
        label = f"{host}:{port}"
        if _reject_target(host, port):
            await _send(writer, 403, "Forbidden", "目标地址无效".encode())
            return
        if not target_allowed(username, host, port):
            await _send(writer, 403, "Forbidden", "目标被访问控制策略拒绝".encode())
            sessions.record_failure(username, "http", client_ip, label, "policy_denied")
            return
        await _forward(reader, writer, sessions, username, client_ip, host, port, label, method, path, version, headers, rest)
    except (ConnectionError, OSError, asyncio.TimeoutError, ValueError):
        return
    finally:
        try:
            writer.close()
        except OSError:
            pass


async def _open(host: str, port: int):
    return await asyncio.wait_for(asyncio.open_connection(host, port), timeout=15)


async def _tunnel(reader, writer, sessions, username, client_ip, host, port, label, rest) -> None:
    try:
        remote_reader, remote_writer = await _open(host, port)
    except asyncio.TimeoutError:
        await _send(writer, 504, "Gateway Timeout")
        sessions.record_failure(username, "http", client_ip, label, "timeout")
        return
    except ConnectionRefusedError:
        await _send(writer, 502, "Bad Gateway")
        sessions.record_failure(username, "http", client_ip, label, "refused")
        return
    except OSError:
        await _send(writer, 502, "Bad Gateway")
        sessions.record_failure(username, "http", client_ip, label, "unreachable")
        return
    writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
    await writer.drain()
    session_id = sessions.open(username, "http", client_ip, label)
    logger.info("open http-connect user=%s client=%s target=%s", username, client_ip, label)
    try:
        from adgate.proxy.relay import relay

        await relay(
            reader,
            writer,
            remote_reader,
            remote_writer,
            lambda n: sessions.add(session_id, "up", n),
            lambda n: sessions.add(session_id, "down", n),
            initial_up=rest,
        )
    finally:
        sessions.close(session_id)
        remote_writer.close()


def _origin_request(method: str, path: str, version: str, headers: list[tuple[str, str]], host: str, port: int) -> bytes:
    skip = {"proxy-authorization", "proxy-connection"}
    lines = [f"{method} {path} {version}"]
    saw_host = False
    for name, value in headers:
        if name.lower() in skip:
            continue
        if name.lower() == "host":
            saw_host = True
        lines.append(f"{name}: {value}")
    if not saw_host:
        host_value = host if port == 80 else f"{host}:{port}"
        lines.append(f"Host: {host_value}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("iso-8859-1")


async def _forward(reader, writer, sessions, username, client_ip, host, port, label, method, path, version, headers, rest) -> None:
    try:
        remote_reader, remote_writer = await _open(host, port)
    except OSError:
        await _send(writer, 502, "Bad Gateway")
        sessions.record_failure(username, "http", client_ip, label, "unreachable")
        return
    session_id = sessions.open(username, "http", client_ip, label)
    logger.info("open http user=%s client=%s target=%s", username, client_ip, label)
    try:
        from adgate.proxy.relay import relay

        initial = _origin_request(method, path, version, headers, host, port) + rest
        await relay(
            reader,
            writer,
            remote_reader,
            remote_writer,
            lambda n: sessions.add(session_id, "up", n),
            lambda n: sessions.add(session_id, "down", n),
            initial_up=initial,
        )
    finally:
        sessions.close(session_id)
        remote_writer.close()


async def start_http_server(host: str, port: int, authenticate, sessions: SessionBook, target_allowed=lambda _username, _host, _port: True) -> asyncio.Server:
    return await asyncio.start_server(
        lambda reader, writer: handle_http(reader, writer, authenticate, sessions, target_allowed),
        host,
        port,
    )
