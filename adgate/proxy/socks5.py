from __future__ import annotations

import asyncio
import ipaddress
import logging
import socket

from adgate.sessions import SessionBook

logger = logging.getLogger("adgate.socks")

Authenticate = callable


def peer_of(writer: asyncio.StreamWriter) -> str:
    peer = writer.get_extra_info("peername")
    if not peer:
        return ""
    return str(peer[0])


async def _read_target(reader: asyncio.StreamReader, atyp: int) -> tuple[str, int]:
    if atyp == 1:
        raw = await reader.readexactly(4)
        host = socket.inet_ntoa(raw)
    elif atyp == 3:
        length = (await reader.readexactly(1))[0]
        if length == 0:
            raise ValueError("empty domain")
        host = (await reader.readexactly(length)).decode("utf-8", "strict")
    elif atyp == 4:
        raw = await reader.readexactly(16)
        host = socket.inet_ntop(socket.AF_INET6, raw)
    else:
        raise ValueError("bad atyp")
    port = int.from_bytes(await reader.readexactly(2), "big")
    return host, port


def _reject_target(host: str, port: int) -> bool:
    if port < 1 or port > 65535 or not host:
        return True
    if any(ord(ch) < 32 for ch in host):
        return True
    try:
        parsed = ipaddress.ip_address(host)
    except ValueError:
        return False
    return parsed.is_multicast or parsed.is_unspecified


async def _reply(writer: asyncio.StreamWriter, code: int) -> None:
    writer.write(bytes([5, code, 0, 1, 0, 0, 0, 0, 0, 0]))
    await writer.drain()


async def handle_socks(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    authenticate: Authenticate,
    sessions: SessionBook,
    target_allowed=lambda _username, _host, _port: True,
) -> None:
    client_ip = peer_of(writer)
    username = ""
    try:
        version, nmethods = await reader.readexactly(2)
        if version != 5 or nmethods == 0:
            writer.close()
            return
        methods = set(await reader.readexactly(nmethods))
        if 2 not in methods:
            writer.write(b"\x05\xff")
            await writer.drain()
            return
        writer.write(b"\x05\x02")
        await writer.drain()

        auth_ver = (await reader.readexactly(1))[0]
        if auth_ver != 1:
            writer.close()
            return
        ulen = (await reader.readexactly(1))[0]
        username = (await reader.readexactly(ulen)).decode("utf-8", "strict")
        plen = (await reader.readexactly(1))[0]
        password = (await reader.readexactly(plen)).decode("utf-8", "strict")
        if ulen == 0 or plen == 0 or not await authenticate(username, password, client_ip):
            writer.write(b"\x01\x01")
            await writer.drain()
            return
        writer.write(b"\x01\x00")
        await writer.drain()

        ver, cmd, _rsv, atyp = await reader.readexactly(4)
        if ver != 5:
            return
        try:
            host, port = await _read_target(reader, atyp)
        except (ValueError, UnicodeError, asyncio.IncompleteReadError):
            await _reply(writer, 1)
            return
        target = f"{host}:{port}"
        if cmd != 1 or _reject_target(host, port):
            await _reply(writer, 7 if cmd != 1 else 2)
            sessions.record_failure(username, "socks5", client_ip, target, "rejected")
            return
        if not target_allowed(username, host, port):
            await _reply(writer, 2)
            sessions.record_failure(username, "socks5", client_ip, target, "policy_denied")
            return
        try:
            remote_reader, remote_writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=15)
        except asyncio.TimeoutError:
            await _reply(writer, 4)
            sessions.record_failure(username, "socks5", client_ip, target, "timeout")
            return
        except ConnectionRefusedError:
            await _reply(writer, 5)
            sessions.record_failure(username, "socks5", client_ip, target, "refused")
            return
        except OSError:
            await _reply(writer, 4)
            sessions.record_failure(username, "socks5", client_ip, target, "unreachable")
            return

        await _reply(writer, 0)
        session_id = sessions.open(username, "socks5", client_ip, target)
        logger.info("open socks5 user=%s client=%s target=%s", username, client_ip, target)
        try:
            from adgate.proxy.relay import relay

            await relay(
                reader,
                writer,
                remote_reader,
                remote_writer,
                lambda n: sessions.add(session_id, "up", n),
                lambda n: sessions.add(session_id, "down", n),
            )
        finally:
            sessions.close(session_id)
            remote_writer.close()
    except (asyncio.IncompleteReadError, ConnectionError, UnicodeError, OSError, asyncio.TimeoutError):
        return
    finally:
        try:
            writer.close()
        except OSError:
            pass


async def start_socks_server(host: str, port: int, authenticate: Authenticate, sessions: SessionBook, target_allowed=lambda _username, _host, _port: True) -> asyncio.Server:
    return await asyncio.start_server(
        lambda reader, writer: handle_socks(reader, writer, authenticate, sessions, target_allowed),
        host,
        port,
    )
