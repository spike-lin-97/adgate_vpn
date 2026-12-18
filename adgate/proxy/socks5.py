from __future__ import annotations

import asyncio
import ipaddress
import logging
import random
import socket
import struct
import json

from adgate.sessions import SessionBook

logger = logging.getLogger("adgate.socks")

Authenticate = callable


def _dns_name(name: str) -> bytes:
    labels = name.rstrip(".").encode("idna").split(b".")
    if not labels or any(not label or len(label) > 63 for label in labels):
        raise ValueError("invalid domain")
    return b"".join(bytes([len(label)]) + label for label in labels) + b"\x00"


def _skip_dns_name(packet: bytes, offset: int) -> int:
    while offset < len(packet):
        size = packet[offset]
        if size == 0:
            return offset + 1
        if size & 0xC0 == 0xC0:
            if offset + 1 >= len(packet):
                raise ValueError("invalid compressed name")
            return offset + 2
        if size & 0xC0 or offset + 1 + size > len(packet):
            raise ValueError("invalid dns name")
        offset += 1 + size
    raise ValueError("truncated dns name")


def _parse_a_response(packet: bytes, ident: int) -> list[str]:
    if len(packet) < 12:
        raise ValueError("short dns response")
    response_id, flags, questions, answers, _authority, _additional = struct.unpack(">HHHHHH", packet[:12])
    if response_id != ident or not flags & 0x8000 or flags & 0x000F:
        raise ValueError("dns query failed")
    offset = 12
    for _ in range(questions):
        offset = _skip_dns_name(packet, offset) + 4
        if offset > len(packet):
            raise ValueError("truncated dns question")
    result = []
    for _ in range(answers):
        offset = _skip_dns_name(packet, offset)
        if offset + 10 > len(packet):
            raise ValueError("truncated dns answer")
        kind, dns_class, _ttl, size = struct.unpack(">HHIH", packet[offset:offset + 10])
        offset += 10
        data = packet[offset:offset + size]
        if len(data) != size:
            raise ValueError("truncated dns data")
        if kind == 1 and dns_class == 1 and size == 4:
            result.append(socket.inet_ntoa(data))
        offset += size
    return list(dict.fromkeys(result))


async def resolve_ipv4(host: str, upstreams: list[str]) -> list[str]:
    """Resolve a domain by sending DNS directly from the AdGate container."""
    query_name = _dns_name(host)
    loop = asyncio.get_running_loop()
    for upstream in upstreams:
        ident = random.randint(0, 65535)
        query = struct.pack(">HHHHHH", ident, 0x0100, 1, 0, 0, 0) + query_name + struct.pack(">HH", 1, 1)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setblocking(False)
        try:
            await loop.sock_sendto(sock, query, (upstream, 53))
            packet = await asyncio.wait_for(loop.sock_recv(sock, 4096), timeout=2)
            addresses = _parse_a_response(packet, ident)
            if addresses:
                return addresses
        except (OSError, ValueError, asyncio.TimeoutError):
            continue
        finally:
            sock.close()
    raise socket.gaierror(f"无法解析 {host}")


def egress_dns_upstreams(path: str = "/control/egress.sock") -> list[str]:
    """Read the DNS servers assigned to the currently selected egress link."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(4)
        client.connect(path)
        client.sendall(b"{}\n")
        result = json.loads(client.makefile("rb").readline(65536))
    upstreams = []
    for value in result.get("dns") or []:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            continue
        if address.version == 4 and str(address) not in upstreams:
            upstreams.append(str(address))
    return upstreams


async def resolve_ipv4_for_proxy(host: str, configured: list[str]) -> list[str]:
    upstreams = configured or await asyncio.to_thread(egress_dns_upstreams)
    if not upstreams:
        raise socket.gaierror("出口网卡没有可用的上游 DNS")
    return await resolve_ipv4(host, upstreams)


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
    resolver=None,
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
            connect_hosts = [host]
            if resolver is not None:
                try:
                    ipaddress.ip_address(host)
                except ValueError:
                    connect_hosts = await resolver(host)
            last_error = None
            for connect_host in connect_hosts:
                try:
                    remote_reader, remote_writer = await asyncio.wait_for(
                        asyncio.open_connection(connect_host, port), timeout=15
                    )
                    break
                except OSError as exc:
                    last_error = exc
            else:
                raise last_error or OSError("no resolved address")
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


async def start_socks_server(host: str, port: int, authenticate: Authenticate, sessions: SessionBook, target_allowed=lambda _username, _host, _port: True, resolver=None) -> asyncio.Server:
    return await asyncio.start_server(
        lambda reader, writer: handle_socks(reader, writer, authenticate, sessions, target_allowed, resolver),
        host,
        port,
    )
