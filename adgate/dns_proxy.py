from __future__ import annotations

import asyncio
import socket
import time

from adgate.store import Store


def query_name(packet: bytes) -> str:
    if len(packet) < 12:
        raise ValueError("short DNS packet")
    labels = []
    offset = 12
    while offset < len(packet):
        size = packet[offset]
        offset += 1
        if size == 0:
            break
        if size & 0xC0 or offset + size > len(packet):
            raise ValueError("invalid DNS question")
        labels.append(packet[offset:offset + size].decode("ascii"))
        offset += size
    return ".".join(labels).lower().rstrip(".")


class _DnsProtocol(asyncio.DatagramProtocol):
    def __init__(self, manager: "DnsProxyManager"):
        self.manager = manager
        self.transport = None

    def connection_made(self, transport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr) -> None:
        asyncio.create_task(self._reply(data, addr))

    async def _reply(self, data: bytes, addr) -> None:
        response = await self.manager.resolve(data)
        if response and self.transport:
            self.transport.sendto(response, addr)


class DnsProxyManager:
    def __init__(self, store: Store):
        self.store = store
        self.udp_transport = None
        self.tcp_server = None
        self.cache: dict[bytes, tuple[float, bytes]] = {}
        self.queries = 0
        self.cache_hits = 0
        self.failures = 0
        self.last_error = ""

    def _settings(self) -> tuple[int, list[str], list[str], list[str]]:
        vpn = self.store.section("vpn")
        ad = self.store.section("ad")
        port = int(vpn.get("dns_proxy_port", 1053))
        internal = [x.strip() for x in str(vpn.get("dns_internal_domains") or ad.get("domain") or "").splitlines() if x.strip()]
        internal_upstreams = [x.strip() for x in str(vpn.get("dns") or "").splitlines() if x.strip()]
        public = [x.strip() for x in str(vpn.get("dns_public_upstreams") or "223.5.5.5\n1.1.1.1").splitlines() if x.strip()]
        return port, internal, internal_upstreams, public

    async def start(self) -> None:
        self.last_error = ""
        if not self.store.section("vpn").get("smart_dns", True):
            return
        port, _, _, _ = self._settings()
        loop = asyncio.get_running_loop()
        try:
            self.udp_transport, _ = await loop.create_datagram_endpoint(
                lambda: _DnsProtocol(self), local_addr=("0.0.0.0", port)
            )
            self.tcp_server = await asyncio.start_server(self._tcp_client, "0.0.0.0", port)
        except OSError as exc:
            await self.stop()
            self.last_error = f"智能 DNS 监听失败：{exc}"

    async def stop(self) -> None:
        if self.udp_transport:
            self.udp_transport.close()
            self.udp_transport = None
        if self.tcp_server:
            self.tcp_server.close()
            await self.tcp_server.wait_closed()
            self.tcp_server = None

    async def restart(self) -> None:
        await self.stop()
        await self.start()

    async def resolve(self, packet: bytes) -> bytes | None:
        self.queries += 1
        try:
            name = query_name(packet)
        except (ValueError, UnicodeDecodeError):
            self.failures += 1
            return None
        key = packet[2:]
        cached = self.cache.get(key)
        if cached and cached[0] > time.monotonic():
            self.cache_hits += 1
            return packet[:2] + cached[1][2:]
        _, domains, internal, public = self._settings()
        is_internal = any(name == d.lower().rstrip(".") or name.endswith("." + d.lower().rstrip(".")) for d in domains)
        upstreams = internal if is_internal and internal else public
        for upstream in upstreams:
            try:
                response = await self._udp_query(packet, upstream)
                self.cache[key] = (time.monotonic() + 60, response)
                return response
            except (OSError, asyncio.TimeoutError):
                continue
        self.failures += 1
        return None

    async def _udp_query(self, packet: bytes, upstream: str) -> bytes:
        loop = asyncio.get_running_loop()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setblocking(False)
        try:
            await loop.sock_sendto(sock, packet, (upstream, 53))
            return await asyncio.wait_for(loop.sock_recv(sock, 65535), timeout=2.0)
        finally:
            sock.close()

    async def _tcp_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            size = int.from_bytes(await reader.readexactly(2), "big")
            packet = await reader.readexactly(size)
            response = await self.resolve(packet)
            if response:
                writer.write(len(response).to_bytes(2, "big") + response)
                await writer.drain()
        except (OSError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()
            await writer.wait_closed()

    def status(self) -> dict:
        return {
            "running": self.udp_transport is not None,
            "queries": self.queries,
            "cache_hits": self.cache_hits,
            "failures": self.failures,
            "cache_entries": len(self.cache),
            "last_error": self.last_error,
        }
