import asyncio
import base64
import importlib.util
from pathlib import Path
from unittest.mock import patch

from adgate.proxy.http_proxy import start_http_server
from adgate.proxy.socks5 import resolve_ipv4_for_proxy, start_socks_server
from adgate.sessions import SessionBook


class MemoryStore:
    def __init__(self):
        self.logs = []

    def insert_log(self, row, status):
        self.logs.append((row, status))


def load_client():
    path = Path(__file__).resolve().parents[1] / "client" / "adgate_client.py"
    spec = importlib.util.spec_from_file_location("adgate_client_under_test", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


async def allow_alice(username, password, _ip):
    return username == "alice" and password == "Correct-1"


def deny_all_targets(_username, _host, _port):
    return False


async def echo_exact(reader, writer):
    data = await reader.readexactly(5)
    writer.write(b"pong:" + data)
    await writer.drain()
    writer.close()


def bound_port(server):
    return server.sockets[0].getsockname()[1]


async def close_server(server):
    server.close()
    await asyncio.wait_for(server.wait_closed(), timeout=2)


def test_socks_rejects_bad_password_and_relays_good_one():
    asyncio.run(_socks_flow())


async def _socks_flow():
    sessions = SessionBook(MemoryStore())
    echo = await asyncio.start_server(echo_exact, "127.0.0.1", 0)
    proxy = await start_socks_server("127.0.0.1", 0, allow_alice, sessions)
    try:
        await _expect_socks_auth_failure(bound_port(proxy))
        reader, writer = await _open_socks(bound_port(proxy), "alice", "Correct-1", "127.0.0.1", bound_port(echo))
        writer.write(b"hello")
        await writer.drain()
        assert await asyncio.wait_for(reader.readexactly(10), 3) == b"pong:hello"
        writer.close()
        await asyncio.sleep(0.05)
    finally:
        await close_server(proxy)
        await close_server(echo)
    assert any(status == "closed" for _row, status in sessions.store.logs)


async def _expect_socks_auth_failure(port):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(b"\x05\x01\x02")
    await writer.drain()
    assert await reader.readexactly(2) == b"\x05\x02"
    user, password = b"alice", b"wrong-pass"
    writer.write(bytes([1, len(user)]) + user + bytes([len(password)]) + password)
    await writer.drain()
    assert await reader.readexactly(2) == b"\x01\x01"
    writer.close()


async def _open_socks(port, username, password, host, dest_port):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(b"\x05\x01\x02")
    await writer.drain()
    assert await reader.readexactly(2) == b"\x05\x02"
    user, secret = username.encode(), password.encode()
    writer.write(bytes([1, len(user)]) + user + bytes([len(secret)]) + secret)
    await writer.drain()
    assert await reader.readexactly(2) == b"\x01\x00"
    writer.write(b"\x05\x01\x00\x01" + bytes(map(int, host.split("."))) + dest_port.to_bytes(2, "big"))
    await writer.drain()
    assert (await reader.readexactly(10))[1] == 0
    return reader, writer


def test_socks5h_resolver_receives_domain_and_connects_to_resolved_ip():
    asyncio.run(_socks5h_resolver_flow())


def test_socks5h_auto_dns_uses_selected_egress_servers():
    async def fake_resolve(host, upstreams):
        assert host == "service.example"
        assert upstreams == ["10.80.110.1"]
        return ["192.0.2.10"]

    with patch("adgate.proxy.socks5.egress_dns_upstreams", return_value=["10.80.110.1"]), \
         patch("adgate.proxy.socks5.resolve_ipv4", side_effect=fake_resolve):
        result = asyncio.run(resolve_ipv4_for_proxy("service.example", []))
    assert result == ["192.0.2.10"]


async def _socks5h_resolver_flow():
    seen = []

    async def resolver(host):
        seen.append(host)
        return ["127.0.0.1"]

    sessions = SessionBook(MemoryStore())
    echo = await asyncio.start_server(echo_exact, "127.0.0.1", 0)
    proxy = await start_socks_server("127.0.0.1", 0, allow_alice, sessions, resolver=resolver)
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", bound_port(proxy))
        writer.write(b"\x05\x01\x02\x01\x05alice\x09Correct-1")
        await writer.drain()
        assert await reader.readexactly(4) == b"\x05\x02\x01\x00"
        domain = b"service.example"
        writer.write(b"\x05\x01\x00\x03" + bytes([len(domain)]) + domain + bound_port(echo).to_bytes(2, "big"))
        await writer.drain()
        assert (await reader.readexactly(10))[1] == 0
        writer.write(b"hello")
        await writer.drain()
        assert await reader.readexactly(10) == b"pong:hello"
        writer.close()
    finally:
        await close_server(proxy)
        await close_server(echo)
    assert seen == ["service.example"]


def test_http_proxy_hides_credentials_and_connects():
    asyncio.run(_http_flow())


def test_target_policy_rejects_socks_and_http():
    asyncio.run(_target_policy_flow())


async def _target_policy_flow():
    sessions = SessionBook(MemoryStore())
    socks = await start_socks_server("127.0.0.1", 0, allow_alice, sessions, deny_all_targets)
    http = await start_http_server("127.0.0.1", 0, allow_alice, sessions, deny_all_targets)
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", bound_port(socks))
        writer.write(b"\x05\x01\x02\x01\x05alice\x09Correct-1")
        await writer.drain()
        assert await reader.readexactly(4) == b"\x05\x02\x01\x00"
        writer.write(b"\x05\x01\x00\x01\x01\x01\x01\x01\x00\x50")
        await writer.drain()
        assert (await reader.readexactly(10))[1] == 2
        writer.close()

        reader, writer = await asyncio.open_connection("127.0.0.1", bound_port(http))
        token = base64.b64encode(b"alice:Correct-1").decode()
        writer.write((f"CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic {token}\r\n\r\n").encode())
        await writer.drain()
        assert b"403" in await reader.readline()
        writer.close()
    finally:
        await close_server(socks)
        await close_server(http)
    assert sum(status == "policy_denied" for _row, status in sessions.store.logs) == 2


async def _http_flow():
    seen = {}

    async def origin(reader, writer):
        seen["request"] = await reader.readuntil(b"\r\n\r\n")
        body = b"hello-from-origin"
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 17\r\nConnection: close\r\n\r\n" + body)
        await writer.drain()
        writer.close()

    sessions = SessionBook(MemoryStore())
    origin_server = await asyncio.start_server(origin, "127.0.0.1", 0)
    proxy = await start_http_server("127.0.0.1", 0, allow_alice, sessions)
    echo = await asyncio.start_server(echo_exact, "127.0.0.1", 0)
    try:
        await _expect_http_407(bound_port(proxy))
        origin_port = bound_port(origin_server)
        body = await _http_get(bound_port(proxy), origin_port)
        assert body == b"hello-from-origin"
        assert b"Proxy-Authorization" not in seen["request"]
        assert b"alice" not in seen["request"]
        assert b"GET /hi HTTP/1.1" in seen["request"]
        await _http_connect(bound_port(proxy), bound_port(echo))
    finally:
        await close_server(proxy)
        await close_server(origin_server)
        await close_server(echo)


async def _expect_http_407(port):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
    await writer.drain()
    line = await reader.readline()
    assert b"407" in line
    writer.close()


async def _http_get(proxy_port, origin_port):
    reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
    token = base64.b64encode(b"alice:Correct-1").decode()
    request = (
        f"GET http://127.0.0.1:{origin_port}/hi HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{origin_port}\r\n"
        f"Proxy-Authorization: Basic {token}\r\n\r\n"
    )
    writer.write(request.encode())
    await writer.drain()
    head, rest = await _read_http_head(reader)
    assert head.startswith(b"HTTP/1.1 200")
    while len(rest) < 17:
        rest += await reader.readexactly(17 - len(rest))
    writer.close()
    return rest[:17]


async def _read_http_head(reader):
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = await reader.read(1024)
        if not chunk:
            break
        buf += chunk
    head, rest = buf.split(b"\r\n\r\n", 1)
    return head, rest


async def _http_connect(proxy_port, echo_port):
    reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
    token = base64.b64encode(b"alice:Correct-1").decode()
    request = (
        f"CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{echo_port}\r\n"
        f"Proxy-Authorization: Basic {token}\r\n\r\n"
    )
    writer.write(request.encode())
    await writer.drain()
    head, _rest = await _read_http_head(reader)
    assert head.startswith(b"HTTP/1.1 200")
    writer.write(b"hello")
    await writer.drain()
    assert await reader.readexactly(10) == b"pong:hello"
    writer.close()


def test_distributed_client_reaches_upstream():
    asyncio.run(_client_flow())


async def _client_flow():
    client = load_client()
    sessions = SessionBook(MemoryStore())
    echo = await asyncio.start_server(echo_exact, "127.0.0.1", 0)
    upstream = await start_socks_server("127.0.0.1", 0, allow_alice, sessions)
    local = await client.start_local_proxy(
        "127.0.0.1",
        0,
        server="127.0.0.1",
        port=bound_port(upstream),
        username="alice",
        password="Correct-1",
        upstream="socks5",
        listen_mode="socks5",
    )
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", bound_port(local))
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        assert await reader.readexactly(2) == b"\x05\x00"
        host = bytes(map(int, "127.0.0.1".split(".")))
        writer.write(b"\x05\x01\x00\x01" + host + bound_port(echo).to_bytes(2, "big"))
        await writer.drain()
        assert (await reader.readexactly(10))[1] == 0
        writer.write(b"hello")
        await writer.drain()
        assert await reader.readexactly(10) == b"pong:hello"
        writer.close()
    finally:
        await close_server(local)
        await close_server(upstream)
        await close_server(echo)


def test_client_link_drops_password():
    client = load_client()
    info = client.parse_link("adgate://alice:SuperSecret@192.0.2.35:1080?proto=socks5")
    assert info["server"] == "192.0.2.35"
    assert info["port"] == 1080
    assert info["username"] == "alice"
    assert info["upstream"] == "socks5"
    assert "password" not in info
    assert "SuperSecret" not in repr(info)
