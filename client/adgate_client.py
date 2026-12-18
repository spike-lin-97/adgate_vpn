#!/usr/bin/env python3
"""AdGate 客户端。

在本机打开一个无需再次认证的代理，把流量转到服务端，并由服务端用 AD 账户密码认证。
只使用 Python 标准库，可以从服务端门户直接下载后运行。
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import getpass
import ipaddress
import os
import socket
import sys
import urllib.parse
from collections.abc import Callable


def parse_link(link: str) -> dict:
    parsed = urllib.parse.urlparse(link)
    if parsed.scheme not in {"adgate", "socks5", "socks5h", "http", "https"}:
        raise SystemExit("无法识别的链接。示例：adgate://192.0.2.10:1080?proto=socks5")
    if parsed.password:
        print("链接中的密码已忽略，请在提示符中输入 AD 密码。", file=sys.stderr)
    proto = "http" if parsed.scheme in {"http", "https"} else "socks5"
    query = urllib.parse.parse_qs(parsed.query)
    if query.get("proto"):
        proto = query["proto"][0]
    if proto == "socks5h":
        proto = "socks5"
    if proto not in {"socks5", "http"}:
        raise SystemExit("协议只支持 socks5 或 http")
    if not parsed.hostname or not parsed.port:
        raise SystemExit("链接里需要包含服务器地址和端口")
    username = urllib.parse.unquote(parsed.username) if parsed.username else ""
    return {"server": parsed.hostname, "port": parsed.port, "upstream": proto, "username": username}


def _loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            chunk = await reader.read(65536)
            if not chunk:
                break
            writer.write(chunk)
            await writer.drain()
    except (ConnectionError, OSError, asyncio.CancelledError):
        pass
    finally:
        try:
            writer.close()
        except OSError:
            pass


async def _relay(left_r, left_w, right_r, right_w, initial: bytes = b"") -> None:
    async def upload() -> None:
        if initial:
            right_w.write(initial)
            await right_w.drain()
        await _pipe(left_r, right_w)

    await asyncio.gather(upload(), _pipe(right_r, left_w))


async def open_upstream_socks(
    server: str,
    port: int,
    username: str,
    password: str,
    atyp: int,
    address: bytes,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, int]:
    reader, writer = await asyncio.wait_for(asyncio.open_connection(server, port), timeout=15)
    try:
        user = username.encode("utf-8")
        secret = password.encode("utf-8")
        if not (1 <= len(user) <= 255 and 1 <= len(secret) <= 255):
            raise ConnectionError("AD 用户名或密码超出 SOCKS5 能携带的长度")
        writer.write(b"\x05\x01\x02")
        await writer.drain()
        selected = await reader.readexactly(2)
        if selected != b"\x05\x02":
            raise ConnectionError("服务端没有接受账户密码认证")
        writer.write(bytes([1, len(user)]) + user + bytes([len(secret)]) + secret)
        await writer.drain()
        verdict = await reader.readexactly(2)
        if verdict[1] != 0:
            raise PermissionError("AD 账户或密码不正确")
        writer.write(bytes([5, 1, 0, atyp]) + address)
        await writer.drain()
        reply = await reader.readexactly(4)
        if reply[3] == 1:
            await reader.readexactly(4 + 2)
        elif reply[3] == 4:
            await reader.readexactly(16 + 2)
        elif reply[3] == 3:
            ln = (await reader.readexactly(1))[0]
            await reader.readexactly(ln + 2)
        else:
            raise ConnectionError("服务端返回了无法识别的地址")
        return reader, writer, reply[1]
    except Exception:
        writer.close()
        raise


async def _read_addr(reader: asyncio.StreamReader, atyp: int) -> tuple[bytes, str]:
    if atyp == 1:
        rest = await reader.readexactly(6)
        host = socket.inet_ntoa(rest[:4])
        port = int.from_bytes(rest[4:], "big")
        return rest, f"{host}:{port}"
    if atyp == 3:
        length = (await reader.readexactly(1))[0]
        host = await reader.readexactly(length)
        portb = await reader.readexactly(2)
        port = int.from_bytes(portb, "big")
        return bytes([length]) + host + portb, f"{host.decode('utf-8', 'replace')}:{port}"
    if atyp == 4:
        rest = await reader.readexactly(18)
        host = socket.inet_ntop(socket.AF_INET6, rest[:16])
        port = int.from_bytes(rest[16:], "big")
        return rest, f"[{host}]:{port}"
    raise ValueError("不支持的地址类型")


def _socks_reply(code: int) -> bytes:
    return bytes([5, code, 0, 1, 0, 0, 0, 0, 0, 0])


async def _handle_local_socks(reader, writer, upstream: dict) -> None:
    try:
        version, nmethods = await reader.readexactly(2)
        methods = await reader.readexactly(nmethods)
        if version != 5 or 0 not in methods:
            writer.write(b"\x05\xff")
            await writer.drain()
            return
        writer.write(b"\x05\x00")
        await writer.drain()
        header = await reader.readexactly(4)
        if header[1] != 1:
            writer.write(_socks_reply(7))
            await writer.drain()
            return
        address, _label = await _read_addr(reader, header[3])
        try:
            remote_r, remote_w, code = await open_upstream_socks(
                upstream["server"], upstream["port"], upstream["username"], upstream["password"], header[3], address
            )
        except PermissionError:
            writer.write(_socks_reply(2))
            await writer.drain()
            return
        except (OSError, asyncio.TimeoutError, ConnectionError):
            writer.write(_socks_reply(5))
            await writer.drain()
            return
        if code != 0:
            writer.write(_socks_reply(code))
            await writer.drain()
            remote_w.close()
            return
        writer.write(_socks_reply(0))
        await writer.drain()
        await _relay(reader, writer, remote_r, remote_w)
    except (asyncio.IncompleteReadError, ConnectionError, OSError, ValueError):
        return
    finally:
        try:
            writer.close()
        except OSError:
            pass


async def _read_head(reader: asyncio.StreamReader) -> tuple[bytes, bytes]:
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        if len(buf) > 65536:
            raise ValueError("headers too large")
        chunk = await reader.read(4096)
        if not chunk:
            raise asyncio.IncompleteReadError(bytes(buf), None)
        buf += chunk
    return bytes(buf).split(b"\r\n\r\n", 1)


def _basic(username: str, password: str) -> str:
    token = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
    return f"Proxy-Authorization: Basic {token}"


async def _handle_local_http(reader, writer, upstream: dict) -> None:
    try:
        head, rest = await _read_head(reader)
        text = head.decode("iso-8859-1")
        lines = text.split("\r\n")
        remote_r, remote_w = await asyncio.wait_for(
            asyncio.open_connection(upstream["server"], upstream["port"]),
            timeout=15,
        )
        auth = _basic(upstream["username"], upstream["password"])
        tail = "\r\n".join(lines[1:])
        if tail:
            tail += "\r\n"
        rebuilt = lines[0] + "\r\n" + auth + "\r\n" + tail + "\r\n"
        await _relay(reader, writer, remote_r, remote_w, rebuilt.encode("iso-8859-1") + rest)
    except (asyncio.IncompleteReadError, ConnectionError, OSError, asyncio.TimeoutError, ValueError):
        try:
            writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            await writer.drain()
        except OSError:
            pass
    finally:
        try:
            writer.close()
        except OSError:
            pass


async def start_local_proxy(
    listen_host: str,
    listen_port: int,
    *,
    server: str,
    port: int,
    username: str,
    password: str,
    upstream: str,
    listen_mode: str,
) -> asyncio.Server:
    info = {"server": server, "port": port, "username": username, "password": password, "upstream": upstream}
    if listen_mode == "socks5":
        if upstream != "socks5":
            raise SystemExit("本地 SOCKS 目前只转发到服务端 SOCKS5")
        handler: Callable = lambda r, w: _handle_local_socks(r, w, info)
    elif listen_mode == "http":
        if upstream != "http":
            raise SystemExit("本地 HTTP 目前只转发到服务端 HTTP 代理")
        handler = lambda r, w: _handle_local_http(r, w, info)
    else:
        raise SystemExit("本地协议只支持 socks5 或 http")
    return await asyncio.start_server(handler, listen_host, listen_port)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="连接 AdGate，并在本机提供代理")
    parser.add_argument("link", nargs="?", help="adgate://主机:端口?proto=socks5")
    parser.add_argument("--server", help="服务端地址")
    parser.add_argument("--port", type=int, help="服务端端口")
    parser.add_argument("--upstream", choices=("socks5", "http"), default="socks5", help="服务端代理协议")
    parser.add_argument("--username", help="AD 用户名")
    parser.add_argument("--password", help="AD 密码。留空时会提示输入，避免写进命令行")
    parser.add_argument("--listen", default="127.0.0.1:2080", help="本机监听地址，默认 127.0.0.1:2080")
    parser.add_argument("--listen-mode", choices=("socks5", "http"), help="本机代理协议，默认与上游相同")
    parser.add_argument("--allow-lan", action="store_true", help="允许监听非本机地址")
    return parser


def _listen_parts(value: str) -> tuple[str, int]:
    if value.startswith("["):
        host, port_text = value[1:].split("]:", 1)
        return host, int(port_text)
    host, port_text = value.rsplit(":", 1)
    return host, int(port_text)


async def _serve(args: argparse.Namespace) -> None:
    link = parse_link(args.link) if args.link else {}
    server = args.server or link.get("server")
    port = args.port or link.get("port")
    upstream = link.get("upstream") or args.upstream
    username = args.username or link.get("username") or ""
    if not server or not port:
        raise SystemExit("请提供服务端地址和端口，或粘贴门户上的 adgate:// 链接")
    if not username:
        username = input("AD 用户名: ").strip()
    password = args.password or os.environ.get("ADGATE_PASSWORD")
    if not password:
        password = getpass.getpass("AD 密码: ")
    if not username or not password:
        raise SystemExit("需要 AD 用户名和密码")
    listen_mode = args.listen_mode or upstream
    listen_host, listen_port = _listen_parts(args.listen)
    if not args.allow_lan and not _loopback(listen_host):
        raise SystemExit("默认只监听本机。如果确实要给局域网使用，请加 --allow-lan")
    server_obj = await start_local_proxy(
        listen_host,
        listen_port,
        server=server,
        port=int(port),
        username=username,
        password=password,
        upstream=upstream,
        listen_mode=listen_mode,
    )
    bound = server_obj.sockets[0].getsockname()
    scheme = "socks5" if listen_mode == "socks5" else "http"
    print(f"本地代理已监听 {scheme}://{bound[0]}:{bound[1]}")
    print("把应用程序的代理指向这个地址，本机不需要再填密码。")
    print(f"上游 {upstream}://{server}:{port}，账户 {username}")
    async with server_obj:
        await server_obj.serve_forever()


def main() -> None:
    args = _parser().parse_args()
    try:
        asyncio.run(_serve(args))
    except KeyboardInterrupt:
        print("\n已停止")


if __name__ == "__main__":
    main()
