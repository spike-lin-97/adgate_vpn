from __future__ import annotations

import asyncio
from collections.abc import Callable


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, on_bytes: Callable[[int], None]) -> None:
    try:
        while True:
            chunk = await reader.read(65536)
            if not chunk:
                break
            writer.write(chunk)
            await writer.drain()
            on_bytes(len(chunk))
    except (asyncio.CancelledError, ConnectionError, OSError, RuntimeError):
        pass
    finally:
        try:
            writer.close()
        except OSError:
            pass


async def relay(
    left_reader: asyncio.StreamReader,
    left_writer: asyncio.StreamWriter,
    right_reader: asyncio.StreamReader,
    right_writer: asyncio.StreamWriter,
    on_up: Callable[[int], None],
    on_down: Callable[[int], None],
    initial_up: bytes = b"",
) -> None:
    async def upload() -> None:
        if initial_up:
            right_writer.write(initial_up)
            await right_writer.drain()
            on_up(len(initial_up))
        await _pipe(left_reader, right_writer, on_up)

    await asyncio.gather(upload(), _pipe(right_reader, left_writer, on_down))
