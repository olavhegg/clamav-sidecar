"""Async version of the scanner for use in async frameworks."""

from __future__ import annotations

import asyncio
import struct
import time
from pathlib import Path

from .scanner import ScanResult


class AsyncClamAVScanner:
    def __init__(self, host: str = "localhost", port: int = 3310, timeout: float = 300.0, chunk_size: int = 8192):
        self.host = host
        self.port = port
        self.timeout = timeout

    async def ping(self) -> bool:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.host, self.port),
                timeout=5.0,
            )
            writer.write(b"zPING\x00")
            await writer.drain()
            data = await asyncio.wait_for(reader.read(1024), timeout=5.0)
            writer.close()
            return b"PONG" in data
        except Exception:
            return False

    async def scan_file(self, path: str | Path) -> ScanResult:
        path = Path(path)
        if not path.exists():
            return ScanResult(scanned=False, infected=False, error=f"Not found: {path}")

        start = time.monotonic()
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.host, self.port),
                timeout=self.timeout,
            )
            writer.write(b"zINSTREAM\x00")
            await writer.drain()

            with open(path, "rb") as f:
                while chunk := f.read(self.chunk_size):
                    writer.write(struct.pack(">I", len(chunk)))
                    writer.write(chunk)
                    await writer.drain()

            writer.write(struct.pack(">I", 0))
            await writer.drain()

            data = await asyncio.wait_for(reader.read(4096), timeout=self.timeout)
            writer.close()

            elapsed = (time.monotonic() - start) * 1000
            from .scanner import ClamAVScanner
            return ClamAVScanner._parse_response(data, elapsed)

        except Exception as e:
            elapsed = (time.monotonic() - start) * 1000
            return ScanResult(scanned=False, infected=False, scan_time_ms=elapsed, error=str(e))
