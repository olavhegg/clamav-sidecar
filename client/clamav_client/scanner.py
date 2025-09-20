"""ClamAV TCP client using the INSTREAM protocol."""

from __future__ import annotations

import socket
import struct
import time
from dataclasses import dataclass
from pathlib import Path


@dataclass
class ScanResult:
    scanned: bool
    infected: bool
    threat_name: str | None = None
    scan_time_ms: float = 0
    scanner: str = "clamav"
    error: str | None = None

    @property
    def clean(self) -> bool:
        return self.scanned and not self.infected


class ClamAVScanner:
    """Client for ClamAV daemon over TCP."""

    def __init__(
        self,
        host: str = "localhost",
        port: int = 3310,
        timeout: float = 300.0,
        chunk_size: int = 8192,
    ):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.chunk_size = chunk_size

    def ping(self) -> bool:
        """Check if clamd is responsive."""
        try:
            response = self._command(b"PING")
            return response.strip() == b"PONG"
        except (ConnectionError, TimeoutError, OSError):
            return False

    def version(self) -> str:
        """Get ClamAV version string."""
        response = self._command(b"VERSION")
        return response.decode().strip()

    def scan_file(self, path: str | Path) -> ScanResult:
        """Scan a file by streaming it to clamd via INSTREAM."""
        path = Path(path)
        if not path.exists():
            return ScanResult(scanned=False, infected=False, error=f"File not found: {path}")

        start = time.monotonic()

        try:
            sock = self._connect()

            # Send INSTREAM command
            sock.sendall(b"zINSTREAM\x00")

            # Stream file in chunks with size headers
            with open(path, "rb") as f:
                while True:
                    chunk = f.read(self.chunk_size)
                    if not chunk:
                        break
                    # Send chunk size as 4-byte big-endian, then chunk
                    sock.sendall(struct.pack(">I", len(chunk)))
                    sock.sendall(chunk)

            # Send zero-length chunk to signal end
            sock.sendall(struct.pack(">I", 0))

            # Read response
            response = self._recv_all(sock)
            sock.close()

            elapsed = (time.monotonic() - start) * 1000

            return self._parse_response(response, elapsed)

        except (ConnectionError, TimeoutError, OSError) as e:
            elapsed = (time.monotonic() - start) * 1000
            return ScanResult(
                scanned=False,
                infected=False,
                scan_time_ms=elapsed,
                error=str(e),
            )

    def scan_bytes(self, data: bytes) -> ScanResult:
        """Scan raw bytes via INSTREAM."""
        start = time.monotonic()

        try:
            sock = self._connect()
            sock.sendall(b"zINSTREAM\x00")

            # Send data in chunks
            offset = 0
            while offset < len(data):
                chunk = data[offset:offset + self.chunk_size]
                sock.sendall(struct.pack(">I", len(chunk)))
                sock.sendall(chunk)
                offset += len(chunk)

            sock.sendall(struct.pack(">I", 0))
            response = self._recv_all(sock)
            sock.close()

            elapsed = (time.monotonic() - start) * 1000
            return self._parse_response(response, elapsed)

        except (ConnectionError, TimeoutError, OSError) as e:
            elapsed = (time.monotonic() - start) * 1000
            return ScanResult(scanned=False, infected=False, scan_time_ms=elapsed, error=str(e))

    def _connect(self) -> socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect((self.host, self.port))
        return sock

    def _command(self, cmd: bytes) -> bytes:
        sock = self._connect()
        sock.sendall(b"z" + cmd + b"\x00")
        response = self._recv_all(sock)
        sock.close()
        return response

    def _recv_all(self, sock: socket.socket) -> bytes:
        data = b""
        while True:
            try:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
            except socket.timeout:
                break
        return data

    @staticmethod
    def _parse_response(response: bytes, elapsed_ms: float) -> ScanResult:
        """Parse clamd INSTREAM response."""
        text = response.decode("utf-8", errors="ignore").strip()

        if "OK" in text and "FOUND" not in text:
            return ScanResult(scanned=True, infected=False, scan_time_ms=elapsed_ms)

        if "FOUND" in text:
            # Format: "stream: <threat_name> FOUND"
            threat = text.replace("stream:", "").replace("FOUND", "").strip()
            return ScanResult(
                scanned=True,
                infected=True,
                threat_name=threat or "unknown",
                scan_time_ms=elapsed_ms,
            )

        return ScanResult(
            scanned=False,
            infected=False,
            scan_time_ms=elapsed_ms,
            error=f"Unexpected response: {text}",
        )
