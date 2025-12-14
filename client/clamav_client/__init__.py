from .scanner import ClamAVScanner, ScanResult
from .async_scanner import AsyncClamAVScanner

__all__ = ["ClamAVScanner", "AsyncClamAVScanner", "ScanResult"]
