import pytest
from clamav_client import ClamAVScanner, ScanResult


def test_scan_result_clean():
    r = ScanResult(scanned=True, infected=False)
    assert r.clean is True


def test_scan_result_infected():
    r = ScanResult(scanned=True, infected=True, threat_name="Eicar-Test-Signature")
    assert r.clean is False
    assert r.threat_name == "Eicar-Test-Signature"


def test_scan_result_error():
    r = ScanResult(scanned=False, infected=False, error="Connection refused")
    assert r.clean is False
    assert r.error is not None


def test_parse_response_ok():
    result = ClamAVScanner._parse_response(b"stream: OK\x00", 50.0)
    assert result.scanned is True
    assert result.infected is False


def test_parse_response_found():
    result = ClamAVScanner._parse_response(b"stream: Win.Test.EICAR_HDB-1 FOUND\x00", 120.0)
    assert result.scanned is True
    assert result.infected is True
    assert "EICAR" in result.threat_name


def test_file_not_found():
    scanner = ClamAVScanner()
    result = scanner.scan_file("/nonexistent/file.exe")
    assert result.scanned is False
    assert "not found" in result.error


def test_parse_response_empty():
    result = ClamAVScanner._parse_response(b"", 10.0)
    assert result.scanned is False
    assert result.error is not None
