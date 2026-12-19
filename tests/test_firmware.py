import hashlib

import pytest

from core.config import FIRMWARE_DIR
from core.models import Severity
from hardware.firmware_analyzer import analyze_firmware, shannon_entropy
from hardware.integrity_checker import normalize_hash, verify_integrity

CLEAN = FIRMWARE_DIR / "clean_firmware_v1.bin"
TAMPERED = FIRMWARE_DIR / "clean_firmware_v1_tampered.bin"
VULN = FIRMWARE_DIR / "vulnerable_firmware_v0.9.bin"


def test_sha256_matches_hashlib():
    r = analyze_firmware(CLEAN)
    assert r.details["sha256"] == hashlib.sha256(CLEAN.read_bytes()).hexdigest()


def test_detects_type_and_metadata():
    d = analyze_firmware(CLEAN).details
    assert d["detected_type"].startswith("Demo firmware")
    assert d["size_bytes"] == CLEAN.stat().st_size


def test_vulnerable_firmware_findings():
    titles = {f.title: f for f in analyze_firmware(VULN).findings}
    assert titles["Embedded private key material"].severity == Severity.CRITICAL
    assert "Possible hard-coded credential" in titles
    assert "Telnet/insecure remote service reference" in titles


def test_clean_firmware_has_no_high_findings():
    sev = {f.severity for f in analyze_firmware(CLEAN).findings}
    assert Severity.CRITICAL not in sev and Severity.HIGH not in sev


def test_entropy_bounds():
    assert shannon_entropy(b"") == 0
    assert shannon_entropy(b"aaaa") == 0
    assert shannon_entropy(bytes(range(256))) == pytest.approx(8.0)


def test_integrity_match():
    h = hashlib.sha256(CLEAN.read_bytes()).hexdigest()
    r = verify_integrity(CLEAN, h)
    assert r.details["match"] is True
    assert r.findings[0].severity == Severity.INFO


def test_integrity_mismatch_detected():
    trusted = hashlib.sha256(CLEAN.read_bytes()).hexdigest()
    r = verify_integrity(TAMPERED, "SHA256:" + trusted.upper())
    assert r.details["match"] is False
    assert r.findings[0].severity == Severity.HIGH


def test_invalid_inputs(tmp_path):
    with pytest.raises(ValueError):
        normalize_hash("xyz")
    with pytest.raises(FileNotFoundError):
        analyze_firmware(tmp_path / "missing.bin")
    empty = tmp_path / "e.bin"
    empty.write_bytes(b"")
    with pytest.raises(ValueError):
        analyze_firmware(empty)
