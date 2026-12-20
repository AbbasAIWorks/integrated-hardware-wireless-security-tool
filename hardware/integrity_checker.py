"""Firmware integrity verification against a previously trusted SHA-256."""
from __future__ import annotations

import hmac
import re
from pathlib import Path

from core.models import (Finding, FindingKind, ModuleResult, Origin,
                         Severity)
from hardware.firmware_analyzer import sha256_file, validate_file

MODULE = "Hardware - Integrity"
_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")


def normalize_hash(value: str) -> str:
    v = (value or "").strip().lower()
    if v.startswith("sha256:"):
        v = v[7:].strip()
    if not _HEX64.match(v):
        raise ValueError("Trusted hash must be 64 hexadecimal characters "
                         "(SHA-256).")
    return v


def verify_integrity(path: str | Path, trusted_hash: str) -> ModuleResult:
    p = validate_file(path)
    trusted = normalize_hash(trusted_hash)
    current = sha256_file(p)
    match = hmac.compare_digest(trusted, current)
    res = ModuleResult(MODULE, p.name, checks_performed=1, details={
        "trusted_sha256": trusted, "current_sha256": current,
        "match": match})
    caveat = ("A matching hash only shows the file equals the baseline you "
              "supplied; it does not prove the baseline itself is authentic.")
    if match:
        res.findings.append(Finding(
            MODULE, "Firmware matches trusted hash", Severity.INFO,
            Origin.FILE, "Current SHA-256 equals the trusted SHA-256. "
            + caveat, evidence=f"sha256={current}",
            recommendation="Keep the trusted hash in a protected location "
                           "and verify vendor signatures where available."))
    else:
        res.findings.append(Finding(
            MODULE, "Firmware modified: hash mismatch", Severity.HIGH,
            Origin.FILE,
            "Current SHA-256 differs from the trusted SHA-256, so the file "
            "has changed since the baseline (tampering, corruption, or a "
            "legitimate update). This is an indicator needing review, not "
            "a confirmed vulnerability.",
            evidence=f"trusted={trusted}\ncurrent={current}",
            recommendation="Do not flash this image. Re-download from the "
                           "vendor, verify its signature, and investigate "
                           "the change.", kind=FindingKind.INDICATOR))
    return res
