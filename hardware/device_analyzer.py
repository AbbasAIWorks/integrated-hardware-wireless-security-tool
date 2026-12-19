"""Simulated hardware device profile analysis.

Profiles are JSON descriptions of a *hypothetical* device. No physical
hardware is tested. Optionally, basic facts about this PC are read from
the platform module (real observations, but not a hardware vulnerability
scan).
"""
from __future__ import annotations

import json
import platform
from pathlib import Path

from core.config import MAX_PROFILE_BYTES
from core.models import Finding, ModuleResult, Origin, Severity
from core.uploads import read_bounded

MODULE = "Hardware - Device Profile"

# key, expected-secure-value test, title, severity, description, fix
# Each rule: (field, predicate_for_weakness, title, severity, desc, fix)
RULES = [
    ("secure_boot", lambda v: v is False, "Secure boot disabled",
     Severity.HIGH,
     "Without secure boot the device can run unsigned/modified firmware.",
     "Enable secure boot with a hardware-anchored root of trust."),
    ("firmware_signed", lambda v: v is False, "Unsigned firmware updates",
     Severity.HIGH,
     "Updates are not cryptographically signed, enabling malicious images.",
     "Require signature verification (e.g. ECDSA/Ed25519) before flashing."),
    ("debug_ports_enabled", lambda v: v is True,
     "Debug ports (UART/JTAG) enabled", Severity.HIGH,
     "Exposed debug interfaces can allow memory/firmware extraction.",
     "Disable or lock JTAG/UART in production; use debug authentication."),
    ("default_credentials", lambda v: v is True,
     "Default credentials in use", Severity.CRITICAL,
     "Factory-default credentials are widely known and easily abused.",
     "Force a unique password at first boot; remove shared defaults."),
    ("flash_encryption", lambda v: v is False,
     "Firmware storage not encrypted", Severity.MEDIUM,
     "Anyone with physical access can read the flash contents.",
     "Enable flash/storage encryption with per-device keys."),
    ("tpm_or_secure_element", lambda v: v is False,
     "No secure element/TPM", Severity.MEDIUM,
     "Keys cannot be protected by dedicated tamper-resistant hardware.",
     "Add a TPM or secure element for key storage."),
    ("tamper_detection", lambda v: v is False,
     "No physical tamper detection", Severity.LOW,
     "Physical enclosure opening would go unnoticed.",
     "Add tamper switches/sensors with logging."),
    ("rollback_protection", lambda v: v is False,
     "No firmware rollback protection", Severity.MEDIUM,
     "Attackers can reinstall older, vulnerable firmware versions.",
     "Use monotonic version counters verified at boot."),
    ("remote_management", lambda v: v in ("telnet", "http", "ftp"),
     "Insecure remote management protocol", Severity.HIGH,
     "Management uses a cleartext protocol.",
     "Use SSH/HTTPS with strong authentication."),
]

REQUIRED_FIELDS = {"name"}


def load_profile(path: str | Path) -> dict:
    # Size is checked before the file is read (core.uploads.read_bounded).
    raw = read_bounded(path, MAX_PROFILE_BYTES, "Profile")
    try:
        data = json.loads(raw.decode("utf-8"))
    except UnicodeDecodeError as exc:
        raise ValueError("Profile is not valid UTF-8 text.") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON profile: {exc}") from exc
    return validate_profile(data)


def validate_profile(data: dict) -> dict:
    if not isinstance(data, dict):
        raise ValueError("Profile must be a JSON object.")
    missing = REQUIRED_FIELDS - data.keys()
    if missing:
        raise ValueError(f"Profile missing required field(s): "
                         f"{', '.join(sorted(missing))}")
    return data


def analyze_profile(profile: dict) -> ModuleResult:
    profile = validate_profile(profile)
    res = ModuleResult(MODULE, str(profile["name"]),
                       details={"profile": profile, "simulated": True})
    for field_name, weak, title, sev, desc, fix in RULES:
        if field_name not in profile:
            continue  # nothing declared -> cannot judge
        res.checks_performed += 1
        if weak(profile[field_name]):
            res.findings.append(Finding(
                MODULE, title, sev, Origin.SIMULATED,
                desc + " (Based on a simulated profile, not a hardware "
                       "scan.)",
                evidence=f"{field_name} = {profile[field_name]!r}",
                recommendation=fix))
    skipped = [r[0] for r in RULES if r[0] not in profile]
    if skipped:
        res.findings.append(Finding(
            MODULE, "Profile fields not declared", Severity.INFO,
            Origin.INCONCLUSIVE,
            "These checks could not be performed because the profile does "
            "not declare them.", evidence=", ".join(skipped),
            recommendation="Complete the profile to enable these checks."))
    if not res.findings:
        res.findings.append(Finding(
            MODULE, "No weaknesses in simulated profile", Severity.INFO,
            Origin.SIMULATED,
            "All declared controls meet the expected baseline."))
    return res


def system_info() -> dict:
    """Real, basic information about the local machine (not a vuln scan)."""
    return {
        "system": platform.system(),
        "release": platform.release(),
        "version": platform.version(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "python": platform.python_version(),
    }
