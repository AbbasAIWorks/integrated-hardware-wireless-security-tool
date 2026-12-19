"""Static firmware file analysis (file-based, never touches real hardware)."""
from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from core.config import HASH_CHUNK, MAX_FIRMWARE_BYTES
from core.logger import get_logger
from core.models import Finding, ModuleResult, Origin, Severity

log = get_logger()
MODULE = "Hardware - Firmware"

MAGIC_SIGNATURES = [
    (b"\x7fELF", "ELF executable"),
    (b"MZ", "PE/Windows executable"),
    (b"hsqs", "SquashFS filesystem"),
    (b"sqsh", "SquashFS filesystem (big endian)"),
    (b"\x1f\x8b", "gzip compressed"),
    (b"PK\x03\x04", "ZIP archive"),
    (b"BZh", "bzip2 compressed"),
    (b"\xfd7zXZ\x00", "XZ compressed"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
    (b"\x27\x05\x19\x56", "U-Boot uImage"),
    (b"\xd0\x0d\xfe\xed", "Flattened device tree"),
    (b"UBI#", "UBI image"),
    (b"FWIMG", "Demo firmware image (sample data)"),
]

REDACTED = "[REDACTED]"

# Secret-bearing patterns. Group layout: (key name)(separator)(value).
# The separator group tolerates quotes, e.g. password="x" or "password": "x".
_SEP = rb"([\"']?\s*[=:]\s*[\"']?)"
_CRED_RX = re.compile(
    rb"(?i)(password|passwd|pwd|passphrase|secret|token)" + _SEP
    + rb"([^\s\"';&]{3,})")
_APIKEY_RX = re.compile(rb"(?i)\b(api[_-]?key)" + _SEP
    + rb"([^\s\"',;&]{8,})")
_AWS_RX = re.compile(rb"\bAKIA[0-9A-Z]{16}\b")
_URL_RX = re.compile(rb"(?i)http://[A-Za-z0-9.\-_/:?=&%@~+#]{4,}")
_URL_TEXT_RX = re.compile(r"(?i)\bhttps?://[^\s\"'<>]+")
_URL_PARTS_RX = re.compile(
    r"^(?P<scheme>https?://)(?P<auth>[^/?#]*)(?P<path>[^?#]*)"
    r"(?:\?(?P<query>[^#]*))?(?:#(?P<frag>.*))?$", re.S | re.I)
_LONG_TOKEN_RX = re.compile(r"[A-Za-z0-9_\-]{24,}")


def _text(b: bytes) -> str:
    return b.decode("latin-1")


def _redact_assignment(m: re.Match) -> str:
    """'password=hunter2' -> 'password=[REDACTED]' (key name is kept)."""
    sep = "=" if b"=" in m.group(2) else ":"
    return f"{_text(m.group(1))[:20]}{sep}{REDACTED}"


def _redact_aws(m: re.Match) -> str:
    return f"AWS-style access key ID {REDACTED}"


def redact_url(url: str) -> str:
    """Keep scheme, host, path and parameter names; hide userinfo, every
    query value, fragments and long token-like path segments. The URL is
    split on the first of '/', '?' or '#', so URLs without a path
    (http://host?x=1) are handled."""
    m = _URL_PARTS_RX.match(url)
    if not m:  # unparseable: never echo it
        return REDACTED
    auth = m.group("auth")
    if "@" in auth:
        auth = f"{REDACTED}@" + auth.rsplit("@", 1)[1]
    out = m.group("scheme") + auth
    out += _LONG_TOKEN_RX.sub(REDACTED, m.group("path"))
    query = m.group("query")
    if query:
        parts = []
        for p in query.split("&"):
            if not p:
                continue
            parts.append(f"{p.split('=', 1)[0]}={REDACTED}" if "=" in p
                         else REDACTED)
        out += "?" + "&".join(parts)
    elif query == "":
        out += "?"
    if m.group("frag"):
        out += f"#{REDACTED}"
    return out


def _redact_url(m: re.Match) -> str:
    return redact_url(_text(m.group(0)))[:300]


def _redact_default(m: re.Match) -> str:
    return _text(m.group(0))[:60]


def scrub(text: str) -> str:
    """Final safety net: mask any secret-looking value left in `text`."""
    if not text:
        return text
    t = text.encode("latin-1", "replace")
    t = _CRED_RX.sub(lambda m: _redact_assignment(m).encode("latin-1"), t)
    t = _APIKEY_RX.sub(lambda m: _redact_assignment(m).encode("latin-1"), t)
    t = _AWS_RX.sub(lambda m: _redact_aws(m).encode("latin-1"), t)
    return _URL_TEXT_RX.sub(lambda m: redact_url(m.group(0)),
                            t.decode("latin-1"))


# (regex, title, severity, description, recommendation, is_vulnerability,
#  redactor) - the redactor builds the ONLY text ever shown as evidence.
STRING_RULES = [
    (re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
     "Embedded private key material", Severity.CRITICAL,
     "A PEM private key header was found inside the firmware image. Only "
     "the header is reported; the key body is never shown.",
     "Remove private keys from firmware; provision unique keys per device "
     "into secure storage.", True, _redact_default),
    (_CRED_RX,
     "Possible hard-coded credential", Severity.HIGH,
     "A string resembling a hard-coded password/secret assignment was "
     "found. The value is redacted. Manual verification is required to "
     "confirm it is a live credential.",
     "Remove default/hard-coded credentials; force unique credentials at "
     "first use.", False, _redact_assignment),
    (re.compile(rb"\bAKIA[0-9A-Z]{16}\b|\b(?i:(api[_-]?key))"
                + _SEP + rb"([^\s\"',;&]{8,})"),
     "Possible embedded API key/token", Severity.HIGH,
     "A string resembling an API key or cloud access key was found. The "
     "value is redacted.",
     "Rotate the credential and load secrets at runtime, not at build time.",
     False,
     lambda m: _redact_aws(m) if m.group(0).startswith(b"AKIA")
     else _redact_assignment(m)),
    (re.compile(rb"(?i)\btelnetd\b|\bdropbear\b.*-B"),
     "Telnet/insecure remote service reference", Severity.MEDIUM,
     "Firmware references a Telnet daemon, a cleartext remote-access "
     "protocol.",
     "Disable Telnet; use SSH with key-based authentication.", False,
     lambda m: _text(m.group(0))[:30]),
    (re.compile(rb"(?i)\b(?:uart|jtag|serial console|debug (?:mode|shell))\b"),
     "Debug interface reference", Severity.LOW,
     "Strings reference debug interfaces (UART/JTAG/debug shell). Their "
     "presence alone does not prove they are enabled.",
     "Verify debug interfaces are disabled or locked in production builds.",
     False, _redact_default),
    (_URL_RX,
     "Cleartext HTTP URL", Severity.LOW,
     "Firmware contains plain HTTP URLs (e.g. update or telemetry "
     "endpoints). Credentials and query values inside URLs are redacted.",
     "Use HTTPS with certificate validation and signed update packages.",
     False, _redact_url),
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(HASH_CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())


def detect_type(header: bytes) -> str:
    for magic, name in MAGIC_SIGNATURES:
        if header.startswith(magic):
            return name
    return "Unknown / raw binary"


def validate_file(path: str | Path, max_bytes: int = MAX_FIRMWARE_BYTES) -> Path:
    p = Path(path)
    if not p.exists() or not p.is_file():
        raise FileNotFoundError(f"File not found: {p}")
    size = p.stat().st_size
    if size == 0:
        raise ValueError("File is empty.")
    if size > max_bytes:
        raise ValueError(f"File too large ({size} bytes; limit {max_bytes}).")
    return p


def analyze_firmware(path: str | Path) -> ModuleResult:
    p = validate_file(path)
    stat = p.stat()
    with open(p, "rb") as fh:
        header = fh.read(16)
        fh.seek(0)
        sample = fh.read(8 * 1024 * 1024)  # first 8 MB for entropy/strings

    digest = sha256_file(p)
    entropy = shannon_entropy(sample)
    ftype = detect_type(header)
    details = {
        "file_name": p.name,
        "size_bytes": stat.st_size,
        "modified_utc": datetime.fromtimestamp(
            stat.st_mtime, timezone.utc).isoformat(timespec="seconds"),
        "extension": p.suffix.lower() or "(none)",
        "detected_type": ftype,
        "sha256": digest,
        "entropy_first_8MB": round(entropy, 3),
        "analyzed_bytes": len(sample),
    }
    res = ModuleResult(MODULE, p.name, details=details)
    res.checks_performed = 2 + len(STRING_RULES)  # type, entropy, rules

    res.findings.append(Finding(
        MODULE, "Firmware file profile", Severity.INFO, Origin.FILE,
        f"Type: {ftype}; size: {stat.st_size} bytes; SHA-256 computed.",
        evidence=f"sha256={digest}",
        recommendation="Record this hash as a trusted baseline only if the "
                       "image came from a verified vendor source."))

    if entropy > 7.5 and len(sample) >= 4096:  # tiny files: unreliable
        res.findings.append(Finding(
            MODULE, "High entropy (compressed or encrypted content)",
            Severity.INFO if ftype != "Unknown / raw binary" else Severity.LOW,
            Origin.FILE,
            "Entropy above 7.5 bits/byte suggests compressed or encrypted "
            "data, so string-based checks are limited. This is an "
            "observation, not a vulnerability.",
            evidence=f"entropy={entropy:.3f} bits/byte",
            recommendation="Unpack the image (e.g. binwalk) and re-analyze "
                           "the extracted filesystem."))

    for rx, title, sev, desc, rec, is_vuln, redact in STRING_RULES:
        matches = list(rx.finditer(sample))
        if matches:
            # Raw match bytes are never stored: only redactor output is.
            shown = [redact(m) for m in matches[:3]]
            res.findings.append(Finding(
                MODULE, title, sev, Origin.FILE, desc,
                evidence=f"{len(matches)} match(es); samples (secret "
                         "values redacted): " + " | ".join(shown),
                recommendation=rec, is_vulnerability=is_vuln))
    # Defence in depth: no secret-looking value may survive in any text.
    for f in res.findings:
        f.evidence = scrub(f.evidence)
        f.description = scrub(f.description)
    # Only the file name and counts are logged - never content.
    log.info("Firmware analyzed: %s (%d findings)", p.name, len(res.findings))
    return res
