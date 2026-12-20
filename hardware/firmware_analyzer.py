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
from core.models import (Finding, FindingKind, ModuleResult, Origin,
                         Severity)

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


# --- classification helpers -------------------------------------------
# Placeholder / format-string values are NOT credentials: `token=${API_TOKEN}`
# or `password=%02x%02x` is a template, not a secret baked into the image.
_VAR_REF_RX = re.compile(
    rb"\$\{[^}]*\}|\$\([^)]*\)|\$[A-Za-z_]\w*|\{\{.*?\}\}|\{[A-Za-z_]\w*\}"
    rb"|<[^<>]*>|%\([A-Za-z_]\w*\)[sd]|%\d+\$[sdx]"
    rb"|%[-+ #0]*\d*(?:\.\d+)?(?:hh|h|ll|l|z)?[sdixXucfpeEgG]")
_MASK_RX = re.compile(rb"[xX*.?_#\-]{3,}")
_NULLISH = {b"null", b"none", b"nil", b"undefined", b"empty"}


def _is_placeholder(value: bytes | None) -> bool:
    """True if `value` is only a variable reference / format specifier /
    mask. A missing value (e.g. an AKIA... key ID) is a literal."""
    if value is None:
        return False
    if _MASK_RX.fullmatch(value) or value.lower() in _NULLISH:
        return True
    rest = _VAR_REF_RX.sub(b"", value)
    # Something was a template reference and nothing alphanumeric remains.
    return rest != value and not re.search(rb"[A-Za-z0-9]", rest)


def _refine_secret(matches, sample, title, desc):
    """Literal values -> Indicator; only placeholders -> Observation."""
    literal = [m for m in matches if not _is_placeholder(m.group(3))] \
        if matches and matches[0].re.groups >= 3 else list(matches)
    holders = [m for m in matches if m not in literal]
    if not literal:
        return (FindingKind.OBSERVATION, title[0], Severity.LOW, title[1],
                holders)
    if holders:
        desc += (f" {len(holders)} further match(es) look like placeholders "
                 "or format strings and are listed last.")
    return FindingKind.INDICATOR, None, None, desc, literal + holders


_BASE64_RX = re.compile(rb"[A-Za-z0-9+/=\s]*")


def _has_key_body(sample: bytes, end: int) -> bool:
    """A PEM header counts as key material only if base64 data follows and
    is closed by an END line (not just a parser/library string)."""
    window = sample[end:end + 8192]
    idx = window.find(b"-----END")
    if idx < 0:
        return False
    body = b"\n".join(ln for ln in window[:idx].splitlines()
                      if b":" not in ln)  # skip Proc-Type/DEK-Info headers
    if not _BASE64_RX.fullmatch(body):
        return False
    return len(re.sub(rb"\s", b"", body)) >= 8


def _refine_private_key(matches, sample, *_):
    real = [m for m in matches[:50] if _has_key_body(sample, m.end())]
    if real:
        rest = [m for m in matches if m not in real]
        return (FindingKind.CONFIRMED, None, None, None, real + rest)
    return (FindingKind.INDICATOR, "Private key header string (no key body "
            "found)", Severity.MEDIUM,
            "A PEM private-key header string was found but no key body "
            "follows it. It may be a library or parser string rather than "
            "an embedded key; manual verification is required.", matches)


# (regex, title, severity, description, recommendation, kind, redactor
#  [, refine]) - the redactor builds the ONLY text ever shown as evidence;
#  the optional refine() may downgrade/upgrade the kind from the matches.
STRING_RULES = [
    (re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
     "Embedded private key material", Severity.CRITICAL,
     "A PEM private key header was found inside the firmware image. Only "
     "the header is reported; the key body is never shown.",
     "Remove private keys from firmware; provision unique keys per device "
     "into secure storage.", FindingKind.CONFIRMED, _redact_default,
     _refine_private_key),
    (_CRED_RX,
     "Possible hard-coded credential", Severity.HIGH,
     "A string resembling a hard-coded password/secret assignment was "
     "found. The value is redacted. Manual verification is required to "
     "confirm it is a live credential.",
     "Remove default/hard-coded credentials; force unique credentials at "
     "first use.", FindingKind.INDICATOR, _redact_assignment,
     lambda ms, smp, *_: _refine_secret(
         ms, smp, ("Credential-like placeholder string",
                   "The match is a placeholder, variable reference or "
                   "format string (for example ${VAR} or %s), not a "
                   "literal credential."),
         "A string resembling a hard-coded password/secret assignment was "
         "found. The value is redacted. Manual verification is required "
         "to confirm it is a live credential.")),
    (re.compile(rb"\bAKIA[0-9A-Z]{16}\b|\b(?i:(api[_-]?key))"
                + _SEP + rb"([^\s\"',;&]{8,})"),
     "Possible embedded API key/token", Severity.HIGH,
     "A string resembling an API key or cloud access key was found. The "
     "value is redacted.",
     "Rotate the credential and load secrets at runtime, not at build time.",
     FindingKind.INDICATOR,
     lambda m: _redact_aws(m) if m.group(0).startswith(b"AKIA")
     else _redact_assignment(m),
     lambda ms, smp, *_: _refine_secret(
         ms, smp, ("API key-like placeholder string",
                   "The match is a placeholder, variable reference or "
                   "format string, not a literal key."),
         "A string resembling an API key or cloud access key was found. "
         "The value is redacted. Manual verification is required.")),
    (re.compile(rb"(?i)\btelnetd\b|\bdropbear\b.*-B"),
     "Telnet/insecure remote service reference", Severity.MEDIUM,
     "Firmware references a Telnet daemon, a cleartext remote-access "
     "protocol.",
     "Disable Telnet; use SSH with key-based authentication.",
     FindingKind.INDICATOR,
     lambda m: _text(m.group(0))[:30]),
    (re.compile(rb"(?i)\b(?:uart|jtag|serial console|debug (?:mode|shell))\b"),
     "Debug interface reference", Severity.LOW,
     "Strings reference debug interfaces (UART/JTAG/debug shell). Their "
     "presence alone does not prove they are enabled.",
     "Verify debug interfaces are disabled or locked in production builds.",
     FindingKind.INDICATOR, _redact_default),
    (_URL_RX,
     "Cleartext HTTP URL", Severity.LOW,
     "Firmware contains plain HTTP URLs (e.g. update or telemetry "
     "endpoints). Credentials and query values inside URLs are redacted.",
     "Use HTTPS with certificate validation and signed update packages.",
     FindingKind.INDICATOR, _redact_url),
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

    for rx, title, sev, desc, rec, kind, redact, *extra in STRING_RULES:
        matches = list(rx.finditer(sample))
        if matches:
            if extra:
                k, t, sv, d, matches = extra[0](matches, sample, desc)
                kind = k
                title = t or title
                sev = sv or sev
                desc = d or desc
            # Raw match bytes are never stored: only redactor output is.
            shown = [redact(m) for m in matches[:3]]
            res.findings.append(Finding(
                MODULE, title, sev, Origin.FILE, desc,
                evidence=f"{len(matches)} match(es); samples (secret "
                         "values redacted): " + " | ".join(shown),
                recommendation=rec, kind=kind))
    # Defence in depth: no secret-looking value may survive in any text.
    for f in res.findings:
        f.evidence = scrub(f.evidence)
        f.description = scrub(f.description)
    # Only the file name and counts are logged - never content.
    log.info("Firmware analyzed: %s (%d findings)", p.name, len(res.findings))
    return res
