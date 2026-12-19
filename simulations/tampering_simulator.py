"""Message and firmware tampering demonstrations (in-memory, local only)."""
from __future__ import annotations

import hashlib
import hmac
import secrets
from pathlib import Path

from core.models import Finding, ModuleResult, Origin, Severity
from hardware.firmware_analyzer import validate_file

MODULE_MSG = "Simulation - Message Tampering"
MODULE_FW = "Simulation - Firmware Tampering"
NOTE = "SIMULATED: local in-memory demonstration, not a real attack."


def run_message_tampering(original: str = "TRANSFER 100 TO alice",
                          tampered: str = "TRANSFER 9000 TO mallory",
                          key: bytes | None = None) -> ModuleResult:
    """Compare three integrity schemes against an active attacker."""
    key = key or secrets.token_bytes(32)
    res = ModuleResult(MODULE_MSG, "simulated message", checks_performed=3)
    o, t = original.encode(), tampered.encode()
    steps = []

    # 1. No integrity protection
    steps.append({"scheme": "No integrity check", "original": original,
                  "tampered": tampered, "detected": False,
                  "explanation": "Nothing to verify, so the modified "
                                 "message is accepted."})
    # 2. Plain SHA-256 sent alongside the message: attacker recomputes it
    forged_digest = hashlib.sha256(t).hexdigest()
    detected_plain = hashlib.sha256(t).hexdigest() != forged_digest
    steps.append({"scheme": "Plain SHA-256 digest (no key)",
                  "original": original, "tampered": tampered,
                  "detected": detected_plain,
                  "explanation": "A hash has no secret. The attacker "
                                 "recomputes the digest for the modified "
                                 "message, so the check passes."})
    # 3. HMAC-SHA-256
    good_tag = hmac.new(key, o, hashlib.sha256).hexdigest()
    check = hmac.new(key, t, hashlib.sha256).hexdigest()
    detected_hmac = not hmac.compare_digest(good_tag, check)
    steps.append({"scheme": "HMAC-SHA-256 (shared secret)",
                  "original": original, "tampered": tampered,
                  "detected": detected_hmac,
                  "explanation": "Without the key the attacker cannot "
                                 "produce a valid tag, so any change is "
                                 "detected.",
                  "original_tag": good_tag, "tag_of_tampered": check})
    res.details = {"note": NOTE, "steps": steps}

    res.findings.append(Finding(
        MODULE_MSG, "Tampering undetected without keyed integrity",
        Severity.HIGH, Origin.SIMULATED,
        "Both the unprotected message and the unkeyed-hash message were "
        "accepted after modification. " + NOTE,
        evidence="No check and plain SHA-256: detected=False",
        recommendation="Use HMAC or an AEAD cipher (e.g. AES-GCM)."))
    res.findings.append(Finding(
        MODULE_MSG, "HMAC detected message modification"
        if detected_hmac else "HMAC failed to detect modification",
        Severity.INFO if detected_hmac else Severity.HIGH, Origin.SIMULATED,
        "The keyed tag of the modified message did not match. " + NOTE,
        evidence=f"detected={detected_hmac}"))
    return res


def _bit_diff(a: bytes, b: bytes) -> int:
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))


def run_firmware_tampering(firmware: bytes | None = None,
                           source_name: str = "built-in demo image",
                           offset: int = 100) -> ModuleResult:
    """Flip bytes in an in-memory copy and show that SHA-256 detects it.
    The source file (if any) is never modified."""
    firmware = firmware or (b"FWIMG\x00DEMO" + bytes(range(256)) * 4)
    if not 0 <= offset < len(firmware):
        raise ValueError("offset outside firmware image")
    res = ModuleResult(MODULE_FW, source_name, checks_performed=1)
    mod = bytearray(firmware)
    original_bytes = bytes(mod[offset:offset + 4])
    for i in range(offset, min(offset + 4, len(mod))):
        mod[i] ^= 0xFF
    mod = bytes(mod)
    h_orig = hashlib.sha256(firmware).hexdigest()
    h_mod = hashlib.sha256(mod).hexdigest()
    differing_bits = _bit_diff(bytes.fromhex(h_orig), bytes.fromhex(h_mod))
    detected = h_orig != h_mod
    res.details = {
        "note": NOTE, "source": source_name, "size_bytes": len(firmware),
        "modified_offset": offset,
        "original_bytes_hex": original_bytes.hex(),
        "modified_bytes_hex": mod[offset:offset + 4].hex(),
        "original_sha256": h_orig, "modified_sha256": h_mod,
        "hash_bits_changed": differing_bits, "hash_bits_total": 256,
        "detected": detected,
        "explanation": (
            "Changing even a few input bytes changes about half of the 256 "
            "hash bits (avalanche effect), so comparing against a trusted "
            "hash exposes the modification. The trusted hash itself must be "
            "stored or signed separately from the firmware."),
    }
    res.findings.append(Finding(
        MODULE_FW,
        "Firmware modification detected by SHA-256 comparison" if detected
        else "Modification NOT detected", Severity.INFO if detected
        else Severity.HIGH, Origin.SIMULATED,
        f"4 bytes at offset {offset} were flipped in an in-memory copy; "
        f"{differing_bits}/256 hash bits changed. " + NOTE,
        evidence=f"original={h_orig}\nmodified={h_mod}",
        recommendation="Verify firmware against a trusted hash or digital "
                       "signature before flashing."))
    return res


def run_firmware_tampering_from_file(path: str | Path,
                                     offset: int = 100) -> ModuleResult:
    p = validate_file(path, max_bytes=16 * 1024 * 1024)
    return run_firmware_tampering(p.read_bytes(), p.name, offset)


def before_after_comparison() -> list[dict]:
    """Static 'before vs after' table, computed by running the simulations."""
    from simulations.replay_simulator import run_replay_simulation
    rep = run_replay_simulation().details
    msg = run_message_tampering().details["steps"]
    fw = run_firmware_tampering().details
    yn = lambda ok: "Attack succeeded" if ok else "Attack blocked"  # noqa: E731
    return [
        {"scenario": "Replay of a valid command",
         "before (no controls)": yn(rep["replay_accepted_without_protection"]),
         "after (controls enabled)": yn(rep["replay_accepted_with_protection"])},
        {"scenario": "Message modification",
         "before (no controls)": yn(not msg[0]["detected"]),
         "after (controls enabled)": yn(not msg[2]["detected"])},
        {"scenario": "Firmware modification",
         "before (no controls)": "Attack succeeded (nothing checked)",
         "after (controls enabled)": yn(not fw["detected"])
         + " (SHA-256 vs trusted hash)"},
    ]
