"""Replay attack demonstration on a *simulated* in-memory message channel.

Nothing is sent over any network or radio. All messages are Python objects.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets

from core.models import Finding, ModuleResult, Origin, Severity

MODULE = "Simulation - Replay Attack"
NOTE = "SIMULATED: local in-memory demonstration, not a real attack."


def _mac(key: bytes, counter: int, payload: str) -> str:
    msg = f"{counter}|{payload}".encode()
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


class NaiveReceiver:
    """Accepts every well-formed command (no freshness check)."""

    def accept(self, message: dict) -> tuple[bool, str]:
        return True, "accepted (no freshness or authenticity check)"


class ProtectedReceiver:
    """Verifies HMAC and requires a strictly increasing counter."""

    def __init__(self, key: bytes):
        self.key = key
        self.last_counter = 0

    def accept(self, message: dict) -> tuple[bool, str]:
        expected = _mac(self.key, message["counter"], message["payload"])
        if not hmac.compare_digest(expected, message.get("mac", "")):
            return False, "rejected: invalid MAC (modified or forged)"
        if message["counter"] <= self.last_counter:
            return False, (f"rejected: counter {message['counter']} <= last "
                           f"seen {self.last_counter} (replay)")
        self.last_counter = message["counter"]
        return True, "accepted: valid MAC and fresh counter"


def run_replay_simulation(commands: list[str] | None = None,
                          key: bytes | None = None) -> ModuleResult:
    commands = commands or ["UNLOCK door", "LOCK door"]
    key = key or secrets.token_bytes(32)
    res = ModuleResult(MODULE, "simulated message sequence",
                       checks_performed=2)
    steps: list[dict] = []
    outcome = {}

    for mode, receiver in (("Without protection", NaiveReceiver()),
                           ("With HMAC + counter", ProtectedReceiver(key))):
        captured = []
        for i, cmd in enumerate(commands, start=1):
            msg = {"counter": i, "payload": cmd,
                   "mac": _mac(key, i, cmd)}
            ok, why = receiver.accept(msg)
            steps.append({"mode": mode, "step": f"Legitimate message #{i}",
                          "message": f"{cmd} (counter={i})",
                          "accepted": ok, "result": why})
            captured.append(msg)
        replayed = captured[0]  # attacker re-sends the first message
        ok, why = receiver.accept(dict(replayed))
        steps.append({"mode": mode, "step": "Attacker replays message #1",
                      "message": f"{replayed['payload']} "
                                 f"(counter={replayed['counter']})",
                      "accepted": ok, "result": why})
        outcome[mode] = ok

    res.details = {"note": NOTE, "steps": steps,
                   "replay_accepted_without_protection":
                       outcome["Without protection"],
                   "replay_accepted_with_protection":
                       outcome["With HMAC + counter"]}
    if outcome["Without protection"]:
        res.findings.append(Finding(
            MODULE, "Replay accepted by unprotected receiver", Severity.HIGH,
            Origin.SIMULATED,
            "A re-sent copy of a valid command was accepted because the "
            "receiver has no freshness check. " + NOTE,
            evidence="Replayed 'UNLOCK door' accepted in simulation.",
            recommendation="Add per-message counters/nonces or timestamps."))
    res.findings.append(Finding(
        MODULE,
        "Replay rejected with HMAC + counter" if not
        outcome["With HMAC + counter"] else "Protected receiver failed",
        Severity.INFO if not outcome["With HMAC + counter"]
        else Severity.HIGH, Origin.SIMULATED,
        "The protected receiver refused the replayed message because its "
        "counter was not newer than the last accepted one. " + NOTE,
        evidence=steps[-1]["result"],
        recommendation="Combine a MAC (integrity/authenticity) with a "
                       "monotonic counter or nonce (freshness)."))
    return res
