import pytest

from core.config import FIRMWARE_DIR
from core.models import Origin
from simulations.replay_simulator import (ProtectedReceiver, _mac,
                                          run_replay_simulation)
from simulations.tampering_simulator import (before_after_comparison,
                                             run_firmware_tampering,
                                             run_firmware_tampering_from_file,
                                             run_message_tampering)


def test_replay_accepted_only_without_protection():
    d = run_replay_simulation().details
    assert d["replay_accepted_without_protection"] is True
    assert d["replay_accepted_with_protection"] is False


def test_replay_all_simulated():
    r = run_replay_simulation()
    assert all(f.origin == Origin.SIMULATED for f in r.findings)


def test_protected_receiver_rejects_bad_mac_and_old_counter():
    key = b"k" * 32
    rx = ProtectedReceiver(key)
    ok, _ = rx.accept({"counter": 1, "payload": "A", "mac": _mac(key, 1, "A")})
    assert ok
    ok, why = rx.accept({"counter": 2, "payload": "B", "mac": "00"})
    assert not ok and "MAC" in why
    ok, why = rx.accept({"counter": 1, "payload": "A", "mac": _mac(key, 1, "A")})
    assert not ok and "replay" in why


def test_message_tampering_only_hmac_detects():
    steps = run_message_tampering().details["steps"]
    assert [s["detected"] for s in steps] == [False, False, True]


def test_firmware_tampering_detected_and_source_untouched():
    src = FIRMWARE_DIR / "clean_firmware_v1.bin"
    before = src.read_bytes()
    d = run_firmware_tampering_from_file(src).details
    assert d["detected"] and d["original_sha256"] != d["modified_sha256"]
    assert 64 < d["hash_bits_changed"] < 192  # avalanche
    assert src.read_bytes() == before


def test_firmware_offset_validation():
    with pytest.raises(ValueError):
        run_firmware_tampering(b"abc", offset=10)


def test_before_after():
    rows = before_after_comparison()
    assert len(rows) == 3
    assert all(r["after (controls enabled)"].startswith("Attack blocked")
               for r in rows)
