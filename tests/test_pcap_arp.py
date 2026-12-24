"""Task 5 / Stage 3A (F1): malformed ARP must never crash PCAP analysis.

All captures are synthetic."""
from __future__ import annotations

import random

import pytest
from scapy.all import (ARP, LLC, SNAP, CookedLinux, Dot11, Dot1Q, Ether,
                       RadioTap, Raw, wrpcap)

from core.models import FindingKind as K
from core.models import Origin, Severity
from core.risk_engine import NOT_RATED, summarize
from wireless.pcap_analyzer import analyze_pcap

SKIPPED = "Malformed or unsupported ARP packets skipped"
CONFLICT = "Suspicious pattern: conflicting ARP replies"
MAC_A, MAC_B = "aa:aa:aa:aa:aa:01", "bb:bb:bb:bb:bb:02"
# Byte offsets inside the ARP message.
HWTYPE, PTYPE, HWLEN, PLEN = 1, 2, 4, 5


def reply(ip="10.0.0.1", mac=MAC_A, op=2) -> bytes:
    return bytes(ARP(op=op, psrc=ip, hwsrc=mac, pdst="10.0.0.254",
                     hwdst="00:00:00:00:00:00"))


def eth(arp: bytes):
    header = bytes(Ether(dst="ff:ff:ff:ff:ff:ff", src=MAC_A, type=0x0806))
    return Ether(header + arp)


def bad(offset: int, value: int, **kw):
    data = bytearray(reply(**kw))
    data[offset] = value
    return eth(bytes(data))


def analyze(tmp_path, pkts):
    p = tmp_path / "arp.pcap"
    wrpcap(str(p), pkts)
    return analyze_pcap(p)


def found(res, title):
    return next((f for f in res.findings if f.title == title), None)


def skipped(res) -> int:
    f = found(res, SKIPPED)
    return int(f.evidence.split()[0]) if f else 0


@pytest.mark.parametrize("hwlen", [0, 1, 2, 4, 5, 7, 8, 255])
def test_bad_hardware_length_mixed_with_valid_reply(tmp_path, hwlen):
    odd = bad(HWLEN, hwlen)
    # Use the same source IP the malformed packet decodes to, if any: that
    # is what made str and bytes MACs meet in one set.
    ip = odd[ARP].psrc if ARP in odd else "10.0.0.1"
    normal = eth(reply(ip=ip, mac=MAC_B))
    for pkts in ([odd, normal], [normal, odd]):
        r = analyze(tmp_path, pkts)
        assert skipped(r) == 1
        assert found(r, CONFLICT) is None


@pytest.mark.parametrize("offset,value", [
    (PLEN, 0), (PLEN, 3), (PLEN, 5), (PLEN, 16), (PLEN, 255),
    (HWTYPE, 6), (PTYPE, 0x86)])
def test_other_unsupported_structures_are_skipped(tmp_path, offset, value):
    r = analyze(tmp_path, [bad(offset, value), eth(reply(mac=MAC_B))])
    assert skipped(r) == 1 and found(r, CONFLICT) is None


@pytest.mark.parametrize("length", [0, 2, 14, 27])
def test_truncated_arp_is_counted(tmp_path, length):
    assert skipped(analyze(tmp_path, [eth(reply()[:length])])) == 1


def test_malformed_requests_are_counted_too(tmp_path):
    assert skipped(analyze(tmp_path, [bad(HWLEN, 0, op=1)])) == 1


def test_multiple_malformed_packets_and_finding_semantics(tmp_path):
    r = analyze(tmp_path, [bad(HWLEN, n) for n in (0, 1, 2, 4, 5)] * 3)
    assert skipped(r) == 15
    f = found(r, SKIPPED)
    assert f.severity is Severity.INFO and f.origin is Origin.INCONCLUSIVE
    assert f.kind is K.OBSERVATION
    s = summarize([r])
    assert s["overall_rating"] == NOT_RATED
    assert s["confirmed_count"] == 0 and s["indicator_count"] == 0


def test_valid_conflict_survives_malformed_packets(tmp_path):
    r = analyze(tmp_path, [bad(HWLEN, 1), eth(reply()), bad(PLEN, 0),
                           eth(reply(mac=MAC_B)), bad(HWLEN, 8)])
    f = found(r, CONFLICT)
    assert f.kind is K.INDICATOR and f.severity is Severity.MEDIUM
    assert f.evidence == f"IP 10.0.0.1 claimed by {[MAC_A, MAC_B]}"
    assert skipped(r) == 3


def test_valid_arp_is_unchanged(tmp_path):
    r = analyze(tmp_path, [eth(reply(op=1)), eth(reply()), eth(reply()),
                           eth(reply(ip="10.0.0.2", mac=MAC_B))])
    assert found(r, CONFLICT) is None and found(r, SKIPPED) is None


@pytest.mark.parametrize("wrap", [
    lambda a: Ether(bytes(Ether(dst=MAC_B, src=MAC_A)
                          / Dot1Q(vlan=5, type=0x0806) / Raw(a))),
    lambda a: CookedLinux(bytes(CookedLinux(proto=0x0806) / Raw(a))),
    lambda a: RadioTap(bytes(RadioTap() / Dot11(type=2, FCfield=1)
                             / LLC() / SNAP(code=0x0806) / Raw(a)))],
    ids=["vlan", "linux-cooked", "80211"])
def test_other_encapsulations(tmp_path, wrap):
    valid = [wrap(reply()), wrap(reply(mac=MAC_B))]
    r = analyze(tmp_path, valid)
    assert found(r, CONFLICT) and found(r, SKIPPED) is None
    broken = bytearray(reply())
    broken[HWLEN] = 8
    assert skipped(analyze(tmp_path, [wrap(bytes(broken))])) == 1


def test_random_arp_headers_never_crash(tmp_path):
    rng = random.Random(3)
    pkts = []
    for _ in range(400):
        data = bytearray(reply(mac=rng.choice([MAC_A, MAC_B])))
        for offset in rng.sample(range(8), rng.randint(1, 3)):
            data[offset] = rng.choice([0, 1, 2, 4, 5, 6, 8, 16, 255])
        pkts.append(eth(bytes(data[:rng.choice([len(data), 20, 8])])))
    r = analyze(tmp_path, pkts)
    assert 0 < skipped(r) <= len(pkts)
