"""Task 5 / Stage 3B (F2, F10): partial captures are disclosed by cause and
capture file handles are always closed.

All captures are synthetic (plus the bundled samples)."""
from __future__ import annotations

import builtins
import gc
import io
import logging
import os
import struct
import warnings

import pytest
from scapy.all import IP, TCP, Ether, PcapNgReader, PcapReader, Raw

import wireless.pcap_analyzer as analyzer
from core.config import PCAP_DIR
from core.models import FindingKind as K
from core.models import Origin, Severity
from core.risk_engine import NOT_RATED, summarize
from wireless.capture_check import inspect_capture
from wireless.pcap_analyzer import analyze_pcap

INCOMPLETE = "Capture file is incomplete"
DAMAGED = "Capture file has structural errors"
UNSUPPORTED = "Unsupported capture content"
SNAPLEN = "Snaplen-truncated packets"
PARTIAL = "Some packets could not be analysed"
ALL = {INCOMPLETE, DAMAGED, UNSUPPORTED, SNAPLEN, PARTIAL}

FTP = bytes(Ether(dst="02:00:00:00:00:02", src="02:00:00:00:00:01")
            / IP(src="10.0.0.1", dst="10.0.0.2")
            / TCP(sport=4000, dport=21, flags="PA") / Raw(b"PASS x\r\n"))


# ---- builders -----------------------------------------------------------
def pcap(*records, link=1, endian="<", magic=0xA1B2C3D4):
    head = struct.pack(endian + "IHHiIII", magic, 2, 4, 0, 0, 65535, link)
    return head + b"".join(records)


def rec(frame=FTP, caplen=None, wirelen=None, endian="<"):
    data = frame if caplen is None else frame[:caplen]
    return struct.pack(endian + "IIII", 0, 0, len(data),
                       len(frame) if wirelen is None else wirelen) + data


def block(kind, body, endian="<", trailer=None):
    body += b"\0" * (-len(body) % 4)
    n = len(body) + 12
    return (struct.pack(endian + "II", kind, n) + body
            + struct.pack(endian + "I", n if trailer is None else trailer))


def shb(endian="<", major=1):
    return block(0x0A0D0D0A,
                 struct.pack(endian + "IHHq", 0x1A2B3C4D, major, 0, -1), endian)


def idb(link=1, snaplen=65535, endian="<"):
    return block(1, struct.pack(endian + "HHI", link, 0, snaplen), endian)


def epb(frame=FTP, iface=0, caplen=None, wirelen=None, endian="<"):
    data = frame if caplen is None else frame[:caplen]
    return block(6, struct.pack(endian + "5I", iface, 0, 0, len(data),
                                len(frame) if wirelen is None else wirelen)
                 + data, endian)


def spb(frame=FTP):
    return block(3, struct.pack("<I", len(frame)) + frame)


def old_pb(frame=FTP):
    return block(2, struct.pack("<HHIIII", 0, 0, 0, 0, len(frame), len(frame))
                 + frame)


def ng(*blocks):
    return shb() + b"".join(blocks)


def analyze(tmp_path, data, name="c.pcap"):
    p = tmp_path / name
    p.write_bytes(data)
    return analyze_pcap(p)


def titles(res):
    return ALL & {f.title for f in res.findings}


def integrity(res):
    return res.details["capture_integrity"]


def confirmed(res):
    return summarize([res])["confirmed_count"]


# ---- valid captures are never flagged -----------------------------------
VALID = {
    "pcap-le": pcap(rec(), rec()),
    "pcap-be": pcap(rec(endian=">"), endian=">"),
    "pcap-nanosecond": pcap(rec(), magic=0xA1B23C4D),
    "pcap-empty": pcap(),
    "pcapng-epb": ng(idb(), epb(), epb()),
    "pcapng-big-endian": shb(">") + idb(endian=">") + epb(endian=">"),
    "pcapng-simple-and-old-blocks": ng(idb(), spb(), old_pb()),
    "pcapng-unknown-and-statistics-blocks": ng(
        idb(), block(0x0BAD, b"abcd"), epb(), block(5, b"\0" * 12)),
    "pcapng-unused-unsupported-interface": ng(idb(), idb(147), epb()),
    "pcapng-two-like-sections": ng(idb(), epb()) + ng(idb(), epb()),
    "pcapng-no-packets": shb(),
    "wirelen-smaller-than-caplen": pcap(rec(wirelen=10)),
}


@pytest.mark.parametrize("name", sorted(VALID))
def test_valid_capture_is_complete(tmp_path, name):
    r = analyze(tmp_path, VALID[name])
    assert titles(r) == set() and integrity(r)["complete"] is True


@pytest.mark.parametrize("sample", sorted(p.name for p in PCAP_DIR.iterdir()
                                          if p.suffix in (".pcap", ".pcapng")))
def test_bundled_samples_are_complete(sample):
    r = analyze_pcap(PCAP_DIR / sample)
    assert titles(r) == set() and integrity(r)["complete"] is True


# ---- incomplete ---------------------------------------------------------
CUT = {
    "record-header": pcap(rec()) + rec()[:9],
    "record-body": pcap(rec(), rec()[:40]),
    "block-header": ng(idb(), epb()) + epb()[:5],
    "block-body": ng(idb(), epb()) + epb()[:30],
    "block-trailer": ng(idb(), epb()) + epb()[:-2],
}


@pytest.mark.parametrize("name", sorted(CUT))
def test_cut_file_is_incomplete_and_keeps_earlier_packets(tmp_path, name):
    r = analyze(tmp_path, CUT[name])
    assert titles(r) == {INCOMPLETE}
    assert integrity(r)["complete"] is False
    assert r.details["total_packets"] == 1 and confirmed(r) == 1
    f = next(f for f in r.findings if f.title == INCOMPLETE)
    assert f.severity is Severity.INFO and f.origin is Origin.INCONCLUSIVE
    assert f.kind is K.OBSERVATION
    assert summarize([r])["overall_rating"] == "High"      # still supported


@pytest.mark.parametrize("data", [pcap()[:10], shb()[:10], shb()[:20],
                                  b"\xd4\xc3\xb2\xa1junk"])
def test_unreadable_header_is_rejected(tmp_path, data):
    with pytest.raises(ValueError, match="Could not parse capture"):
        analyze(tmp_path, data)


# ---- damaged ------------------------------------------------------------
BROKEN = {
    "no-interface-block": (ng(epb(), epb()), 0),
    "unknown-interface": (ng(idb(), epb(iface=5), epb()), 1),
    "trailer-mismatch": (ng(idb(), epb(), block(6, b"x" * 20, trailer=99),
                            epb()), 1),
    "block-length-too-small": (ng(idb(), epb()) + struct.pack("<II", 6, 4)
                               + epb(), 1),
    "block-length-absurd": (ng(idb(), epb()) + struct.pack("<II", 6, 1 << 30),
                            1),
    "short-packet-block": (ng(idb(), epb(), block(6, b"abcd")), 1),
    "data-larger-than-block": (ng(idb(), epb(), block(6, struct.pack(
        "<5I", 0, 0, 0, 500, 500) + b"abcd")), 1),
    "bad-section-byte-order": (ng(idb(), epb()) + block(
        0x0A0D0D0A, struct.pack("<IHHq", 7, 1, 0, -1)), 1),
}


@pytest.mark.parametrize("name", sorted(BROKEN))
def test_structural_errors(tmp_path, name):
    data, parsed = BROKEN[name]
    r = analyze(tmp_path, data)
    assert DAMAGED in titles(r) and INCOMPLETE not in titles(r)
    assert integrity(r)["complete"] is False
    assert r.details["total_packets"] == parsed


def test_impossible_record_length_stops_before_invented_packets(tmp_path):
    bad = struct.pack("<IIII", 0, 0, 0xFFFFFFF0, 60) + b"zz" + rec()
    r = analyze(tmp_path, pcap(rec()) + bad)
    assert titles(r) == {DAMAGED}
    assert r.details["total_packets"] == 1 and confirmed(r) == 1


# ---- unsupported is not damage ------------------------------------------
@pytest.mark.parametrize("data", [
    pcap(rec(), rec(), link=147), ng(idb(147), epb()),
    pcap(rec(), link=1 | 0x24000000)],
    ids=["pcap-linktype", "pcapng-linktype", "pcap-fcs-bits"])
def test_unsupported_content(tmp_path, data):
    r = analyze(tmp_path, data)
    assert titles(r) == {UNSUPPORTED}
    assert integrity(r)["damaged"] == [] and integrity(r)["incomplete"] == []
    assert summarize([r])["overall_rating"] == NOT_RATED


def test_unsupported_version_in_first_section_is_rejected(tmp_path):
    with pytest.raises(ValueError, match="Could not parse capture"):
        analyze(tmp_path, shb(major=2))


def test_later_section_with_unsupported_version(tmp_path):
    r = analyze(tmp_path, ng(idb(), epb()) + shb(major=2))
    assert titles(r) == {UNSUPPORTED} and r.details["total_packets"] == 1


def test_sections_with_different_link_types_are_disclosed(tmp_path):
    r = analyze(tmp_path, ng(idb(1), epb()) + ng(idb(105), epb()))
    assert titles(r) == {UNSUPPORTED}


def test_simple_packets_without_snaplen_are_disclosed(tmp_path):
    r = analyze(tmp_path, ng(idb(snaplen=0), spb()))
    assert titles(r) == {UNSUPPORTED}


# ---- snaplen is a capture limitation ------------------------------------
@pytest.mark.parametrize("data", [
    pcap(rec(), rec(caplen=40)), ng(idb(), epb(), epb(caplen=40)),
    ng(idb(snaplen=40), block(3, struct.pack("<I", len(FTP)) + FTP[:40]))],
    ids=["pcap", "enhanced", "simple"])
def test_snaplen_truncation_is_not_damage(tmp_path, data):
    r = analyze(tmp_path, data)
    assert titles(r) == {SNAPLEN}
    assert integrity(r)["snaplen_truncated_packets"] == 1
    assert integrity(r)["damaged"] == [] and integrity(r)["incomplete"] == []


def test_oversized_packet_is_disclosed(tmp_path):
    big = FTP + b"\0" * 70_000
    r = analyze(tmp_path, pcap(rec(big)))
    assert titles(r) == {PARTIAL}


def test_packet_limit_is_not_reported_as_damage(tmp_path, monkeypatch):
    monkeypatch.setattr(analyzer, "MAX_PCAP_PACKETS", 2)
    r = analyze(tmp_path, pcap(rec(), rec(), rec()) + b"junk")
    assert titles(r) == set() and r.details["truncated"] is True
    assert integrity(r)["complete"] is False


def test_evidence_stays_bounded(tmp_path):
    r = analyze(tmp_path, ng(idb(), *[epb(iface=i) for i in range(1, 500)]))
    assert len(integrity(r)["damaged"]) == 5


def test_check_never_raises_on_random_damage():
    import random
    rng = random.Random(5)
    for seed in (pcap(rec(), rec()), ng(idb(), epb(), spb(), old_pb())):
        for _ in range(1500):
            data = bytearray(seed)
            for _ in range(rng.randint(1, 6)):
                data[rng.randrange(len(data))] = rng.randrange(256)
            data = bytes(data[:rng.randint(4, len(data))])
            inspect_capture(io.BytesIO(data), 100)


# ---- errors while reading or analysing ----------------------------------
def fail_on_second(monkeypatch, cls, error):
    real, calls = cls.__next__, []

    def fake(self):
        calls.append(1)
        if len(calls) == 2:
            raise error
        return real(self)
    monkeypatch.setattr(cls, "__next__", fake)


@pytest.mark.parametrize("cls,data", [
    (PcapReader, pcap(rec(), rec(), rec())),
    (PcapNgReader, ng(idb(), epb(), epb(), epb()))], ids=["pcap", "pcapng"])
def test_read_error_keeps_earlier_packets(tmp_path, monkeypatch, cls, data):
    fail_on_second(monkeypatch, cls, RuntimeError("boom"))
    r = analyze(tmp_path, data)
    assert titles(r) == {PARTIAL} and r.details["total_packets"] == 1
    assert confirmed(r) == 1
    assert "RuntimeError" in integrity(r)["analysis_errors"][0]


def test_silent_early_stop_is_noticed(tmp_path, monkeypatch):
    fail_on_second(monkeypatch, PcapReader, StopIteration())
    r = analyze(tmp_path, pcap(rec(), rec(), rec()))
    assert "stopped after 1 of 3" in integrity(r)["analysis_errors"][0]


def test_analysis_error_skips_one_packet_and_hides_content(tmp_path,
                                                           monkeypatch,
                                                           caplog):
    real, calls = analyzer._announces_arp, []

    def fake(pkt):
        calls.append(1)
        if len(calls) == 2:
            raise KeyError("SyntheticSecretMarker")
        return real(pkt)
    monkeypatch.setattr(analyzer, "_announces_arp", fake)
    with caplog.at_level(logging.DEBUG):
        r = analyze(tmp_path, pcap(rec(), rec(), rec()))
    assert titles(r) == {PARTIAL} and r.details["total_packets"] == 3
    assert integrity(r)["analysis_errors"] == [
        "1 packet(s) raised KeyError during analysis"]
    assert "SyntheticSecretMarker" not in str(r.to_dict()) + caplog.text


# ---- file handles -------------------------------------------------------
@pytest.fixture
def handles(monkeypatch):
    opened = []

    def spy(*args, **kwargs):
        fh = builtins.open(*args, **kwargs)
        opened.append(fh)
        return fh
    monkeypatch.setattr(analyzer, "open", spy, raising=False)
    return opened


def assert_released(opened, path):
    assert opened and all(fh.closed for fh in opened)
    os.remove(path)                     # fails on Windows if still open


def write(tmp_path, data):
    p = tmp_path / "h.pcap"
    p.write_bytes(data)
    return p


@pytest.mark.parametrize("data", [pcap(rec()), ng(idb(), epb()),
                                  CUT["record-body"]])
def test_handles_closed_after_analysis(tmp_path, handles, data):
    p = write(tmp_path, data)
    with warnings.catch_warnings(record=True) as seen:
        warnings.simplefilter("always")
        analyze_pcap(p)
        gc.collect()
    assert not [w for w in seen if issubclass(w.category, ResourceWarning)]
    assert_released(handles, p)


@pytest.mark.parametrize("data", [pcap()[:10], shb()[:10]])
def test_handles_closed_when_reader_construction_fails(tmp_path, handles,
                                                       data):
    p = write(tmp_path, data)
    gc.disable()                        # cleanup must not depend on the GC
    try:
        with pytest.raises(ValueError):
            analyze_pcap(p)
        assert_released(handles, p)
    finally:
        gc.enable()


@pytest.mark.parametrize("error", [RuntimeError("x"), MemoryError(),
                                   KeyboardInterrupt()])
def test_handles_closed_after_read_error(tmp_path, handles, monkeypatch,
                                         error):
    fail_on_second(monkeypatch, PcapReader, error)
    p = write(tmp_path, pcap(rec(), rec()))
    if isinstance(error, RuntimeError):
        analyze_pcap(p)
    else:
        with pytest.raises(type(error)):
            analyze_pcap(p)
    assert_released(handles, p)


def test_handles_closed_when_the_check_fails(tmp_path, handles, monkeypatch):
    def boom(*_):
        raise OSError("disk error")
    monkeypatch.setattr(analyzer, "inspect_capture", boom)
    p = write(tmp_path, pcap(rec()))
    with pytest.raises(OSError):
        analyze_pcap(p)
    assert_released(handles, p)


# ---- block alignment ----------------------------------------------------
def unaligned(kind, body):
    """A block whose declared length (both copies) is not a multiple of 4."""
    n = len(body) + 12
    assert n % 4
    return (struct.pack("<II", kind, n) + body + b"\0" * (-n % 4)
            + struct.pack("<I", n))


SHB_BODY = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
IDB_BODY = struct.pack("<HHI", 1, 0, 65535)


@pytest.mark.parametrize("bad,parsed", [
    (unaligned(0x0BAD, b"a"), 1), (unaligned(0x0BAD, b"ab"), 1),
    (unaligned(0x0BAD, b"abc"), 1), (unaligned(1, IDB_BODY + b"x"), 1),
    (unaligned(6, struct.pack("<5I", 0, 0, 0, 1, 1) + b"x"), 1)],
    ids=["mod1", "mod2", "mod3", "interface", "packet"])
def test_unaligned_block_is_rejected_not_rounded(tmp_path, bad, parsed):
    r = analyze(tmp_path, ng(idb(), epb(), bad, epb()))
    assert titles(r) == {DAMAGED}
    assert "not a multiple of 4" in integrity(r)["damaged"][0]
    assert r.details["total_packets"] == parsed and confirmed(r) == 1


@pytest.mark.parametrize("data", [
    unaligned(0x0A0D0D0A, SHB_BODY + b"\0\0") + idb() + epb(),
    ng(idb()) + unaligned(0x0A0D0D0A, SHB_BODY + b"\0\0") + idb() + epb()],
    ids=["first", "later"])
def test_unaligned_section_header(tmp_path, data):
    r = analyze(tmp_path, data)
    assert titles(r) == {DAMAGED} and r.details["total_packets"] == 0


# ---- initial Section Header Block ---------------------------------------
def checked(data):
    return inspect_capture(io.BytesIO(data), 100)


@pytest.mark.parametrize("data", [idb() + shb() + epb(), epb(), b"junkdata"])
def test_missing_initial_section_header(tmp_path, data):
    c = checked(data)
    assert c.damaged and c.packets == 0
    with pytest.raises(ValueError, match="bad magic"):
        analyze(tmp_path, data)


@pytest.mark.parametrize("length", [1, 3])
def test_file_too_short_to_identify(length):
    assert checked(shb()[:length]).incomplete


def shb_with(length=28, order=0x1A2B3C4D, major=1, trailer=28):
    return struct.pack("<IIIHHqI", 0x0A0D0D0A, length, order, major, 0, -1,
                       trailer)


MALFORMED = {"byte-order-magic": shb_with(order=0x11223344),
             "length-too-small": shb_with(length=24, trailer=24),
             "length-absurd": shb_with(length=1 << 30),
             "trailer-mismatch": shb_with(trailer=32)}


@pytest.mark.parametrize("name", sorted(MALFORMED))
def test_malformed_initial_section_header(tmp_path, name):
    data = MALFORMED[name] + idb() + epb()
    c = checked(data)
    assert c.damaged and not c.incomplete and c.packets == 0
    with pytest.raises(ValueError, match="Could not parse capture"):
        analyze(tmp_path, data)


@pytest.mark.parametrize("length", [4, 7, 8, 11, 12, 20, 27])
def test_truncated_initial_section_header(tmp_path, length):
    c = checked(shb()[:length])
    assert c.incomplete and not c.damaged and c.packets == 0
    with pytest.raises(ValueError, match="Could not parse capture"):
        analyze(tmp_path, shb()[:length])


# ---- byte order ---------------------------------------------------------
@pytest.mark.parametrize("first,second", [("<", ">"), (">", "<"), (">", ">")])
def test_each_section_uses_its_own_byte_order(tmp_path, first, second):
    data = b"".join(shb(e) + idb(endian=e) + epb(endian=e)
                    for e in (first, second))
    c = checked(data)
    assert (c.damaged, c.incomplete, c.unsupported) == ([], [], [])
    r = analyze(tmp_path, data)
    assert titles(r) == set() and r.details["total_packets"] == 2


# ---- nothing is analysed past an untrusted boundary ---------------------
def bare(kind, *words):
    return struct.pack("<I" + "I" * len(words), kind, *words)


HUGE = block(0x0BAD, b"\0" * (16 * 1024 * 1024))
STOPPING = {
    "length-0": bare(6, 0),
    "length-4": bare(0x0BAD, 4),
    "length-8": bare(0x0BAD, 8, 8),
    "length-above-maximum": HUGE,
    "length-unaligned": unaligned(0x0BAD, b"a"),
    "length-mismatch": block(6, b"x" * 20, trailer=99),
    "short-interface-block": block(1, b"abcd"),
    "short-enhanced-packet": block(6, b"abcd"),
    "short-simple-packet": block(3, b""),
    "short-old-packet": block(2, b"abcd"),
    "bad-section-byte-order": block(
        0x0A0D0D0A, struct.pack("<IHHq", 7, 1, 0, -1)) + idb(),
}


def stops_after_first(tmp_path, data):
    check = checked(data)
    assert check.stop_after == check.packets == 1 and check.damaged
    r = analyze(tmp_path, data)
    assert titles(r) == {DAMAGED} and r.details["total_packets"] == 1
    assert confirmed(r) == 1                        # earlier evidence kept
    assert "1 occurrence(s): FTP" in str(r.to_dict())


@pytest.mark.parametrize("name", sorted(STOPPING))
def test_valid_packet_after_broken_block_is_not_analysed(tmp_path, name):
    stops_after_first(tmp_path, ng(idb(), epb(), STOPPING[name], epb()))


@pytest.mark.parametrize("extra", [0, 1], ids=["fits-in-file", "past-end"])
def test_nothing_analysed_after_impossible_pcap_record(tmp_path, extra):
    size = 262_145
    bad = struct.pack("<IIII", 0, 0, size + extra * 10_000_000, size)
    stops_after_first(tmp_path, pcap(rec()) + bad + b"\0" * size + rec())


def test_largest_allowed_pcap_record_does_not_stop(tmp_path):
    r = analyze(tmp_path, pcap(rec(), rec(b"\0" * 262_144), rec()))
    assert DAMAGED not in titles(r) and r.details["total_packets"] == 3


def test_stop_reason_is_kept_when_other_errors_filled_the_list(tmp_path):
    noisy = [epb(iface=i) for i in range(1, 9)]
    r = analyze(tmp_path, ng(idb(), epb(), *noisy, bare(6, 0), epb()))
    assert "invalid block length 0" in integrity(r)["damaged"][-1]
    assert len(integrity(r)["damaged"]) == 6


@pytest.mark.parametrize("bad", [
    block(6, struct.pack("<5I", 0, 0, 0, 500, 500) + b"abcd"),
    block(2, struct.pack("<HHIIII", 0, 0, 0, 0, 500, 500) + b"abcd"),
    block(3, struct.pack("<I", 500) + b"abcd")],
    ids=["enhanced", "old", "simple"])
def test_overstated_data_length_keeps_the_next_boundary(tmp_path, bad):
    """Both block lengths agree, so the following block can still be read."""
    data = ng(idb(), epb(), bad, epb())
    assert checked(data).stop_after is None
    r = analyze(tmp_path, data)
    assert DAMAGED in titles(r) and SNAPLEN not in titles(r)
    assert r.details["total_packets"] == 2                 # bad one skipped
    assert "2 occurrence(s): FTP" in str(r.to_dict())


@pytest.mark.parametrize("name", sorted(VALID))
def test_valid_captures_set_no_stop(name):
    assert checked(VALID[name]).stop_after is None


@pytest.mark.parametrize("data,parsed", [
    (pcap(rec(), rec(), link=147), 2), (ng(idb(147), epb(), epb()), 2),
    (ng(idb(snaplen=0), spb(), epb()), 1),
    (ng(idb(1), epb()) + ng(idb(105), epb()), 1)],
    ids=["pcap-linktype", "pcapng-linktype", "simple-no-snaplen", "sections"])
def test_unsupported_but_well_formed_is_read_to_the_end(tmp_path, data,
                                                        parsed):
    assert checked(data).stop_after is None
    r = analyze(tmp_path, data)
    assert titles(r) >= {UNSUPPORTED} and DAMAGED not in titles(r)
    assert r.details["total_packets"] == parsed


# ---- malformed or wrongly decoded data is never analysed ----------------
def has_ftp(res, n):
    return (f"{n} occurrence(s): FTP" in str(res.to_dict())) if n else (
        "FTP (PASS" not in str(res.to_dict()))


def overstated(kind):
    """A block holding a complete PASS packet but declaring more data."""
    n = len(FTP) + 400
    if kind == "enhanced":
        return block(6, struct.pack("<5I", 0, 0, 0, n, n) + FTP)
    if kind == "old":
        return block(2, struct.pack("<HHIIII", 0, 0, 0, 0, n, n) + FTP)
    return block(3, struct.pack("<I", n) + FTP)


@pytest.mark.parametrize("kind", ["enhanced", "old", "simple"])
def test_malformed_packet_data_produces_no_evidence(tmp_path, kind):
    r = analyze(tmp_path, ng(idb(), overstated(kind)))
    assert r.details["total_packets"] == 0 and has_ftp(r, 0)
    assert titles(r) == {DAMAGED} and confirmed(r) == 0
    assert "1 malformed packet block(s) not analysed" in integrity(r)["damaged"]


def test_skip_positions_line_up_with_the_reader(tmp_path):
    data = ng(idb(), overstated("enhanced"), epb(), overstated("old"),
              overstated("enhanced"), epb(), overstated("enhanced"))
    r = analyze(tmp_path, data)
    assert r.details["total_packets"] == 2 and has_ftp(r, 2)


def test_cut_pcap_record_is_not_analysed(tmp_path):
    long = FTP + b"\0" * 50
    r = analyze(tmp_path, pcap(rec(), rec(long))[:-20])
    assert titles(r) == {INCOMPLETE}
    assert r.details["total_packets"] == 1 and has_ftp(r, 1)


@pytest.mark.parametrize("data,parsed,title", [
    (ng(idb(), epb()) + ng(epb()), 1, DAMAGED),
    (ng(idb(105), epb()) + ng(idb(1), epb()), 1, UNSUPPORTED),
    (ng(idb(snaplen=40), spb(FTP[:40])) + ng(idb(), spb()), 1, UNSUPPORTED)],
    ids=["section-without-interface", "other-link-type", "other-snaplen"])
def test_wrongly_decoded_packets_are_skipped(tmp_path, data, parsed, title):
    r = analyze(tmp_path, data)
    assert title in titles(r)
    assert r.details["total_packets"] == parsed
    assert integrity(r)["complete"] is False


@pytest.mark.parametrize("link", [1, 101, 105, 127])
def test_empty_record_does_not_invent_a_packet(tmp_path, link):
    r = analyze(tmp_path, pcap(rec(b"", wirelen=60), link=link))
    assert r.details["total_packets"] == 0 and r.details["dot11_frames"] == 0
    assert titles(r) == {SNAPLEN}


@pytest.mark.parametrize("empty", [
    block(6, struct.pack("<5I", 0, 0, 0, 0, 60)),
    block(2, struct.pack("<HHIIII", 0, 0, 0, 0, 0, 60)),
    block(3, struct.pack("<I", 0))], ids=["enhanced", "old", "simple"])
def test_empty_pcapng_block_is_skipped_in_step(tmp_path, empty):
    r = analyze(tmp_path, ng(idb(), empty, epb()))
    assert r.details["total_packets"] == 1 and has_ftp(r, 1)


def test_reader_giving_up_early_is_disclosed(tmp_path):
    flags = struct.pack("<HH", 2, 1) + b"x\0\0\0"        # 1-byte flags
    bad = block(6, struct.pack("<5I", 0, 0, 0, 4, 4) + b"abcd" + flags)
    r = analyze(tmp_path, ng(idb(), bad, epb()))
    assert PARTIAL in titles(r) and r.details["total_packets"] == 0
    assert integrity(r)["complete"] is False


def test_unknown_pcap_version_is_unsupported_and_not_analysed(tmp_path):
    data = bytearray(pcap(rec()))
    data[4] = 9
    r = analyze(tmp_path, bytes(data))
    assert titles(r) == {UNSUPPORTED} and r.details["total_packets"] == 0


def test_partial_capture_does_not_claim_frames_are_absent(tmp_path):
    def text(res):
        return next(f.description for f in res.findings
                    if f.title == "802.11 checks cannot be performed")
    assert "contains no 802.11" in text(analyze(tmp_path, pcap(rec())))
    cut = text(analyze(tmp_path, pcap(rec()) + rec()[:9]))
    assert "may contain some" in cut and "contains no 802.11" not in cut


@pytest.mark.parametrize("error", [KeyboardInterrupt(), OSError("x")])
def test_handles_closed_when_the_constructor_is_interrupted(
        tmp_path, handles, monkeypatch, error):
    def boom(*_):
        raise error
    monkeypatch.setattr(analyzer, "PcapReader", boom)
    p = write(tmp_path, pcap(rec()))
    with pytest.raises(ValueError if isinstance(error, OSError)
                       else KeyboardInterrupt):
        analyze_pcap(p)
    assert_released(handles, p)


def test_analysis_of_damaged_files_never_raises(tmp_path):
    import random
    rng = random.Random(11)
    seeds = (pcap(rec(), rec()), ng(idb(), epb(), spb(), old_pb()))
    for n in range(600):
        data = bytearray(seeds[n % 2])
        for _ in range(rng.randint(1, 5)):
            data[rng.randrange(4, len(data))] = rng.randrange(256)
        data = bytes(data[:rng.randint(4, len(data))])
        try:
            r = analyze(tmp_path, data)
        except ValueError:
            continue
        assert r.details["total_packets"] <= inspect_capture(
            io.BytesIO(data), 100).packets + 1
