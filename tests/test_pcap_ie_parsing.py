"""Task 5 / Stage 1: raw IE parsing and tri-state security classification.

Captures are synthetic. The five files in tests/data/pcap_repro/ are the
reproduction captures from the PCAP audit."""
from __future__ import annotations

import json
import struct
import zlib
from pathlib import Path

import pytest
from scapy.all import (Dot11, Dot11Beacon, Dot11Elt, Dot11ProbeResp,
                       Raw, RadioTap, wrpcap)

from core.config import PCAP_DIR
from core.models import FindingKind as K
from core.models import Origin, Severity
from core.risk_engine import NOT_RATED, summarize
from reporting.html_report import render_html
from reporting.json_report import build_report_data
from wireless.ie_parser import classify_security, parse_rsn, walk_ies
from wireless.pcap_analyzer import analyze_pcap, classify_ap

REPRO = Path(__file__).parent / "data" / "pcap_repro"
RSN_OUI = b"\x00\x0f\xac"
G = RSN_OUI + b"\x04"          # CCMP
TKIP = RSN_OUI + b"\x02"
BSSID = "aa:bb:cc:00:00:01"
UNKNOWN_TITLE = "Security configuration could not be determined"


def rsn(pairwise=(G,), akm=(2,), group=G, caps=0, tail=b"", ver=1,
        with_caps=True):
    body = struct.pack("<H", ver) + group
    body += struct.pack("<H", len(pairwise)) + b"".join(pairwise)
    body += struct.pack("<H", len(akm)) + b"".join(RSN_OUI + bytes([a])
                                                   for a in akm)
    if with_caps:
        body += struct.pack("<H", caps)
    return body + tail


def beacon(ssid=b"net", elts=(), cap="ESS+privacy", bssid=BSSID,
           probe=False):
    f = RadioTap() / Dot11(type=0, subtype=5 if probe else 8,
                           addr1="ff:ff:ff:ff:ff:ff", addr2=bssid,
                           addr3=bssid)
    f = f / (Dot11ProbeResp(cap=cap) if probe else Dot11Beacon(cap=cap))
    f = f / Dot11Elt(ID=0, info=ssid)
    for eid, info in elts:
        f = f / Dot11Elt(ID=eid, info=info)
    return f


def wep_frame(iv_key_byte=0x00, bssid=BSSID):
    """Protected to-DS data frame; key byte bit 5 (ExtIV) clear = WEP."""
    return (RadioTap() / Dot11(type=2, subtype=0, FCfield=0x41, addr1=bssid,
                               addr2="11:22:33:44:55:66", addr3=bssid)
            / Raw(b"\x01\x02\x03" + bytes([iv_key_byte]) + b"\x00" * 24))


def analyze(tmp_path, pkts, name="c.pcap"):
    p = tmp_path / name
    wrpcap(str(p), pkts)
    return analyze_pcap(p)


def raw_pcap(path, frame: bytes, caplen: int, linktype=127):
    hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype)
    rec = struct.pack("<IIII", 0, 0, caplen, len(frame)) + frame[:caplen]
    Path(path).write_bytes(hdr + rec)
    return path


def titles(res):
    return {f.title: f for f in res.findings}


def only_ap(res):
    (ap,) = res.details["access_points"].values()
    return ap


def wep_finding(res):
    return next(f for f in res.findings
                if f.title.startswith("WEP encryption in use"))


# ---- 1/2: valid RSN hidden behind elements Scapy cannot model ----------
@pytest.mark.parametrize("bad_ie", [(7, b"U"), (45, b"\x01\x02\x03"),
                                    (7, b"")])
def test_valid_wpa2_rsn_after_unmodelled_ie(tmp_path, bad_ie):
    r = analyze(tmp_path, [beacon(elts=[bad_ie, (48, rsn())])])
    assert only_ap(r)["protocol"] == "WPA2-Personal"
    assert only_ap(r)["status"] == "recognized"
    assert not any("WEP" in f.title for f in r.findings)
    assert summarize([r])["overall_rating"] == NOT_RATED


def test_repro_valid_rsn_after_short_country_ie():
    r = analyze_pcap(REPRO / "valid_rsn_after_short_country.pcap")
    assert only_ap(r)["protocol"] == "WPA2-Personal"
    assert summarize([r])["overall_rating"] == NOT_RATED


def test_valid_wpa3_rsn_after_unmodelled_ie(tmp_path):
    body = rsn(akm=(8,), caps=0xC0)
    r = analyze(tmp_path, [beacon(elts=[(7, b"U"), (48, body)])])
    ap = only_ap(r)
    assert ap["protocol"] == "WPA3-Personal" and ap["pmf"] == "required"
    assert not any("WEP" in f.title for f in r.findings)
    assert summarize([r])["overall_rating"] == NOT_RATED


# ---- 3: malformed RSN is Unknown, never WEP -----------------------------
MALFORMED = {
    "two_bytes": b"\x01\x00",
    "after_group": b"\x01\x00" + G,
    "huge_pairwise_count": b"\x01\x00" + G + b"\xff\xff" + G,
    "empty": b"",
    "no_akm_list": rsn(with_caps=False)[:14],
    "bad_version": rsn(ver=2),
    "zero_pairwise": b"\x01\x00" + G + b"\x00\x00",
    "stray_caps_byte": rsn(with_caps=False) + b"\x40",
    "pmkid_list_overruns": rsn(caps=0x80, tail=struct.pack("<H", 5) + b"\x11" * 16),
    "short_group_mgmt": rsn(caps=0x80, tail=struct.pack("<H", 0) + b"\x00\x0f"),
}


@pytest.mark.parametrize("name", sorted(MALFORMED))
def test_malformed_rsn_is_unknown_not_wep(tmp_path, name):
    r = analyze(tmp_path, [beacon(elts=[(48, MALFORMED[name])])])
    ap = only_ap(r)
    assert ap["status"] == "unknown" and ap["protocol"] == "Unknown"
    assert "RSN element malformed" in ap["reason"] or "no recognised" in ap["reason"]
    assert not any("WEP" in f.title or "Open network" in f.title
                   for f in r.findings)
    f = next(f for f in r.findings if f.title.startswith(UNKNOWN_TITLE))
    assert f.origin is Origin.INCONCLUSIVE and f.kind is K.OBSERVATION
    s = summarize([r])
    assert s["overall_rating"] == NOT_RATED and s["confirmed_count"] == 0


def test_repro_malformed_rsn_capture():
    r = analyze_pcap(REPRO / "rsn_trunc2.pcap")
    assert only_ap(r)["status"] == "unknown"
    assert summarize([r])["overall_rating"] == NOT_RATED


def test_malformed_wpa1_element_is_unknown(tmp_path):
    r = analyze(tmp_path, [beacon(elts=[(221, b"\x00\x50\xf2\x01\x01\x00")])])
    assert only_ap(r)["status"] == "unknown"
    assert not any("WEP" in f.title for f in r.findings)


def test_unrecognised_akm_only_is_unknown(tmp_path):
    r = analyze(tmp_path, [beacon(elts=[(48, rsn(akm=(7,)))])])  # TDLS
    assert only_ap(r)["status"] == "unknown"
    assert summarize([r])["overall_rating"] == NOT_RATED


# ---- 4: snaplen-truncated beacon is inconclusive ------------------------
def test_repro_snaplen_truncated_beacon():
    r = analyze_pcap(REPRO / "snaplen_cut_inside_rsn.pcap")
    assert only_ap(r)["status"] == "unknown"
    assert not any("WEP" in f.title for f in r.findings)
    assert summarize([r])["overall_rating"] == NOT_RATED


def test_truncation_at_clean_ie_boundary_is_inconclusive(tmp_path):
    """The cut leaves a *well-formed* IE list without the RSN: only the
    pcap's original-length field reveals the truncation."""
    frame = bytes(beacon(ssid=b"net", elts=[(48, rsn())]))
    clean = frame[:len(frame) - (2 + len(rsn()))]       # drop whole RSN IE
    p = raw_pcap(tmp_path / "t.pcap", frame, caplen=len(clean))
    r = analyze_pcap(p)
    ap = only_ap(r)
    assert ap["status"] == "unknown" and "truncated" in ap["reason"]
    assert not any("WEP" in f.title for f in r.findings)


def test_truncation_after_complete_rsn_keeps_verdict(tmp_path):
    frame = bytes(beacon(elts=[(48, rsn()), (221, b"\x00\x50\xf2\x02" + b"\0" * 30)]))
    p = raw_pcap(tmp_path / "t.pcap", frame, caplen=len(frame) - 10)
    ap = only_ap(analyze_pcap(p))
    assert ap["protocol"] == "WPA2-Personal" and ap["status"] == "recognized"


@pytest.mark.parametrize("fraction", [0.5, 0.7])
def test_truncated_open_and_wep_beacons_never_become_findings(tmp_path, fraction):
    frame = bytes(beacon(elts=[(48, rsn())], cap="ESS+privacy"))
    p = raw_pcap(tmp_path / "t.pcap", frame, int(len(frame) * fraction))
    r = analyze_pcap(p)
    assert summarize([r])["confirmed_count"] == 0


def test_later_readable_beacon_replaces_unreadable_first(tmp_path):
    full = beacon(elts=[(48, rsn())])
    bad = beacon(elts=[(48, b"\x01\x00")])
    r = analyze(tmp_path, [bad, full])
    assert only_ap(r)["protocol"] == "WPA2-Personal"


@pytest.mark.parametrize("cap", ["ESS+privacy", "ESS"])
def test_overrunning_ie_length_is_unknown_not_wep_or_open(tmp_path, cap):
    """A genuinely malformed IE (declared length > remaining bytes) in a
    full-length capture: the IE list is incomplete, so no Open/WEP verdict."""
    f = beacon(cap=cap) / Dot11Elt(ID=7, len=200, info=b"U" * 8)
    r = analyze(tmp_path, [f])
    ap = only_ap(r)
    assert ap["status"] == "unknown" and "declares 200" in ap["reason"]
    assert not any(t.startswith(("WEP", "Open network")) for t in titles(r))
    assert summarize([r])["overall_rating"] == NOT_RATED


# ---- 5/6: optional RSN fields ------------------------------------------
def test_rsn_without_optional_capabilities_parses(tmp_path):
    body = rsn(with_caps=False)
    info = parse_rsn(body)
    assert info.error is None and info.caps is None
    assert info.pairwise == {"CCMP"} and info.akm == {"PSK"}
    r = analyze(tmp_path, [beacon(elts=[(48, body)])])
    ap = only_ap(r)
    assert ap["protocol"] == "WPA2-Personal" and ap["pmf"] == "none"


def test_rsn_with_pmkid_list_and_group_management_suite(tmp_path):
    tail = struct.pack("<H", 2) + b"\x11" * 32 + RSN_OUI + b"\x06"
    body = rsn(akm=(8,), caps=0xC0, tail=tail)
    info = parse_rsn(body)
    assert info.error is None and info.pmkid_count == 2
    assert info.group_mgmt == "BIP-CMAC-128" and info.mfpr and info.mfpc
    r = analyze(tmp_path, [beacon(elts=[(48, body)])])
    ap = only_ap(r)
    assert ap["protocol"] == "WPA3-Personal" and ap["pmf"] == "required"


def test_rsn_with_empty_pmkid_list_and_group_mgmt():
    tail = struct.pack("<H", 0) + RSN_OUI + b"\x06"
    info = parse_rsn(rsn(caps=0x80, tail=tail))
    assert info.error is None and info.group_mgmt == "BIP-CMAC-128"


def test_rsn_trailing_future_fields_are_tolerated():
    tail = struct.pack("<H", 0) + RSN_OUI + b"\x06" + b"\xaa\xbb\xcc"
    assert parse_rsn(rsn(caps=0x80, tail=tail)).error is None


# ---- 7: OSEN / WAPI ------------------------------------------------------
def test_osen_and_wapi_are_not_wep(tmp_path):
    wapi = (b"\x01\x00\x01\x00\x00\x14\x72\x02\x01\x00\x00\x14\x72\x01"
            b"\x00\x14\x72\x01\x00\x00\x00")
    r = analyze(tmp_path, [
        beacon(ssid=b"osen", elts=[(221, b"\x50\x6f\x9a\x12")], bssid="aa:bb:cc:00:00:0a"),
        beacon(ssid=b"wapi", elts=[(68, wapi)], bssid="aa:bb:cc:00:00:0b")])
    protos = {a["ssid"]: a["protocol"] for a in r.details["access_points"].values()}
    assert protos == {"osen": "OSEN", "wapi": "WAPI"}
    assert not any("WEP" in f.title for f in r.findings)
    s = summarize([r])
    assert s["overall_rating"] == NOT_RATED and s["confirmed_count"] == 0


# ---- 8: Privacy-bit-only WEP is an Indicator ----------------------------
def test_privacy_bit_only_wep_is_indicator(tmp_path):
    r = analyze(tmp_path, [beacon()])
    ap = only_ap(r)
    assert ap["protocol"] == "WEP" and ap["status"] == "inferred"
    f = wep_finding(r)
    assert f.kind is K.INDICATOR and f.severity is Severity.CRITICAL
    assert "wep_data_frames=0" in f.evidence
    s = summarize([r])
    assert s["overall_rating"] == NOT_RATED
    assert s["indicator_count"] == 1 and s["confirmed_count"] == 0
    assert s["highest_indicator_severity"] == "Critical"


def test_wep_confirmed_only_with_wep_encrypted_frames(tmp_path):
    r = analyze(tmp_path, [beacon(), wep_frame(), wep_frame()])
    f = wep_finding(r)
    assert f.kind is K.CONFIRMED and "wep_data_frames=2" in f.evidence
    assert summarize([r])["overall_rating"] == "Critical"


def test_ccmp_style_frames_do_not_confirm_wep(tmp_path):
    r = analyze(tmp_path, [beacon(), wep_frame(iv_key_byte=0x20)])
    assert wep_finding(r).kind is K.INDICATOR


def test_wep_frames_of_another_bssid_do_not_confirm(tmp_path):
    r = analyze(tmp_path, [beacon(), wep_frame(bssid="aa:bb:cc:00:00:99")])
    assert wep_finding(r).kind is K.INDICATOR


def test_sample_capture_wep_ap_is_confirmed_by_evidence():
    r = analyze_pcap(PCAP_DIR / "wifi_monitor_demo.pcap")
    f = titles(r)["WEP encryption in use [OldRouterWEP]"]
    assert f.kind is K.CONFIRMED and "wep_data_frames=3" in f.evidence


def test_open_network_requires_complete_ie_list(tmp_path):
    r = analyze(tmp_path, [beacon(cap="ESS")])
    f = titles(r)["Open network (no encryption) [net]"]
    assert f.kind is K.CONFIRMED and only_ap(r)["status"] == "inferred"
    # an IE list that is cut short is Unknown even without the Privacy bit
    r = analyze(tmp_path, [beacon(cap="ESS", elts=[(48, b"")])], "u.pcap")
    assert only_ap(r)["status"] == "unknown"


# ---- 9: group cipher TKIP / WEP -----------------------------------------
def test_group_cipher_tkip_detected(tmp_path):
    r = analyze(tmp_path, [beacon(elts=[(48, rsn(group=TKIP))])])
    f = next(f for f in r.findings if f.title.startswith("TKIP group cipher"))
    assert f.kind is K.CONFIRMED and f.severity is Severity.MEDIUM
    assert "group=TKIP" in f.evidence
    assert only_ap(r)["group_cipher"] == "TKIP"


@pytest.mark.parametrize("suite,name", [(1, "WEP40"), (5, "WEP104")])
def test_group_cipher_wep_detected(tmp_path, suite, name):
    r = analyze(tmp_path, [beacon(elts=[(48, rsn(group=RSN_OUI + bytes([suite])))])])
    f = next(f for f in r.findings if f.title.startswith("WEP group cipher"))
    assert f.kind is K.CONFIRMED and f.severity is Severity.CRITICAL
    assert f"group={name}" in f.evidence
    assert summarize([r])["overall_rating"] == "Critical"


def test_pairwise_tkip_not_double_reported_as_group(tmp_path):
    r = analyze(tmp_path, [beacon(elts=[(48, rsn(pairwise=(TKIP, G), group=TKIP))])])
    t = [f.title for f in r.findings]
    assert any(x.startswith("TKIP cipher enabled") for x in t)
    assert not any(x.startswith("TKIP group cipher") for x in t)


# ---- 10: WPA1 next to RSN ------------------------------------------------
WPA1_TKIP = (b"\x00\x50\xf2\x01" + b"\x01\x00" + b"\x00\x50\xf2\x02"
             + b"\x01\x00" + b"\x00\x50\xf2\x02" + b"\x01\x00"
             + b"\x00\x50\xf2\x02")


def test_wpa1_alongside_rsn_is_not_ignored(tmp_path):
    r = analyze(tmp_path, [beacon(elts=[(48, rsn()), (221, WPA1_TKIP)])])
    ap = only_ap(r)
    assert ap["protocol"] == "WPA2-Personal" and ap["wpa1_also"] is True
    f = next(f for f in r.findings if "WPA (v1) also advertised" in f.title)
    assert f.kind is K.CONFIRMED and f.severity is Severity.MEDIUM
    assert summarize([r])["overall_rating"] == "Medium"


def test_wpa1_only_still_wpa(tmp_path):
    r = analyze(tmp_path, [beacon(elts=[(221, WPA1_TKIP)])])
    ap = only_ap(r)
    assert ap["protocol"] == "WPA" and ap["ciphers"] == ["TKIP"]
    assert titles(r)["WPA (v1) in use [net]"].kind is K.CONFIRMED


# ---- 11: Suite-B and FILS ------------------------------------------------
@pytest.mark.parametrize("akm,expected", [
    (11, "WPA3-Enterprise"), (12, "WPA3-Enterprise"),
    (14, "WPA2-Enterprise"), (15, "WPA2-Enterprise"),
    (16, "WPA2-Enterprise"), (17, "WPA2-Enterprise"),
    (13, "WPA2-Enterprise"), (5, "WPA2-Enterprise"),
    (19, "WPA2-Personal"), (20, "WPA2-Personal"), (6, "WPA2-Personal"),
    (24, "WPA3-Personal"), (18, "OWE")])
def test_akm_suites_classified_correctly(tmp_path, akm, expected):
    r = analyze(tmp_path, [beacon(elts=[(48, rsn(akm=(akm,), caps=0xC0))])])
    assert only_ap(r)["protocol"] == expected


def test_suite_b_and_fils_are_never_wpa2_personal(tmp_path):
    for akm in (11, 12, 14, 15, 16, 17):
        r = analyze(tmp_path, [beacon(elts=[(48, rsn(akm=(akm,)))])], f"a{akm}.pcap")
        assert "Personal" not in only_ap(r)["protocol"]


def test_vendor_oui_suites_are_not_mistaken_for_standard_ones():
    body = (b"\x01\x00" + G + b"\x01\x00" + b"\x00\x40\x96\x04"
            + b"\x01\x00" + b"\x00\x40\x96\x02" + b"\x00\x00")
    info = parse_rsn(body)
    assert info.pairwise == {"vendor-004096-4"} and "CCMP" not in info.pairwise
    assert info.akm == {"vendor-004096-2"}
    sec = classify_security(bytes([48, len(body)]) + body, privacy=True)
    assert sec.status == "unknown"        # no standard AKM -> no verdict


# ---- 12: WPA3 / PMF -------------------------------------------------------
def pmf_findings(res):
    return [f for f in res.findings
            if f.title.startswith(("PMF not required",
                                   "Management frame protection"))]


@pytest.mark.parametrize("caps,expect", [(0xC0, False), (0x80, True),
                                         (0x00, True)])
def test_wpa3_pmf_must_be_required(tmp_path, caps, expect):
    r = analyze(tmp_path, [beacon(elts=[(48, rsn(akm=(8,), caps=caps))])])
    found = pmf_findings(r)
    assert bool(found) is expect
    if expect:
        assert found[0].kind is K.INDICATOR
        assert found[0].title.startswith("PMF not required for WPA3-Personal")
    assert summarize([r])["overall_rating"] == NOT_RATED


@pytest.mark.parametrize("caps,expect", [(0x80, False), (0xC0, False),
                                         (0x00, True)])
def test_transition_mode_pmf(tmp_path, caps, expect):
    r = analyze(tmp_path, [beacon(elts=[(48, rsn(akm=(2, 8), caps=caps))])])
    assert only_ap(r)["protocol"] == "WPA2/WPA3-Personal"
    assert "WPA3 transition mode [net]" in titles(r)
    assert bool(pmf_findings(r)) is expect


def test_wpa2_pmf_unchanged_and_owe_pmf(tmp_path):
    r = analyze(tmp_path, [beacon(elts=[(48, rsn(caps=0))])])
    assert pmf_findings(r)[0].title.startswith("Management frame protection")
    r = analyze(tmp_path, [beacon(cap="ESS", elts=[(48, rsn(akm=(18,), caps=0))])], "o.pcap")
    assert pmf_findings(r)[0].title.startswith("PMF not required for OWE")


# ---- IE walker and misc -----------------------------------------------------
def test_walk_ies_detects_malformed_lists():
    ok = walk_ies(b"\x00\x03net\x30\x00")
    assert ok.complete and [e[0] for e in ok.elements] == [0, 48]
    assert not walk_ies(b"\x00\x03net\x30").complete          # dangling byte
    w = walk_ies(b"\x00\x03net\x30\x0a\x01")
    assert not w.complete and "declares 10" in w.error
    junk = walk_ies(b"\x00\x03net" + b"\xde\xad\xbe\xef")
    assert not junk.complete and "declares 173" in junk.error


def test_fcs_announced_by_radiotap_is_not_an_ie(tmp_path):
    mac = bytes(Dot11(type=0, subtype=8, addr2=BSSID, addr3=BSSID)
                / Dot11Beacon(cap="ESS") / Dot11Elt(ID=0, info=b"net"))
    f = bytes(RadioTap(present="Flags", Flags="FCS")) + mac + fcs_of(mac)
    assert classify_ap(RadioTap(f))["protocol"] == "Open"


def test_probe_response_is_classified_like_a_beacon(tmp_path):
    r = analyze(tmp_path, [beacon(elts=[(7, b"U"), (48, rsn())], probe=True)])
    assert only_ap(r)["protocol"] == "WPA2-Personal"


def test_task4_semantics_preserved_for_unknown_and_inferred(tmp_path):
    r = analyze(tmp_path, [beacon(elts=[(48, b"\x01")], bssid="aa:bb:cc:00:00:02"),
                           beacon(bssid="aa:bb:cc:00:00:03")])
    s = summarize([r])
    assert s["overall_rating"] == NOT_RATED and s["confirmed_count"] == 0
    assert s["indicator_count"] == 1        # the inferred WEP only
    assert all(f.kind is not K.CONFIRMED for f in r.findings)


def test_reports_and_json_work_with_new_findings(tmp_path):
    r = analyze(tmp_path, [beacon(elts=[(48, b"\x01")], bssid="aa:bb:cc:00:00:02"),
                           beacon(bssid="aa:bb:cc:00:00:03"),
                           beacon(elts=[(48, rsn(akm=(2, 8)))], bssid="aa:bb:cc:00:00:04")])
    json.dumps(r.details)                  # access_points stay serialisable
    data = build_report_data([r])
    html = render_html(data)
    assert UNKNOWN_TITLE in html and "Not rated" in html
    json.dumps(data, default=str)


def test_existing_samples_keep_their_classification():
    r = analyze_pcap(PCAP_DIR / "wifi_monitor_demo.pcap")
    protos = {a["ssid"]: a["protocol"] for a in r.details["access_points"].values()}
    assert protos == {"OpenCafe": "Open", "OldRouterWEP": "WEP",
                      "HomeWPA2": "WPA2-Personal", "LegacyTKIP": "WPA2-Personal",
                      "ModernWPA3": "WPA3-Personal"}
    assert summarize([r])["overall_rating"] == "Critical"


# ---- FCS handling -------------------------------------------------------
LINKS = ["radiotap", "raw80211"]
SECURITY = {                       # beacon() arguments, expected protocol
    "open": (dict(cap="ESS"), "Open"),
    "wep": (dict(), "WEP"),
    "wpa2": (dict(elts=[(48, rsn())]), "WPA2-Personal"),
    "wpa3": (dict(elts=[(48, rsn(akm=(8,), caps=0xC0))]), "WPA3-Personal"),
}


def fcs_of(mac: bytes) -> bytes:
    return struct.pack("<I", zlib.crc32(mac))


def corrupt(fcs: bytes) -> bytes:
    return bytes([fcs[0] ^ 0x01]) + fcs[1:]


def mac_of(**kw) -> bytes:
    return bytes(beacon(**kw)[Dot11])


def rt(flags=None) -> bytes:
    if flags is None:
        return bytes(RadioTap())
    return bytes(RadioTap(present="Flags", Flags=flags))


def capture(tmp_path, frame, caplen=None, link="radiotap", name="f.pcap"):
    p = raw_pcap(tmp_path / name, frame,
                 len(frame) if caplen is None else caplen,
                 linktype=127 if link == "radiotap" else 105)
    return analyze_pcap(p)


def assert_no_verdict(res):
    ap = only_ap(res)
    assert ap["status"] == "unknown" and ap["protocol"] == "Unknown"
    assert not any(t.startswith(("WEP", "Open network")) for t in titles(res))


@pytest.mark.parametrize("cap", ["ESS+privacy", "ESS"])
def test_rsn_cut_to_four_bytes_is_not_an_fcs(tmp_path, cap):
    mac = mac_of(cap=cap) + b"\x30\x14\x01\x00"
    res = capture(tmp_path, rt() + mac)
    assert_no_verdict(res)
    assert only_ap(res)["ie_complete"] is False


@pytest.mark.parametrize("kind", sorted(SECURITY))
def test_valid_announced_fcs(tmp_path, kind):
    kw, expected = SECURITY[kind]
    mac = mac_of(**kw)
    ap = only_ap(capture(tmp_path, rt("FCS") + mac + fcs_of(mac)))
    assert ap["protocol"] == expected and ap["ie_complete"]


@pytest.mark.parametrize("kind", sorted(SECURITY))
def test_corrupted_announced_fcs_gives_no_verdict(tmp_path, kind):
    mac = mac_of(**SECURITY[kind][0])
    res = capture(tmp_path, rt("FCS") + mac + corrupt(fcs_of(mac)))
    assert_no_verdict(res)
    assert "failed FCS check" in only_ap(res)["reason"]


@pytest.mark.parametrize("flags", ["badFCS", "FCS+badFCS"])
def test_bad_fcs_flag_gives_no_verdict_even_if_crc_matches(tmp_path, flags):
    mac = mac_of(elts=[(48, rsn())])
    res = capture(tmp_path, rt(flags) + mac + fcs_of(mac))
    assert_no_verdict(res)
    assert "flagged bad" in only_ap(res)["reason"]


def test_good_beacon_replaces_bad_fcs_beacon(tmp_path):
    mac = mac_of(elts=[(48, rsn())])
    p = tmp_path / "two.pcap"
    data = raw_pcap(p, rt("FCS") + mac + corrupt(fcs_of(mac)), 10**6).read_bytes()
    good = rt("FCS") + mac + fcs_of(mac)
    p.write_bytes(data[:24] + struct.pack("<IIII", 0, 0, len(data) - 40,
                                          len(data) - 40) + data[40:]
                  + struct.pack("<IIII", 1, 0, len(good), len(good)) + good)
    assert only_ap(analyze_pcap(p))["protocol"] == "WPA2-Personal"


@pytest.mark.parametrize("link", LINKS)
@pytest.mark.parametrize("kind", sorted(SECURITY))
def test_valid_unannounced_fcs_is_verified_and_removed(tmp_path, link, kind):
    kw, expected = SECURITY[kind]
    mac = mac_of(**kw)
    hdr = rt() if link == "radiotap" else b""
    ap = only_ap(capture(tmp_path, hdr + mac + fcs_of(mac), link=link))
    assert ap["protocol"] == expected and ap["ie_complete"]
    assert "verified FCS removed" in ap["notes"]


@pytest.mark.parametrize("link", LINKS)
@pytest.mark.parametrize("cap", ["ESS+privacy", "ESS"])
def test_corrupted_unannounced_fcs_is_unknown(tmp_path, link, cap):
    mac = mac_of(cap=cap)
    hdr = rt() if link == "radiotap" else b""
    res = capture(tmp_path, hdr + mac + corrupt(fcs_of(mac)), link=link)
    assert_no_verdict(res)
    assert only_ap(res)["ie_complete"] is False


def test_announced_fcs_is_not_stripped_twice(tmp_path):
    mac = mac_of(cap="ESS")
    inner = mac + fcs_of(mac)          # still looks like "frame + FCS"
    res = capture(tmp_path, rt("FCS") + inner + fcs_of(inner))
    assert_no_verdict(res)
    assert "verified FCS removed" not in only_ap(res)["notes"]


@pytest.mark.parametrize("has_rsn,expected", [(True, "WPA2-Personal"),
                                              (False, "Unknown")])
def test_truncated_frame_with_announced_fcs(tmp_path, has_rsn, expected):
    elts = [(48, rsn())] if has_rsn else []
    mac = mac_of(elts=elts + [(221, b"\x00\x50\xf2\x02" + b"\0" * 30)])
    frame = rt("FCS") + mac + fcs_of(mac)
    ap = only_ap(capture(tmp_path, frame, caplen=len(frame) - 10))
    assert ap["protocol"] == expected and not ap["ie_complete"]
    assert "FCS not verified: frame truncated" in ap["notes"]


@pytest.mark.parametrize("link", LINKS)
def test_truncated_frame_with_unannounced_fcs_is_not_checked(tmp_path, link):
    mac = mac_of(cap="ESS")
    frame = (rt() if link == "radiotap" else b"") + mac + fcs_of(mac)
    res = capture(tmp_path, frame + b"\0" * 8, caplen=len(frame), link=link)
    assert_no_verdict(res)
    assert "verified FCS removed" not in only_ap(res)["notes"]
