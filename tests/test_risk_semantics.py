"""Task 4: finding kinds, honest overall rating, report terminology.

All secrets below are synthetic."""
from __future__ import annotations

import base64
import re
import zlib

import pytest

from core.config import FIRMWARE_DIR, PCAP_DIR
from core.models import (Finding, FindingKind, ModuleResult, Origin,
                         Severity)
from core.risk_engine import NOT_RATED, overall_rating, summarize
from hardware.firmware_analyzer import analyze_firmware
from hardware.integrity_checker import verify_integrity
from reporting.html_report import render_html
from reporting.json_report import build_report_data
from reporting.pdf_report import write_pdf_report
from simulations.replay_simulator import run_replay_simulation
from wireless.pcap_analyzer import analyze_pcap
from wireless.wifi_analyzer import evaluate_network

K = FindingKind


def mk(sev=Severity.HIGH, origin=Origin.FILE, kind=K.CONFIRMED, title="t"):
    return Finding("M", title, sev, origin, "d", kind=kind)


def res(*findings):
    return ModuleResult("M", "x", findings=list(findings), checks_performed=1)


def rating(*findings):
    return summarize([res(*findings)])["overall_rating"]


def fw_bytes(tmp_path, payload: bytes):
    p = tmp_path / "case.bin"
    p.write_bytes(b"FWIMG\x00v1\x00" + payload + b"\n")
    return analyze_firmware(p)


def pdf_text(path) -> str:
    raw = path.read_bytes()
    out = [raw.decode("latin-1")]
    for m in re.finditer(rb"stream\r?\n(.*?)endstream", raw, re.S):
        blob = m.group(1).strip()
        try:
            if blob.endswith(b"~>"):
                blob = base64.a85decode(blob[:-2], adobe=False)
            out.append(zlib.decompress(blob).decode("latin-1"))
        except Exception:
            continue
    return "\n".join(out)


# ---- model backward compatibility -------------------------------------
def test_legacy_is_vulnerability_maps_to_kind():
    a = Finding("M", "t", Severity.LOW, Origin.REAL, "d", is_vulnerability=True)
    b = Finding("M", "t", Severity.LOW, Origin.REAL, "d")
    assert a.kind is K.CONFIRMED and a.is_vulnerability
    assert b.kind is K.OBSERVATION and not b.is_vulnerability


def test_conflicting_kind_rejected_and_dict_has_both():
    with pytest.raises(ValueError):
        Finding("M", "t", Severity.LOW, Origin.REAL, "d",
                is_vulnerability=True, kind=K.INDICATOR)
    d = mk(kind=K.INDICATOR).to_dict()
    assert d["kind"] == "Indicator" and d["is_vulnerability"] is False


# ---- overall rating ---------------------------------------------------
def test_empty_is_not_rated():
    s = summarize([])
    assert s["overall_rating"] == NOT_RATED and s["rated"] is False
    assert s["total_findings"] == 0


def test_simulated_only_not_rated():
    assert rating(mk(Severity.CRITICAL, Origin.SIMULATED)) == NOT_RATED
    s = summarize([run_replay_simulation()])
    assert s["overall_rating"] == NOT_RATED and s["simulated_count"] > 0


def test_inconclusive_only_not_rated():
    assert rating(mk(Severity.CRITICAL, Origin.INCONCLUSIVE)) == NOT_RATED


def test_high_indicator_does_not_raise_rating():
    assert rating(mk(Severity.HIGH, kind=K.INDICATOR)) == NOT_RATED
    assert rating(mk(Severity.LOW), mk(Severity.CRITICAL,
                                       kind=K.INDICATOR)) == "Low"


def test_observation_does_not_raise_rating():
    assert rating(mk(Severity.CRITICAL, kind=K.OBSERVATION)) == NOT_RATED


def test_confirmed_critical_and_high():
    assert rating(mk(Severity.CRITICAL)) == "Critical"
    assert rating(mk(Severity.HIGH), mk(Severity.LOW)) == "High"


def test_mixed_counts_and_rating():
    s = summarize([res(
        mk(Severity.MEDIUM), mk(Severity.HIGH, kind=K.INDICATOR),
        mk(Severity.LOW, kind=K.INDICATOR), mk(Severity.INFO,
                                               kind=K.OBSERVATION),
        mk(Severity.CRITICAL, Origin.SIMULATED))])
    assert s["overall_rating"] == "Medium"
    assert (s["confirmed_count"], s["indicator_count"],
            s["observation_count"], s["simulated_count"]) == (1, 2, 1, 1)
    assert s["highest_indicator_severity"] == "High"
    assert s["total_findings"] == 5
    assert (s["confirmed_count"] + s["indicator_count"]
            + s["observation_count"] + s["simulated_count"]) == 5
    assert s["severity_counts"]["Critical"] == 1  # still visible
    assert s["origin_counts"]["Simulated result"] == 1


def test_real_and_file_confirmed_affect_rating():
    assert rating(mk(Severity.HIGH, Origin.REAL)) == "High"
    assert rating(mk(Severity.HIGH, Origin.FILE)) == "High"


def test_simulated_confirmed_does_not_affect_rating():
    assert rating(mk(Severity.CRITICAL, Origin.SIMULATED),
                  mk(Severity.LOW, Origin.REAL)) == "Low"


def test_informational_confirmed_is_rated_informational():
    assert rating(mk(Severity.INFO)) == "Informational"
    assert overall_rating([]) is None


# ---- integrity --------------------------------------------------------
def test_integrity_mismatch_is_indicator():
    r = verify_integrity(FIRMWARE_DIR / "clean_firmware_v1_tampered.bin",
                         "0" * 64)
    f = r.findings[0]
    assert f.kind is K.INDICATOR and f.severity is Severity.HIGH
    assert not f.is_vulnerability
    assert summarize([r])["overall_rating"] == NOT_RATED
    assert summarize([r])["highest_indicator_severity"] == "High"


# ---- firmware classification -----------------------------------------
@pytest.mark.parametrize("line", [
    b"token=${API_TOKEN}", b"password=%02x%02x", b"password=%s",
    b"secret=<password>", b"token=$TOKEN", b"secret={{secret}}",
    b"password=xxxxxxxx", b"api_key=${SERVICE_API_KEY}"])
def test_firmware_placeholders_not_confirmed(tmp_path, line):
    r = fw_bytes(tmp_path, line)
    assert not any(f.kind is K.CONFIRMED for f in r.findings)
    assert not any(f.kind is K.INDICATOR and "credential" in f.title.lower()
                   or "api key" in f.title.lower()
                   for f in r.findings if f.kind is K.INDICATOR)
    assert summarize([r])["overall_rating"] == NOT_RATED


def test_literal_secret_still_detected_and_redacted(tmp_path):
    r = fw_bytes(tmp_path, b"password=SYNTHETICPASS123 api_key=SYNTHKEY12345678")
    t = {f.title: f for f in r.findings}
    for title in ("Possible hard-coded credential",
                  "Possible embedded API key/token"):
        assert t[title].kind is K.INDICATOR
        assert t[title].severity is Severity.HIGH
        assert "[REDACTED]" in t[title].evidence
        assert "SYNTHETIC" not in t[title].evidence
    assert "SYNTHKEY" not in t["Possible embedded API key/token"].evidence


def test_mixed_literal_and_placeholder_is_indicator(tmp_path):
    r = fw_bytes(tmp_path, b"password=%s password=SYNTHETICPASS123")
    f = {f.title: f for f in r.findings}["Possible hard-coded credential"]
    assert f.kind is K.INDICATOR
    assert "SYNTHETICPASS" not in f.evidence


def test_private_key_with_body_confirmed(tmp_path):
    body = base64.b64encode(b"synthetic-not-a-real-key" * 4).decode()
    r = fw_bytes(tmp_path, b"-----BEGIN RSA PRIVATE KEY-----\n" + body.encode()
                 + b"\n-----END RSA PRIVATE KEY-----")
    f = {f.title: f for f in r.findings}["Embedded private key material"]
    assert f.kind is K.CONFIRMED and f.severity is Severity.CRITICAL
    assert body not in f.evidence
    assert summarize([r])["overall_rating"] == "Critical"


def test_private_key_header_only_is_indicator(tmp_path):
    r = fw_bytes(tmp_path, b"-----BEGIN PRIVATE KEY----- parser string")
    f = next(f for f in r.findings if "private key" in f.title.lower())
    assert f.kind is K.INDICATOR
    assert summarize([r])["overall_rating"] == NOT_RATED


def test_debug_telnet_http_are_indicators(tmp_path):
    r = fw_bytes(tmp_path, b"UART debug shell enabled; telnetd -l /bin/sh; "
                           b"http://example.test/update")
    t = {f.title: f for f in r.findings}
    for title in ("Debug interface reference",
                  "Telnet/insecure remote service reference",
                  "Cleartext HTTP URL"):
        assert t[title].kind is K.INDICATOR, title


def test_entropy_is_observation_only():
    r = analyze_firmware(FIRMWARE_DIR / "random_blob.bin")
    ent = [f for f in r.findings if "entropy" in f.title.lower()]
    assert ent and all(f.kind is K.OBSERVATION for f in ent)
    assert summarize([r])["overall_rating"] == NOT_RATED


def test_sample_vulnerable_firmware_has_indicators_not_confirmed():
    r = analyze_firmware(FIRMWARE_DIR / "vulnerable_firmware_v0.9.bin")
    s = summarize([r])
    assert s["indicator_count"] > 0
    assert s["confirmed_count"] == sum(
        f.kind is K.CONFIRMED for f in r.findings)


# ---- wireless ---------------------------------------------------------
def test_pcap_kinds():
    r = analyze_pcap(PCAP_DIR / "wifi_monitor_demo.pcap")
    by = [(f.title, f.kind) for f in r.findings]
    assert any(k is K.CONFIRMED and ("WEP" in t or "Open" in t)
               for t, k in by)
    for t, k in by:
        if t.startswith("Suspicious pattern"):
            assert k is K.INDICATOR, t
    assert summarize([r])["overall_rating"] == "Critical"


def test_pcap_cleartext_and_credentials():
    r = analyze_pcap(PCAP_DIR / "ethernet_cleartext_demo.pcap")
    for f in r.findings:
        if f.title.startswith("Cleartext protocol observed"):
            assert f.kind is K.INDICATOR
        if f.title == "Credentials exposed in cleartext":
            assert f.kind is K.CONFIRMED


def test_wifi_downgrade_and_pmf_are_indicators():
    from wireless.security_checker import assess_security
    kinds = {a.title: a.kind for a in assess_security(
        "WPA2-Personal", {"CCMP"}, "none")}
    assert kinds["Management frame protection (PMF) not enabled"] is K.INDICATOR
    fs = evaluate_network("x", "Open", "None", Origin.REAL)
    assert any(f.kind is K.CONFIRMED for f in fs)
    fs = evaluate_network("x", "WPA2-Personal", "CCMP", Origin.REAL)
    assert not any(f.kind is K.CONFIRMED for f in fs)


# ---- reports ----------------------------------------------------------
@pytest.fixture(scope="module")
def mixed():
    return build_report_data([
        verify_integrity(FIRMWARE_DIR / "clean_firmware_v1_tampered.bin",
                         "0" * 64),
        analyze_pcap(PCAP_DIR / "wifi_monitor_demo.pcap"),
        run_replay_simulation()])


def test_html_terminology_and_counts(mixed):
    h = render_html(mixed)
    s = mixed["summary"]
    for label in ("Confirmed vulnerabilities", "Indicators needing review",
                  "Observations", "Simulated results", "Overall rating"):
        assert label in h
    assert "Indicator - needs review" in h
    assert "weakness indicator" not in h.lower()
    assert re.search(r"Confirmed vulnerabilities</th><td>%d<" %
                     s["confirmed_count"], h)
    assert re.search(r"Indicators needing review</th><td>%d" %
                     s["indicator_count"], h)


def test_html_not_rated(tmp_path):
    h = render_html(build_report_data([run_replay_simulation()]))
    assert "Not rated" in h and "Informational</span></td>" not in h


def test_pdf_terminology_and_counts(mixed, tmp_path):
    p = tmp_path / "r.pdf"
    write_pdf_report(mixed, p)
    t = pdf_text(p)
    for label in ("Confirmed vulnerabilities", "Indicators needing review",
                  "Observations", "Simulated results",
                  "Indicator - needs review"):
        assert label in t, label
    assert "Weakness indicator" not in t


def test_pdf_not_rated(tmp_path):
    p = tmp_path / "r.pdf"
    write_pdf_report(build_report_data([run_replay_simulation()]), p)
    assert "Not rated" in pdf_text(p)


def test_json_summary_keys(mixed):
    s = mixed["summary"]
    for k in ("confirmed_count", "indicator_count", "observation_count",
              "simulated_count", "highest_indicator_severity", "rated",
              "kind_counts", "severity_counts", "origin_counts"):
        assert k in s
    assert all("kind" in f for f in mixed["findings"])


# ---- dashboard --------------------------------------------------------
def test_dashboard_labels():
    from streamlit.testing.v1 import AppTest
    from pathlib import Path
    app = str(Path(__file__).resolve().parents[1] / "app.py")
    at = AppTest.from_file(app, default_timeout=30).run()
    at.sidebar.radio(key="nav").set_value("Attack Simulations").run()
    for b in at.button:
        if b.key and b.key.startswith("run_replay"):
            b.click().run()
            break
    at.sidebar.radio(key="nav").set_value("Dashboard").run()
    assert not at.exception
    labels = [m.label for m in at.metric]
    assert labels[0] == "Analysis runs"
    if len(at.session_state["results"]):
        assert "Confirmed vulnerabilities" in labels
        assert "Indicators needing review" in labels
        assert at.metric[3].value == "Not rated"
