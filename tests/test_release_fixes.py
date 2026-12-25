"""University Edition release fixes. All captures are synthetic."""
from __future__ import annotations

import base64
import re
import zlib

import pytest
from scapy.all import IP, TCP, Ether, IPv6, Raw, wrpcap

from core.models import Finding, ModuleResult, Origin, Severity
from reporting.json_report import build_report_data
from reporting.pdf_report import write_pdf_report
from wireless.pcap_analyzer import analyze_pcap

CREDS = "Credentials exposed in cleartext"
IPV6 = "IPv6 traffic not analysed"


def analyze(tmp_path, packets):
    path = tmp_path / "t.pcap"
    wrpcap(str(path), packets)
    return analyze_pcap(path)


def ftp(data, sport=40000, dport=21, seq=100, ip=IP):
    return Ether() / ip() / TCP(sport=sport, dport=dport, seq=seq,
                                flags="PA") / Raw(data)


def found(result, title):
    return [f for f in result.findings if f.title == title]


@pytest.mark.parametrize("packet", [
    ftp(b"pass the file\r\n", sport=21, dport=40000),     # server to client
    ftp(b"PASS \r\n")], ids=["server-reply", "empty-argument"])
def test_ftp_non_credentials_are_not_confirmed(tmp_path, packet):
    r = analyze(tmp_path, [packet])
    assert not found(r, CREDS)
    assert found(r, "Cleartext protocol observed: FTP")


def test_ftp_client_password_is_still_confirmed(tmp_path):
    r = analyze(tmp_path, [ftp(b"PASS x\r\n")])
    assert found(r, CREDS)[0].evidence == "1 occurrence(s): FTP (PASS command)"


def test_ipv6_is_disclosed_as_not_analysed(tmp_path):
    r = analyze(tmp_path, [ftp(b"PASS x\r\n", ip=IPv6)])
    f = found(r, IPV6)[0]
    assert f.origin is Origin.INCONCLUSIVE and f.severity is Severity.INFO
    assert f.evidence == "1 IPv6 packet(s)" and not found(r, CREDS)


def test_ipv4_capture_has_no_ipv6_note(tmp_path):
    assert not found(analyze(tmp_path, [ftp(b"PASS x\r\n")]), IPV6)


def pdf_lines(tmp_path, evidence):
    """Text strings drawn in the PDF."""
    res = ModuleResult("m", "t")
    res.findings.append(Finding("m", "title", Severity.LOW, Origin.FILE, "d",
                                evidence=evidence))
    raw = write_pdf_report(build_report_data([res]),
                           tmp_path / "r.pdf").read_bytes()
    text = b"".join(
        zlib.decompress(base64.a85decode(s.strip(), adobe=True))
        for s in re.findall(rb"stream\r?\n(.*?)endstream", raw, re.S))
    return [m.decode("latin-1") for m in re.findall(rb"\((.*?)\) Tj", text)]


def test_pdf_wraps_long_evidence(tmp_path):
    lines = pdf_lines(tmp_path, "BSSID=02:00:00:00:00:01; " * 8 + "ENDMARK")
    evidence = [x for x in lines if "BSSID=" in x or "ENDMARK" in x]
    assert len(evidence) > 1 and max(map(len, evidence)) <= 115
    assert any("ENDMARK" in x for x in evidence)


def test_pdf_says_when_evidence_is_shortened(tmp_path):
    assert any("shortened" in x for x in pdf_lines(tmp_path, "aa, " * 500))
    assert not any("shortened" in x for x in pdf_lines(tmp_path, "short"))
