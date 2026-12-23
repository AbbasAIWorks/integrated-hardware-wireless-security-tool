"""Task 5 / Stage 2 (H-2): evidence-based HTTP Basic and Telnet detection.

All captures are synthetic and every secret is a marker, not a real one."""
from __future__ import annotations

import base64
import json
import logging
import re
import struct
import zlib

import pytest
from scapy.all import IP, TCP, Ether, Padding, Raw, wrpcap

from core.config import LOG_DIR, PCAP_DIR
from core.models import FindingKind as K
from core.models import Severity
from core.risk_engine import summarize
from reporting.html_report import render_html
from reporting.json_report import build_report_data
from reporting.pdf_report import write_pdf_report
from wireless.pcap_analyzer import analyze_pcap

CONFIRMED = "Credentials exposed in cleartext"
POSSIBLE = "Possible cleartext credential exchange"
PW = "SyntheticPw9Marker"
TOKEN = base64.b64encode(f"user:{PW}".encode())
AUTH = b"Authorization: Basic " + TOKEN + b"\r\n"
REQUEST = b"GET / HTTP/1.1\r\nHost: x\r\n" + AUTH + b"\r\n"


class Conn:
    """One TCP connection with consistent sequence/acknowledgement numbers."""

    def __init__(self, port, sport=40000):
        self.port, self.sport = port, sport
        self.cseq, self.sseq = 1000, 5000

    def _pkt(self, to_server, seq, ack, data, flags):
        c, s = "10.0.0.5", "10.0.0.9"
        ip = IP(src=c, dst=s) if to_server else IP(src=s, dst=c)
        ports = (self.sport, self.port) if to_server else (self.port, self.sport)
        pkt = Ether() / ip / TCP(sport=ports[0], dport=ports[1], seq=seq,
                                 ack=ack, flags=flags)
        return pkt / Raw(data) if data else pkt

    def c(self, data=b"", flags="PA"):
        pkt = self._pkt(True, self.cseq, self.sseq, data, flags)
        self.cseq += len(data)
        return pkt

    def s(self, data=b"", flags="PA"):
        pkt = self._pkt(False, self.sseq, self.cseq, data, flags)
        self.sseq += len(data)
        return pkt

    def syn(self):
        return self._pkt(True, self.cseq - 1, 0, b"", "S")


def analyze(tmp_path, pkts):
    p = tmp_path / "c.pcap"
    wrpcap(str(p), pkts)
    return analyze_pcap(p)


def found(res, title):
    return next((f for f in res.findings if f.title == title), None)


def count(res, title):
    f = found(res, title)
    return int(f.evidence.split()[0]) if f else 0


def verdict(res):
    return count(res, CONFIRMED), count(res, POSSIBLE)


def http(tmp_path, *segments):
    c = Conn(80)
    return analyze(tmp_path, [c.syn()] + [c.c(s) for s in segments])


# ---- HTTP: genuine exposure --------------------------------------------
@pytest.mark.parametrize("header", [
    AUTH, b"Proxy-Authorization: Basic " + TOKEN + b"\r\n",
    b"authorization:   basic   " + TOKEN + b"\r\n"])
def test_http_basic_header_is_confirmed(tmp_path, header):
    r = http(tmp_path, b"GET / HTTP/1.1\r\n" + header + b"\r\n")
    assert verdict(r) == (1, 0)
    f = found(r, CONFIRMED)
    assert f.kind is K.CONFIRMED and f.severity is Severity.HIGH
    assert "HTTP (Basic auth header)" in f.evidence


@pytest.mark.parametrize("cut", [2, 20, 30, 40, 55, len(REQUEST) - 3])
def test_http_header_split_across_segments(tmp_path, cut):
    assert verdict(http(tmp_path, REQUEST[:cut], REQUEST[cut:])) == (1, 0)


def test_http_one_byte_segments(tmp_path):
    parts = [REQUEST[i:i + 1] for i in range(len(REQUEST))]
    assert verdict(http(tmp_path, *parts)) == (1, 0)


def test_http_retransmission_is_counted_once(tmp_path):
    c = Conn(80)
    syn = c.syn()
    first = c.c(REQUEST[:30])
    second = c.c(REQUEST[30:])
    r = analyze(tmp_path, [syn, first, first, second, second])
    assert verdict(r) == (1, 0)


def test_http_second_request_after_body(tmp_path):
    post = b"POST / HTTP/1.1\r\nContent-Length: 4\r\n\r\nabcd"
    assert verdict(http(tmp_path, post, REQUEST)) == (1, 0)
    assert verdict(http(tmp_path, REQUEST, REQUEST)) == (2, 0)


def test_http_without_captured_handshake(tmp_path):
    r = analyze(tmp_path, [Conn(80).c(REQUEST)])
    assert verdict(r) == (0, 1)
    assert found(r, POSSIBLE).kind is K.INDICATOR
    assert summarize([r])["confirmed_count"] == 0


def test_http_capture_starting_inside_a_post_body(tmp_path):
    c = Conn(80)
    # The request line and headers of the POST were never captured.
    r = analyze(tmp_path, [c.c(REQUEST), c.c(REQUEST)])
    assert verdict(r) == (0, 2)


def test_http_full_three_way_handshake(tmp_path):
    c = Conn(80)
    syn = c.syn()
    synack = c.s(flags="SA")
    ack = c.c(flags="A")
    assert verdict(analyze(tmp_path, [syn, synack, ack, c.c(REQUEST)])) == (1, 0)


@pytest.mark.parametrize("flags", ["SA", "A"])
def test_http_other_handshake_packets_do_not_give_trust(tmp_path, flags):
    c = Conn(80)
    first = c.s(flags=flags) if flags == "SA" else c.c(flags=flags)
    assert verdict(analyze(tmp_path, [first, c.c(REQUEST)])) == (0, 1)


def test_http_syn_flag_on_data_is_not_a_handshake(tmp_path):
    assert verdict(analyze(tmp_path, [Conn(80).c(REQUEST, flags="S")])) == (0, 1)


def test_http_late_syn_does_not_upgrade_earlier_data(tmp_path):
    c = Conn(80)
    syn = c.syn()
    early = c.c(REQUEST)
    assert verdict(analyze(tmp_path, [early, syn])) == (0, 1)


# ---- HTTP: bodies, responses, non-credentials --------------------------
def test_http_response_page_is_not_a_credential(tmp_path):
    c = Conn(80)
    page = b"HTTP/1.1 200 OK\r\n\r\n<p>\r\n" + AUTH + b"</p>"
    assert verdict(analyze(tmp_path, [c.s(page)])) == (0, 0)


@pytest.mark.parametrize("split", [False, True])
@pytest.mark.parametrize("body", [AUTH, b"x\r\n\r\n" + REQUEST])
def test_http_body_is_never_searched(tmp_path, body, split):
    head = (b"POST / HTTP/1.1\r\nContent-Length: %d\r\n\r\n" % len(body))
    parts = [head, body] if split else [head + body]
    assert verdict(http(tmp_path, *parts)) == (0, 0)


def test_http_chunked_body_stops_scanning(tmp_path):
    head = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"
    assert verdict(http(tmp_path, head, AUTH, REQUEST)) == (0, 0)


def test_http_invalid_content_length_is_not_trusted(tmp_path):
    head = b"POST / HTTP/1.1\r\nContent-Length: zz\r\n\r\n"
    assert verdict(http(tmp_path, head, REQUEST)) == (0, 1)


@pytest.mark.parametrize("line", [b"Authorization: Basic\r\n",
                                  b"X-Note: Authorization: Basic abc\r\n",
                                  b"Authorization: Basic <token>\r\n"])
def test_http_non_credentials(tmp_path, line):
    assert verdict(http(tmp_path, b"GET / HTTP/1.1\r\n" + line + b"\r\n")) == (0, 0)


# ---- HTTP: incomplete captures are never confirmed ---------------------
def test_http_midstream_start_stays_unknown(tmp_path):
    c = Conn(80)
    r = analyze(tmp_path, [c.c(b"tail of a body\r\n"), c.c(REQUEST),
                           c.c(REQUEST)])
    assert verdict(r) == (0, 2)
    f = found(r, POSSIBLE)
    assert f.kind is K.INDICATOR and f.severity is Severity.MEDIUM
    assert summarize([r])["confirmed_count"] == 0


@pytest.mark.parametrize("lost", ["first", "middle"])
def test_http_missing_segment_is_permanent(tmp_path, lost):
    c = Conn(80)
    pkts = [c.syn()]
    if lost == "middle":
        pkts.append(c.c(b"POST / HTTP/1.1\r\nContent-Length: 500\r\n\r\nab"))
    c.c(b"z" * 40)                                  # not captured
    pkts += [c.c(REQUEST), c.c(REQUEST)]
    assert verdict(analyze(tmp_path, pkts)) == (0, 2)


def test_http_gap_seen_on_a_bare_ack(tmp_path):
    c = Conn(80)
    syn = c.syn()
    c.c(b"z" * 40)                                  # not captured
    ack = c.c(flags="A")
    assert verdict(analyze(tmp_path, [syn, ack, c.c(REQUEST)])) == (0, 1)


def test_http_new_connection_is_trusted_again(tmp_path):
    c = Conn(80)
    pkts = [c.c(b"junk\r\n")]
    c.cseq += 9000
    pkts += [c.syn(), c.c(REQUEST)]
    assert verdict(analyze(tmp_path, pkts)) == (1, 0)


@pytest.mark.parametrize("lost,expected", [(2, (1, 1)), (8, (0, 2))])
def test_http_snaplen_cut_packet_is_permanent(tmp_path, lost, expected):
    c = Conn(80)
    syn = bytes(c.syn())
    frames = [bytes(c.c(REQUEST)), bytes(c.c(REQUEST))]
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for frame, cap in zip([syn, *frames],
                          (len(syn), len(frames[0]) - lost, len(frames[1]))):
        out += struct.pack("<IIII", 0, 0, cap, len(frame)) + frame[:cap]
    p = tmp_path / "cut.pcap"
    p.write_bytes(out)
    # Cutting 2 bytes keeps the whole header line, cutting 8 does not; in
    # neither case is anything after the cut trusted.
    assert verdict(analyze_pcap(p)) == expected


def test_http_unterminated_header_is_only_possible(tmp_path):
    r = http(tmp_path, b"GET / HTTP/1.1\r\n" + AUTH.rstrip())
    assert verdict(r) == (0, 1)


def test_http_link_padding_is_not_payload(tmp_path):
    c = Conn(80)
    syn = c.syn()
    ack = c.c(flags="A") / Padding(b"\0" * 6)
    assert verdict(analyze(tmp_path, [syn, ack, c.c(REQUEST)])) == (1, 0)


# ---- Telnet -------------------------------------------------------------
def login(c, *typed):
    pkts = [c.s(b"login: "), c.c(b"alice\r\n"), c.s(b"Password: ")]
    return pkts + [c.c(t) for t in typed]


def telnet(tmp_path, *typed):
    return analyze(tmp_path, login(Conn(23), *typed))


@pytest.mark.parametrize("typed", [
    [PW.encode() + b"\r\n"],
    [bytes([b]) for b in PW.encode()] + [b"\r\0"],
    [b"\xff\xfd\x01", b"ab\xff", b"\xfb\x1f", b"\x1b[A", b"cd\r"]])
def test_telnet_password_entry_is_confirmed(tmp_path, typed):
    r = telnet(tmp_path, *typed)
    assert verdict(r) == (1, 0)
    assert "Telnet (password entry)" in found(r, CONFIRMED).evidence


def test_telnet_split_prompt_negotiation_and_masking(tmp_path):
    c = Conn(23)
    pkts = [c.s(b"\xff\xfb\x01Pass"), c.s(b"word: \xff"), c.s(b"\xfd\x03"),
            c.c(b"a"), c.s(b"*"), c.c(b"b"), c.s(b"*"), c.c(b"\r\n")]
    assert verdict(analyze(tmp_path, pkts)) == (1, 0)


@pytest.mark.parametrize("typed", [
    [], [PW.encode()], [b"\r\n"], [b"\xff\xfd\x01\xff\xfa\x1f\0\x50\xff\xf0"],
    [b"\x1b[A\r"], [b"ab\x7f\x7f\r"]])
def test_telnet_prompt_without_input_is_only_possible(tmp_path, typed):
    r = telnet(tmp_path, *typed)
    assert verdict(r) == (0, 1)
    assert found(r, POSSIBLE).kind is K.INDICATOR


def test_telnet_echoed_input_is_only_possible(tmp_path):
    c = Conn(23)
    pkts = [c.s(b"Password: "), c.c(b"l"), c.s(b"l"), c.c(b"s"), c.s(b"s"),
            c.c(b"\r\n")]
    assert verdict(analyze(tmp_path, pkts)) == (0, 1)


@pytest.mark.parametrize("who", ["client", "server"])
def test_telnet_gap_is_only_possible(tmp_path, who):
    c = Conn(23)
    pkts = [c.s(b"Password: "), c.c(b"a")]
    (c.c if who == "client" else c.s)(b"lost")      # not captured
    pkts += [(c.c if who == "client" else c.s)(flags="A"), c.c(b"b\r\n")]
    assert verdict(analyze(tmp_path, pkts)) == (0, 1)


def test_telnet_typeahead_before_prompt_is_not_confirmed(tmp_path):
    c = Conn(23)
    early = c.c(b"ls -l\r\n")                       # acks nothing of the prompt
    prompt = c.s(b"Password: ")
    assert verdict(analyze(tmp_path, [prompt, early])) == (0, 1)


def test_telnet_input_after_close_is_not_confirmed(tmp_path):
    c = Conn(23)
    pkts = [c.s(b"Password: "), c.c(flags="R"), c.c(b"abc\r\n")]
    assert verdict(analyze(tmp_path, pkts)) == (0, 1)


def test_telnet_one_direction_only(tmp_path):
    c = Conn(23)
    assert verdict(analyze(tmp_path, [c.c(PW.encode() + b"\r\n")])) == (0, 0)
    assert verdict(analyze(tmp_path, [c.s(b"Password: ")])) == (0, 1)


@pytest.mark.parametrize("text", [b"Change your password regularly\r\n",
                                  b"Password policy: see the intranet\r\n$ "])
def test_telnet_banner_is_not_a_prompt(tmp_path, text):
    c = Conn(23)
    r = analyze(tmp_path, [c.s(text), c.c(b"ls\r\n")])
    assert verdict(r) == (0, 0)
    assert found(r, "Cleartext protocol observed: Telnet")


def test_telnet_interleaved_connections_stay_separate(tmp_path):
    a, b = Conn(23, 40001), Conn(23, 40002)
    r = analyze(tmp_path, [a.s(b"Password: "), b.s(b"$ "), b.c(b"ls\r\n")])
    assert verdict(r) == (0, 1)
    a, b = Conn(23, 40001), Conn(23, 40002)
    r = analyze(tmp_path, [a.s(b"Password: "), b.s(b"Password: "), a.c(b"x"),
                           b.c(b"\r"), a.c(b"y\r")])
    assert verdict(r) == (1, 1)


# ---- regression and secrecy --------------------------------------------
def test_ftp_detection_is_unchanged(tmp_path):
    c = Conn(21)
    r = analyze(tmp_path, [c.c(b"PASS " + PW.encode() + b"\r\n")])
    assert verdict(r) == (1, 0)
    assert "FTP (PASS command)" in found(r, CONFIRMED).evidence


def test_sample_capture_without_handshake():
    r = analyze_pcap(PCAP_DIR / "ethernet_cleartext_demo.pcap")
    assert verdict(r) == (1, 1)
    assert found(r, CONFIRMED).evidence == ("1 occurrence(s): "
                                            "FTP (PASS command)")
    f = found(r, POSSIBLE)
    assert f.kind is K.INDICATOR and "HTTP" in f.evidence


def test_secrets_never_reach_results_reports_or_logs(tmp_path, caplog):
    h, m, t, f = Conn(80), Conn(80, 40005), Conn(23), Conn(21)
    pkts = [h.syn(), h.c(REQUEST), m.c(b"body\r\n"), m.c(REQUEST),
            *login(t, *[bytes([b]) for b in PW.encode()], b"\r"),
            f.c(b"PASS " + PW.encode() + b"\r\n")]
    with caplog.at_level(logging.DEBUG):
        r = analyze(tmp_path, pkts)
        data = build_report_data([r])
        text = (str(r.to_dict()) + json.dumps(data, default=str)
                + render_html(data) + caplog.text)
    assert verdict(r) == (3, 1)
    assert PW not in text and TOKEN.decode() not in text
    pdf = write_pdf_report(data, tmp_path / "r.pdf").read_bytes()
    streams = [zlib.decompress(base64.a85decode(s.strip(), adobe=True))
               for s in re.findall(rb"stream\r?\n(.*?)endstream", pdf, re.S)]
    assert any(b"cleartext" in s for s in streams)      # text was decoded
    assert not any(PW.encode() in s or TOKEN in s for s in streams)
    log = LOG_DIR / "tool.log"
    if log.exists():
        written = log.read_text(errors="replace")
        assert PW not in written and TOKEN.decode() not in written
