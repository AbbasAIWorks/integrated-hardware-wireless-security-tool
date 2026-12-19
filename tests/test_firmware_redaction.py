"""Secret redaction in firmware findings, UI-bound data, logs and reports.

All secrets below are synthetic markers, not real credentials.
"""
import base64
import hashlib
import json
import logging
import re
import zlib

import pytest

from core.models import Origin, Severity
from hardware.firmware_analyzer import REDACTED, analyze_firmware, scrub
from hardware.integrity_checker import verify_integrity
from reporting.html_report import render_html, write_html_report
from reporting.json_report import build_report_data, write_json_report
from reporting.pdf_report import write_pdf_report

PW = "SYNTH-PW-7f3a9c"
PW2 = "pwd-Synthetic#42"
API = "SYNTHAPIKEY0123456789"
AWS = "AKIAZZ9Y8X7W6V5U4T3S"
URL_PW = "synthuser:SYNTHURLPASS99"
URL_TOKEN = "SYNTHQUERYTOKEN1234"
LONG_PATH = "SYNTHPATHTOKENabcdefghij0123456789"
SECRETS = [PW, PW2, API, AWS, "SYNTHURLPASS99", URL_TOKEN, LONG_PATH,
           "SYNTHSECRETVAL77", "SYNTHBEARER55"]

FIRMWARE = (
    b"FWIMG\x00v2.0\x00" + b"\x00" * 16
    + f"password={PW}\n".encode()
    + f"PWD: {PW2}\n".encode()
    + f"api_key = {API}\n".encode()
    + f"aws_id {AWS}\n".encode()
    + b"client_secret=SYNTHSECRETVAL77\n"
    + b"auth token: SYNTHBEARER55\n"
    + f"fetch http://{URL_PW}@update.example.test/fw/{LONG_PATH}.bin"
      f"?token={URL_TOKEN}&v=2\n".encode()
    + b"telnetd -l /bin/sh\nUART debug shell\n"
    + b"-----BEGIN RSA PRIVATE KEY-----\nSYNTHKEYBODYxyz\n"
      b"-----END RSA PRIVATE KEY-----\n"
)


@pytest.fixture()
def fw(tmp_path):
    p = tmp_path / "synthetic_fw.bin"
    p.write_bytes(FIRMWARE)
    return p


@pytest.fixture()
def result(fw):
    return analyze_firmware(fw)


def all_text(res) -> str:
    return json.dumps(res.to_dict(), default=str)


def by_title(res):
    return {f.title: f for f in res.findings}


def pdf_text(path) -> str:
    """Best-effort decode of ReportLab streams (ASCII85 + Flate)."""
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


# 1. password-like values
def test_password_values_redacted(result):
    f = by_title(result)["Possible hard-coded credential"]
    assert f"password={REDACTED}" in f.evidence
    assert "3 match" in f.evidence or "match(es)" in f.evidence
    for s in (PW, PW2, "SYNTHSECRETVAL77", "SYNTHBEARER55"):
        assert s not in f.evidence


# 2. API-key-like values
def test_api_key_values_redacted(result):
    f = by_title(result)["Possible embedded API key/token"]
    assert f"api_key={REDACTED}" in f.evidence
    assert f"AWS-style access key ID {REDACTED}" in f.evidence
    assert API not in f.evidence and AWS not in f.evidence


# 3. nothing leaks anywhere in the result object (evidence, description,
#    details, serialised form)
def test_no_secret_in_any_result_field(result):
    blob = all_text(result)
    for s in SECRETS:
        assert s not in blob
    for f in result.findings:
        for s in SECRETS:
            assert s not in f.evidence and s not in f.description


def test_url_redaction_keeps_host_and_param_names(result):
    f = by_title(result)["Cleartext HTTP URL"]
    assert "update.example.test" in f.evidence
    assert f"token={REDACTED}" in f.evidence
    assert f"{REDACTED}@" in f.evidence
    assert "synthuser" not in f.evidence


# 4. generated reports
def test_reports_contain_no_secrets(result, tmp_path):
    data = build_report_data([result], assessor="tester")
    j = write_json_report(data, tmp_path / "r.json").read_text()
    h = write_html_report(data, tmp_path / "r.html").read_text()
    pdf = pdf_text(write_pdf_report(data, tmp_path / "r.pdf"))
    assert REDACTED in j and REDACTED in h
    assert REDACTED in pdf, "PDF decoder sanity check failed"
    for s in SECRETS:
        assert s not in j and s not in h and s not in pdf
    assert s not in render_html(data)
    assert "SYNTHKEYBODYxyz" not in j + h + pdf  # key body never reported


# 5. non-sensitive findings stay readable
def test_non_sensitive_findings_readable(result):
    t = by_title(result)
    assert "telnetd" in t["Telnet/insecure remote service reference"].evidence
    assert "UART" in t["Debug interface reference"].evidence
    key = t["Embedded private key material"]
    assert key.severity == Severity.CRITICAL
    assert "BEGIN RSA PRIVATE KEY" in key.evidence
    prof = t["Firmware file profile"]
    assert prof.evidence.startswith("sha256=") and len(prof.evidence) == 71
    assert all(f.origin == Origin.FILE for f in result.findings)
    assert t["Possible hard-coded credential"].severity == Severity.HIGH


# 6. existing behaviour intact: hash, metadata, integrity, source unmodified
def test_analysis_and_integrity_unchanged(fw):
    before = fw.read_bytes()
    expected = hashlib.sha256(before).hexdigest()
    res = analyze_firmware(fw)
    assert res.details["sha256"] == expected
    assert res.details["size_bytes"] == len(before)
    assert verify_integrity(fw, expected).details["match"] is True
    assert verify_integrity(fw, "0" * 64).details["match"] is False
    assert fw.read_bytes() == before


def test_scrub_is_idempotent_and_masks_leftovers():
    s = f"x password={PW} api_key={API} {AWS} http://u:p@h/"
    once = scrub(s)
    assert scrub(once) == once
    for secret in (PW, API, AWS, "u:p@"):
        assert secret not in once
    assert scrub("") == ""


def test_logs_do_not_contain_secrets(fw, caplog):
    with caplog.at_level(logging.DEBUG):
        analyze_firmware(fw)
    assert "Firmware analyzed" in caplog.text
    for s in SECRETS:
        assert s not in caplog.text


def test_error_messages_do_not_contain_content(tmp_path):
    empty = tmp_path / "e.bin"
    empty.write_bytes(b"")
    with pytest.raises(ValueError) as ei:
        analyze_firmware(empty)
    assert PW not in str(ei.value)


# ---------------------------------------------------------------------------
# URL edge cases and quoted assignments (synthetic values only)
# ---------------------------------------------------------------------------
from hardware.firmware_analyzer import redact_url  # noqa: E402


def analyze_bytes(tmp_path, payload: bytes):
    p = tmp_path / "case.bin"
    p.write_bytes(b"FWIMG\x00v1\x00" + payload + b"\n")
    return analyze_firmware(p)


def assert_clean(res, secrets):
    blob = all_text(res)
    for s in secrets:
        assert s not in blob, f"secret leaked: {s}"
        for f in res.findings:
            assert s not in f.evidence and s not in f.description


def test_url_without_path_query_redacted(tmp_path):
    """http://host?token=... (no '/' after the host)."""
    assert redact_url("http://example.test?token=SYNTHETICTOKEN123") \
        == f"http://example.test?token={REDACTED}"
    # Parameter name is NOT a known secret key name, so only the URL
    # redactor (not the generic key=value scrub) can protect it.
    assert redact_url("http://example.test?sid=SYNTHETICSESSION123") \
        == f"http://example.test?sid={REDACTED}"
    res = analyze_bytes(tmp_path,
                        b"a http://example.test?token=SYNTHETICTOKEN123 b "
                        b"http://other.test?sid=SYNTHETICSESSION123 c")
    ev = by_title(res)["Cleartext HTTP URL"].evidence
    assert f"http://example.test?token={REDACTED}" in ev
    assert f"http://other.test?sid={REDACTED}" in ev
    assert_clean(res, ["SYNTHETICTOKEN123", "SYNTHETICSESSION123"])


def test_url_userinfo_without_path_redacted(tmp_path):
    assert redact_url("http://user:password@example.test") \
        == f"http://{REDACTED}@example.test"
    res = analyze_bytes(tmp_path,
                        b"x http://synthuser:SYNTHURLPW123@example.test y")
    ev = by_title(res)["Cleartext HTTP URL"].evidence
    assert f"http://{REDACTED}@example.test" in ev
    assert_clean(res, ["synthuser", "SYNTHURLPW123"])


def test_url_with_path_and_api_key_query(tmp_path):
    res = analyze_bytes(
        tmp_path, b"u http://example.test/path?api_key=SYNTHETICKEY123 z")
    t = by_title(res)
    assert f"http://example.test/path?api_key={REDACTED}" \
        in t["Cleartext HTTP URL"].evidence
    assert f"api_key={REDACTED}" in t["Possible embedded API key/token"].evidence
    assert_clean(res, ["SYNTHETICKEY123"])


@pytest.mark.parametrize("line, secret", [
    (b'password="SYNTHETICPASSWORD123"', "SYNTHETICPASSWORD123"),
    (b"password='SYNTHETICSINGLEQ123'", "SYNTHETICSINGLEQ123"),
    (b'"password": "SYNTHETICJSONPW123",', "SYNTHETICJSONPW123"),
    (b'secret = "SYNTHETICSECRET123"', "SYNTHETICSECRET123"),
])
def test_quoted_assignments_detected_and_redacted(tmp_path, line, secret):
    res = analyze_bytes(tmp_path, line)
    f = by_title(res)["Possible hard-coded credential"]  # still detected
    assert REDACTED in f.evidence
    assert f.evidence.count("match(es)") == 1
    assert_clean(res, [secret])


def test_quoted_api_key_redacted(tmp_path):
    res = analyze_bytes(tmp_path, b'"api_key": "SYNTHETICAPIKEY12345"')
    f = by_title(res)["Possible embedded API key/token"]
    assert f"api_key:{REDACTED}" in f.evidence  # ':' separator preserved
    assert_clean(res, ["SYNTHETICAPIKEY12345"])


def test_multiple_sensitive_query_parameters(tmp_path):
    url = (b"http://example.test/update?user=SYNTHUSERVAL&token=SYNTHTOK111"
           b"&sig=SYNTHSIG222&session=SYNTHSESS333&v=2#SYNTHFRAG444")
    res = analyze_bytes(tmp_path, b"get " + url + b" end")
    ev = by_title(res)["Cleartext HTTP URL"].evidence
    assert "example.test/update" in ev
    for name in ("user", "token", "sig", "session", "v"):
        assert f"{name}={REDACTED}" in ev
    assert f"#{REDACTED}" in ev
    assert_clean(res, ["SYNTHUSERVAL", "SYNTHTOK111", "SYNTHSIG222",
                       "SYNTHSESS333", "SYNTHFRAG444"])


def test_redact_url_odd_forms():
    assert redact_url("http://h.test/p?flag&k=SYNTHV1&&") \
        == f"http://h.test/p?{REDACTED}&k={REDACTED}"
    assert redact_url("http://h.test#SYNTHFRAGONLY") \
        == f"http://h.test#{REDACTED}"
    assert redact_url("https://h.test/a/b.bin") == "https://h.test/a/b.bin"
    assert redact_url(redact_url("http://u:p@h.test/x?a=1")) \
        == redact_url("http://u:p@h.test/x?a=1")  # idempotent


def test_scrub_masks_urls_left_in_text():
    out = scrub("see http://example.test?sid=SYNTHLEFTOVER9 and "
                "http://u:SYNTHLEFTPW@h.test/")
    assert "SYNTHLEFTOVER9" not in out and "SYNTHLEFTPW" not in out
    assert "example.test?sid=" in out and "h.test" in out
