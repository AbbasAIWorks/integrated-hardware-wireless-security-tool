import json

import pytest

from core.config import FIRMWARE_DIR, PCAP_DIR
from hardware.firmware_analyzer import analyze_firmware
from reporting.html_report import render_html, write_html_report
from reporting.json_report import build_report_data, write_json_report
from reporting.pdf_report import write_pdf_report
from simulations.replay_simulator import run_replay_simulation
from wireless.pcap_analyzer import analyze_pcap


@pytest.fixture(scope="module")
def data():
    return build_report_data([
        analyze_firmware(FIRMWARE_DIR / "vulnerable_firmware_v0.9.bin"),
        analyze_pcap(PCAP_DIR / "wifi_monitor_demo.pcap"),
        run_replay_simulation()], assessor="<b>Tester</b>")


def test_summary(data):
    assert data["summary"]["overall_rating"] == "Critical"
    assert data["summary"]["total_checks"] > 0
    assert data["findings"][0]["severity"] == "Critical"


def test_json_roundtrip(data, tmp_path):
    p = write_json_report(data, tmp_path / "r.json")
    loaded = json.loads(p.read_text())
    assert loaded["summary"]["total_findings"] == len(loaded["findings"])


def test_html_escapes_and_labels(data, tmp_path):
    html = render_html(data)
    assert "<b>Tester</b>" not in html and "&lt;b&gt;Tester" in html
    assert "Simulated result" in html and "http" not in html.split(
        "<body>")[0].lower().replace("charset", "")
    p = write_html_report(data, tmp_path / "r.html")
    assert p.stat().st_size > 2000


def test_pdf(data, tmp_path):
    p = write_pdf_report(data, tmp_path / "r.pdf")
    assert p.read_bytes().startswith(b"%PDF")


def test_empty_results_rejected():
    with pytest.raises(ValueError):
        build_report_data([])


def test_simulated_does_not_raise_overall_rating():
    d = build_report_data([run_replay_simulation()])
    assert d["summary"]["overall_rating"] == "Informational"
