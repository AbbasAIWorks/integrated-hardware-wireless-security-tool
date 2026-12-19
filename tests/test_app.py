"""Headless UI smoke tests using Streamlit's AppTest."""
from pathlib import Path

import pytest

pytest.importorskip("streamlit.testing.v1")
from streamlit.testing.v1 import AppTest  # noqa: E402

APP = str(Path(__file__).resolve().parent.parent / "app.py")
PAGES = ["Dashboard", "Hardware Security", "Firmware Integrity",
         "Device Profile Analysis", "Wireless Security", "PCAP Analysis",
         "Attack Simulations", "Security Reports", "About Project"]


def open_page(name: str) -> AppTest:
    at = AppTest.from_file(APP, default_timeout=30).run()
    at.sidebar.radio(key="nav").set_value(name).run()
    return at


@pytest.mark.parametrize("page", PAGES)
def test_every_page_renders(page):
    at = open_page(page)
    assert not at.exception, [e.value for e in at.exception]


def test_firmware_analysis_then_dashboard():
    at = open_page("Hardware Security")
    at.button(key="run_fw").click().run()
    assert not at.exception
    assert len(at.session_state["results"]) == 1
    at.sidebar.radio(key="nav").set_value("Dashboard").run()
    assert not at.exception
    assert at.metric[0].value == "1"


def test_integrity_mismatch_via_ui():
    at = open_page("Firmware Integrity")
    at.selectbox(key="int_s").set_value("clean_firmware_v1_tampered.bin")
    at.text_input(key="trusted_hash").set_value("0" * 64)
    at.button(key="run_int").click().run()
    assert not at.exception
    assert any("MISMATCH" in e.value for e in at.error)


def test_invalid_hash_shows_error_not_crash():
    at = open_page("Firmware Integrity")
    at.text_input(key="trusted_hash").set_value("nothex")
    at.button(key="run_int").click().run()
    assert not at.exception
    assert len(at.error) == 1


def test_pcap_and_simulation_and_report():
    at = open_page("PCAP Analysis")
    at.selectbox(key="pcap_s").set_value("wifi_monitor_demo.pcap")
    at.button(key="run_pcap").click().run()
    assert not at.exception

    at.sidebar.radio(key="nav").set_value("Attack Simulations").run()
    at.button(key="run_replay").click().run()
    assert not at.exception
    assert len(at.session_state["results"]) == 2

    at.sidebar.radio(key="nav").set_value("Security Reports").run()
    at.button(key="gen_reports").click().run()
    assert not at.exception
    assert set(at.session_state["last_reports"]) == {"json", "html", "pdf"}


def test_wifi_manual_and_sample():
    at = open_page("Wireless Security")
    at.selectbox(key="m_auth").set_value("Open")
    at.selectbox(key="m_cipher").set_value("None")
    at.button(key="run_manual").click().run()
    assert not at.exception
    at.button(key="run_wifi_file").click().run()
    assert not at.exception
    assert len(at.session_state["results"]) == 2
