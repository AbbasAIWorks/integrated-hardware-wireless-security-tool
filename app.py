"""Integrated Hardware and Wireless Security Analysis Tool - Streamlit UI.

Run:  streamlit run app.py
"""
from __future__ import annotations

from datetime import datetime
from pathlib import Path

import pandas as pd
import streamlit as st

from core.config import (BYTES_PER_MB, FIRMWARE_DIR, MAX_FIRMWARE_BYTES,
                         MAX_PCAP_BYTES, MAX_PROFILE_BYTES,
                         MAX_SIM_FIRMWARE_BYTES, MAX_WIFI_SAMPLE_BYTES,
                         PCAP_DIR, PROFILE_DIR, PROJECT_INFO, REPORT_DIR,
                         WIFI_SAMPLE_DIR)
from core.logger import get_logger
from core.models import ModuleResult, Origin
from core.risk_engine import sort_findings, summarize
from core.uploads import FileSelection
from hardware.device_analyzer import (analyze_profile, load_profile,
                                      system_info)
from hardware.firmware_analyzer import analyze_firmware, sha256_file
from hardware.integrity_checker import verify_integrity
from reporting.html_report import write_html_report
from reporting.json_report import build_report_data, write_json_report
from reporting.pdf_report import write_pdf_report
from simulations.replay_simulator import run_replay_simulation
from simulations.tampering_simulator import (before_after_comparison,
                                             run_firmware_tampering_from_file,
                                             run_message_tampering)
from wireless.pcap_analyzer import analyze_pcap
from wireless.wifi_analyzer import (analyze_wifi_sample_file, evaluate_network,
                                    inspect_windows_wifi, is_windows)

log = get_logger()
st.set_page_config(page_title="Hardware & Wireless Security Tool",
                   page_icon="🛡️", layout="wide")

ICON = {"Critical": "🟥", "High": "🟧", "Medium": "🟨", "Low": "🟦",
        "Informational": "⬜"}
PAGES = ["Dashboard", "Hardware Security", "Firmware Integrity",
         "Device Profile Analysis", "Wireless Security", "PCAP Analysis",
         "Attack Simulations", "Security Reports", "About Project"]

st.session_state.setdefault("results", [])
st.session_state.setdefault("history", [])


# ---------------------------------------------------------------- helpers
def store(res: ModuleResult) -> None:
    st.session_state.results.append(res)
    st.session_state.history.append({
        "time": datetime.now().strftime("%H:%M:%S"), "module": res.module,
        "target": res.target, "checks": res.checks_performed,
        "findings": len(res.findings)})


def show_findings(res: ModuleResult) -> None:
    st.caption(f"{res.checks_performed} check(s), "
               f"{len(res.findings)} finding(s)")
    for f in sort_findings(res.findings):
        with st.expander(f"{ICON[f.severity.value]} {f.severity.value} - "
                         f"{f.title}"):
            st.markdown(f"**Origin:** {f.origin.value}  |  "
                        f"**{f.kind.label}**")
            st.write(f.description)
            if f.evidence:
                st.code(f.evidence, language="text")
            if f.recommendation:
                st.info(f"Recommendation: {f.recommendation}")


def pick_file(label: str, sample_dir: Path, patterns: list[str],
              key: str, upload_types: list[str],
              max_bytes: int) -> FileSelection | None:
    """Let the user choose a bundled sample or upload a file.

    Nothing is written to disk here. An upload stays in Streamlit's memory
    until an analysis runs and calls `FileSelection.materialize()`."""
    src = st.radio(f"{label} source", ["Bundled sample", "Upload file"],
                   horizontal=True, key=f"{key}_src")
    if src == "Bundled sample":
        files = sorted(f for pat in patterns for f in sample_dir.glob(pat))
        if not files:
            st.warning("No sample files found. Run "
                       "`python data/generate_samples.py`.")
            return None
        name = st.selectbox("Sample", [f.name for f in files], key=f"{key}_s")
        return FileSelection(sample_path=sample_dir / name)
    up = st.file_uploader("Choose file", type=upload_types, key=f"{key}_u",
                          max_upload_size=max(1, max_bytes // BYTES_PER_MB))
    if up is None:
        return None
    return FileSelection(upload=up, max_bytes=max_bytes,
                         allowed_suffixes=upload_types)


def run_on(sel: FileSelection, fn, *args):
    """Run fn(path, *args) on the selected file. An uploaded file exists on
    disk only inside this call and is always deleted afterwards."""
    def _call():
        with sel.materialize() as path:
            return fn(path, *args)
    _call.__name__ = getattr(fn, "__name__", "action")
    return guarded(_call)


def guarded(fn, *args):
    try:
        return fn(*args)
    except (ValueError, OSError, RuntimeError) as exc:
        log.warning("%s failed: %s", getattr(fn, "__name__", "action"), exc)
        st.error(f"{type(exc).__name__}: {exc}")
        return None


# ---------------------------------------------------------------- sidebar
page = st.sidebar.radio("Navigation", PAGES, key="nav")
st.sidebar.markdown("---")
st.sidebar.caption("Runs fully locally. Simulations never touch real "
                   "networks or devices.")
if st.sidebar.button("Clear results & history", key="clear"):
    st.session_state.results.clear()
    st.session_state.history.clear()
    st.rerun()

st.title("🛡️ " + PROJECT_INFO["title"])


# ---------------------------------------------------------------- pages
if page == "Dashboard":
    results = st.session_state.results
    if not results:
        st.info("No analyses yet. Use the sidebar to run a module.")
    summ = summarize(results) if results else None
    c = st.columns(4)
    c[0].metric("Analysis runs", len(results))
    c[1].metric("Total checks", summ["total_checks"] if summ else 0)
    c[2].metric("Findings", summ["total_findings"] if summ else 0)
    c[3].metric("Overall rating*", summ["overall_rating"] if summ else "-")
    if summ:
        k = st.columns(4)
        k[0].metric("Confirmed vulnerabilities", summ["confirmed_count"])
        top = summ["highest_indicator_severity"]
        k[1].metric("Indicators needing review", summ["indicator_count"],
                    help=f"Highest indicator severity: {top}" if top
                    else "No indicators.")
        k[2].metric("Observations", summ["observation_count"])
        k[3].metric("Simulated results", summ["simulated_count"])
        st.caption("*Overall rating counts confirmed real or file-based "
                   "vulnerabilities only; indicators, observations, "
                   "simulated and inconclusive results are excluded."
                   + (f" Highest indicator severity: {top}." if top else ""))
        st.subheader("Findings by severity")
        st.bar_chart(pd.Series(summ["severity_counts"]))
        st.subheader("Findings by origin")
        st.write(summ["origin_counts"])
    st.subheader("Module status")
    done = {r.module for r in results}
    status = [{"Module": m, "Status": "Run" if m in done else "Not run"}
              for m in ["Hardware - Firmware", "Hardware - Integrity",
                        "Hardware - Device Profile",
                        "Wireless - Wi-Fi Configuration",
                        "Wireless - PCAP Analysis",
                        "Simulation - Replay Attack",
                        "Simulation - Message Tampering",
                        "Simulation - Firmware Tampering"]]
    st.dataframe(pd.DataFrame(status), hide_index=True)
    if st.session_state.history:
        st.subheader("Analysis history")
        st.dataframe(pd.DataFrame(st.session_state.history),
                     hide_index=True)

elif page == "Hardware Security":
    st.header("Hardware Security - Firmware Analysis")
    st.caption("File-based static analysis. No physical hardware is tested.")
    with st.expander("This computer (real, basic information only)"):
        st.json(system_info())
    sel = pick_file("Firmware", FIRMWARE_DIR, ["*.bin", "*.img", "*.fw"],
                    "fw", ["bin", "img", "fw", "rom", "hex"],
                    MAX_FIRMWARE_BYTES)
    if sel and st.button("Analyze firmware", key="run_fw"):
        res = run_on(sel, analyze_firmware)
        if res:
            store(res)
            st.success("Analysis complete.")
            st.json(res.details)
            show_findings(res)

elif page == "Firmware Integrity":
    st.header("Firmware Integrity Verification")
    st.caption("Compares the file's SHA-256 with a hash you trust. A match "
               "does not prove the baseline itself is authentic.")
    sel = pick_file("Firmware", FIRMWARE_DIR, ["*.bin"], "int",
                    ["bin", "img", "fw", "rom", "hex"], MAX_FIRMWARE_BYTES)
    trusted = st.text_input("Trusted SHA-256 hash", key="trusted_hash")
    if sel and st.button("Show this file's SHA-256", key="show_hash"):
        digest = run_on(sel, sha256_file)
        if digest:
            st.code(digest)
    if sel and st.button("Verify integrity", key="run_int"):
        res = run_on(sel, verify_integrity, trusted)
        if res:
            store(res)
            (st.success if res.details["match"] else st.error)(
                "Hash matches the trusted value." if res.details["match"]
                else "HASH MISMATCH - file differs from the trusted baseline.")
            show_findings(res)

elif page == "Device Profile Analysis":
    st.header("Device Profile Analysis (simulated)")
    st.warning("Profiles describe a hypothetical device. This is NOT a "
               "hardware vulnerability scan.")
    sel = pick_file("Profile", PROFILE_DIR, ["*.json"], "prof", ["json"],
                    MAX_PROFILE_BYTES)
    if sel and st.button("Analyze profile", key="run_prof"):
        profile = run_on(sel, load_profile)
        if profile:
            res = guarded(analyze_profile, profile)
            if res:
                store(res)
                st.json(profile)
                show_findings(res)

elif page == "Wireless Security":
    st.header("Wireless Security - Wi-Fi Configuration")
    st.caption("Uses read-only `netsh wlan` queries on Windows. It inspects "
               "configuration only; it cannot capture raw 802.11 frames and "
               "never reads saved passwords.")
    tab1, tab2, tab3 = st.tabs(["This PC (Windows)", "Saved netsh output",
                                "Manual configuration"])
    with tab1:
        if not is_windows():
            st.info("Live inspection needs Windows. Use the other tabs.")
        if st.button("Inspect this PC's Wi-Fi", key="run_live",
                     disabled=not is_windows()):
            res = guarded(inspect_windows_wifi)
            if res:
                store(res)
                show_findings(res)
    with tab2:
        sel = pick_file("netsh output", WIFI_SAMPLE_DIR, ["*.txt"], "wifi",
                        ["txt"], MAX_WIFI_SAMPLE_BYTES)
        if sel and st.button("Analyze netsh output", key="run_wifi_file"):
            res = run_on(sel, analyze_wifi_sample_file)
            if res:
                store(res)
                show_findings(res)
    with tab3:
        ssid = st.text_input("SSID", "MyNetwork", key="m_ssid")
        auth = st.selectbox("Authentication", [
            "Open", "Shared", "WPA-Personal", "WPA2-Personal",
            "WPA2-Enterprise", "WPA3-Personal", "WPA3-Enterprise"],
            index=3, key="m_auth")
        cipher = st.selectbox("Cipher", ["None", "WEP", "TKIP", "CCMP",
                                         "GCMP"], index=3, key="m_cipher")
        if st.button("Evaluate configuration", key="run_manual"):
            res = ModuleResult("Wireless - Wi-Fi Configuration",
                               f"Manual: {ssid}", checks_performed=1)
            res.findings = evaluate_network(ssid, auth, cipher, Origin.FILE)
            store(res)
            show_findings(res)

elif page == "PCAP Analysis":
    st.header("PCAP / PCAPNG Analysis")
    st.caption("Analyses saved capture files only. Checks that need data "
               "missing from the capture are reported as inconclusive.")
    sel = pick_file("Capture", PCAP_DIR, ["*.pcap", "*.pcapng"], "pcap",
                    ["pcap", "pcapng"], MAX_PCAP_BYTES)
    if sel and st.button("Analyze capture", key="run_pcap"):
        with st.spinner("Parsing capture..."):
            res = run_on(sel, analyze_pcap)
        if res:
            store(res)
            st.json({k: v for k, v in res.details.items()
                     if k != "access_points"})
            if res.details["access_points"]:
                st.subheader("Access points")
                st.dataframe(pd.DataFrame(
                    res.details["access_points"].values()),
                    hide_index=True)
            show_findings(res)

elif page == "Attack Simulations":
    st.header("Controlled Attack Simulations")
    st.warning("SIMULATED: everything runs in memory on this computer. No "
               "network, Wi-Fi, or device is touched. Results here are "
               "demonstrations, not real security findings.")
    t1, t2, t3, t4 = st.tabs(["Replay attack", "Message tampering",
                              "Firmware tampering", "Before vs after"])
    with t1:
        if st.button("Run replay simulation", key="run_replay"):
            res = run_replay_simulation()
            store(res)
            st.dataframe(pd.DataFrame(res.details["steps"]),
                         hide_index=True)
            show_findings(res)
    with t2:
        orig = st.text_input("Original message", "TRANSFER 100 TO alice",
                             key="msg_o")
        mod = st.text_input("Tampered message", "TRANSFER 9000 TO mallory",
                            key="msg_t")
        if st.button("Run message tampering simulation", key="run_msg"):
            res = guarded(run_message_tampering, orig, mod)
            if res:
                store(res)
                st.dataframe(pd.DataFrame(res.details["steps"])[
                    ["scheme", "detected", "explanation"]], hide_index=True)
                show_findings(res)
    with t3:
        sel = pick_file("Firmware", FIRMWARE_DIR, ["*.bin"], "simfw",
                        ["bin", "img", "fw"], MAX_SIM_FIRMWARE_BYTES)
        offset = st.number_input("Byte offset to modify", 0, 1_000_000, 100,
                                 key="sim_off")
        if sel and st.button("Run firmware tampering simulation",
                             key="run_fwsim"):
            res = run_on(sel, run_firmware_tampering_from_file,
                         int(offset))
            if res:
                store(res)
                d = res.details
                a, b = st.columns(2)
                a.markdown("**Original**")
                a.code(f"bytes: {d['original_bytes_hex']}\n"
                       f"sha256: {d['original_sha256']}")
                b.markdown("**Modified (in memory)**")
                b.code(f"bytes: {d['modified_bytes_hex']}\n"
                       f"sha256: {d['modified_sha256']}")
                st.write(f"{d['hash_bits_changed']}/256 hash bits changed. "
                         + d["explanation"])
                show_findings(res)
    with t4:
        if st.button("Build comparison", key="run_cmp"):
            st.dataframe(pd.DataFrame(before_after_comparison()),
                         hide_index=True)

elif page == "Security Reports":
    st.header("Security Reports")
    results = st.session_state.results
    if not results:
        st.info("Run at least one analysis first.")
    else:
        st.write(f"{len(results)} analysis run(s) will be included.")
        assessor = st.text_input("Assessor name (optional)", key="assessor")
        if st.button("Generate reports", key="gen_reports"):
            data = guarded(build_report_data, results, assessor)
            if data:
                stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                out = {}
                out["json"] = write_json_report(
                    data, REPORT_DIR / f"report_{stamp}.json")
                out["html"] = write_html_report(
                    data, REPORT_DIR / f"report_{stamp}.html")
                out["pdf"] = write_pdf_report(
                    data, REPORT_DIR / f"report_{stamp}.pdf")
                st.session_state.last_reports = out
                st.success(f"Saved to {REPORT_DIR}")
        for fmt, p in st.session_state.get("last_reports", {}).items():
            st.download_button(f"Download {fmt.upper()}", p.read_bytes(),
                               file_name=p.name, key=f"dl_{fmt}")

else:
    st.header("About Project")
    st.write(f"**{PROJECT_INFO['title']}** v{PROJECT_INFO['version']} - "
             f"{PROJECT_INFO['subject']} semester project.")
    st.markdown("""
**Modules:** Hardware (firmware, integrity, simulated device profiles),
Wireless (Windows Wi-Fi configuration, PCAP/PCAPNG), Controlled
simulations, Report generator.

**Result labels:** Real observation, File-based analysis, Simulated result,
Inconclusive check.

**Limitations**
- A SHA-256 match shows equality with a baseline, not authenticity.
- Device profiles are simulated; no physical hardware is tested.
- `netsh` shows configuration only; no packet capture or injection.
- Standard captures often lack 802.11 frames; such checks are reported as
  inconclusive.
- Simulations are in-memory demonstrations.

**Responsible use:** analyse only files, devices and networks you own or
are authorised to assess.
""")
