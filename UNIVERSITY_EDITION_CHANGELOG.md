# University Edition v1.0 - Day 1 Changes

Base commit: `33a2537`
Status: Tested in an independent Windows scratch clone. No commit or push performed.

## Fixes

| File | Change |
|---|---|
| `wireless/pcap_analyzer.py` | FTP credentials are confirmed only for client-to-server PASS commands with a non-empty argument. Server replies and empty arguments are not falsely confirmed. |
| `wireless/pcap_analyzer.py` | IPv6 packets produce an Inconclusive "IPv6 traffic not analysed" notice. |
| `reporting/pdf_report.py` | Long PDF evidence lines wrap. Evidence shortened at 600 characters is explicitly identified. |
| `tests/test_release_fixes.py` | Added seven regression tests. Existing tests were not changed. |
| `README.md`, `docs/test_report.md` | Updated test results and limitations. |

## Windows Verification

Environment: Windows 11, Python 3.15.0, pytest 9.2.0, Scapy 2.8.0.

- New release-fix tests: 7 passed.
- Full test suite: 484 passed, 0 failed.
- Runtime: 657.39 seconds.
- `compileall`: successful, exit code 0.
- `git diff --check`: no whitespace errors; only normal LF/CRLF conversion warnings.

## Earlier Linux Verification

Linux 6.18, Python 3.13.18, Scapy 2.8.0:
- 484 passed, 0 failed.
- Compilation successful.
- Sample PCAP, firmware and device-profile analysis and report generation completed.
- Streamlit health check passed; full browser click-through was not performed.

## Known Limitations

- IPv6 security analysis is not implemented; traffic is disclosed as not analysed.
- Deauthentication count has no time window.
- ARP and access-point findings and evidence lists are not capped.
- Retransmitted FTP PASS packets are counted separately; this affects counts, not the rating.

## Windows Manual Verification

Completed on 2026-12-25 in the independent scratch clone:

- Streamlit health endpoint returned HTTP 200.
- All nine application pages were opened and manually explored successfully.
- PCAP analysis and HTML report generation completed.
- PDF report generated and visually inspected.
- A separate 926-character evidence test confirmed the PDF shortening notice and line wrapping.
- No application errors were reported during the manual page review.
