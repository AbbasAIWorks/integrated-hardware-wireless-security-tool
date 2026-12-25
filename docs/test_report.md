# Test Report

## Latest Test Results

| Environment | Result | Date |
|---|---|---|
| Windows 11, Python 3.15.0, Scapy 2.8.0 | 484 passed, 0 failed; compileall successful | 2026-12-25 |
| Linux sandbox, Python 3.13.18, Scapy 2.8.0 | 484 passed, 0 failed; compileall successful | 2026-12-25 |

## Windows Automated Verification

The University Edition Day 1 changes were tested in an independent clone of baseline commit `33a2537`.

- New release-fix tests: 7 passed.
- Full automated test suite: 484 passed.
- Failed tests: 0.
- Runtime: 657.39 seconds.
- Python compilation using `compileall`: successful (exit code 0).
- `git diff --check`: no whitespace errors; Git reported normal LF/CRLF conversion warnings.

Environment:
- Windows 11
- Python 3.15.0
- pytest 9.2.0
- Scapy 2.8.0

## Windows Application Verification — 2026-12-25

Completed in the independent University Edition Day 1 scratch clone:

- Streamlit health endpoint returned HTTP 200.
- All nine application pages were opened and manually explored successfully.
- PCAP analysis completed using sample captures.
- HTML report generation completed successfully.
- PDF report generated and visually inspected.
- A separate 926-character evidence test confirmed PDF evidence shortening and the disclosure notice.
- PDF evidence line wrapping was visually verified.
- No application errors were reported during the page review.

Earlier individual workflow checks are documented in the project history.

## Network Binding and Upload Cleanup

Earlier checks confirmed:
- Localhost `127.0.0.1:8501` was reachable.
- LAN access was unsuccessful, as expected for localhost-only binding.
- Temporary upload directories matching `sectool_*` were not found after upload processing.

## Testing Limitations

- Real wireless monitor-mode capture was not tested because compatible hardware was unavailable.
- Synthetic PCAP samples were used for demonstration.
- IPv6 security analysis is not implemented; IPv6 traffic is explicitly disclosed as not analysed.
- Automated tests and sample workflows do not constitute a complete penetration test.
- Security findings are indicators and do not automatically prove an active attack.

## Conclusion

The University Edition Day 1 changes passed all 484 automated tests on Windows 11, with successful Python compilation. Earlier application workflow checks are documented separately and should not be confused with a new post-change manual verification.
