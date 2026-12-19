# Phase 0 – Project Plan

## 1. Project Overview

The Integrated Hardware and Wireless Security Analysis Tool is a local Python and Streamlit application for educational hardware and wireless security analysis.

The project focuses on firmware inspection, device security profiles, Windows Wi-Fi configuration, packet capture analysis, educational attack simulations, and security report generation.

## 2. Requirements and Design Decisions

| Requirement | Limitation or consideration | Design decision |
|---|---|---|
| Windows Wi-Fi inspection | `netsh` provides configuration information, not wireless packet monitoring | Parse available English output; unknown values are treated as inconclusive |
| PCAP wireless checks | Monitor-mode hardware is not available | Generate synthetic 802.11 samples using Scapy; analyze supplied real captures where available |
| Hardware security | Physical hardware is unavailable | Use firmware files and simulated JSON device profiles |
| Tampering simulations | Must remain local and safe | Use in-memory copies; original source files are not intentionally modified |
| PDF reporting | PDF output required | Use ReportLab |
| Data persistence | Persistent database not required | Maintain session-based history only |
| User interface | Desktop-style interface requested | Use Streamlit in a local browser |
| Upload security | Uploaded files require controlled processing | Validate file sizes and extensions, sanitize filenames, and use temporary processing directories |

## 3. Technology Stack

- Python 3.15.0 (Windows verification environment)
- Streamlit 1.68.0
- Scapy
- ReportLab
- pandas
- pytest

The project targets Python 3.10 or newer, subject to dependency compatibility.

## 4. Development Schedule

| Phase | Planned work | Status |
|---|---|---|
| Week 1 | Foundation, hardware analysis, initial tests | Completed |
| Week 2 | Wireless analysis, Windows Wi-Fi inspection, PCAP support, sample data | Completed |
| Week 3 | Simulations, reporting, Streamlit integration | Completed |
| Week 4 | Windows verification, security hardening, documentation, presentation preparation | Core application verification and documentation in progress |

## 5. Completed Security Improvements

### Firmware Analysis
- Sensitive strings are redacted from analysis output.
- SHA-256 integrity verification is supported.
- Firmware analysis functionality is covered by automated tests.

### Localhost Protection
- Streamlit is configured to bind to `127.0.0.1`.
- Local access was tested successfully.
- A LAN-address TCP connection was unsuccessful, as expected.

### Upload Security
- Upload file-size limits are enforced.
- Empty and unsupported uploads are rejected.
- Filenames are sanitized.
- Temporary upload processing uses automatic cleanup.
- Bundled samples are processed directly.

## 6. Testing and Verification

Windows 11 verification using Python 3.15.0:

- Automated test suite: 111 passed.
- Python compilation: successful.
- Six browser workflows: tested successfully.
- Localhost binding: verified.
- Temporary upload cleanup: checked.

See `docs/test_report.md` for detailed results.

## 7. Feasibility and Limitations

The implemented features are suitable for an educational security analysis project.

Known limitations:

- Windows Wi-Fi inspection provides configuration information rather than monitor-mode packet capture.
- Certain PCAP wireless checks require 802.11 information that may not be present in ordinary network captures.
- Hardware analysis uses supplied firmware and simulated device profiles.
- Attack simulations are educational and do not represent confirmed real-world attacks.
- Analysis history is not stored in a persistent database.

## 8. Future Improvements

Possible future enhancements include:

- Support for additional firmware formats.
- More device security profiles.
- Expanded wireless detection rules.
- Improved report customization.
- Additional automated tests and compatibility checks.
- Optional persistent local analysis history.