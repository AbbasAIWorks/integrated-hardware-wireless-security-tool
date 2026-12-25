# Integrated Hardware and Wireless Security Analysis Tool

A local Python and Streamlit application for educational hardware and wireless security analysis. Designed for Windows 11 and runs locally without cloud services, external APIs, or subscriptions.

## Features

### Hardware Security
- Firmware file analysis: file type, entropy, SHA-256, and string indicators.
- Detection and redaction of embedded secrets.
- Firmware integrity verification against a user-supplied trusted hash.
- Simulated IoT device security-profile analysis.

### Wireless Security
- Read-only Windows Wi-Fi configuration inspection using `netsh wlan`.
- PCAP and PCAPNG analysis using Scapy.
- Wireless security indicators and suspicious packet-pattern analysis.

### Attack Simulations
- Educational firmware tampering simulation.
- Replay and message-tampering simulations.
- Local processing without attacking external systems.

### Security Reporting
- HTML reports.
- JSON reports.
- PDF reports.

### Upload Security
- File-size validation.
- Filename sanitization.
- Temporary upload processing and cleanup.
- Original uploaded files are not intentionally modified.

## Project Structure

```text
integrated-security-tool/
├── app.py
├── core/
├── data/
├── docs/
├── hardware/
├── reporting/
├── simulations/
├── tests/
├── wireless/
├── .streamlit/
├── requirements.txt
├── README.md
└── TASK3_CHANGELOG.md
```

## Installation

Requirements:
- Windows 11
- Python 3.10 or newer

Open PowerShell in the project directory.

Create a virtual environment:

```powershell
python -m venv .venv
```

Activate it:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install dependencies:

```powershell
python -m pip install -r requirements.txt
```

Generate sample data:

```powershell
python data\generate_samples.py
```

If Windows does not recognize `python`, use the full path to your installed Python executable or the virtual environment's Python executable.

## Running the Application

```powershell
.\.venv\Scripts\python.exe -m streamlit run app.py
```

Open the local address:

`http://127.0.0.1:8501`

## Running Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

## Python Compilation Check

```powershell
.\.venv\Scripts\python.exe -m compileall -q app.py core hardware wireless simulations reporting tests
```

## Upload Size Limits

| Workflow | Maximum Size |
|---|---:|
| Firmware analysis | 256 MB |
| Firmware integrity | 256 MB |
| Firmware tampering simulation | 16 MB |
| PCAP / PCAPNG | 200 MB |
| Device profile | 1 MB |
| Wi-Fi text | 5 MB |

## Testing Results

Latest verified automated run (Windows 11, Python 3.15.0, Scapy 2.8.0):
- Full test suite: 484 passed, 0 failed.
- New University Edition release-fix tests: 7 passed.
- Python compilation: successful.
- Full test runtime: 657.39 seconds.

Earlier application workflow checks were completed on 2026-12-19. See `docs/test_report.md` for details and testing limitations.
## Security and Privacy

- Streamlit is configured to listen on `127.0.0.1`.
- Uploaded files are processed using temporary directories.
- Temporary upload files are cleaned up after processing.
- Bundled samples are used directly.
- No persistent analysis database is implemented.
- No external cloud AI service is required.

## Limitations

- Device profiles and attack simulations are educational.
- Windows Wi-Fi inspection depends on available `netsh wlan` output.
- PCAP findings depend on the packets and protocols present in the capture.
- IPv6 traffic is counted and reported as not analysed; cleartext, credential and ARP checks cover IPv4 only.
- The deauthentication/disassociation indicator counts frames over the whole capture, not per time window or access point.
- Very large captures can produce very long evidence lists and reports. PDF evidence is shortened after 600 characters.
- Some wireless checks require 802.11 information that ordinary captures may not contain.
- A SHA-256 match confirms equality with the supplied baseline, not firmware authenticity.
- Findings indicate potential security issues and do not automatically prove an active attack.
- Real wireless monitor-mode capture has not been verified.

## Responsible Use

Use this application only on devices, networks, firmware, and packet captures that you own or have permission to analyze.
