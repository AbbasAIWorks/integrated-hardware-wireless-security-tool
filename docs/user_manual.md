# User Manual

## 1. Starting the Application

Open PowerShell in the project directory and run:

```powershell
.\.venv\Scripts\python.exe -m streamlit run app.py
```

Open the local browser address:

`http://127.0.0.1:8501`

Use the sidebar to select an analysis page.

## 2. Hardware Security Analysis

1. Open Hardware Security.
2. Select a bundled firmware sample or upload your own firmware file.
3. Start the analysis.
4. Review file information, SHA-256 hash, entropy, detected strings, and security findings.
5. Expand findings to read evidence and recommendations.

## 3. Device Profile Analysis

1. Open Device Profile Analysis.
2. Select a sample JSON profile or upload a profile.
3. Run the analysis.
4. Review the device configuration and identified security issues.

## 4. Wireless Security Analysis

1. Open Wireless Security.
2. Select the available Windows Wi-Fi inspection option or upload a Wi-Fi configuration text file.
3. Run the analysis.
4. Review the detected security settings and recommendations.

## 5. PCAP Analysis

1. Open PCAP Analysis.
2. Select a bundled PCAP/PCAPNG sample or upload a capture file.
3. Start the analysis.
4. Review packet-related findings, including wireless security indicators and suspicious patterns.

Results depend on the information available in the capture.

## 6. Attack Simulations

1. Open Attack Simulations.
2. Select a supported simulation.
3. Choose the required sample or input.
4. Run the simulation.
5. Review the simulated results.

Simulations are educational and do not represent real attacks against external systems.

## 7. Firmware Integrity Verification

1. Open Firmware Integrity.
2. Select a firmware file.
3. Use the displayed SHA-256 hash as the trusted value, or enter a previously obtained trusted hash.
4. Start verification.
5. Review whether the calculated hash matches the supplied trusted hash.

A matching hash confirms equality with the supplied baseline, not firmware authenticity.

## 8. Security Reports

1. Run one or more analyses.
2. Open Security Reports.
3. Select the required report format.
4. Generate an HTML, JSON, or PDF report.
5. Save the generated report when required.

## 9. Upload Security and Privacy

- Uploaded files are checked against configured size limits.
- Empty files and unsupported file extensions are rejected.
- Uploaded filenames are sanitized.
- Uploaded files are processed using temporary directories.
- Temporary processing files are cleaned up after processing.
- Bundled sample files are used directly.
- Original uploaded files are not intentionally modified.
- The application is configured for localhost access.

## 10. Clearing Results

Use *Clear results & history* to reset the current application session.

## 11. Important Limitations

- Device profiles and attack simulations are educational.
- Windows Wi-Fi inspection depends on available `netsh wlan` output.
- PCAP findings depend on the packets and protocols present in the capture.
- Normal network captures may not contain the 802.11 frames needed for certain wireless checks.
- Findings are security indicators and do not automatically prove an active attack.

## 12. Responsible Use

Use this application only with firmware, devices, networks, and packet captures that you own or have permission to analyze.