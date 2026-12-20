# Task 4 - Risk and Finding Semantics

Base: commit 84021b5 (111 tests). Nothing committed or pushed.
Verified in a Linux sandbox (Python 3.13); NOT yet verified on Windows / Python 3.15.

## Behaviour
- New `FindingKind` (CONFIRMED / INDICATOR / OBSERVATION). `Finding(kind=None)` defaults from
  legacy `is_vulnerability` (True -> CONFIRMED, else OBSERVATION); conflicting values raise
  ValueError; `is_vulnerability` stays and is derived from `kind`. `to_dict()` adds `kind`.
- `overall_rating()` uses only CONFIRMED findings with REAL/FILE origin. No eligible finding ->
  "Not rated" (previously "Informational").
- `summarize()` adds confirmed/indicator/observation/simulated counts, highest indicator
  severity, `rated`, `kind_counts`; existing keys kept (severity_counts, origin_counts, ...).
- Reclassified: integrity mismatch -> INDICATOR; PMF-off and WPA3 transition -> INDICATOR;
  deauth flood, ARP conflict, cleartext protocol, telnet, debug interface, HTTP URL -> INDICATOR;
  literal credential / API key -> INDICATOR (redacted); placeholders (${VAR}, %s, <x>, xxxx)
  -> OBSERVATION (Low); private key CONFIRMED only when a PEM body follows, header-only ->
  INDICATOR; open/WEP/WPA/TKIP and cleartext credentials in PCAP stay CONFIRMED.
- Dashboard, HTML and PDF reports use: Overall rating / Not rated, Confirmed vulnerabilities,
  Indicators needing review, Observations, Simulated results.

## Files
Modified: core/models.py, core/risk_engine.py, hardware/integrity_checker.py,
hardware/firmware_analyzer.py, wireless/security_checker.py, wireless/wifi_analyzer.py,
wireless/pcap_analyzer.py, app.py, reporting/html_report.py, reporting/pdf_report.py,
tests/test_reporting.py (one assertion: "Informational" -> "Not rated")
New: tests/test_risk_semantics.py (37 tests), TASK4_CHANGELOG.md
