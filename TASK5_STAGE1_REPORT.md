# Task 5 Stage 1 - Implementation report

Outcome: H-1 fixed. Before, any beacon whose RSN was malformed, truncated or hidden behind an
element Scapy cannot model was reported "WEP encryption in use", Critical, Confirmed. After: the
same inputs give Security configuration could not be determined (Observation, INCONCLUSIVE), the
rating stays "Not rated", and valid WPA2/WPA3 RSNs after short Country/HT IEs are classified
correctly. Re-running the audit's 30+ H-1 probe captures against the new code: 0 WEP/Critical
verdicts remain (only genuine WEP-group-cipher suites still rate Critical).

Design: raw TLV parsing from `layer.original` -> `ie_parser.classify_security()` ->
`classify_ap()` -> `assess_security()`; Task 4 kinds preserved (recognised problems Confirmed;
inferred WEP and PMF/transition issues Indicator; unknown Observation). Simulated findings and
rating rules (`core/risk_engine.py`, `core/models.py`) are untouched.

Environment: Python 3.13.18, Linux 6.18, Scapy 2.8.0 (Windows 11 / Python 3.15 NOT tested).
Results: 219 passed / 0 failed (148 original unchanged + 71 new). See TASK5_STAGE1_CHANGELOG.md
for files, behaviour changes and limitations.
