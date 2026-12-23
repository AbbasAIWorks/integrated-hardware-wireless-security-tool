# Task 5 - Stage 1: Core PCAP Correctness (H-1)

Base: commit 99f43b1 (148 tests). Nothing committed or pushed. Implemented and tested in a
scratch copy (Linux, Python 3.13.18, Scapy 2.8.0). **Not verified on Windows 11 / Python 3.15.**
Stages 2-4 are NOT implemented.

## What changed
- NEW `wireless/ie_parser.py` - pure-Python (no Scapy) raw TLV walker + RSN/WPA parser +
  tri-state classifier (`recognized` / `inferred` / `unknown`).
  - `walk_ies()` detects truncated headers and overrunning lengths; completeness is required for
    any Open/WEP inference. Every leftover byte makes the list incomplete.
  - `parse_rsn()` handles optional capabilities, PMKID list, group-management suite; rejects bad
    version, zero/overrunning counts, stray bytes. Suites are matched by OUI (00-0F-AC / 00-50-F2);
    vendor suites are never mistaken for CCMP/PSK etc.
  - Recognises WPA1 vendor IE, RSN (WPA2/WPA3/transition/OWE), Suite-B, FILS, OSEN (50-6F-9A:12),
    WAPI (IE 68), OWE-transition flag.
- `wireless/pcap_analyzer.py` - `classify_ap()` now reads the raw frame bytes (`layer.original`),
  detects snaplen truncation (`wirelen > caplen`), no longer walks Scapy's `Dot11Elt` chain.
  Unknown APs produce an Observation / `Origin.INCONCLUSIVE` finding "Security configuration could
  not be determined [SSID]" (never WEP/Open). WEP is Confirmed only when WEP-style protected data
  frames (ExtIV bit clear) for that BSSID are in the capture; otherwise Indicator. A later readable
  beacon replaces an unreadable first frame. `_parse_rsn_body`, `CIPHERS`, `AKMS` kept for
  compatibility. Access-point dicts gain keys: akm, group_cipher, status, reason, wpa1_also,
  ie_complete, notes (all JSON-serialisable).
- `wireless/security_checker.py` - `assess_security()` gains keyword-only `group_cipher`,
  `wpa1_also`, `wep_confirmed` (defaults keep old behaviour). New assessments: TKIP/WEP group
  cipher, WPA(v1) also advertised, PMF not required for WPA3/OWE (Indicator), OSEN, WAPI,
  suspected-WEP (Indicator, same title "WEP encryption in use").
- `data/generate_samples.py` + regenerated `data/sample_pcaps/wifi_monitor_demo.pcap` - three
  WEP-encrypted data frames for the sample WEP AP, so the sample's WEP finding stays Confirmed
  with real evidence (the pcapng and ethernet samples are unchanged byte-for-byte).
- NEW `tests/test_pcap_ie_parsing.py` (71 tests) and `tests/data/pcap_repro/` (3 of the audit's
  repro captures: valid_rsn_after_short_country, rsn_trunc2, snaplen_cut_inside_rsn; the other two
  belong to later stages and are not included).

## FCS correction (follow-up)
`walk_ies()` used to accept any 4 leftover bytes as an unannounced FCS, so a cut RSN element could
produce an Open or WEP inference. FCS handling now happens in `classify_ap()`, which sees the whole
802.11 frame (`pkt[Dot11].original`, radiotap excluded) and checks IEEE CRC-32.
- Radiotap `badFCS` flag set: Unknown.
- FCS announced, CRC wrong (complete frame): Unknown, whatever the elements say.
- FCS announced, CRC right: classified normally.
- FCS not announced: 4 bytes are removed only if they are the frame's CRC-32.
- Truncated frame: CRC not checked. A fully captured security element is still recognised.
- `IEWalk.fcs_tolerated` was removed.

Test changes within Stage 1: the `DE AD BE EF` assertion in `test_walk_ies_detects_malformed_lists`
now expects an incomplete list, and `test_fcs_announced_by_radiotap_is_not_an_ie` now uses a real
CRC. New FCS regression tests are at the end of `tests/test_pcap_ie_parsing.py`.

### FCS correction test results (partial run, NOT the full suite)
Linux, Python 3.13.18, Scapy 2.8.0. Only the parser, analyzer and this test file were available;
other project modules were temporary stand-ins. `test_pcap_ie_parsing.py`: 101 tests (71 earlier +
30 new), 56 passed, 45 failed. The same 45 fail on the unchanged code with the same stand-ins
(missing reporting/assessment modules and capture files). All 30 new and both edited tests passed.
Run the full suite on Windows 11 / Python 3.15 before accepting (expected: 249 passed).

## Existing tests
No existing test or assertion was changed or removed. `test_pcap_kinds` (expects overall
"Critical" for the sample capture) keeps passing because the sample now contains WEP evidence.
If you do NOT copy the regenerated `wifi_monitor_demo.pcap`, that test and
`test_sample_capture_wep_ap_is_confirmed_by_evidence` fail - copy it.

## Test results (original Stage 1, before the FCS correction)
Python 3.13.18, Linux 6.18, Scapy 2.8.0. New tests 71 passed; test_wireless.py 10 passed;
test_risk_semantics.py 37 passed; full suite **219 passed, 0 failed** (148 original + 71 new).
Original 148 alone: 148 passed. pyflakes clean; compileall OK. Parser fuzz: 120,000 random IE
buffers, no exception, no "inferred" verdict on an incomplete list. Mutation checks (11 mutants:
WEP-always-confirmed, snaplen detection off, walker always complete, OUI ignored, WPA1 ignored,
FILS unclassified, unknown->WEP, ExtIV ignored, group cipher ignored, WPA3 PMF check off,
optional caps rejected) are all caught by the tests.

## Limitations
- Not run on Windows 11 / Python 3.15; Scapy-version differences are not tested (only 2.8.0).
- A truncated frame cannot be FCS-verified, so a corrupted one with a complete security element is
  still recognised. With an announced FCS, Scapy also drops the last 4 captured bytes; this can
  turn a result into Unknown.
- Without an announcement (including link type 105), a wrong FCS cannot be told apart from trailing
  data. It is usually reported as incomplete, but bytes that happen to parse as elements are
  accepted, and a security element parsed before them is still recognised.
- FCS declared at file level (classic pcap link-type bits) is unsupported: in a test, Scapy 2.8.0
  read such frames as raw bytes. PCAPNG `if_fcslen` and PPI FCS flags are untested.
- A capture tool that announces an FCS but writes wrong values makes its networks Unknown.
- A corrupted frame with a damaged BSSID can list an extra Unknown access point.
- Deauth, EAPOL and data frames are not FCS-checked; a corrupted data frame can still count towards
  confirming WEP.
- Snaplen detection relies on Scapy exposing `wirelen`.
- WEP evidence needs protected data frames in the capture (QoS HT-control frames are not
  specially handled). Open networks remain Confirmed when the IE list is complete (OWE-transition
  open BSS not yet distinguished).
- Out of scope (later stages): credential false positives, incomplete-capture findings, ARP
  TypeError, finding caps, SSID escaping, protocol coverage, performance, handle leak.
