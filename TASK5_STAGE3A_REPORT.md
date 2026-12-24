# Task 5 Stage 3A - Technical report

## Root cause
The analyzer stored `pkt[ARP].hwsrc` without checking the ARP lengths. Scapy returns `str` for a
6-byte hardware address and `bytes` otherwise. Both could end up in one set for the same IP, and
`sorted()` then raised `TypeError`, ending the whole analysis.

## Correction
Validate hardware type, protocol type and both lengths before reading the addresses, so only `str`
values reach the set. Scapy 2.8.0 does not decode truncated ARP or some impossible lengths at all;
those are recognised from the EtherType (Ethernet, VLAN, Linux cooked v1, SNAP) and counted.

## Results on Windows (Windows 11, Python 3.15.0, Scapy 2.8.0)
- Stage 3A ARP tests: 27 passed in 2.97 s.
- Full suite: 336 passed, 0 failed, in 647.13 s.
- `compileall`: passed.
- `git diff --check`: no whitespace errors; only an LF-to-CRLF line-ending warning.

## Manual Streamlit smoke test (Windows)
- The application launched and the PCAP Analysis page loaded.
- `ethernet_cleartext_demo.pcap` was analysed and an HTML security assessment report was generated,
  with seven findings.
- Valid ARP conflict detection still worked.
- **Limitations:** the sample contains no malformed ARP packets, so malformed-ARP handling was not
  tested manually; it is verified by the automated tests only. This was a smoke test of one bundled
  sample and HTML output, not of other captures or report formats.

## Development results (Linux, Python 3.13.18, Scapy 2.8.0)
- New tests: 27 passed. On the unchanged code: 26 failed, 1 passed, with the TypeError reproduced.
- Existing ARP and cleartext tests selected by `-k "ethernet or cleartext"`: 2 passed.
- Full suite: 336 passed, 0 failed (309 existing + 27 new).
- Secret redaction: 21 firmware tests and 1 PCAP credential test passed.
- `compileall`: exit code 0. pyflakes: clean on both changed Python files.

## Known limitations
- IEEE 802 hardware type (6) ARP is treated as unsupported.
- Undecodable ARP is not counted under other encapsulations (for example Linux cooked v2), or when
  the capture cuts off the EtherType itself. Encrypted 802.11 payloads are not visible.
- Requests and replies are both counted when skipped; only replies are used for conflicts.
- Truncated-ARP decoding was checked with Scapy 2.8.0 only.
- Other audit findings, including unbounded ARP findings and IPv6 neighbour discovery, are
  unchanged.
