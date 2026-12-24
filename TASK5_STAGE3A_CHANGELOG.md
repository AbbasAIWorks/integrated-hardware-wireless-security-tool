# Task 5 - Stage 3A: Malformed ARP handling (F1)

Base: commit 0d23f46. Nothing committed or pushed. Stage 3B and later are not started.

## Changes
- `wireless/pcap_analyzer.py`: ARP is used only when it is Ethernet/IPv4 (hardware type 1,
  protocol type 0x0800, lengths 6 and 4). Other ARP packets, including ones Scapy cannot decode,
  are counted and reported in one "Malformed or unsupported ARP packets skipped" finding
  (Informational, Inconclusive, Observation).
- NEW `tests/test_pcap_arp.py` (27 tests). No existing test was changed.

## Behaviour changes
- A malformed ARP packet no longer crashes the analysis.
- Non-Ethernet/IPv4 ARP is no longer used for conflict detection. Before, several such packets
  with the same field types could produce a conflict Indicator.
- The overall rating and the conflict Indicator for valid ARP are unchanged.
