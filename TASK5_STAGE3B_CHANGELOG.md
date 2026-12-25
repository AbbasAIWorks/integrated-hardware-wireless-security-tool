# Task 5 - Stage 3B: PCAP reliability (F2 + F10)

Base: commit 09ac396. Nothing committed or pushed. F3-F9 are not started.

## Changes
- NEW `wireless/capture_check.py`: standard-library structure check of PCAP / PCAPNG headers.
- `wireless/pcap_analyzer.py`: opens the capture once in a `with` block; reads packet by packet so
  that a read or analysis error keeps the earlier results; reports partial analysis by cause.
- NEW `tests/test_pcap_integrity.py` (141 tests). No test that existed at 09ac396 was changed.

## Review correction (`wireless/capture_check.py` only)
- A PCAPNG block total length that is not a multiple of 4 was silently rounded up. It is now a
  structural error. Checking stops there and no later packet is analysed; earlier results are kept.
- A file that begins with neither a PCAP header nor a Section Header Block no longer gives a clean
  check result. (The analyzer already rejected it by its magic number.)
- 26 tests added. `wireless/pcap_analyzer.py` was not changed by this correction.

## Second review correction (`wireless/capture_check.py` only)
- Packets are no longer analysed past a boundary that cannot be trusted, or past a block the reader
  cannot continue from. The stop is now set explicitly for every such error. Before, a block over
  16 MiB and an impossible PCAP record that fitted in the file let later data through.
- A PCAP record above 262,144 bytes is itself no longer analysed, nor is anything after it.
- The stopping reason is always recorded, even when the 5-message list is full.
- 34 tests added.

## Final self-review
- Malformed packet data is never analysed: overstated blocks and unknown interfaces are skipped,
  cut records are not analysed.
- Packets the reader would decode with another section's link type or snapshot length are skipped.
- Records with no stored bytes are skipped (Scapy invented an 802.11 frame from them).
- PCAP versions other than 2 are reported as unsupported and not analysed.
- A partly analysed capture no longer claims to contain no 802.11 frames or beacons.
- `wireless/pcap_analyzer.py` changed for skipping and for that wording. Expected values in some
  Stage 3B tests changed with the behaviour; 21 tests added.

## Behaviour changes
- New Informational / Inconclusive observations: "Capture file is incomplete", "Capture file has
  structural errors", "Unsupported capture content", "Snaplen-truncated packets", "Some packets could
  not be analysed".
- New result detail `capture_integrity` (`complete`, the reasons, snaplen count).
- `total_packets` counts analysed packets; malformed, misdecoded and empty records are excluded.
- An error while analysing one packet no longer ends the whole analysis. It is reported with the
  exception type only.
- Ratings are unchanged. Unreadable headers are still rejected as before.
