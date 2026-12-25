# Task 5 Stage 3B - Technical report (F2 + F10)

## Problems and root causes
**F2.** Damaged captures looked fully analysed. Scapy's readers report a cut record or many broken
PCAPNG blocks as a normal end of file, skip packet blocks that name a missing interface, and decode
unknown link types as raw bytes. The analyzer had no independent view of the file.

**F10.** `PcapReader(path)` opened the file itself. When its constructor failed, the handle stayed
open until garbage collection (reproduced on Linux during the audit).

## Why a separate checker
Scapy gives no return value or exception that separates these cases from a clean end of file. The
checker reads only record and block headers, decodes no packet, never rejects a file and does not
replace Scapy. It tells the analyzer which reader packets to skip and where to stop. It reuses Scapy's table of link-layer decoders.

## Implementation
- One file handle is opened by the analyzer, checked, rewound and given to `PcapReader`.
- The number of packet records found is compared with the number the reader returns, to catch early
  stops the checker did not predict.
- `MemoryError` and `KeyboardInterrupt` are not swallowed.
- Each category keeps at most 5 distinct messages, plus the stopping reason.

## Review corrections
1. PCAPNG block lengths that are not a multiple of 4 are rejected, and a missing initial Section
   Header Block is reported (draft-ietf-opsawg-pcapng).
2. Structural errors that leave the next boundary untrustworthy stop analysis explicitly.
3. Final self-review. Probes showed that data from bad or cut records was still analysed:

| Case | Before | Now |
|---|---|---|
| Packet block declaring more data than it holds | Analysed; credential reported; false snaplen count | Skipped, analysis continues |
| Cut PCAP record | Partial packet analysed | Not analysed |
| Block naming a missing interface that the reader still returns | Analysed | Skipped |
| Later section with another link type or snapshot length | Decoded wrongly (Ethernet read as 802.11) | Skipped |
| Record with no stored bytes | Scapy made up a default 802.11 frame | Skipped |
| PCAP major version other than 2 | No note | Unsupported, not analysed |
| Partly analysed capture without 802.11 frames | Said the capture contained none | Says it may contain some |

## Where analysis stops or skips
| Condition | Analysis |
|---|---|
| File ends inside a header, record or block | Stops before it |
| PCAP record length above 262,144 | Stops before it |
| Block length below the minimum, above 16 MiB or not a multiple of 4; the two lengths disagree | Stops |
| Unreadable section byte order; unsupported PCAP or PCAPNG version | Stops |
| Interface or packet block shorter than its fixed fields | Stops (the reader cannot continue) |
| Overstated data length, missing or unknown interface | Skips that packet and continues |
| Packet the reader would decode with another section's interface | Skips and continues |
| Record with no stored bytes | Skips and continues |

Continuing is safe in the skip cases because both block lengths (or the PCAP record length) give the
next boundary. Earlier packets and findings are kept. `total_packets` counts analysed packets only.

## Classification
| Category | Examples |
|---|---|
| Incomplete | File ends inside a header, record or block |
| Structural error | Missing or unknown interface block, mismatched or invalid block length (including one not a multiple of 4), short packet block, data larger than its block, bad section byte order, impossible record length |
| Unsupported | Link type without analysed protocols, later PCAPNG section version other than 1, and the reader limits below |
| Capture limitation | Captured length smaller than original length (snaplen), including nothing stored |
| Partial analysis | Reader error or early stop, per-packet analysis error, undecodable packet, packet over 65,535 bytes |

## Supported structures
- **PCAP:** microsecond and nanosecond magic, both byte orders.
- **PCAPNG:** Section Header, Interface Description, Enhanced, Simple and obsolete Packet blocks;
  both byte orders; several sections. Other block types (statistics, name resolution, custom and so
  on) are only length-checked and skipped. Options are not interpreted.
- **Link types:** 0, 1, 9, 12, 23, 31, 50, 51, 101, 105, 108, 113, 119, 127, 144, 192, 204, 228,
  229, 276, and only where Scapy has a decoder. "Supported" means the packets are decoded, not that
  every protocol in them is analysed (IPv6 analysis is still missing, F9).

## Validator limitations
- No checksums exist in these formats, so changed packet bytes are not detected.
- A wrong but plausible record length can shift all later PCAP records. It is noticed only if it
  later produces an impossible length or a cut file.
- A file cut exactly between records or blocks cannot be distinguished from a complete one.
- Checking stops at the analyzer's packet limit; later damage is not examined.
- Block lengths above 16 MiB are treated as invalid. Compressed captures are rejected earlier.
- A non-aligned block length stops analysis there, even though Scapy could read past it.
- `captured > original` length is tolerated and such packets are analysed.
- A PCAP record above 262,144 bytes stops analysis. None of the supported link types is known to
  need more.
- Packets above 65,535 bytes are cut by Scapy; the part it keeps is analysed and this is reported.
- Reader limits reported as unsupported: in later sections Scapy reuses earlier interfaces, so
  packets it would decode differently are **not analysed**, although the file is valid. Simple Packet
  Blocks on an interface with snaplen 0 are not analysed for the same reason (Scapy returns them empty).
- Malformed packet options can make Scapy stop early. This is reported as partial analysis, and
  later packets are lost.
- Unsupported link types are still passed to Scapy and normally decode as raw bytes.
- PCAP link-type fields carrying FCS-length bits are reported as unsupported.
- Unreadable file or first-section headers still raise "Could not parse capture".

## Files
- `wireless/capture_check.py` (new)
- `wireless/pcap_analyzer.py`
- `tests/test_pcap_integrity.py` (new)
- `TASK5_STAGE3B_CHANGELOG.md`, `TASK5_STAGE3B_REPORT.md` (new)

## Tests executed (Linux 6.18, Python 3.13.18, Scapy 2.8.0), after the final code change
| Run | Result |
|---|---|
| Baseline at 09ac396 | 336 passed |
| Stage 3B tests | 141 passed, 0 failed, 1.17 s |
| Stage 3A ARP tests | 27 passed, 0.62 s |
| Credential and firmware tests | 89 passed, 0.90 s |
| Full suite | 477 passed, 0 failed, 9.91 s |
| `compileall` | exit code 0 |
| pyflakes on the Stage 3B Python files | clean (run by hand; no static-check config in the repo) |
| `git diff --check` (tracked changes) | clean |

The tests cover valid PCAP and PCAPNG variants and the bundled samples, cut headers and records,
structural errors, skipped packets (with a credential inside the bad block), unsupported content,
snaplen, read and analysis errors, handle closure, alignment, section headers, byte order and
randomly damaged inputs. A separate scratch fuzz run (36,450 damaged files, not part of the suite)
found no case where the reader returned packets out of step with the checker's positions.

## Compatibility
- Python standard library plus the existing Scapy dependency; no new dependency.
- Valid bundled samples produce no new finding. The audit's snaplen repro capture now also reports
  snaplen truncation, which is correct.
- Stage 3A ARP handling and the credential and wireless detection logic are unchanged; their tests
  pass. The per-packet code was re-indented into a `try` block. Two "802.11 checks" messages now
  say when the capture was only partly analysed.
- Compared with 09ac396, damaged or misdecoded packets no longer produce findings, so results for
  such files can contain fewer findings.

## Verification

- Linux: Python 3.13.18, Scapy 2.8.0. Full suite: 477 passed.
- Windows 11: Python 3.15.0, Scapy 2.8.0.
- Windows Stage 3B tests: 141 passed in 16.56 seconds.
- Windows full test suite: 477 passed in 659.70 seconds.
- Windows `python -m compileall -q wireless tests`: passed.
- Windows `git diff --check`: passed; Git displayed only the normal LF-to-CRLF notice.
- No test failures were reported in either environment.

## Remaining limitations / not verified

- Windows file-deletion behaviour after analysis was not separately tested manually.
- Streamlit and generated HTML/PDF reports were not manually smoke-tested on Windows.
- No captures from Wireshark, tshark, dumpcap or tcpdump beyond the bundled samples were tested.
- Behaviour was checked with Scapy 2.8.0 only; reader-limit messages depend on its behaviour.

## Status

Linux and Windows automated test acceptance criteria are met. **Ready for independent review.**
This remains a self-review, not an independent review, and the changes are not integrated into
the main project.
