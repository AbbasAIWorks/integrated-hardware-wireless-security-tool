# Task 5 - Stage 2: Credential detection correctness (H-2)

Base: commit df2c636. Nothing committed or pushed. Stage 3 is not started.

## Changes
- NEW `wireless/credential_detector.py`: HTTP Basic and Telnet detection.
- `wireless/pcap_analyzer.py`: calls the detector, removes the two substring rules, adds the
  "Possible cleartext credential exchange" finding (Indicator, Medium). The FTP rule is unchanged.
- NEW `tests/test_pcap_credentials.py` (60 tests). No test that existed at df2c636 was changed.

## HTTP (client to port 80)
- Confirmed: a complete `Authorization` / `Proxy-Authorization: Basic <value>` header line inside a
  request that was followed from its request line, on a connection whose client SYN was observed.
- Without that SYN (a SYN/ACK, or a SYN flag on a data packet, does not count) matching header lines
  give an Indicator only.
- Bodies of `Content-Length` requests are skipped unsearched. Scanning stops for the connection after
  a chunked (`Transfer-Encoding`) request or `CONNECT`.
- Split headers are joined in sequence order; retransmissions are counted once.
- Missing data, a snaplen cut, an unfollowable stream or an invalid `Content-Length` make the
  connection Unknown permanently. Only a new SYN starts a new, trusted connection. Unknown
  connections and unterminated header lines give an Indicator at most.

## Telnet (port 23)
- Confirmed: server password prompt, client acknowledgement covering it, printable input and Enter
  from the same connection, with no gap and no server echo before Enter.
- A prompt without that evidence gives an Indicator. Client traffic alone gives no credential finding.

## Behaviour changes
- Prompts, banners, response pages and request bodies are no longer Confirmed.
- Basic headers are no longer detected on ports 21, 23 or 110.
- The bundled `ethernet_cleartext_demo.pcap` has no handshake: its HTTP result is now an Indicator
  (FTP stays Confirmed). The capture file itself is unchanged.
- Telnet password entry is now detected (before, only the word "password" was).

## Limitations
- A genuine HTTP Basic header in a capture that started after the handshake is only an Indicator.
  TCP Fast Open data carried on the SYN is not treated as a handshake either.
- Out-of-order segments are not reordered; they are treated as missing data.
- After a chunked request, later requests on that connection are not reported at all.
- Telnet: echo is only checked before Enter, so input sent as one line and echoed afterwards is
  still Confirmed. Confirmed does not mean the password was correct. Non-English prompts and unusual
  prompt wording are not recognised.
- HTTP on other ports (for example 8080), IPv6 and IP fragment reassembly are not covered.
- An empty FTP `PASS` is still reported (unchanged by request).
