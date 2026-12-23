"""Evidence-based HTTP Basic / Telnet credential detection (file analysis).

This is not a TCP reassembly framework: each direction is followed in sequence
order only, and missing data lowers the verdict instead of being guessed.

* confirmed - the whole chain of evidence was observed.
* possible  - something credential-like was seen, but the context is incomplete.

Credential values are never returned or logged. HTTP keeps only the unfinished
line in memory; Telnet keeps only a count of the characters typed.
"""
from __future__ import annotations

import re

from scapy.all import IP, TCP

_MOD = 1 << 32
_MAX_LINE = 8192
_TAIL = 80

_REQUEST = re.compile(rb"[A-Z]{1,16} [^ \r\n]+ HTTP/1\.[01]$")
_REQUEST_START = re.compile(rb"([A-Z]{1,16}( [^\r\n]*)?)?\r?$")
_BASIC = re.compile(rb"(?i)(proxy-)?authorization:[ \t]*basic[ \t]+"
                    rb"[a-z0-9+/]+={0,2}[ \t]*\r?$")
_PROMPT = re.compile(rb"(?i)password[^\r\n]{0,40}:[ \t]*$")

HTTP_LABEL = ("HTTP", "Basic auth header")
TELNET_LABEL = ("Telnet", "password entry")
HTTP_HINT = ("HTTP", "Basic auth header, request context unknown or incomplete")
TELNET_HINT = ("Telnet", "password prompt without confirmed input")

_WAITING, _HEADERS, _BODY, _UNKNOWN, _STOPPED = range(5)


class _Stream:
    """Sequence tracking for one direction of a connection."""

    def __init__(self, next_seq: int | None = None):
        self.next_seq = next_seq

    def accept(self, seq: int, data: bytes) -> tuple[bytes, bool]:
        """Return (bytes not seen before, whether data is missing)."""
        end = (seq + len(data)) % _MOD
        if self.next_seq is None:
            self.next_seq = end
            return data, False
        ahead = (seq - self.next_seq) % _MOD
        if 0 < ahead < _MOD // 2:
            self.next_seq = end
            return data, True
        new = data[(_MOD - ahead) % _MOD:]
        if new:
            self.next_seq = end
        return new, False


class _HttpFlow:
    """Client-to-server side of one connection. Only a connection whose SYN
    was observed (`next_seq` known) starts trusted. `_UNKNOWN` is permanent: a
    request-like line seen there may be body text."""

    def __init__(self, next_seq: int | None = None):
        self.stream = _Stream(next_seq)
        self.state = _UNKNOWN if next_seq is None else _WAITING
        self.line = bytearray()
        self.confirmed = self.possible = 0
        self.length: int | None = None
        self.remaining = 0
        self.no_resume = False      # chunked body or CONNECT tunnel follows

    def lose(self) -> None:
        """Bytes are missing: nothing later can be trusted."""
        self.finish()
        if self.state != _STOPPED:
            self.state = _UNKNOWN

    def finish(self) -> None:
        """A matching line that never got its line ending is only possible."""
        if _BASIC.match(self.line):
            self.possible += 1
        self.line.clear()

    def feed(self, data: bytes) -> None:
        pos = 0
        while pos < len(data) and self.state != _STOPPED:
            if self.state == _BODY:                  # skipped, never searched
                take = min(self.remaining, len(data) - pos)
                pos += take
                self.remaining -= take
                if not self.remaining:
                    self.state = _WAITING
                continue
            newline = data.find(b"\n", pos)
            end = len(data) if newline < 0 else newline + 1
            self.line += data[pos:end]
            pos = end
            if len(self.line) > _MAX_LINE:
                self.lose()
            elif newline >= 0:
                text = bytes(self.line).rstrip(b"\r\n")
                self.line.clear()
                self._take(text)
            elif (self.state == _WAITING
                  and not _REQUEST_START.match(self.line)):
                self.state = _UNKNOWN

    def _take(self, text: bytes) -> None:
        if self.state == _WAITING:
            if not text:
                return
            if _REQUEST.match(text):
                self.state = _HEADERS
                self.length = None
                self.no_resume = text.startswith(b"CONNECT ")
                return
            self.state = _UNKNOWN
        if self.state == _UNKNOWN:
            self.possible += bool(_BASIC.match(text))
            return
        if not text:                                 # end of the headers
            if self.no_resume:
                self.state = _STOPPED
            elif self.length:
                self.state, self.remaining = _BODY, self.length
            else:
                self.state = _WAITING
            return
        if _BASIC.match(text):
            self.confirmed += 1
            return
        name, _, value = text.partition(b":")
        name, value = name.strip().lower(), value.strip()
        if name == b"transfer-encoding":
            self.no_resume = True
        elif name == b"content-length":
            if (not value.isdigit() or len(value) > 12
                    or self.length not in (None, int(value))):
                self.state = _UNKNOWN                # body size not knowable
            else:
                self.length = int(value)


class _TelnetFilter:
    """Remove Telnet commands and terminal escapes, even across segments."""

    def __init__(self):
        self.mode = "data"

    def feed(self, data: bytes) -> bytes:
        out = bytearray()
        for b in data:
            mode = self.mode
            if mode == "data":
                if b == 0xFF:
                    self.mode = "iac"
                elif b == 0x1B:
                    self.mode = "esc"
                elif b:
                    out.append(b)
            elif mode == "iac":
                if b == 0xFF:
                    out.append(b)
                    self.mode = "data"
                elif b == 0xFA:
                    self.mode = "sub"
                else:
                    self.mode = "option" if b >= 0xFB else "data"
            elif mode == "option":
                self.mode = "data"
            elif mode == "sub":
                if b == 0xFF:
                    self.mode = "sub_iac"
            elif mode == "sub_iac":
                self.mode = "data" if b == 0xF0 else "sub"
            elif mode == "esc":
                self.mode = "csi" if b in b"[O" else "data"
            elif 0x40 <= b <= 0x7E:                  # end of a CSI sequence
                self.mode = "data"
        return bytes(out)


def _printable(b: int) -> bool:
    return 0x20 <= b != 0x7F


class _TelnetFlow:
    def __init__(self, client_seq: int | None = None,
                 server_seq: int | None = None):
        self.client, self.server = _Stream(client_seq), _Stream(server_seq)
        self.client_filter, self.server_filter = (_TelnetFilter(),
                                                  _TelnetFilter())
        self.tail = b""
        self.prompt_end: int | None = None           # set while awaiting input
        self.typed = 0
        self.confirmed = 0
        self.unresolved = False

    def cancel(self) -> None:
        if self.prompt_end is not None:
            self.unresolved = True
        self.prompt_end, self.typed = None, 0

    def from_server(self, data: bytes, end: int) -> None:
        text = self.server_filter.feed(data)
        if not text:
            return
        if self.prompt_end is not None:
            if not any(_printable(b) and b not in b" *" for b in text):
                return                               # blank or masking
            self.cancel()                  # echo, or the prompt was not last
        self.tail = (self.tail + text)[-_TAIL:]
        if _PROMPT.search(self.tail):
            self.prompt_end, self.typed, self.tail = end, 0, b""

    def from_client(self, data: bytes, ack: int | None) -> None:
        text = self.client_filter.feed(data)
        # Input counts only once the client has acknowledged the prompt.
        if (self.prompt_end is None or ack is None
                or (ack - self.prompt_end) % _MOD >= _MOD // 2):
            return
        for b in text:
            if b in b"\r\n":
                if self.typed:
                    self.confirmed += 1
                    self.prompt_end, self.typed = None, 0
                else:
                    self.cancel()
                return
            if b in (0x08, 0x7F):
                self.typed = max(0, self.typed - 1)
            elif b in (0x03, 0x15):                  # interrupt / kill line
                self.typed = 0
            elif _printable(b):
                self.typed += 1


def _payload(pkt) -> tuple[bytes, bool]:
    """TCP payload without link padding, and whether part of it is missing."""
    ip, tcp = pkt[IP], pkt[TCP]
    data = bytes(tcp.payload)
    if ip.len and ip.ihl and tcp.dataofs:
        expected = max(0, ip.len - 4 * (ip.ihl + tcp.dataofs))
        return data[:expected], len(data) < expected
    wirelen = getattr(pkt, "wirelen", None)
    return data, bool(wirelen and wirelen > len(pkt.original or b""))


class CredentialDetector:
    """Feed it TCP/IPv4 packets in capture order, then call `results`."""

    def __init__(self):
        self._http: dict[tuple, _HttpFlow] = {}
        self._telnet: dict[tuple, _TelnetFlow] = {}
        self._isn: dict[tuple, int] = {}
        self._closed: list = []

    def observe(self, pkt) -> None:
        ip, tcp = pkt[IP], pkt[TCP]
        flags = int(tcp.flags)
        data, cut = _payload(pkt)
        source, dest = (ip.src, tcp.sport), (ip.dst, tcp.dport)
        if flags & 0x12 == 0x02 and not data and not cut:     # new connection
            self._open(source, dest, tcp.seq)
        elif flags & 0x04:                                    # reset
            flow = self._telnet.get((source, dest)) \
                or self._telnet.get((dest, source))
            if flow:
                flow.cancel()
        elif flags & 0x02 and not data:
            return                                            # SYN/ACK
        elif tcp.dport == 80:
            self._observe_http((source, dest), tcp.seq, data, cut)
        elif (tcp.sport == 23) != (tcp.dport == 23):
            self._observe_telnet(source, dest, tcp, data, cut)

    def _open(self, source: tuple, dest: tuple, seq: int) -> None:
        key = (source, dest)
        if self._isn.get(key) == seq:
            return                                            # retransmitted
        self._isn[key] = seq
        for table, port, new in ((self._http, 80, _HttpFlow),
                                 (self._telnet, 23, _TelnetFlow)):
            if dest[1] == port:
                if key in table:
                    self._closed.append(table[key])
                table[key] = new((seq + 1) % _MOD)

    def _observe_http(self, key, seq, data, cut) -> None:
        flow = self._http.get(key)
        if flow is None:
            if not data and not cut:
                return
            flow = self._http[key] = _HttpFlow()
        new, gap = flow.stream.accept(seq, data)
        if gap:
            flow.lose()
        flow.feed(new)
        if cut:
            flow.lose()

    def _observe_telnet(self, source, dest, tcp, data, cut) -> None:
        from_server = tcp.sport == 23
        key = (dest, source) if from_server else (source, dest)
        flow = self._telnet.get(key)
        if flow is None:
            flow = self._telnet[key] = _TelnetFlow()
        stream = flow.server if from_server else flow.client
        new, gap = stream.accept(tcp.seq, data)
        if gap:
            flow.cancel()
        if from_server:
            flow.from_server(new, (tcp.seq + len(data)) % _MOD)
        else:
            flow.from_client(new, tcp.ack if int(tcp.flags) & 0x10 else None)
        if cut or int(tcp.flags) & 0x01:             # truncated or closing
            flow.cancel()

    def results(self) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
        """(confirmed, possible) occurrences as (protocol, detail) labels."""
        confirmed: list[tuple[str, str]] = []
        possible: list[tuple[str, str]] = []
        closed_http = [f for f in self._closed if isinstance(f, _HttpFlow)]
        closed_telnet = [f for f in self._closed if isinstance(f, _TelnetFlow)]
        for flow in [*self._http.values(), *closed_http]:
            flow.finish()
            confirmed += [HTTP_LABEL] * flow.confirmed
            possible += [HTTP_HINT] * flow.possible
        for flow in [*self._telnet.values(), *closed_telnet]:
            flow.cancel()
            confirmed += [TELNET_LABEL] * flow.confirmed
            if flow.unresolved and not flow.confirmed:
                possible.append(TELNET_HINT)
        return confirmed, possible
