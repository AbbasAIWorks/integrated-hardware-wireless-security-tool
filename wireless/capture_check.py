"""Structural check of PCAP / PCAPNG files (standard library only).

Scapy's readers end quietly on a cut or broken file and skip some blocks, so
a partial read looks like a complete one. This walks record and block headers
only: it decodes no packet and never rejects a file, it just reports what a
full analysis cannot cover.

Categories
* incomplete  - the file ends inside a header, record or block.
* damaged     - a structure contradicts the format.
* unsupported - well formed, but this tool (or its reader) cannot analyse it.
* snaplen_cut - packets the capture itself stored only in part (not damage).

It also tells the analyzer which of the reader's packets must not be analysed
(`skip`) and after which one to stop (`stop_after`).
"""
from __future__ import annotations

import os
import struct
from dataclasses import dataclass, field
from typing import BinaryIO

from scapy.all import conf

# Link types whose Scapy decoder leads to protocols this tool analyses:
# loopback, Ethernet, PPP/HDLC, raw IP, 802.11, Linux cooked, Prism,
# radiotap, PPI, IPv4, IPv6.
SUPPORTED_LINKTYPES = frozenset({0, 1, 9, 12, 23, 31, 50, 51, 101, 105, 108,
                                 113, 119, 127, 144, 192, 204, 228, 229, 276})

_PCAP_MAGIC = {b"\xd4\xc3\xb2\xa1": "<", b"\x4d\x3c\xb2\xa1": "<",
               b"\xa1\xb2\xc3\xd4": ">", b"\xa1\xb2\x3c\x4d": ">"}
_SHB, _IDB, _OLD_PACKET, _SIMPLE_PACKET, _ENHANCED_PACKET = (
    0x0A0D0D0A, 1, 2, 3, 6)
_MAX_RECORD = 262_144            # libpcap's largest snapshot length
_READER_LIMIT = 65_535           # Scapy keeps at most this much per packet
_MAX_BLOCK = 16 * 1024 * 1024
_MAX_NOTES = 5


@dataclass
class CaptureCheck:
    incomplete: list[str] = field(default_factory=list)
    damaged: list[str] = field(default_factory=list)
    unsupported: list[str] = field(default_factory=list)
    packets: int = 0             # records the reader is expected to return
    snaplen_cut: int = 0
    oversized: int = 0           # longer than the reader keeps
    stop_after: int | None = None    # analyse no packet beyond this many
    skip: set[int] = field(default_factory=set)  # 1-based reader positions
    malformed: int = 0           # skipped: the packet block is wrong
    misread: int = 0             # skipped: the reader would decode it wrongly

    @staticmethod
    def note(notes: list[str], text: str) -> None:
        """Keep a few distinct messages so that evidence stays bounded."""
        if text not in notes and len(notes) < _MAX_NOTES:
            notes.append(text)

    def stop(self, reason: str, notes: list[str] | None = None) -> None:
        """Nothing after this point can be trusted: the next boundary is
        unknown, or the reader cannot continue. Always recorded, as damage
        unless another category is given."""
        (self.damaged if notes is None else notes).append(reason)
        self.stop_after = self.packets

    def leave_out(self) -> None:
        """A record the reader returns but that must not be analysed."""
        self.packets += 1
        self.skip.add(self.packets)

    def count(self, captured: int, original: int) -> None:
        if not captured:                 # nothing stored: the reader would
            self.leave_out()             # make up a packet from no bytes
            self.snaplen_cut += original > 0
            return
        self.packets += 1
        self.snaplen_cut += captured < original
        self.oversized += captured > _READER_LIMIT

    def linktype(self, value: int) -> None:
        if value not in SUPPORTED_LINKTYPES or value not in conf.l2types.num2layer:
            self.note(self.unsupported, f"link type {value} is not supported")


def inspect_capture(fh: BinaryIO, max_packets: int) -> CaptureCheck:
    """Check the open capture `fh` from its start. Stops after `max_packets`
    packets (the analysis limit, which is reported separately)."""
    size = fh.seek(0, os.SEEK_END)
    fh.seek(0)
    magic = fh.read(4)
    check = CaptureCheck()
    if magic in _PCAP_MAGIC:
        _check_pcap(fh, size, _PCAP_MAGIC[magic], max_packets, check)
    elif magic == b"\x0a\x0d\x0d\x0a":       # a PCAPNG must start with an SHB
        fh.seek(0)
        _check_pcapng(fh, size, max_packets, check)
    else:
        check.note(check.damaged if len(magic) == 4 else check.incomplete,
                   "the file does not begin with a PCAP header or a PCAPNG "
                   "Section Header Block")
    return check


def _check_pcap(fh: BinaryIO, size: int, endian: str, max_packets: int,
                check: CaptureCheck) -> None:
    header = fh.read(20)
    if len(header) < 20:
        check.stop("the file header is cut short", check.incomplete)
        return
    major = struct.unpack_from(endian + "H", header)[0]
    if major != 2:
        check.stop(f"PCAP version {major} is not supported", check.unsupported)
        return
    check.linktype(struct.unpack_from(endian + "I", header, 16)[0])
    while check.packets < max_packets:
        record = fh.read(16)
        if not record:
            return
        number = check.packets + 1
        if len(record) < 16:
            check.stop(f"the file ends inside the header of record {number}",
                       check.incomplete)
            return
        captured, original = struct.unpack_from(endian + "II", record, 8)
        end = fh.tell() + captured
        if captured > _MAX_RECORD:
            # A PCAP record has nothing to confirm its length against.
            check.stop(f"record {number} declares an impossible length "
                       f"({captured} bytes)")
            return
        if end > size:
            check.stop(f"the file ends inside packet record {number}",
                       check.incomplete)
            return
        check.count(captured, original)
        fh.seek(end)


def _check_pcapng(fh: BinaryIO, size: int, max_packets: int,
                  check: CaptureCheck) -> None:
    endian = "<"
    interfaces: list[tuple[int, int]] = []   # this section: (linktype, snaplen)
    seen: list[tuple[int, int]] = []       # all sections, as the reader has it
    while check.packets < max_packets:
        start = fh.tell()
        head = fh.read(8)
        if not head:
            return
        if len(head) < 8:
            check.stop("the file ends inside a block header", check.incomplete)
            return
        kind = struct.unpack_from(endian + "I", head)[0]
        minimum = 12
        if kind == _SHB:
            order = fh.read(4)
            if order == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif order == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                reason = f"unreadable section header at offset {start}"
                check.stop(reason,
                           check.incomplete if len(order) < 4 else None)
                return
            interfaces, minimum = [], 28
        length = struct.unpack_from(endian + "I", head, 4)[0]
        if length < minimum or length > _MAX_BLOCK:
            check.stop(f"invalid block length {length} at offset {start}")
            return
        if length % 4:
            check.stop(f"block length {length} at offset {start} is not a "
                       "multiple of 4")
            return
        end = start + length
        if end > size:
            check.stop(f"the file ends inside the block at offset {start}",
                       check.incomplete)
            return
        fh.seek(end - 4)
        if struct.unpack(endian + "I", fh.read(4))[0] != length:
            check.stop(f"block lengths disagree at offset {start}")
            return
        fh.seek(start + 8)
        body = length - 12
        if kind == _SHB:
            fh.seek(start + 12)
            major = struct.unpack(endian + "H", fh.read(2))[0]
            if major != 1:
                check.stop(f"PCAPNG version {major} is not supported",
                           check.unsupported)
                return
        elif kind == _IDB:
            if body < 8:
                check.stop(f"interface block too short at offset {start}")
                return
            link, _, snaplen = struct.unpack(endian + "HHI", fh.read(8))
            interfaces.append((link, snaplen))
            seen.append((link, snaplen))
        elif kind in (_ENHANCED_PACKET, _OLD_PACKET, _SIMPLE_PACKET):
            if not _check_packet(fh, kind, body, endian, interfaces, seen,
                                 check):
                return
        fh.seek(end)


def _check_packet(fh: BinaryIO, kind: int, body: int, endian: str,
                  interfaces: list, seen: list, check: CaptureCheck) -> bool:
    """One packet block. False if the reader cannot continue past it."""
    fixed = 4 if kind == _SIMPLE_PACKET else 20
    if body < fixed:
        check.stop("a packet block is too short")
        return False
    data = fh.read(fixed)
    if kind == _SIMPLE_PACKET:
        number, original = 0, struct.unpack(endian + "I", data)[0]
        captured = None
    else:
        number = struct.unpack_from(
            endian + ("I" if kind == _ENHANCED_PACKET else "H"), data)[0]
        captured, original = struct.unpack_from(endian + "II", data, 12)
    if number >= len(interfaces):
        check.note(check.damaged,
                   "a packet block has no Interface Description Block"
                   if not interfaces else
                   f"a packet block names unknown interface {number}")
        if number < len(seen):    # the reader still returns it: wrong
            check.malformed += 1
            check.leave_out()
        return True
    link, snaplen = interfaces[number]
    check.linktype(link)
    # The reader numbers interfaces across sections and uses the earlier one.
    reader_link, reader_snaplen = seen[number]
    wrong = reader_link != link
    if captured is None:                               # simple packet block
        captured = min(original, snaplen) if snaplen else original
        wrong = wrong or min(original, reader_snaplen) != captured
    if captured > body - fixed:
        check.note(check.damaged,
                   "a packet block declares more data than it holds")
        check.malformed += 1
        check.leave_out()
    elif wrong:
        check.note(check.unsupported,
                   "the reader would decode some packets with another "
                   "interface's link type or snapshot length")
        check.misread += 1
        check.leave_out()
    else:
        check.count(captured, original)
    return True
