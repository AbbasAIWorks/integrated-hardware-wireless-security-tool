"""PCAP / PCAPNG analysis (file-based; no live capture, no injection)."""
from __future__ import annotations

import logging
import struct
import zlib
from collections import defaultdict
from pathlib import Path

from core.config import DEAUTH_FLOOD_THRESHOLD, MAX_PCAP_BYTES, MAX_PCAP_PACKETS
from core.logger import get_logger
from core.models import (Finding, FindingKind, ModuleResult, Origin,
                         Severity)
from wireless import ie_parser
from wireless.capture_check import CaptureCheck, inspect_capture
from wireless.credential_detector import CredentialDetector
from wireless.ie_parser import SecurityInfo, classify_security, parse_rsn
from wireless.security_checker import assess_security

logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
from scapy.all import (ARP, TCP, CookedLinux, Dot11, Dot11Beacon,  # noqa: E402
                       Dot11Deauth, Dot11Disas, Dot11FCS, Dot11ProbeResp,
                       Dot1Q, EAPOL, Ether, IP, IPv6, Raw, RadioTap,
                       PcapReader, SNAP, conf)
try:  # QoS data frames carry an extra layer before the (encrypted) payload
    from scapy.all import Dot11QoS  # noqa: E402
except ImportError:  # pragma: no cover - very old Scapy
    Dot11QoS = None

log = get_logger()
MODULE = "Wireless - PCAP Analysis"

# Suite tables now live in wireless.ie_parser (names kept for compatibility).
CIPHERS = ie_parser.CIPHERS
AKMS = ie_parser.AKMS
CLEARTEXT_PORTS = {21: "FTP", 23: "Telnet", 80: "HTTP", 110: "POP3",
                   143: "IMAP"}


def _parse_rsn_body(body: bytes, offset: int = 0) -> dict | None:
    """Compatibility wrapper around `ie_parser.parse_rsn`: returns the old
    dict form, or None if the element is malformed. `offset=4` parses a
    WPA(v1) vendor element body (the 4-byte OUI+type header is skipped)."""
    info = parse_rsn(body[offset:], wpa1=bool(offset))
    if info.error:
        return None
    return {"pairwise": info.pairwise, "akm": info.akm,
            "mfpc": info.mfpc, "mfpr": info.mfpr}


# Layers whose protocol field can announce ARP, with that field's name.
_ETHERTYPE_FIELDS = ((Ether, "type"), (Dot1Q, "type"),
                     (CookedLinux, "proto"), (SNAP, "code"))


def _announces_arp(pkt) -> bool:
    """True for a decoded ARP layer, or an ARP EtherType that Scapy could
    not decode (truncated, or impossible address lengths)."""
    if pkt.haslayer(ARP):
        return True
    return any(pkt.haslayer(layer) and getattr(pkt[layer], name) == 0x0806
               for layer, name in _ETHERTYPE_FIELDS)


def _is_ipv4_ethernet_arp(arp) -> bool:
    """Only this shape gives `str` addresses; others decode as `bytes`."""
    return (arp.hwtype == 1 and arp.ptype == 0x0800
            and arp.hwlen == 6 and arp.plen == 4)


def _fcs_matches(frame: bytes) -> bool:
    """True if the last 4 bytes of an 802.11 MAC frame are its CRC-32."""
    # 24-byte management header + 4-byte FCS; the FCS is little endian.
    return (len(frame) >= 28
            and struct.pack("<I", zlib.crc32(frame[:-4])) == frame[-4:])


def _check_fcs(pkt, body: bytes,
               truncated: bool) -> tuple[bytes, str | None, str | None]:
    """Verify the FCS of a management frame.

    Returns ``(body, note, failure)``: `body` without any verified FCS, an
    optional note, and the reason the frame must not be trusted (or None)."""
    flags = pkt[RadioTap].Flags if pkt.haslayer(RadioTap) else None
    if flags is not None and flags.badFCS:
        return body, None, "frame failed FCS check (flagged bad by capture)"
    dot11 = pkt[Dot11]
    announced = (isinstance(dot11, Dot11FCS)
                 or bool(flags is not None and flags.FCS))
    if truncated:                       # the real FCS was not captured
        note = "FCS not verified: frame truncated" if announced else None
        return body, note, None
    frame = bytes(getattr(dot11, "original", None) or b"")  # no radiotap
    valid = _fcs_matches(frame)
    if announced and not valid:
        return body, None, "frame failed FCS check (announced FCS is wrong)"
    # Scapy has already removed the FCS from the body of a Dot11FCS frame.
    if (valid and not isinstance(dot11, Dot11FCS)
            and frame.endswith(body) and len(body) >= 4):
        return body[:-4], "verified FCS removed", None
    return body, None, None


def classify_ap(pkt) -> dict:
    """Derive security info from a beacon / probe response.

    Decisions come from the raw frame bytes (see `wireless.ie_parser`), not
    from Scapy's information-element layers."""
    layer = pkt[Dot11Beacon] if pkt.haslayer(Dot11Beacon) \
        else pkt[Dot11ProbeResp]
    raw = bytes(getattr(layer, "original", None) or bytes(layer))
    wirelen = getattr(pkt, "wirelen", None)
    truncated = bool(wirelen and wirelen > len(getattr(pkt, "original", b"")
                                               or b"") > 0)
    raw, fcs_note, fcs_failure = _check_fcs(pkt, raw, truncated)
    # Fixed params: timestamp(8) + interval(2) + capability(2, little endian)
    if len(raw) < 12:
        sec = SecurityInfo(reason="frame too short for the fixed parameters"
                                  f" ({len(raw)} of 12 bytes)",
                           ie_complete=False)
    else:
        privacy = bool(struct.unpack_from("<H", raw, 10)[0] & 0x0010)
        sec = classify_security(raw[12:], privacy, truncated=truncated)
    if fcs_failure:
        # Any byte may be wrong: keep only the SSID label, give no verdict.
        sec = SecurityInfo(ssid=sec.ssid, reason=fcs_failure,
                           ie_complete=False)
    if fcs_note:
        sec.notes.append(fcs_note)
    return {"ssid": sec.ssid, "protocol": sec.protocol,
            "ciphers": sec.ciphers, "pmf": sec.pmf,
            "akm": sec.akm, "group_cipher": sec.group_cipher,
            "status": sec.status, "reason": sec.reason,
            "wpa1_also": sec.wpa1_also, "ie_complete": sec.ie_complete,
            "notes": sec.notes}


def _wep_data_bssid(pkt) -> str | None:
    """BSSID of a protected data frame that carries a WEP-style IV (the
    ExtIV bit of the key-id byte is clear; TKIP/CCMP set it), else None."""
    d = pkt[Dot11]
    fc = int(d.FCfield)
    if d.type != 2 or not fc & 0x40:
        return None
    body = d.payload
    while Dot11QoS is not None and isinstance(body, Dot11QoS):
        body = body.payload
    data = bytes(getattr(body, "original", None) or bytes(body))
    if len(data) < 8 or data[3] & 0x20:
        return None
    ds = fc & 0x03
    return {0: d.addr3, 1: d.addr1, 2: d.addr2}.get(ds)


def validate_pcap(path: str | Path) -> Path:
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"File not found: {p}")
    size = p.stat().st_size
    if size == 0:
        raise ValueError("File is empty.")
    if size > MAX_PCAP_BYTES:
        raise ValueError(f"File too large ({size} bytes).")
    with open(p, "rb") as fh:
        magic = fh.read(4)
    valid = {b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1",
             b"\xa1\xb2\x3c\x4d", b"\x0a\x0d\x0d\x0a"}
    if magic not in valid:
        raise ValueError("Not a valid PCAP/PCAPNG file (bad magic number).")
    return p


def _integrity_findings(res: ModuleResult, check: CaptureCheck,
                        errors: list[str], limit_reached: bool) -> None:
    """Report, by cause, everything that makes the analysis partial."""
    cut = check.snaplen_cut
    damaged = check.damaged + ([
        f"{check.malformed} malformed packet block(s) not analysed"]
        if check.malformed else [])
    unsupported = check.unsupported + ([
        f"{check.misread} packet(s) not analysed"] if check.misread else [])
    res.details["capture_integrity"] = {
        "complete": not (check.incomplete or check.damaged or
                         check.unsupported or errors or cut or limit_reached),
        "incomplete": check.incomplete, "damaged": damaged,
        "unsupported": unsupported,
        "snaplen_truncated_packets": cut, "analysis_errors": errors}
    partial = (" Results cover only what could be read; a missing finding "
               "does not show that there is no problem.")
    for title, reasons, description, advice in (
            ("Capture file is incomplete", check.incomplete,
             "The file ends before its last structure is complete, for "
             "example after an interrupted capture or copy.",
             "Copy or capture the file again."),
            ("Capture file has structural errors", damaged,
             "Parts of the file contradict the capture format.",
             "Obtain an undamaged copy or capture again."),
            ("Unsupported capture content", unsupported,
             "The file contains content this tool cannot analyse. This does "
             "not mean the file is damaged.",
             "Convert or capture with a supported link type."),
            ("Snaplen-truncated packets", [
                f"{cut} packet(s) stored shorter than sent"] if cut else [],
             "The capture kept only the start of some packets. This is a "
             "capture setting, not file damage.",
             "Capture with a full snapshot length (snaplen)."),
            ("Some packets could not be analysed", errors,
             "Reading or decoding failed for part of the capture.",
             "Inspect the capture in an authorised packet viewer.")):
        if reasons:
            res.findings.append(Finding(
                MODULE, title, Severity.INFO, Origin.INCONCLUSIVE,
                description + partial, evidence="; ".join(reasons),
                recommendation=advice))


def analyze_pcap(path: str | Path) -> ModuleResult:
    p = validate_pcap(path)
    res = ModuleResult(MODULE, p.name)
    aps: dict[str, dict] = {}
    counts = defaultdict(int)
    arp_map: dict[str, set[str]] = defaultdict(set)
    cleartext: dict[str, int] = defaultdict(int)
    wep_frames: dict[str, int] = defaultdict(int)
    credentials: list[tuple[str, str]] = []
    detector = CredentialDetector()      # HTTP Basic and Telnet
    arp_skipped = 0
    ipv6 = 0
    total = 0                  # packets analysed
    read = 0                   # packets returned by the reader
    truncated = False

    read_error = None
    failed: dict[str, int] = defaultdict(int)    # exception type -> packets
    undecoded = 0

    # One handle, owned here, so it is closed on every path (also when the
    # reader's constructor fails).
    with open(p, "rb") as fh:
        check = inspect_capture(fh, MAX_PCAP_PACKETS)
        fh.seek(0)
        try:
            reader = PcapReader(fh)
        except Exception as exc:  # scapy raises varied exceptions
            raise ValueError(f"Could not parse capture: {exc}") from exc
        with reader:
            packets = iter(reader)
            while read != check.stop_after:
                try:
                    pkt = next(packets)
                except StopIteration:
                    break
                except MemoryError:
                    raise
                except Exception as exc:
                    read_error = type(exc).__name__
                    break
                read += 1
                if read > MAX_PCAP_PACKETS:
                    truncated = True
                    break
                if read in check.skip:       # malformed or wrongly decoded
                    continue
                total += 1
                if pkt.__class__ is conf.raw_layer:
                    undecoded += 1
                try:
                    if pkt.haslayer(Dot11):
                        counts["dot11"] += 1
                        if pkt.haslayer(Dot11Beacon) or pkt.haslayer(Dot11ProbeResp):
                            bssid = pkt[Dot11].addr3 or "unknown"
                            known = aps.get(bssid)
                            if known is None or known["status"] == "unknown":
                                # A later, readable frame may replace an unreadable
                                # (e.g. snaplen-truncated) first frame.
                                new = classify_ap(pkt)
                                if known is None or new["status"] != "unknown":
                                    aps[bssid] = new
                        if pkt.haslayer(Dot11Deauth):
                            counts["deauth"] += 1
                        if pkt.haslayer(Dot11Disas):
                            counts["disassoc"] += 1
                        if pkt[Dot11].FCfield & 0x40:
                            counts["protected_data"] += 1
                            wep_bssid = _wep_data_bssid(pkt)
                            if wep_bssid:
                                wep_frames[wep_bssid.lower()] += 1
                    if pkt.haslayer(EAPOL):
                        counts["eapol"] += 1
                    if _announces_arp(pkt):
                        arp = pkt.getlayer(ARP)
                        if arp is None or not _is_ipv4_ethernet_arp(arp):
                            arp_skipped += 1
                        elif arp.op == 2:
                            arp_map[arp.psrc].add(arp.hwsrc.lower())
                    if pkt.haslayer(IPv6):
                        ipv6 += 1
                    if pkt.haslayer(TCP) and pkt.haslayer(IP):
                        tcp = pkt[TCP]
                        port = next((x for x in (tcp.dport, tcp.sport)
                                     if x in CLEARTEXT_PORTS), None)
                        if port is not None:
                            cleartext[CLEARTEXT_PORTS[port]] += 1
                            detector.observe(pkt)
                            if pkt.haslayer(Raw):
                                data = bytes(pkt[Raw].load)
                                low = data.lower()
                                # Only the client sends PASS; a server
                                # reply starting "pass " is not a password.
                                if (tcp.dport == 21 and low.startswith(b"pass ")
                                        and data[5:].strip()):
                                    credentials.append(("FTP", "PASS command"))
                except MemoryError:
                    raise
                except Exception as exc:
                    # Only the type is kept: a message could quote payload.
                    failed[type(exc).__name__] += 1

    errors = []
    if read_error:
        errors.append(f"the reader failed after packet {read} ({read_error})")
    elif read < check.packets and not truncated:
        errors.append(f"the reader stopped after {read} of {check.packets} "
                      "packet record(s)")
    for name, n in sorted(failed.items()):
        errors.append(f"{n} packet(s) raised {name} during analysis")
    if undecoded and not check.unsupported:
        errors.append(f"{undecoded} packet(s) could not be decoded")
    if check.oversized:
        errors.append(f"{check.oversized} packet(s) were longer than the "
                      "reader keeps")
    if errors:
        log.warning("Capture only partly analysed: %s", "; ".join(errors))

    confirmed, possible = detector.results()
    credentials += confirmed

    res.details.update({
        "total_packets": total, "truncated": truncated,
        "dot11_frames": counts["dot11"], "eapol_frames": counts["eapol"],
        "deauth_frames": counts["deauth"],
        "disassoc_frames": counts["disassoc"],
        "access_points": {
            b: {**a, "ciphers": sorted(a["ciphers"]),
                "akm": sorted(a["akm"])} for b, a in aps.items()},
        "cleartext_packets": dict(cleartext),
    })
    _integrity_findings(res, check, errors, truncated)
    res.findings.append(Finding(
        MODULE, "Capture profile", Severity.INFO, Origin.FILE,
        f"Parsed {total} packet(s): {counts['dot11']} 802.11 frame(s), "
        f"{len(aps)} access point(s), {counts['eapol']} EAPOL frame(s).",
        evidence=f"file={p.name}; truncated={truncated}"))
    if truncated:
        res.findings.append(Finding(
            MODULE, "Analysis truncated", Severity.INFO, Origin.INCONCLUSIVE,
            f"Only the first {MAX_PCAP_PACKETS} packets were analyzed."))

    # --- 802.11 checks -------------------------------------------------
    # Never say a frame type is absent when part of the file was not analysed.
    partial = not res.details["capture_integrity"]["complete"]
    if counts["dot11"] == 0:
        res.checks_performed += 1
        res.findings.append(Finding(
            MODULE, "802.11 checks cannot be performed", Severity.INFO,
            Origin.INCONCLUSIVE,
            ("No 802.11 frames were analysed, and the capture was only partly "
             "analysed, so it may contain some. " if partial else "") +
            ("" if partial else
             "The capture contains no 802.11 frames (typical of captures "
            "taken on a normal Windows adapter). Beacon, encryption, "
            "deauthentication and handshake checks require a monitor-mode "
            "capture."),
            recommendation="Capture on a monitor-mode capable adapter "
                           "(on networks you own/are authorised to test)."))
    else:
        res.checks_performed += 1
        if not aps:
            res.findings.append(Finding(
                MODULE, "No beacon/probe-response frames", Severity.INFO,
                Origin.INCONCLUSIVE,
                "Encryption type of access points could not be determined "
                "because no beacon or probe-response frames were "
                + ("analysed (the capture is partial)." if partial
                   else "present.")))
        for bssid, ap in aps.items():
            res.checks_performed += 1
            label = ap["ssid"] or "hidden"
            if ap["status"] == "unknown":
                res.findings.append(Finding(
                    MODULE, f"Security configuration could not be "
                            f"determined [{label}]",
                    Severity.INFO, Origin.INCONCLUSIVE,
                    "The beacon/probe-response information elements are "
                    "malformed, truncated or incomplete, so the network's "
                    "security protocol could not be established. No "
                    "security verdict is given (this is not a WEP or Open "
                    "finding).",
                    evidence=f"BSSID={bssid}; reason={ap['reason']}",
                    recommendation="Re-capture with a full snapshot length "
                                   "(snaplen) and inspect the access "
                                   "point manually."))
                continue
            n_wep = wep_frames.get(bssid.lower(), 0)
            evidence = (f"BSSID={bssid}; protocol={ap['protocol']}; "
                        f"ciphers={sorted(ap['ciphers'])}; "
                        f"PMF={ap['pmf']}")
            if ap["group_cipher"]:
                evidence += f"; group={ap['group_cipher']}"
            if ap["akm"]:
                evidence += f"; AKM={sorted(ap['akm'])}"
            if ap["protocol"] == "WEP":
                evidence += f"; wep_data_frames={n_wep}"
            for a in assess_security(ap["protocol"], ap["ciphers"],
                                     ap["pmf"],
                                     group_cipher=ap["group_cipher"],
                                     wpa1_also=ap["wpa1_also"],
                                     wep_confirmed=n_wep > 0):
                res.findings.append(Finding(
                    MODULE, f"{a.title} [{label}]",
                    a.severity, Origin.FILE, a.description,
                    evidence=evidence,
                    recommendation=a.recommendation,
                    kind=a.kind))
        res.checks_performed += 1
        mgmt = counts["deauth"] + counts["disassoc"]
        if mgmt >= DEAUTH_FLOOD_THRESHOLD:
            res.findings.append(Finding(
                MODULE, "Suspicious pattern: many deauth/disassoc frames",
                Severity.MEDIUM, Origin.FILE,
                "A high number of deauthentication/disassociation frames "
                "can indicate a deauth attack, but may also be normal "
                "roaming or interference. This is an indicator, not a "
                "confirmed attack.",
                evidence=f"deauth={counts['deauth']}, "
                         f"disassoc={counts['disassoc']} "
                         f"(threshold {DEAUTH_FLOOD_THRESHOLD})",
                recommendation="Enable 802.11w (PMF) and investigate the "
                               "source of the frames.",
                kind=FindingKind.INDICATOR))
        res.checks_performed += 1
        if counts["eapol"]:
            res.findings.append(Finding(
                MODULE, "EAPOL handshake frames present", Severity.INFO,
                Origin.FILE,
                "WPA/WPA2 handshake frames are visible. With a weak "
                "pre-shared key a captured handshake allows offline "
                "guessing. The tool cannot judge key strength.",
                evidence=f"{counts['eapol']} EAPOL frame(s)",
                recommendation="Use a long random passphrase or WPA3-SAE."))

    # --- IP-layer checks (work on any capture) -------------------------
    res.checks_performed += 1
    for proto, n in sorted(cleartext.items()):
        sev = Severity.LOW if proto == "HTTP" else Severity.MEDIUM
        res.findings.append(Finding(
            MODULE, f"Cleartext protocol observed: {proto}", sev,
            Origin.FILE,
            f"{proto} traffic is unencrypted and can be read by anyone who "
            "can capture it.", evidence=f"{n} packet(s)",
            recommendation="Use the encrypted equivalent (SSH, HTTPS, "
                           "FTPS/SFTP, POP3S/IMAPS).",
            kind=FindingKind.INDICATOR))
    if credentials:
        kinds = sorted({f"{p} ({d})" for p, d in credentials})
        res.findings.append(Finding(
            MODULE, "Credentials exposed in cleartext", Severity.HIGH,
            Origin.FILE,
            "Authentication data was sent without encryption. Values are "
            "deliberately not displayed.",
            evidence=f"{len(credentials)} occurrence(s): {', '.join(kinds)}",
            recommendation="Stop using cleartext authentication and rotate "
                           "affected credentials.", kind=FindingKind.CONFIRMED))
    if possible:
        kinds = sorted({f"{p} ({d})" for p, d in possible})
        res.findings.append(Finding(
            MODULE, "Possible cleartext credential exchange", Severity.MEDIUM,
            Origin.FILE,
            "Credential-related traffic was seen, but the capture does not "
            "show enough to confirm that a credential was sent. Values are "
            "not displayed.",
            evidence=f"{len(possible)} occurrence(s): {', '.join(kinds)}",
            recommendation="Review the session in an authorised packet "
                           "viewer and use encrypted protocols.",
            kind=FindingKind.INDICATOR))
    if ipv6:
        res.findings.append(Finding(
            MODULE, "IPv6 traffic not analysed", Severity.INFO,
            Origin.INCONCLUSIVE,
            "The cleartext protocol, credential and address conflict checks "
            "cover IPv4 and ARP only. A missing finding does not show that "
            "the IPv6 traffic is safe.",
            evidence=f"{ipv6} IPv6 packet(s)",
            recommendation="Inspect the IPv6 traffic in an authorised packet "
                           "viewer."))
    res.checks_performed += 1
    if arp_skipped:
        res.findings.append(Finding(
            MODULE, "Malformed or unsupported ARP packets skipped",
            Severity.INFO, Origin.INCONCLUSIVE,
            "Some ARP packets were truncated, malformed or not "
            "Ethernet/IPv4. They were left out of the ARP conflict check, so "
            "that check is incomplete.",
            evidence=f"{arp_skipped} ARP packet(s) skipped",
            recommendation="Inspect these packets in an authorised packet "
                           "viewer."))
    for ip, macs in arp_map.items():
        if len(macs) > 1:
            res.findings.append(Finding(
                MODULE, "Suspicious pattern: conflicting ARP replies",
                Severity.MEDIUM, Origin.FILE,
                "One IP address was claimed by multiple MAC addresses, "
                "which can indicate ARP spoofing (or a failover setup). "
                "Indicator only.",
                evidence=f"IP {ip} claimed by {sorted(macs)}",
                recommendation="Enable dynamic ARP inspection / static "
                               "ARP entries on critical hosts.",
                kind=FindingKind.INDICATOR))
    return res
