"""PCAP / PCAPNG analysis (file-based; no live capture, no injection)."""
from __future__ import annotations

import logging
import struct
from collections import defaultdict
from pathlib import Path

from core.config import DEAUTH_FLOOD_THRESHOLD, MAX_PCAP_BYTES, MAX_PCAP_PACKETS
from core.logger import get_logger
from core.models import (Finding, FindingKind, ModuleResult, Origin,
                         Severity)
from wireless.security_checker import assess_security

logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
from scapy.all import (ARP, TCP, Dot11, Dot11Beacon, Dot11Deauth,  # noqa: E402
                       Dot11Disas, Dot11Elt, Dot11ProbeResp, EAPOL, IP, Raw,
                       PcapReader)

log = get_logger()
MODULE = "Wireless - PCAP Analysis"

CIPHERS = {1: "WEP40", 2: "TKIP", 4: "CCMP", 5: "WEP104", 8: "GCMP",
           9: "GCMP-256", 10: "CCMP-256"}
AKMS = {1: "802.1X", 2: "PSK", 3: "FT-802.1X", 4: "FT-PSK",
        5: "802.1X-SHA256", 6: "PSK-SHA256", 8: "SAE", 9: "FT-SAE",
        18: "OWE"}
CLEARTEXT_PORTS = {21: "FTP", 23: "Telnet", 80: "HTTP", 110: "POP3",
                   143: "IMAP"}


def _parse_rsn_body(body: bytes, offset: int = 0) -> dict | None:
    """Parse RSN/WPA information-element body.  `offset` skips the 4-byte
    vendor header for the WPA(v1) element."""
    try:
        b = body[offset:]
        pos = 2  # version
        pos += 4  # group cipher
        n_pair = struct.unpack_from("<H", b, pos)[0]
        pos += 2
        pairwise = {CIPHERS.get(b[pos + 4 * i + 3], f"type{b[pos + 4 * i + 3]}")
                    for i in range(n_pair)}
        pos += 4 * n_pair
        n_akm = struct.unpack_from("<H", b, pos)[0]
        pos += 2
        akm = {AKMS.get(b[pos + 4 * i + 3], f"type{b[pos + 4 * i + 3]}")
               for i in range(n_akm)}
        pos += 4 * n_akm
        caps = struct.unpack_from("<H", b, pos)[0] if len(b) >= pos + 2 else 0
        return {"pairwise": pairwise, "akm": akm,
                "mfpc": bool(caps & 0x80), "mfpr": bool(caps & 0x40)}
    except (struct.error, IndexError):
        return None


def classify_ap(pkt) -> dict:
    """Derive security info from a beacon / probe response."""
    layer = pkt[Dot11Beacon] if pkt.haslayer(Dot11Beacon) \
        else pkt[Dot11ProbeResp]
    # Fixed params: timestamp(8) + interval(2) + capability(2, little endian)
    cap = struct.unpack_from("<H", bytes(layer), 10)[0]
    privacy = bool(cap & 0x0010)
    ssid, rsn, wpa = "", None, None
    elt = pkt.getlayer(Dot11Elt)
    while elt is not None and isinstance(elt, Dot11Elt):
        if elt.ID == 0:
            ssid = elt.info.decode("utf-8", "replace")
        elif elt.ID == 48:
            rsn = _parse_rsn_body(bytes(elt.info))
        elif elt.ID == 221 and bytes(elt.info[:4]) == b"\x00\x50\xf2\x01":
            wpa = _parse_rsn_body(bytes(elt.info), offset=4)
        elt = elt.payload.getlayer(Dot11Elt)

    ciphers: set[str] = set()
    pmf = None
    if rsn:
        akm = rsn["akm"]
        ciphers |= rsn["pairwise"]
        if "OWE" in akm:
            proto = "OWE"
        elif "SAE" in akm and (akm & {"PSK", "PSK-SHA256", "FT-PSK"}):
            proto = "WPA2/WPA3-Personal"
        elif "SAE" in akm or "FT-SAE" in akm:
            proto = "WPA3-Personal"
        elif akm & {"802.1X", "FT-802.1X", "802.1X-SHA256"}:
            proto = "WPA2-Enterprise"
        else:
            proto = "WPA2-Personal"
        pmf = ("required" if rsn["mfpr"] else
               "capable" if rsn["mfpc"] else "none")
    elif wpa:
        proto = "WPA"
        ciphers |= wpa["pairwise"]
    elif privacy:
        proto = "WEP"
    else:
        proto = "Open"
    return {"ssid": ssid, "protocol": proto, "ciphers": ciphers, "pmf": pmf}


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


def analyze_pcap(path: str | Path) -> ModuleResult:
    p = validate_pcap(path)
    res = ModuleResult(MODULE, p.name)
    aps: dict[str, dict] = {}
    counts = defaultdict(int)
    arp_map: dict[str, set[str]] = defaultdict(set)
    cleartext: dict[str, int] = defaultdict(int)
    credentials: list[tuple[str, str]] = []
    total = 0
    truncated = False

    try:
        reader = PcapReader(str(p))
    except Exception as exc:  # scapy raises varied exceptions
        raise ValueError(f"Could not parse capture: {exc}") from exc
    with reader:
        for pkt in reader:
            total += 1
            if total > MAX_PCAP_PACKETS:
                truncated = True
                total -= 1
                break
            if pkt.haslayer(Dot11):
                counts["dot11"] += 1
                if pkt.haslayer(Dot11Beacon) or pkt.haslayer(Dot11ProbeResp):
                    bssid = pkt[Dot11].addr3 or "unknown"
                    aps.setdefault(bssid, classify_ap(pkt))
                if pkt.haslayer(Dot11Deauth):
                    counts["deauth"] += 1
                if pkt.haslayer(Dot11Disas):
                    counts["disassoc"] += 1
                if pkt[Dot11].FCfield & 0x40:
                    counts["protected_data"] += 1
            if pkt.haslayer(EAPOL):
                counts["eapol"] += 1
            if pkt.haslayer(ARP) and pkt[ARP].op == 2:
                arp_map[pkt[ARP].psrc].add(pkt[ARP].hwsrc.lower())
            if pkt.haslayer(TCP) and pkt.haslayer(IP):
                tcp = pkt[TCP]
                port = next((x for x in (tcp.dport, tcp.sport)
                             if x in CLEARTEXT_PORTS), None)
                if port is not None:
                    cleartext[CLEARTEXT_PORTS[port]] += 1
                    if pkt.haslayer(Raw):
                        data = bytes(pkt[Raw].load)
                        low = data.lower()
                        if port == 21 and low.startswith(b"pass "):
                            credentials.append(("FTP", "PASS command"))
                        elif b"authorization: basic" in low:
                            credentials.append(("HTTP", "Basic auth header"))
                        elif port == 23 and b"password" in low:
                            credentials.append(("Telnet", "password prompt"))

    res.details.update({
        "total_packets": total, "truncated": truncated,
        "dot11_frames": counts["dot11"], "eapol_frames": counts["eapol"],
        "deauth_frames": counts["deauth"],
        "disassoc_frames": counts["disassoc"],
        "access_points": {b: {**a, "ciphers": sorted(a["ciphers"])}
                          for b, a in aps.items()},
        "cleartext_packets": dict(cleartext),
    })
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
    if counts["dot11"] == 0:
        res.checks_performed += 1
        res.findings.append(Finding(
            MODULE, "802.11 checks cannot be performed", Severity.INFO,
            Origin.INCONCLUSIVE,
            "The capture contains no 802.11 frames (typical of captures "
            "taken on a normal Windows adapter). Beacon, encryption, "
            "deauthentication and handshake checks require a monitor-mode "
            "capture.",
            recommendation="Capture on a monitor-mode capable adapter "
                           "(on networks you own/are authorised to test)."))
    else:
        res.checks_performed += 1
        if not aps:
            res.findings.append(Finding(
                MODULE, "No beacon/probe-response frames", Severity.INFO,
                Origin.INCONCLUSIVE,
                "Encryption type of access points could not be determined "
                "because no beacon or probe-response frames were present."))
        for bssid, ap in aps.items():
            res.checks_performed += 1
            for a in assess_security(ap["protocol"], ap["ciphers"],
                                     ap["pmf"]):
                res.findings.append(Finding(
                    MODULE, f"{a.title} [{ap['ssid'] or 'hidden'}]",
                    a.severity, Origin.FILE, a.description,
                    evidence=f"BSSID={bssid}; protocol={ap['protocol']}; "
                             f"ciphers={sorted(ap['ciphers'])}; "
                             f"PMF={ap['pmf']}",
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
    res.checks_performed += 1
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
