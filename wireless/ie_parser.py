"""Raw 802.11 information-element (IE) parsing and security classification.

Security decisions are made from the raw management-frame bytes, never from
Scapy's Dot11Elt layer chain: Scapy stops the chain at the first element it
cannot model, which hides every later element (including a valid RSN).

Classification is tri-state:

* ``recognized`` - a complete WPA/WPA2/WPA3/OWE/OSEN/WAPI element was parsed.
* ``inferred``   - the IE list is complete and holds no security element, so
                   the network is Open (Privacy bit clear) or *suspected* WEP
                   (Privacy bit set). This is an inference, not proof.
* ``unknown``    - malformed, truncated or incomplete data: never a verdict.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

OUI_RSN = b"\x00\x0f\xac"      # IEEE 802.11 cipher / AKM selectors
OUI_WPA = b"\x00\x50\xf2"      # Microsoft / WPA(v1)
OUI_WFA = b"\x50\x6f\x9a"      # Wi-Fi Alliance (OSEN, OWE transition, ...)

ID_SSID, ID_RSN, ID_WAPI, ID_VENDOR = 0, 48, 68, 221

CIPHERS = {0: "USE-GROUP", 1: "WEP40", 2: "TKIP", 4: "CCMP", 5: "WEP104",
           6: "BIP-CMAC-128", 8: "GCMP", 9: "GCMP-256", 10: "CCMP-256",
           11: "BIP-GMAC-128", 12: "BIP-GMAC-256", 13: "BIP-CMAC-256"}
WPA1_CIPHERS = {0: "USE-GROUP", 1: "WEP40", 2: "TKIP", 4: "CCMP",
                5: "WEP104"}
AKMS = {1: "802.1X", 2: "PSK", 3: "FT-802.1X", 4: "FT-PSK",
        5: "802.1X-SHA256", 6: "PSK-SHA256", 7: "TDLS", 8: "SAE",
        9: "FT-SAE", 10: "APPEAS", 11: "802.1X-SuiteB",
        12: "802.1X-SuiteB-192", 13: "FT-802.1X-SHA384",
        14: "FILS-SHA256", 15: "FILS-SHA384", 16: "FT-FILS-SHA256",
        17: "FT-FILS-SHA384", 18: "OWE", 19: "FT-PSK-SHA384",
        20: "PSK-SHA384", 24: "SAE-EXT-KEY", 25: "FT-SAE-EXT-KEY"}
WPA1_AKMS = {1: "802.1X", 2: "PSK"}

PSK_AKMS = {"PSK", "FT-PSK", "PSK-SHA256", "FT-PSK-SHA384", "PSK-SHA384"}
SAE_AKMS = {"SAE", "FT-SAE", "SAE-EXT-KEY", "FT-SAE-EXT-KEY"}
SUITE_B_AKMS = {"802.1X-SuiteB", "802.1X-SuiteB-192"}
ENTERPRISE_AKMS = {"802.1X", "FT-802.1X", "802.1X-SHA256",
                   "FT-802.1X-SHA384", "FILS-SHA256", "FILS-SHA384",
                   "FT-FILS-SHA256", "FT-FILS-SHA384"}


@dataclass
class IEWalk:
    """Result of walking an IE list."""
    elements: list[tuple[int, bytes]] = field(default_factory=list)
    complete: bool = True
    error: str | None = None


def walk_ies(data: bytes) -> IEWalk:
    """Split `data` into (id, body) elements, detecting malformed input.

    The walk is *complete* only if the elements consume the buffer exactly.
    `data` must not include an FCS: the caller, which sees the whole frame,
    verifies and removes it."""
    out = IEWalk()
    pos, n = 0, len(data)
    while pos < n:
        rem = n - pos
        if rem < 2:
            err = f"truncated IE header at offset {pos}"
        else:
            eid, length = data[pos], data[pos + 1]
            if pos + 2 + length <= n:
                out.elements.append((eid, bytes(data[pos + 2:pos + 2 + length])))
                pos += 2 + length
                continue
            err = (f"IE {eid} at offset {pos} declares {length} byte(s) but "
                   f"only {rem - 2} remain")
        out.complete, out.error = False, err
        return out
    return out


@dataclass
class RSNInfo:
    """Parsed RSN (or WPA1) element. `error` is set when it is malformed."""
    group: str | None = None
    pairwise: set[str] = field(default_factory=set)
    akm: set[str] = field(default_factory=set)
    caps: int | None = None
    mfpc: bool = False
    mfpr: bool = False
    pmkid_count: int = 0
    group_mgmt: str | None = None
    error: str | None = None


def _suite_name(sel: bytes, std_oui: bytes, table: dict[int, str]) -> str:
    if sel[:3] == std_oui:
        return table.get(sel[3], f"type{sel[3]}")
    return f"vendor-{sel[:3].hex()}-{sel[3]}"  # never mistaken for a standard suite


def parse_rsn(body: bytes, *, wpa1: bool = False) -> RSNInfo:
    """Parse an RSN element body (`wpa1=True`: WPA vendor element body
    *after* the 4-byte OUI+type header).

    Optional trailing fields are supported: RSN capabilities, a PMKID list
    and a group-management cipher suite. Anything that does not fit is
    reported through ``RSNInfo.error``."""
    info = RSNInfo()
    ciphers, akms = (WPA1_CIPHERS, WPA1_AKMS) if wpa1 else (CIPHERS, AKMS)
    oui = OUI_WPA if wpa1 else OUI_RSN
    n, pos = len(body), 0

    def need(k: int, what: str) -> bool:
        if pos + k > n:
            info.error = f"truncated before {what}"
            return False
        return True

    if not need(2, "version"):
        return info
    if struct.unpack_from("<H", body, pos)[0] != 1:
        info.error = "unsupported version"
        return info
    pos += 2
    if not need(4, "group cipher suite"):
        return info
    info.group = _suite_name(body[pos:pos + 4], oui, ciphers)
    pos += 4
    for label, target, table in (("pairwise", info.pairwise, ciphers),
                                 ("AKM", info.akm, akms)):
        if not need(2, f"{label} suite count"):
            return info
        count = struct.unpack_from("<H", body, pos)[0]
        pos += 2
        if count == 0:
            info.error = f"{label} suite count is zero"
            return info
        if not need(4 * count, f"{count} {label} suite(s)"):
            return info
        for i in range(count):
            target.add(_suite_name(body[pos + 4 * i:pos + 4 * i + 4], oui,
                                   table))
        pos += 4 * count
    if wpa1:
        return info                      # WPA1 has no capabilities field
    rest = n - pos
    if rest == 0:
        return info                      # capabilities are optional
    if rest == 1:
        info.error = "stray byte instead of RSN capabilities"
        return info
    info.caps = struct.unpack_from("<H", body, pos)[0]
    info.mfpr, info.mfpc = bool(info.caps & 0x40), bool(info.caps & 0x80)
    pos += 2
    if n - pos >= 2:                     # optional PMKID list
        info.pmkid_count = struct.unpack_from("<H", body, pos)[0]
        pos += 2
        if not need(16 * info.pmkid_count, "PMKID list"):
            return info
        pos += 16 * info.pmkid_count
    if 0 < n - pos < 4:
        info.error = "truncated group management cipher suite"
        return info
    if n - pos >= 4:
        info.group_mgmt = _suite_name(body[pos:pos + 4], OUI_RSN, CIPHERS)
    return info                          # any further bytes: future fields


@dataclass
class SecurityInfo:
    ssid: str = ""
    protocol: str = "Unknown"
    status: str = "unknown"              # recognized | inferred | unknown
    ciphers: set[str] = field(default_factory=set)   # pairwise suites
    akm: set[str] = field(default_factory=set)
    group_cipher: str | None = None
    group_mgmt: str | None = None
    pmf: str | None = None               # None / none / capable / required
    wpa1_also: bool = False              # WPA1 element next to an RSN element
    owe_transition: bool = False
    ie_complete: bool = True
    reason: str = ""                     # why unknown / what was noted
    notes: list[str] = field(default_factory=list)


def _protocol_from_akm(akm: set[str]) -> str | None:
    if "OWE" in akm:
        return "OWE"
    if akm & SAE_AKMS:
        return ("WPA2/WPA3-Personal" if akm & PSK_AKMS else "WPA3-Personal")
    if akm & SUITE_B_AKMS:
        return "WPA3-Enterprise"
    if akm & ENTERPRISE_AKMS:
        return "WPA2-Enterprise"
    if akm & PSK_AKMS:
        return "WPA2-Personal"
    return None


def classify_security(ie_bytes: bytes, privacy: bool, *,
                      truncated: bool = False) -> SecurityInfo:
    """Classify a network from the raw IE bytes of a beacon/probe response.

    `truncated` states that the capture cut the frame (snaplen), so a
    missing security element proves nothing."""
    sec = SecurityInfo()
    walk = walk_ies(ie_bytes)
    complete = walk.complete and not truncated
    sec.ie_complete = complete
    incomplete_why = (walk.error if not walk.complete
                      else "frame truncated by the capture snaplen")

    rsn_body = wpa_body = None
    osen = wapi = False
    for eid, body in walk.elements:
        if eid == ID_SSID and not sec.ssid:
            sec.ssid = body.decode("utf-8", "replace")
        elif eid == ID_RSN and rsn_body is None:
            rsn_body = body
        elif eid == ID_WAPI:
            wapi = True
        elif eid == ID_VENDOR and len(body) >= 4:
            if body[:4] == OUI_WPA + b"\x01" and wpa_body is None:
                wpa_body = body[4:]
            elif body[:4] == OUI_WFA + b"\x12":
                osen = True
            elif body[:4] == OUI_WFA + b"\x1c":
                sec.owe_transition = True
    if not complete:
        sec.notes.append(f"IE list incomplete: {incomplete_why}")

    if rsn_body is not None:
        rsn = parse_rsn(rsn_body)
        if rsn.error:
            sec.reason = f"RSN element malformed: {rsn.error}"
            return sec                                   # Unknown
        proto = _protocol_from_akm(rsn.akm)
        if proto is None:
            sec.reason = ("RSN element lists no recognised AKM suite: "
                          f"{sorted(rsn.akm)}")
            sec.akm = rsn.akm
            return sec                                   # Unknown
        sec.protocol, sec.status = proto, "recognized"
        sec.ciphers, sec.akm = rsn.pairwise, rsn.akm
        sec.group_cipher, sec.group_mgmt = rsn.group, rsn.group_mgmt
        sec.pmf = ("required" if rsn.mfpr else
                   "capable" if rsn.mfpc else "none")
        if wpa_body is not None:
            wpa = parse_rsn(wpa_body, wpa1=True)
            if wpa.error:
                sec.notes.append(f"WPA element malformed: {wpa.error}")
            else:
                sec.wpa1_also = True
                sec.notes.append("WPA(v1) element also present, suites: "
                                 f"{sorted(wpa.pairwise)}")
        return sec
    if wpa_body is not None:
        wpa = parse_rsn(wpa_body, wpa1=True)
        if wpa.error:
            sec.reason = f"WPA element malformed: {wpa.error}"
            return sec                                   # Unknown
        sec.protocol, sec.status = "WPA", "recognized"
        sec.ciphers, sec.akm, sec.group_cipher = (wpa.pairwise, wpa.akm,
                                                  wpa.group)
        return sec
    if osen:
        sec.protocol, sec.status = "OSEN", "recognized"
        return sec
    if wapi:
        sec.protocol, sec.status = "WAPI", "recognized"
        return sec
    if not complete:
        sec.reason = ("no security element found, but the information "
                      f"elements are incomplete ({incomplete_why})")
        return sec                                       # Unknown
    sec.status = "inferred"
    sec.protocol = "WEP" if privacy else "Open"
    return sec
