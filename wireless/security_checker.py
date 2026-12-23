"""Shared Wi-Fi security assessment rules (used by live config and PCAP)."""
from __future__ import annotations

from dataclasses import dataclass

from core.models import FindingKind, Severity


@dataclass
class Assessment:
    title: str
    severity: Severity
    description: str
    recommendation: str
    is_vulnerability: bool = False
    # Explicit kind wins; otherwise derived from is_vulnerability.
    kind: FindingKind | None = None

    def __post_init__(self) -> None:
        if self.kind is None:
            self.kind = (FindingKind.CONFIRMED if self.is_vulnerability
                         else FindingKind.OBSERVATION)
        self.is_vulnerability = self.kind is FindingKind.CONFIRMED


def normalize_windows_auth(auth: str, cipher: str = "") -> str:
    """Map a Windows netsh authentication/cipher string to a canonical
    protocol name."""
    a = (auth or "").strip().lower()
    c = (cipher or "").strip().lower()
    if "wep" in c or a == "shared":
        return "WEP"
    if a == "open":
        return "Open"
    if a == "owe":
        return "OWE"
    if a.startswith("wpa3"):
        return ("WPA3-Enterprise" if "enterprise" in a else "WPA3-Personal")
    if a.startswith("wpa2"):
        return ("WPA2-Enterprise" if "enterprise" in a else "WPA2-Personal")
    if a.startswith("wpa"):
        return "WPA"
    return "Unknown"


def assess_security(protocol: str, ciphers: set[str] | None = None,
                    pmf: str | None = None, *,
                    group_cipher: str | None = None,
                    wpa1_also: bool = False,
                    wep_confirmed: bool = True) -> list[Assessment]:
    """Return assessments for one network.

    protocol: Open, WEP, WPA, WPA2-Personal, WPA2-Enterprise,
              WPA2/WPA3-Personal, WPA3-Personal, WPA3-Enterprise, OWE,
              OSEN, WAPI
    ciphers:  upper-case names such as {"CCMP", "TKIP"}
    pmf:      None (unknown), "none", "capable", "required"
    group_cipher: group cipher suite name, if known (e.g. "TKIP")
    wpa1_also: a WPA(v1) element is advertised next to the RSN element
    wep_confirmed: False when WEP is only *suspected* (Privacy bit set, no
              security element, no WEP-encrypted frames seen) - the finding
              is then an Indicator instead of a Confirmed vulnerability.
    """
    ciphers = {c.upper() for c in (ciphers or set())}
    out: list[Assessment] = []

    if protocol == "Open":
        out.append(Assessment(
            "Open network (no encryption)", Severity.HIGH,
            "Traffic is sent unencrypted and can be read by anyone in range.",
            "Enable WPA3-Personal (or WPA2-AES) or use WPA2/WPA3-Enterprise.",
            True))
    elif protocol == "WEP" and wep_confirmed:
        out.append(Assessment(
            "WEP encryption in use", Severity.CRITICAL,
            "WEP is cryptographically broken; keys can be recovered "
            "in minutes from captured traffic.",
            "Replace WEP with WPA3-Personal or WPA2-AES immediately.", True))
    elif protocol == "WEP":
        out.append(Assessment(
            "WEP encryption in use", Severity.CRITICAL,
            "WEP is suspected: the Privacy bit is set and no RSN, WPA, "
            "OSEN or WAPI element was found. This is an inference, not "
            "proof - WEP-encrypted traffic was not observed. This is an "
            "indicator needing review, not a confirmed vulnerability.",
            "Verify the network's configuration; replace WEP with "
            "WPA3-Personal or WPA2-AES if it is in use.",
            kind=FindingKind.INDICATOR))
    elif protocol == "WPA":
        out.append(Assessment(
            "WPA (v1) in use", Severity.HIGH,
            "Original WPA relies on TKIP and is deprecated with known "
            "attacks.", "Upgrade to WPA2-AES or WPA3.", True))
    elif protocol in ("WPA2-Personal", "WPA2-Enterprise",
                      "WPA2/WPA3-Personal"):
        out.append(Assessment(
            f"{protocol} in use", Severity.INFO,
            "WPA2 is acceptable when AES-CCMP is used. Pre-shared key "
            "strength cannot be assessed by this tool.",
            "Use a long random passphrase (14+ chars) or move to WPA3."))
        if protocol == "WPA2/WPA3-Personal":
            out.append(Assessment(
                "WPA3 transition mode", Severity.LOW,
                "Mixed WPA2/WPA3 mode lets clients fall back to WPA2, "
                "weakening WPA3 protections (downgrade exposure).",
                "Use WPA3-only if all clients support it.",
                kind=FindingKind.INDICATOR))
    elif protocol in ("WPA3-Personal", "WPA3-Enterprise", "OWE"):
        out.append(Assessment(
            f"{protocol} in use", Severity.INFO,
            "Modern protocol with improved protection.", "No action needed."))
        if pmf is not None and pmf != "required":
            out.append(Assessment(
                f"PMF not required for {protocol}", Severity.LOW,
                f"{protocol} requires Protected Management Frames (PMF "
                f"must be mandatory), but the network advertises "
                f"PMF={pmf}. Deauthentication/disassociation frames can "
                "then be forged.",
                "Make PMF (802.11w) required on the access point.",
                kind=FindingKind.INDICATOR))
    elif protocol == "OSEN":
        out.append(Assessment(
            "OSEN (online sign-up) network", Severity.INFO,
            "The access point advertises a Hotspot 2.0 OSEN element "
            "(Passpoint online sign-up). It is not WEP; its security "
            "cannot be judged from the beacon.",
            "Verify the sign-up network's configuration."))
    elif protocol == "WAPI":
        out.append(Assessment(
            "WAPI in use", Severity.INFO,
            "The access point advertises WAPI (the Chinese WLAN security "
            "standard). It is not WEP; the suites are not assessed.",
            "Review the network's configuration manually."))
    else:
        out.append(Assessment(
            "Security protocol not recognised", Severity.INFO,
            "The authentication type could not be mapped to a known "
            "protocol (possibly a localized Windows string).",
            "Review the raw output manually."))

    if wpa1_also:
        out.append(Assessment(
            "WPA (v1) also advertised (mixed WPA/WPA2 mode)",
            Severity.MEDIUM,
            "A WPA(v1) element is advertised next to the RSN element, so "
            "legacy TKIP-based WPA clients can connect.",
            "Disable WPA(v1)/TKIP and use WPA2-AES or WPA3 only.", True))
    gc = (group_cipher or "").upper()
    if gc == "TKIP" and "TKIP" not in ciphers \
            and protocol not in ("WPA", "Open", "WEP"):
        out.append(Assessment(
            "TKIP group cipher in use", Severity.MEDIUM,
            "Broadcast/multicast traffic is protected with the deprecated "
            "TKIP group cipher even though the pairwise cipher is stronger.",
            "Configure the access point for an AES-CCMP group cipher.",
            True))
    if gc in ("WEP40", "WEP104") and protocol != "WEP":
        out.append(Assessment(
            "WEP group cipher advertised", Severity.CRITICAL,
            "The group cipher suite is WEP, which is cryptographically "
            "broken.", "Remove WEP suites.", True))
    if "TKIP" in ciphers and protocol not in ("WPA", "Open", "WEP"):
        out.append(Assessment(
            "TKIP cipher enabled", Severity.MEDIUM,
            "TKIP is deprecated and weaker than AES-CCMP.",
            "Configure the access point for AES-CCMP only.", True))
    elif "TKIP" in ciphers and protocol == "WPA":
        pass  # already covered by the WPA finding
    if "WEP40" in ciphers or "WEP104" in ciphers or "WEP" in ciphers:
        if protocol != "WEP":
            out.append(Assessment(
                "WEP cipher advertised", Severity.CRITICAL,
                "A WEP cipher suite is offered.", "Remove WEP suites.", True))

    if pmf == "none" and protocol in ("WPA2-Personal", "WPA2-Enterprise",
                                      "WPA2/WPA3-Personal"):
        out.append(Assessment(
            "Management frame protection (PMF) not enabled", Severity.LOW,
            "Without 802.11w, deauthentication/disassociation frames can be "
            "forged.", "Enable PMF (optional/required) on the access point.",
            kind=FindingKind.INDICATOR))
    return out
