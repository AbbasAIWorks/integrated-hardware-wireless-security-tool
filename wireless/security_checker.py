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
                    pmf: str | None = None) -> list[Assessment]:
    """Return assessments for one network.

    protocol: Open, WEP, WPA, WPA2-Personal, WPA2-Enterprise,
              WPA2/WPA3-Personal, WPA3-Personal, WPA3-Enterprise, OWE
    ciphers:  upper-case names such as {"CCMP", "TKIP"}
    pmf:      None (unknown), "none", "capable", "required"
    """
    ciphers = {c.upper() for c in (ciphers or set())}
    out: list[Assessment] = []

    if protocol == "Open":
        out.append(Assessment(
            "Open network (no encryption)", Severity.HIGH,
            "Traffic is sent unencrypted and can be read by anyone in range.",
            "Enable WPA3-Personal (or WPA2-AES) or use WPA2/WPA3-Enterprise.",
            True))
    elif protocol == "WEP":
        out.append(Assessment(
            "WEP encryption in use", Severity.CRITICAL,
            "WEP is cryptographically broken; keys can be recovered "
            "in minutes from captured traffic.",
            "Replace WEP with WPA3-Personal or WPA2-AES immediately.", True))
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
    else:
        out.append(Assessment(
            "Security protocol not recognised", Severity.INFO,
            "The authentication type could not be mapped to a known "
            "protocol (possibly a localized Windows string).",
            "Review the raw output manually."))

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
