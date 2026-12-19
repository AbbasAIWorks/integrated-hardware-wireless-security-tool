"""Windows Wi-Fi configuration inspection via supported netsh commands.

Only read-only commands are used. Saved Wi-Fi passwords are never
requested (no `key=clear`). netsh output is localized, so parsing targets
English Windows; other locales may return 'Unknown'.
"""
from __future__ import annotations

import platform
import subprocess
from pathlib import Path

from core.config import MAX_WIFI_SAMPLE_BYTES, NETSH_TIMEOUT_SECONDS
from core.logger import get_logger
from core.models import Finding, ModuleResult, Origin, Severity
from core.uploads import read_bounded
from wireless.security_checker import (assess_security,
                                       normalize_windows_auth)

log = get_logger()
MODULE = "Wireless - Wi-Fi Configuration"


def is_windows() -> bool:
    return platform.system() == "Windows"


def run_netsh(args: list[str]) -> str:
    """Run a read-only `netsh wlan ...` command and return stdout."""
    if not is_windows():
        raise OSError("netsh is only available on Windows.")
    if not args or args[0] != "wlan" or any("key=clear" in a for a in args):
        raise ValueError("Only read-only 'netsh wlan' queries are allowed.")
    proc = subprocess.run(
        ["netsh", *args], capture_output=True, text=True,
        timeout=NETSH_TIMEOUT_SECONDS, check=False, encoding="utf-8",
        errors="replace")
    if proc.returncode != 0:
        raise RuntimeError(proc.stdout.strip() or proc.stderr.strip()
                           or "netsh failed")
    return proc.stdout


def _kv(line: str) -> tuple[str, str] | None:
    if ":" not in line:
        return None
    k, v = line.split(":", 1)
    return k.strip(), v.strip()


def parse_interfaces(text: str) -> list[dict]:
    """Parse `netsh wlan show interfaces` output."""
    interfaces: list[dict] = []
    cur: dict | None = None
    for line in text.splitlines():
        kv = _kv(line)
        if not kv:
            continue
        k, v = kv
        if k == "Name":
            cur = {"Name": v}
            interfaces.append(cur)
        elif cur is not None and k not in cur:
            cur[k] = v
    return interfaces


def parse_profile_names(text: str) -> list[str]:
    names = []
    for line in text.splitlines():
        if "All User Profile" in line or "User Profile" in line:
            kv = _kv(line)
            if kv and kv[1]:
                names.append(kv[1])
    return names


def parse_profile(text: str) -> dict:
    """Parse `netsh wlan show profile name="X"` security settings."""
    info: dict = {}
    in_security = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("Security settings"):
            in_security = True
            continue
        kv = _kv(line)
        if not kv:
            continue
        k, v = kv
        if k == "Name" and "name" not in info:
            info["name"] = v
        elif in_security:
            if k == "Authentication" and "authentication" not in info:
                info["authentication"] = v
            elif k == "Cipher" and "cipher" not in info:
                info["cipher"] = v
            elif k == "Security key" and "security_key" not in info:
                info["security_key"] = v
    return info


def evaluate_network(ssid: str, auth: str, cipher: str,
                     origin: Origin, label: str = "") -> list[Finding]:
    protocol = normalize_windows_auth(auth, cipher)
    ciphers = {cipher.upper()} if cipher and cipher.lower() != "none" else set()
    findings = []
    for a in assess_security(protocol, ciphers):
        findings.append(Finding(
            MODULE, f"{label}{a.title} [{ssid}]", a.severity, origin,
            a.description,
            evidence=f"SSID={ssid}; Authentication={auth}; Cipher={cipher}; "
                     f"Protocol={protocol}",
            recommendation=a.recommendation,
            is_vulnerability=a.is_vulnerability))
    return findings


def analyze_wifi_text(interfaces_text: str, profile_texts: list[str],
                      origin: Origin = Origin.FILE,
                      target: str = "netsh output") -> ModuleResult:
    """Analyze netsh output text (live or from a saved sample file)."""
    res = ModuleResult(MODULE, target)
    ifaces = parse_interfaces(interfaces_text)
    res.details["interfaces"] = ifaces
    res.details["profiles"] = []
    if not ifaces:
        res.findings.append(Finding(
            MODULE, "No wireless interface found", Severity.INFO,
            Origin.INCONCLUSIVE,
            "No Wi-Fi adapter or WLAN service output was found, so the "
            "connection could not be assessed."))
        res.checks_performed = 1
    for itf in ifaces:
        res.checks_performed += 1
        if itf.get("State", "").lower() == "connected":
            auth = itf.get("Authentication", "")
            cipher = itf.get("Cipher", "")
            res.findings += evaluate_network(
                itf.get("SSID", "?"), auth, cipher, origin,
                label="Active connection: ")
        else:
            res.findings.append(Finding(
                MODULE, "Wi-Fi adapter not connected", Severity.INFO,
                Origin.INCONCLUSIVE,
                "The adapter is not connected, so the active connection "
                "was not assessed."))
    for txt in profile_texts:
        prof = parse_profile(txt)
        if not prof.get("name"):
            continue
        res.details["profiles"].append(prof)
        res.checks_performed += 1
        res.findings += evaluate_network(
            prof["name"], prof.get("authentication", ""),
            prof.get("cipher", ""), origin, label="Saved profile: ")
    return res


def inspect_windows_wifi(max_profiles: int = 20) -> ModuleResult:
    """Live inspection of this PC's Wi-Fi (real observation)."""
    ifaces_txt = run_netsh(["wlan", "show", "interfaces"])
    try:
        names = parse_profile_names(
            run_netsh(["wlan", "show", "profiles"]))[:max_profiles]
    except (RuntimeError, OSError):
        names = []
    texts = []
    for n in names:
        try:
            texts.append(run_netsh(["wlan", "show", "profile", f"name={n}"]))
        except (RuntimeError, OSError, ValueError) as exc:
            log.warning("Could not read profile %s: %s", n, exc)
    log.info("Live Wi-Fi inspection: %d profiles", len(texts))
    return analyze_wifi_text(ifaces_txt, texts, Origin.REAL,
                             target="This PC (netsh wlan)")


def analyze_wifi_sample_file(path: str | Path) -> ModuleResult:
    """Analyze a saved text file. Sections are separated by a line
    containing only '=====PROFILE=====' ; first section = interfaces."""
    p = Path(path)
    # Size is checked before the file is read (core.uploads.read_bounded).
    raw = read_bounded(p, MAX_WIFI_SAMPLE_BYTES, "Wi-Fi sample")
    parts = raw.decode("utf-8", errors="replace").split("=====PROFILE=====")
    return analyze_wifi_text(parts[0], parts[1:], Origin.FILE, p.name)
