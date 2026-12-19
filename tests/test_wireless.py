import pytest

from core.config import PCAP_DIR, WIFI_SAMPLE_DIR
from core.models import Origin, Severity
from wireless.pcap_analyzer import analyze_pcap
from wireless.security_checker import assess_security, normalize_windows_auth
from wireless.wifi_analyzer import (analyze_wifi_sample_file, parse_interfaces,
                                    parse_profile, run_netsh)


def titles(res):
    return {f.title: f for f in res.findings}


def test_normalize_auth():
    assert normalize_windows_auth("Open", "WEP") == "WEP"
    assert normalize_windows_auth("Open", "None") == "Open"
    assert normalize_windows_auth("WPA3-Personal", "CCMP") == "WPA3-Personal"
    assert normalize_windows_auth("WPA2-Enterprise") == "WPA2-Enterprise"
    assert normalize_windows_auth("???") == "Unknown"


def test_assess_rules():
    assert assess_security("WEP")[0].severity == Severity.CRITICAL
    assert assess_security("Open")[0].severity == Severity.HIGH
    assert assess_security("WPA3-Personal")[0].severity == Severity.INFO
    assert any(a.title == "TKIP cipher enabled"
               for a in assess_security("WPA2-Personal", {"TKIP"}))


def test_wifi_sample_file():
    r = analyze_wifi_sample_file(WIFI_SAMPLE_DIR / "netsh_mixed.txt")
    t = titles(r)
    assert "Saved profile: WEP encryption in use [OldRouter]" in t
    assert t["Saved profile: Open network (no encryption) [CafeFree]"].origin \
        == Origin.FILE
    assert any("TKIP" in k for k in t)


def test_secure_sample_has_no_vulns():
    r = analyze_wifi_sample_file(WIFI_SAMPLE_DIR / "netsh_secure.txt")
    assert not any(f.is_vulnerability for f in r.findings)


def test_parsers():
    ifs = parse_interfaces("    Name : Wi-Fi\n    State : disconnected\n")
    assert ifs == [{"Name": "Wi-Fi", "State": "disconnected"}]
    p = parse_profile("    Name : X\nSecurity settings\n-----\n"
                      "    Authentication : WPA2-Personal\n"
                      "    Cipher : CCMP\n")
    assert p["authentication"] == "WPA2-Personal"


def test_netsh_refuses_on_non_windows_or_unsafe():
    with pytest.raises((OSError, ValueError)):
        run_netsh(["wlan", "show", "profile", "name=x", "key=clear"])
    with pytest.raises((OSError, ValueError)):
        run_netsh(["ipconfig"])


def test_pcap_wifi_monitor():
    r = analyze_pcap(PCAP_DIR / "wifi_monitor_demo.pcap")
    protos = {a["ssid"]: a["protocol"]
              for a in r.details["access_points"].values()}
    assert protos == {"OpenCafe": "Open", "OldRouterWEP": "WEP",
                      "HomeWPA2": "WPA2-Personal",
                      "LegacyTKIP": "WPA2-Personal",
                      "ModernWPA3": "WPA3-Personal"}
    t = titles(r)
    assert t["WEP encryption in use [OldRouterWEP]"].severity \
        == Severity.CRITICAL
    assert "Suspicious pattern: many deauth/disassoc frames" in t
    assert "EAPOL handshake frames present" in t
    assert r.details["deauth_frames"] == 25


def test_pcapng_supported():
    r = analyze_pcap(PCAP_DIR / "wifi_monitor_demo.pcapng")
    assert len(r.details["access_points"]) == 5


def test_ethernet_pcap_inconclusive_wireless_and_cleartext():
    r = analyze_pcap(PCAP_DIR / "ethernet_cleartext_demo.pcap")
    t = titles(r)
    assert t["802.11 checks cannot be performed"].origin \
        == Origin.INCONCLUSIVE
    assert t["Credentials exposed in cleartext"].severity == Severity.HIGH
    assert "Suspicious pattern: conflicting ARP replies" in t
    assert "secret" not in str(r.to_dict())  # credentials never displayed


def test_pcap_validation(tmp_path):
    bad = tmp_path / "x.pcap"
    bad.write_bytes(b"not a pcap at all")
    with pytest.raises(ValueError):
        analyze_pcap(bad)
    with pytest.raises(FileNotFoundError):
        analyze_pcap(tmp_path / "none.pcap")
