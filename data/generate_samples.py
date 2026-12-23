"""Generate synthetic sample data. Everything here is fabricated for
demonstration; none of it is a real capture or real firmware.

Run from the project root:  python data/generate_samples.py
"""
import json
import os
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.config import (FIRMWARE_DIR, PCAP_DIR, PROFILE_DIR,  # noqa: E402
                         WIFI_SAMPLE_DIR)


def make_firmware():
    FIRMWARE_DIR.mkdir(parents=True, exist_ok=True)
    clean = b"FWIMG\x00v1.0.0\x00" + b"\x00" * 64 + \
        b"Smart sensor firmware. Update server: https://updates.example.test\n" \
        + bytes(range(256)) * 8
    (FIRMWARE_DIR / "clean_firmware_v1.bin").write_bytes(clean)
    vuln = b"FWIMG\x00v0.9.1\x00" + b"\x00" * 32 + (
        b"root login enabled\npassword=admin123\n"
        b"telnetd -l /bin/sh\nUART debug shell on /dev/ttyS0\n"
        b"fetch http://update.example.test/fw.bin\n"
        b"-----BEGIN RSA PRIVATE KEY-----\nDEMOKEYDATA\n"
        b"-----END RSA PRIVATE KEY-----\n") + bytes(range(256)) * 4
    (FIRMWARE_DIR / "vulnerable_firmware_v0.9.bin").write_bytes(vuln)
    tampered = bytearray(clean)
    tampered[100:104] = b"\xde\xad\xbe\xef"
    (FIRMWARE_DIR / "clean_firmware_v1_tampered.bin").write_bytes(
        bytes(tampered))
    (FIRMWARE_DIR / "random_blob.bin").write_bytes(os.urandom(65536))


def make_profiles():
    PROFILE_DIR.mkdir(parents=True, exist_ok=True)
    profiles = {
        "iot_camera_insecure.json": {
            "name": "Budget IoT Camera (simulated)", "secure_boot": False,
            "firmware_signed": False, "debug_ports_enabled": True,
            "default_credentials": True, "flash_encryption": False,
            "tpm_or_secure_element": False, "tamper_detection": False,
            "rollback_protection": False, "remote_management": "telnet"},
        "smart_lock_hardened.json": {
            "name": "Smart Lock (simulated, hardened)", "secure_boot": True,
            "firmware_signed": True, "debug_ports_enabled": False,
            "default_credentials": False, "flash_encryption": True,
            "tpm_or_secure_element": True, "tamper_detection": True,
            "rollback_protection": True, "remote_management": "ssh"},
        "router_mixed.json": {
            "name": "Home Router (simulated, mixed)", "secure_boot": True,
            "firmware_signed": False, "debug_ports_enabled": False,
            "default_credentials": False, "flash_encryption": False,
            "rollback_protection": False, "remote_management": "http"},
    }
    for fname, data in profiles.items():
        (PROFILE_DIR / fname).write_text(json.dumps(data, indent=2))


def make_pcaps():
    from scapy.all import (ARP, IP, TCP, Dot11, Dot11Beacon, Dot11Deauth,
                           Dot11Elt, Dot11WEP, EAPOL, Ether, LLC, SNAP, Raw,
                           RadioTap, wrpcap)
    from scapy.utils import PcapNgWriter
    PCAP_DIR.mkdir(parents=True, exist_ok=True)

    def rsn(akm_types, pairwise=(4,), caps=0):
        oui = b"\x00\x0f\xac"
        body = struct.pack("<H", 1) + oui + b"\x04"
        body += struct.pack("<H", len(pairwise))
        for c in pairwise:
            body += oui + bytes([c])
        body += struct.pack("<H", len(akm_types))
        for a in akm_types:
            body += oui + bytes([a])
        return body + struct.pack("<H", caps)

    def beacon(bssid, ssid, cap="ESS+privacy", elts=()):
        pkt = (RadioTap() / Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff",
                                  addr2=bssid, addr3=bssid)
               / Dot11Beacon(cap=cap) / Dot11Elt(ID=0, info=ssid.encode()))
        for eid, info in elts:
            pkt = pkt / Dot11Elt(ID=eid, info=info)
        return pkt

    wifi = [
        beacon("00:11:22:33:44:01", "OpenCafe", cap="ESS"),
        beacon("00:11:22:33:44:02", "OldRouterWEP"),
        beacon("00:11:22:33:44:03", "HomeWPA2", elts=[(48, rsn([2]))]),
        beacon("00:11:22:33:44:04", "LegacyTKIP",
               elts=[(48, rsn([2], pairwise=(2, 4)))]),
        beacon("00:11:22:33:44:05", "ModernWPA3",
               elts=[(48, rsn([8], caps=0xC0))]),
    ]
    victim, ap = "aa:bb:cc:dd:ee:01", "00:11:22:33:44:03"
    for _ in range(25):
        wifi.append(RadioTap() / Dot11(type=0, subtype=12, addr1=victim,
                                       addr2=ap, addr3=ap) / Dot11Deauth(reason=7))
    for _ in range(4):
        wifi.append(RadioTap() / Dot11(type=2, subtype=0, addr1=victim,
                                       addr2=ap, addr3=ap) / LLC() / SNAP(code=0x888e)
                    / EAPOL(type=3)
                    / Raw(b"\x02" + b"\x00" * 90))
    # WEP-encrypted data frames of the WEP access point (to-DS + protected,
    # WEP IV with the ExtIV bit clear): the supporting evidence that lets
    # the analyzer *confirm* WEP instead of merely suspecting it from the
    # Privacy bit. Appended last so the PCAPNG subset above is unchanged.
    for i in range(3):
        wifi.append(RadioTap() / Dot11(
            type=2, subtype=0, FCfield=0x41, addr1="00:11:22:33:44:02",
            addr2="aa:bb:cc:dd:ee:02", addr3="00:11:22:33:44:02")
            / Dot11WEP(iv=bytes([i, 0, 0]), keyid=0, wepdata=b"\x00" * 24,
                       icv=0))
    wrpcap(str(PCAP_DIR / "wifi_monitor_demo.pcap"), wifi)

    # PCAPNG variant (subset) to exercise the PCAPNG reader.
    with PcapNgWriter(str(PCAP_DIR / "wifi_monitor_demo.pcapng")) as w:
        for pkt in wifi[:6]:
            w.write(pkt)

    eth = []
    c, s = "10.0.0.5", "10.0.0.9"
    eth.append(Ether() / IP(src=c, dst=s) / TCP(sport=40000, dport=21) /
               Raw(b"USER alice\r\n"))
    eth.append(Ether() / IP(src=c, dst=s) / TCP(sport=40000, dport=21) /
               Raw(b"PASS secret\r\n"))
    eth.append(Ether() / IP(src=c, dst=s) / TCP(sport=40001, dport=80) /
               Raw(b"GET / HTTP/1.1\r\nHost: x\r\n"
                   b"Authorization: Basic YTpi\r\n\r\n"))
    eth.append(Ether() / IP(src=c, dst=s) / TCP(sport=40002, dport=443) /
               Raw(b"\x16\x03\x01"))
    eth.append(Ether(src="aa:aa:aa:aa:aa:01") / ARP(
        op=2, psrc="10.0.0.1", hwsrc="aa:aa:aa:aa:aa:01"))
    eth.append(Ether(src="bb:bb:bb:bb:bb:02") / ARP(
        op=2, psrc="10.0.0.1", hwsrc="bb:bb:bb:bb:bb:02"))
    wrpcap(str(PCAP_DIR / "ethernet_cleartext_demo.pcap"), eth)


WIFI_IFACES = """There is 1 interface on the system:

    Name                   : Wi-Fi
    Description            : Intel(R) Wi-Fi 6E AX211 160MHz
    State                  : connected
    SSID                   : {ssid}
    BSSID                  : aa:bb:cc:dd:ee:ff
    Network type           : Infrastructure
    Radio type             : 802.11ax
    Authentication         : {auth}
    Cipher                 : {cipher}
    Signal                 : 90%
"""
WIFI_PROFILE = """Profile {name} on interface Wi-Fi:
=======================================================================

Profile information
-------------------
    Version                : 1
    Name                   : {name}

Security settings
-----------------
    Authentication         : {auth}
    Cipher                 : {cipher}
    Security key           : Present
"""


def make_wifi():
    WIFI_SAMPLE_DIR.mkdir(parents=True, exist_ok=True)
    cases = {
        "netsh_mixed.txt": [("HomeWPA2", "WPA2-Personal", "CCMP"),
                            ("OldRouter", "Open", "WEP"),
                            ("CafeFree", "Open", "None"),
                            ("LegacyAP", "WPA2-Personal", "TKIP")],
        "netsh_secure.txt": [("ModernNet", "WPA3-Personal", "CCMP")],
    }
    for fname, nets in cases.items():
        ssid, auth, cipher = nets[0]
        text = WIFI_IFACES.format(ssid=ssid, auth=auth, cipher=cipher)
        for n, a, c in nets:
            text += "\n=====PROFILE=====\n" + WIFI_PROFILE.format(
                name=n, auth=a, cipher=c)
        (WIFI_SAMPLE_DIR / fname).write_text(text, encoding="utf-8")


if __name__ == "__main__":
    make_firmware()
    make_profiles()
    make_pcaps()
    make_wifi()
    print("Sample data generated.")
