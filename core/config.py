"""Central configuration."""
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
FIRMWARE_DIR = DATA_DIR / "sample_firmware"
PROFILE_DIR = DATA_DIR / "device_profiles"
PCAP_DIR = DATA_DIR / "sample_pcaps"
WIFI_SAMPLE_DIR = DATA_DIR / "sample_wifi"
REPORT_DIR = BASE_DIR / "reports"
LOG_DIR = BASE_DIR / "logs"

PROJECT_INFO = {
    "title": "Integrated Hardware and Wireless Security Analysis Tool",
    "subject": "Hardware Security",
    "type": "Python-based cybersecurity desktop tool (local/offline)",
    "version": "1.0.0",
}

MAX_FIRMWARE_BYTES = 256 * 1024 * 1024   # 256 MB
MAX_PCAP_BYTES = 200 * 1024 * 1024       # 200 MB
MAX_PCAP_PACKETS = 200_000
MAX_SIM_FIRMWARE_BYTES = 16 * 1024 * 1024   # 16 MB (tampering simulation)
MAX_PROFILE_BYTES = 1 * 1024 * 1024         # 1 MB  (device profile JSON)
MAX_WIFI_SAMPLE_BYTES = 5 * 1024 * 1024     # 5 MB  (netsh text sample)
BYTES_PER_MB = 1024 * 1024
HASH_CHUNK = 1024 * 1024
DEAUTH_FLOOD_THRESHOLD = 10
NETSH_TIMEOUT_SECONDS = 15

for _d in (REPORT_DIR, LOG_DIR):
    _d.mkdir(parents=True, exist_ok=True)
