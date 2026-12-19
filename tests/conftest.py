import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import pytest  # noqa: E402


@pytest.fixture(scope="session", autouse=True)
def sample_data():
    from core.config import PCAP_DIR
    if not (PCAP_DIR / "wifi_monitor_demo.pcap").exists():
        import data.generate_samples as g
        g.make_firmware(); g.make_profiles(); g.make_pcaps(); g.make_wifi()
