"""Task 3: size limits on device-profile and Wi-Fi text inputs."""
import builtins
import json
from pathlib import Path

import pytest

from core.config import (MAX_PROFILE_BYTES, MAX_WIFI_SAMPLE_BYTES,
                         PROFILE_DIR, WIFI_SAMPLE_DIR)
from hardware.device_analyzer import analyze_profile, load_profile
from wireless.wifi_analyzer import analyze_wifi_sample_file


def sparse(path: Path, size: int) -> Path:
    with open(path, "wb") as fh:
        fh.truncate(size)
    return path


@pytest.fixture()
def read_spy(monkeypatch):
    """Fail if the guarded file is opened or read via any common route."""
    opened = []
    real_open = builtins.open

    def spy_open(file, *a, **k):
        opened.append(str(file))
        return real_open(file, *a, **k)

    def forbidden(self, *a, **k):
        opened.append(str(self))
        return None

    monkeypatch.setattr(builtins, "open", spy_open)
    monkeypatch.setattr(Path, "read_text", lambda s, *a, **k: forbidden(s))
    monkeypatch.setattr(Path, "read_bytes", lambda s, *a, **k: forbidden(s))
    return opened


# ------------------------------------------------------- device profiles
def test_valid_profile_still_loads():
    p = load_profile(PROFILE_DIR / "iot_camera_insecure.json")
    assert p["name"].startswith("Budget IoT Camera")
    assert any(f.title == "Secure boot disabled"
               for f in analyze_profile(p).findings)


def test_profile_empty_rejected(tmp_path):
    f = tmp_path / "e.json"
    f.write_bytes(b"")
    with pytest.raises(ValueError, match="empty"):
        load_profile(f)


def test_profile_oversized_rejected_before_reading(tmp_path, read_spy):
    f = sparse(tmp_path / "big.json", MAX_PROFILE_BYTES + 1)
    read_spy.clear()          # ignore the helper that created the file
    with pytest.raises(ValueError, match="too large"):
        load_profile(f)
    assert str(f) not in read_spy


def test_profile_exactly_at_limit_loads(tmp_path):
    base = json.dumps({"name": "x", "pad": ""}).encode()
    pad = MAX_PROFILE_BYTES - len(base)
    f = tmp_path / "max.json"
    f.write_bytes(json.dumps({"name": "x", "pad": "a" * pad}).encode())
    assert f.stat().st_size == MAX_PROFILE_BYTES
    assert load_profile(f)["name"] == "x"


def test_profile_invalid_json_and_encoding_rejected(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(ValueError, match="Invalid JSON"):
        load_profile(bad)
    enc = tmp_path / "enc.json"
    enc.write_bytes(b"\xff\xfe\x00bad")
    with pytest.raises(ValueError, match="UTF-8"):
        load_profile(enc)


def test_profile_validation_still_works(tmp_path):
    f = tmp_path / "noname.json"
    f.write_text('{"secure_boot": true}')
    with pytest.raises(ValueError, match="required field"):
        load_profile(f)
    g = tmp_path / "list.json"
    g.write_text("[1, 2]")
    with pytest.raises(ValueError, match="JSON object"):
        load_profile(g)


def test_profile_missing_or_directory_rejected(tmp_path):
    with pytest.raises(FileNotFoundError) as ei:
        load_profile(tmp_path / "missing.json")
    assert str(tmp_path) not in str(ei.value)     # safe message, no path
    with pytest.raises(FileNotFoundError):
        load_profile(tmp_path)                    # directory, not a file


# ------------------------------------------------------------ Wi-Fi text
def test_wifi_valid_sample_still_loads():
    r = analyze_wifi_sample_file(WIFI_SAMPLE_DIR / "netsh_mixed.txt")
    titles = {f.title for f in r.findings}
    assert "Saved profile: WEP encryption in use [OldRouter]" in titles
    assert r.target == "netsh_mixed.txt"
    assert len(r.details["profiles"]) == 4


def test_wifi_empty_rejected(tmp_path):
    f = tmp_path / "e.txt"
    f.write_bytes(b"")
    with pytest.raises(ValueError, match="empty"):
        analyze_wifi_sample_file(f)


def test_wifi_oversized_rejected_before_reading(tmp_path, read_spy):
    f = sparse(tmp_path / "big.txt", MAX_WIFI_SAMPLE_BYTES + 1)
    read_spy.clear()
    with pytest.raises(ValueError, match="too large"):
        analyze_wifi_sample_file(f)
    assert str(f) not in read_spy


def test_wifi_exactly_at_limit_is_read(tmp_path):
    f = tmp_path / "max.txt"
    f.write_bytes(b" " * MAX_WIFI_SAMPLE_BYTES)
    r = analyze_wifi_sample_file(f)      # parses (no interfaces found)
    assert any(x.title == "No wireless interface found" for x in r.findings)


def test_wifi_section_parsing_unchanged(tmp_path):
    text = (
        "    Name : Wi-Fi\n    State : connected\n    SSID : Net1\n"
        "    Authentication : WPA3-Personal\n    Cipher : CCMP\n"
        "=====PROFILE=====\nSecurity settings\n    Name : P1\n"
        "    Authentication : Open\n    Cipher : None\n")
    # 'Name' must precede 'Security settings' for profile parsing:
    text = text.replace("Security settings\n    Name : P1",
                        "    Name : P1\nSecurity settings")
    text += ("=====PROFILE=====\n    Name : P2\nSecurity settings\n"
             "    Authentication : WPA2-Personal\n    Cipher : TKIP\n")
    f = tmp_path / "s.txt"
    f.write_text(text, encoding="utf-8")
    r = analyze_wifi_sample_file(f)
    assert [p["name"] for p in r.details["profiles"]] == ["P1", "P2"]
    titles = " | ".join(x.title for x in r.findings)
    assert "Open network" in titles and "TKIP" in titles
    assert "Active connection: WPA3-Personal in use [Net1]" in titles


def test_wifi_missing_or_directory_rejected(tmp_path):
    with pytest.raises(FileNotFoundError) as ei:
        analyze_wifi_sample_file(tmp_path / "nope.txt")
    assert str(tmp_path) not in str(ei.value)
    with pytest.raises(FileNotFoundError):
        analyze_wifi_sample_file(tmp_path)
