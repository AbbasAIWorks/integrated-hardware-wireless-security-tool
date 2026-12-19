"""Task 3: temporary upload lifecycle, upload limits, app wiring."""
import ast
import io
import re
import tempfile
from pathlib import Path

import pytest

from core import config
from core.config import (FIRMWARE_DIR, MAX_FIRMWARE_BYTES, MAX_PCAP_BYTES,
                         MAX_PROFILE_BYTES, MAX_SIM_FIRMWARE_BYTES,
                         MAX_WIFI_SAMPLE_BYTES, PCAP_DIR, PROFILE_DIR,
                         WIFI_SAMPLE_DIR)
from core.uploads import (FileSelection, UploadError, materialize_upload,
                          safe_filename)

MB = 1024 * 1024
APP_PY = Path(__file__).resolve().parent.parent / "app.py"


class FakeUpload(io.BytesIO):
    """Mimics the parts of Streamlit's UploadedFile that we rely on."""

    def __init__(self, name: str, data: bytes):
        super().__init__(data)
        self.name = name


@pytest.fixture()
def tmproot(tmp_path, monkeypatch):
    """Point the system temp dir at an empty folder we can inspect."""
    root = tmp_path / "systmp"
    root.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(root))
    return root


# --------------------------------------------------------------- lifecycle
def test_upload_is_materialized_with_content_and_extension(tmproot):
    data = b"FWIMG\x00hello"
    with materialize_upload(FakeUpload("Router.BIN", data), MB) as p:
        assert p.exists() and p.read_bytes() == data
        assert p.suffix == ".bin"
        assert p.parent.parent == tmproot


def test_temp_dir_removed_after_normal_completion(tmproot):
    with materialize_upload(FakeUpload("a.bin", b"x"), MB) as p:
        d = p.parent
        assert d.exists()
    assert not d.exists() and list(tmproot.iterdir()) == []


def test_temp_dir_removed_after_exception(tmproot):
    with pytest.raises(RuntimeError):
        with materialize_upload(FakeUpload("a.bin", b"x"), MB) as p:
            d = p.parent
            raise RuntimeError("analyzer blew up")
    assert not d.exists() and list(tmproot.iterdir()) == []


def test_selecting_upload_creates_no_directory(tmproot):
    sel = FileSelection(upload=FakeUpload("a.bin", b"x"), max_bytes=MB,
                        allowed_suffixes=["bin"])
    assert list(tmproot.iterdir()) == []     # nothing until an action runs
    with sel.materialize():
        assert len(list(tmproot.iterdir())) == 1
    assert list(tmproot.iterdir()) == []


def test_bundled_sample_not_deleted_or_modified(tmproot):
    sample = FIRMWARE_DIR / "clean_firmware_v1.bin"
    before, mtime = sample.read_bytes(), sample.stat().st_mtime_ns
    sel = FileSelection(sample_path=sample)
    with sel.materialize() as p:
        assert p == sample
    with pytest.raises(RuntimeError):
        with sel.materialize():
            raise RuntimeError("boom")
    assert sample.exists() and sample.read_bytes() == before
    assert sample.stat().st_mtime_ns == mtime
    assert list(tmproot.iterdir()) == []


def test_empty_upload_rejected(tmproot):
    with pytest.raises(UploadError, match="empty"):
        with materialize_upload(FakeUpload("a.bin", b""), MB):
            pass
    assert list(tmproot.iterdir()) == []
    with pytest.raises(UploadError):
        with materialize_upload(None, MB):
            pass


def test_oversized_upload_rejected_before_any_disk_write(tmproot, monkeypatch):
    def boom(*a, **k):
        raise AssertionError("temporary directory must not be created")
    monkeypatch.setattr("core.uploads.tempfile.TemporaryDirectory", boom)
    with pytest.raises(UploadError, match="too large"):
        with materialize_upload(FakeUpload("a.bin", b"x" * (MB + 1)), MB):
            pass
    assert list(tmproot.iterdir()) == []


def test_upload_exactly_at_limit_is_accepted(tmproot):
    with materialize_upload(FakeUpload("a.bin", b"x" * MB), MB) as p:
        assert p.stat().st_size == MB


def test_unsupported_extension_rejected_without_writing(tmproot):
    with pytest.raises(UploadError, match="Unsupported"):
        with materialize_upload(FakeUpload("evil.exe", b"x"), MB,
                                allowed_suffixes=["bin"]):
            pass
    assert list(tmproot.iterdir()) == []


@pytest.mark.parametrize("hostile", [
    "../../evil.bin", "..\\..\\evil.bin", "C:\\Windows\\evil.bin",
    "/etc/passwd.bin", "a/b/c.bin", "na\x00me.bin", "my fw (1) é.bin"])
def test_hostile_names_stay_inside_temp_dir(tmproot, hostile):
    with materialize_upload(FakeUpload(hostile, b"x"), MB,
                            allowed_suffixes=["bin"]) as p:
        assert p.parent.parent == tmproot            # not escaped
        assert re.fullmatch(r"[A-Za-z0-9._-]+\.bin", p.name)
        assert p.read_bytes() == b"x"
    assert list(tmproot.iterdir()) == []


def test_safe_filename_rules():
    assert safe_filename("fw.PCAPNG", ["pcap", "pcapng"]) == "fw.pcapng"
    assert safe_filename("CON.bin", ["bin"]) == "_CON.bin"
    with pytest.raises(UploadError):      # a bare dotfile has no extension
        safe_filename(".bin", ["bin"])
    assert len(safe_filename("a" * 500 + ".bin", ["bin"])) <= 84
    with pytest.raises(UploadError):
        safe_filename("noextension", ["bin"])


# ------------------------------------------- limits are not increased
def test_existing_limits_unchanged():
    assert config.MAX_FIRMWARE_BYTES == 256 * MB
    assert config.MAX_PCAP_BYTES == 200 * MB
    assert config.MAX_PCAP_PACKETS == 200_000
    assert config.MAX_SIM_FIRMWARE_BYTES == 16 * MB
    assert config.MAX_PROFILE_BYTES == 1 * MB
    assert config.MAX_WIFI_SAMPLE_BYTES == 5 * MB


def test_simulation_limit_is_16mb_not_256mb(tmproot, tmp_path):
    from simulations.tampering_simulator import \
        run_firmware_tampering_from_file
    big = b"x" * (16 * MB + 1)
    # The simulation workflow's upload limit rejects it ...
    with pytest.raises(UploadError):
        with materialize_upload(FakeUpload("a.bin", big),
                                MAX_SIM_FIRMWARE_BYTES):
            pass
    # ... while the 256 MB firmware workflow would accept the same bytes,
    with materialize_upload(FakeUpload("a.bin", big), MAX_FIRMWARE_BYTES) as p:
        # ... and the simulator's own 16 MB check is still in force.
        with pytest.raises(ValueError, match="too large"):
            run_firmware_tampering_from_file(p)


# ---------------------------------------- all six upload workflows (data)
def _upload(path: Path, name: str | None = None) -> FakeUpload:
    return FakeUpload(name or path.name, path.read_bytes())


def test_six_upload_workflows_work_and_clean_up(tmproot):
    import hashlib

    from hardware.device_analyzer import analyze_profile, load_profile
    from hardware.firmware_analyzer import analyze_firmware, sha256_file
    from hardware.integrity_checker import verify_integrity
    from simulations.tampering_simulator import \
        run_firmware_tampering_from_file
    from wireless.pcap_analyzer import analyze_pcap
    from wireless.wifi_analyzer import analyze_wifi_sample_file

    fw = FIRMWARE_DIR / "clean_firmware_v1.bin"
    digest = hashlib.sha256(fw.read_bytes()).hexdigest()

    def sel(path, limit, types, name=None):
        return FileSelection(upload=_upload(path, name), max_bytes=limit,
                             allowed_suffixes=types)

    # 1 firmware analysis
    with sel(fw, MAX_FIRMWARE_BYTES, ["bin"], "my fw (1).bin").materialize() as p:
        r = analyze_firmware(p)
    assert r.details["sha256"] == digest
    assert re.fullmatch(r"[A-Za-z0-9._-]+\.bin", r.target)
    # 2 firmware integrity (+ SHA-256 button)
    with sel(fw, MAX_FIRMWARE_BYTES, ["bin"]).materialize() as p:
        assert sha256_file(p) == digest
        assert verify_integrity(p, digest).details["match"] is True
        assert verify_integrity(p, "0" * 64).details["match"] is False
    # 3 device profile
    prof = PROFILE_DIR / "iot_camera_insecure.json"
    with sel(prof, MAX_PROFILE_BYTES, ["json"]).materialize() as p:
        res = analyze_profile(load_profile(p))
    assert any(f.title == "Default credentials in use" for f in res.findings)
    # 4 Wi-Fi text sample
    wifi = WIFI_SAMPLE_DIR / "netsh_mixed.txt"
    with sel(wifi, MAX_WIFI_SAMPLE_BYTES, ["txt"]).materialize() as p:
        res = analyze_wifi_sample_file(p)
    assert any("WEP" in f.title for f in res.findings)
    # 5 PCAP / PCAPNG
    for name in ("wifi_monitor_demo.pcap", "wifi_monitor_demo.pcapng"):
        cap = PCAP_DIR / name
        with sel(cap, MAX_PCAP_BYTES, ["pcap", "pcapng"]).materialize() as p:
            res = analyze_pcap(p)
        assert len(res.details["access_points"]) == 5
    # 6 firmware tampering simulation
    with sel(fw, MAX_SIM_FIRMWARE_BYTES, ["bin"]).materialize() as p:
        res = run_firmware_tampering_from_file(p)
    assert res.details["detected"] is True
    assert all(f.origin.value == "Simulated result" for f in res.findings)

    assert list(tmproot.iterdir()) == []          # nothing left behind


# ------------------------------------------------------------- app wiring
EXPECTED_UPLOAD_MB = {            # page, radio key -> max_upload_size (MB)
    ("Hardware Security", "fw"): 256,
    ("Firmware Integrity", "int"): 256,
    ("Attack Simulations", "simfw"): 16,
    ("PCAP Analysis", "pcap"): 200,
    ("Device Profile Analysis", "prof"): 1,
    ("Wireless Security", "wifi"): 5,
}


@pytest.mark.parametrize("page,key", list(EXPECTED_UPLOAD_MB))
def test_uploader_max_size_per_workflow(page, key, tmproot):
    from streamlit.testing.v1 import AppTest
    at = AppTest.from_file(str(APP_PY), default_timeout=30).run()
    at.sidebar.radio(key="nav").set_value(page).run()
    at.radio(key=f"{key}_src").set_value("Upload file").run()
    assert not at.exception
    uploaders = [u for u in at.get("file_uploader")
                 if u.proto.id.endswith(f"-{key}_u")]
    assert len(uploaders) == 1
    assert uploaders[0].proto.max_upload_size_mb == EXPECTED_UPLOAD_MB[
        (page, key)]
    # Showing the uploader must not create any of OUR temp dirs (Streamlit
    # may create its own "tmp*" entries; ours are prefixed "sectool_").
    assert [d for d in tmproot.iterdir()
            if d.name.startswith("sectool_")] == []


def test_app_has_no_persistent_temp_dirs_and_uses_helper():
    src = APP_PY.read_text(encoding="utf-8")
    assert "mkdtemp" not in src and "import tempfile" not in src
    calls = [n for n in ast.walk(ast.parse(src))
             if isinstance(n, ast.Call) and getattr(n.func, "id", "")
             == "pick_file"]
    limits = sorted(ast.unparse(c.args[5]) for c in calls)
    assert limits == sorted([
        "MAX_FIRMWARE_BYTES", "MAX_FIRMWARE_BYTES", "MAX_SIM_FIRMWARE_BYTES",
        "MAX_PCAP_BYTES", "MAX_PROFILE_BYTES", "MAX_WIFI_SAMPLE_BYTES"])
    assert src.count("run_on(") >= 7   # every upload action goes through it
    assert "guarded(analyze_firmware" not in src
