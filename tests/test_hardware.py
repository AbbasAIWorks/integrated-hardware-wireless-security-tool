
import pytest

from core.config import PROFILE_DIR
from core.models import Origin, Severity
from hardware.device_analyzer import (analyze_profile, load_profile,
                                      system_info, validate_profile)


def test_insecure_profile():
    r = analyze_profile(load_profile(PROFILE_DIR / "iot_camera_insecure.json"))
    sev = {f.title: f.severity for f in r.findings}
    assert sev["Default credentials in use"] == Severity.CRITICAL
    assert sev["Secure boot disabled"] == Severity.HIGH
    assert all(f.origin == Origin.SIMULATED for f in r.findings)


def test_hardened_profile_clean():
    r = analyze_profile(load_profile(PROFILE_DIR / "smart_lock_hardened.json"))
    assert [f.severity for f in r.findings] == [Severity.INFO]


def test_missing_fields_reported_inconclusive():
    r = analyze_profile({"name": "x", "secure_boot": False})
    assert any(f.origin == Origin.INCONCLUSIVE for f in r.findings)
    assert r.checks_performed == 1


def test_validation(tmp_path):
    with pytest.raises(ValueError):
        validate_profile({"secure_boot": True})
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(ValueError):
        load_profile(bad)


def test_system_info_keys():
    assert {"system", "machine", "python"} <= system_info().keys()
