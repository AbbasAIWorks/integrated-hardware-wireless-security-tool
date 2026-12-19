# Task 3 - Secure Upload Handling and Temporary File Cleanup

Base: the uploaded project ZIP `dba92fe5-integrated-security-tool-audit.zip`.

No existing limit was changed or raised. `.streamlit/config.toml` was not modified by Task 3.

## Security Changes

### 1. Temporary Upload Lifecycle

Files: `app.py`, `core/uploads.py`

- `pick_file()` no longer writes uploaded files to disk. It returns a `FileSelection`.
- Uploaded files are materialized only when an analysis action runs.
- Temporary processing uses `tempfile.TemporaryDirectory()`.
- Temporary directories are automatically removed after processing, including when exceptions occur.
- Bundled samples are used directly and are not copied, modified, or deleted.
- Upload size is checked before creating a temporary directory or file.
- Empty uploads and unsupported extensions are rejected.
- Uploaded filenames are sanitized. Path components are stripped, unsafe characters replaced, Windows reserved names handled, and filename length capped.
- Validated file extensions are preserved.

### 2. Streamlit Upload Limits

Configured maximum upload sizes:

| Workflow | Limit |
|---|---:|
| Firmware analysis | 256 MB |
| Firmware integrity | 256 MB |
| Firmware tampering simulation | 16 MB |
| PCAP / PCAPNG | 200 MB |
| Device profile | 1 MB |
| Wi-Fi text | 5 MB |

Byte-level checks are enforced independently of the Streamlit interface.

### 3. Bounded File Readers

Files: `hardware/device_analyzer.py`, `wireless/wifi_analyzer.py`

- Regular-file validation.
- File-size checks before reading.
- Empty and oversized file rejection.
- Bounded reads capped at limit plus one byte.
- Error messages do not expose file paths.

New limits in `core/config.py`:

- `MAX_PROFILE_BYTES`: 1 MB.
- `MAX_WIFI_SAMPLE_BYTES`: 5 MB.
- `MAX_SIM_FIRMWARE_BYTES`: 16 MB.
- `BYTES_PER_MB`.

## Files Changed

Modified:
- `app.py`
- `core/config.py`
- `hardware/device_analyzer.py`
- `wireless/wifi_analyzer.py`

New:
- `core/uploads.py`
- `tests/test_uploads.py`
- `tests/test_input_limits.py`
- `TASK3_CHANGELOG.md`

Unchanged:
- Existing firmware validation.
- Existing PCAP validation.
- `MAX_PCAP_PACKETS`.
- Existing 16 MB firmware simulation limit.

## Tests Added

40 tests:

- 27 upload-handling tests.
- 13 input-limit tests.

Coverage includes temporary file creation and cleanup, exception handling, filename sanitization, file-size limits, invalid extensions, bundled sample protection, and all six upload workflows.

## Linux Test Results

Environment: Linux sandbox, Python 3.13.18, Streamlit 1.68.0.

- Task 3 suite: 90 passed, 0 failed.
- Task 3 with Task 1 firmware redaction changes: 111 passed, 0 failed.
- Sanity mutations confirmed that relevant tests detect removal of important upload security checks.

## Windows Verification

Environment: Windows 11, Python 3.15.0, Streamlit 1.68.0.

### Automated Tests
- Full project test suite: 111 passed.
- Failed tests: 0.
- Execution time: 10.65 seconds.
- Python compilation using `compileall`: successful.

### Browser Workflow Verification

The following workflows were tested successfully:

1. Hardware Security — firmware upload and analysis.
2. Device Profile Analysis — JSON profile upload and analysis.
3. Wireless Security — Wi-Fi configuration sample.
4. PCAP Analysis — PCAP sample upload and analysis.
5. Attack Simulations — firmware tampering simulation.
6. Firmware Integrity — firmware upload and SHA-256 verification.

### Temporary File Cleanup

After actual upload and analysis workflows, the Windows temporary directory was checked for folders matching `sectool_*`.

No matching temporary directories were found.

### Network Binding

- Localhost `127.0.0.1:8501`: TCP connection successful.
- LAN address `192.168.100.91:8501`: TCP connection unsuccessful, as expected for localhost-only binding.

## Remaining Limitations

- Real wireless monitor-mode capture was not tested because compatible hardware was unavailable.
- Synthetic PCAP samples were used for demonstration.
- Successful automated tests do not constitute a complete penetration test.
- Security findings are indicators and do not automatically prove real-world attacks.

## Conclusion

Task 3 upload security hardening and temporary file cleanup were verified through automated tests and browser workflows.

The complete project passed 111 automated tests on Windows 11, and the six listed application workflows were successfully tested.