# System Architecture

## 1. Overview

The Integrated Hardware and Wireless Security Analysis Tool is a local Python application with a Streamlit user interface.

The application separates its user interface, analysis modules, shared security logic, upload handling, risk assessment, and report generation.

## 2. Main Components

### Application Interface
- `app.py` provides the Streamlit application.
- Users select analysis modules, upload files, run analyses, and view findings.
- The application is configured to listen on localhost.

### Core Module
- `core/config.py` contains application configuration and input-size limits.
- `core/uploads.py` handles secure upload validation and temporary file processing.
- `core/risk_engine.py` aggregates findings and calculates the overall risk rating.
- Shared models and error handling support consistent module results.

### Hardware Security
- `hardware/firmware_analyzer.py` analyzes firmware files, identifies indicators, and redacts sensitive strings.
- `hardware/device_analyzer.py` analyzes device security profiles.

### Wireless Security
- `wireless/wifi_analyzer.py` inspects Windows Wi-Fi configuration information.
- `wireless/pcap_analyzer.py` analyzes PCAP and PCAPNG files using Scapy.
- `wireless/security_checker.py` contains shared wireless security checks.

### Simulation
- `simulations/` contains educational attack simulation functionality.
- Simulations use local input data and do not perform attacks against external systems.

### Reporting
- `reporting/` prepares analysis results and generates HTML, JSON, and PDF reports.
- `build_report_data` converts results into a consistent report structure.

## 3. Analysis Workflow

1. The user selects an analysis module in Streamlit.
2. The application receives a bundled sample or uploaded file.
3. Upload validation checks file size, extension, and basic file conditions.
4. Uploaded files are temporarily materialized for processing.
5. The selected analyzer performs its analysis.
6. The analyzer returns a `ModuleResult` containing `Finding` objects.
7. The risk engine aggregates findings and calculates the overall risk rating.
8. Results are displayed in the Streamlit interface.
9. Reporting functionality can convert results into HTML, JSON, or PDF.

## 4. Finding Structure

Each finding contains information such as:

- Severity
- Origin
- Evidence
- Recommendation

Finding origins distinguish real observations, file-based observations, simulated results, and inconclusive results.

The overall risk rating counts only Real/File findings, rather than treating simulated results as confirmed real-world security issues.

## 5. Upload Processing

The upload-handling component:

- Rejects empty or unsupported uploads.
- Enforces configured file-size limits.
- Sanitizes uploaded filenames.
- Uses temporary directories for processing.
- Cleans temporary processing files after use.
- Avoids intentionally modifying original uploaded files.

Bundled sample files are processed directly.

## 6. Reporting Workflow

The reporting system converts analysis results into a common data structure using `build_report_data`.

Supported output formats:

- JSON
- HTML
- PDF

## 7. Data Storage and Privacy

- The application is designed for local execution.
- Streamlit is configured to bind to `127.0.0.1`.
- Upload processing uses temporary storage.
- Analysis history is session-based.
- No persistent analysis database is currently implemented.
- No cloud AI service or external API is required by the application.

## 8. Architecture Limitations

- Hardware analysis is based on firmware files and simulated device profiles.
- Wireless analysis depends on available Windows Wi-Fi information and packet captures.
- Some wireless checks require packet information that may not exist in ordinary network captures.
- Simulations are educational and are not evidence of real attacks.