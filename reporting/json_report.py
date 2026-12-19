"""Unified assessment data model + JSON export."""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from core.config import PROJECT_INFO, REPORT_DIR
from core.models import ModuleResult
from core.risk_engine import sort_findings, summarize

DISCLAIMER = (
    "Results are labelled by origin: 'Real observation' (live system data), "
    "'File-based analysis' (supplied files), 'Simulated result' (controlled "
    "local demonstration, not a real finding) and 'Inconclusive check' "
    "(insufficient data). A matching SHA-256 hash does not prove firmware "
    "authenticity. Simulated device profiles are not hardware scans. "
    "Windows Wi-Fi inspection does not capture raw 802.11 frames.")


def build_report_data(results: list[ModuleResult],
                      assessor: str = "") -> dict:
    if not results:
        raise ValueError("No analysis results to report. Run at least one "
                         "analysis first.")
    findings = sort_findings([f for r in results for f in r.findings])
    recs: list[str] = []
    for f in findings:
        if f.recommendation and f.recommendation not in recs \
                and f.severity.value != "Informational":
            recs.append(f.recommendation)
    return {
        "project": PROJECT_INFO,
        "assessor": assessor,
        "assessment_date": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "modules_tested": [{"module": r.module, "target": r.target,
                            "checks_performed": r.checks_performed}
                           for r in results],
        "summary": summarize(results),
        "findings": [f.to_dict() for f in findings],
        "recommendations": recs,
        "analysis_details": [{"module": r.module, "target": r.target,
                              "details": r.details} for r in results],
        "disclaimer": DISCLAIMER,
    }


def _default(o):
    if isinstance(o, (set, frozenset)):
        return sorted(o)
    if isinstance(o, bytes):
        return o.hex()
    return str(o)


def write_json_report(data: dict, path: str | Path | None = None) -> Path:
    path = Path(path) if path else REPORT_DIR / (
        "report_" + datetime.now().strftime("%Y%m%d_%H%M%S") + ".json")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, default=_default),
                    encoding="utf-8")
    return path
