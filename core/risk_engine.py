"""Risk aggregation across modules."""
from __future__ import annotations

from collections import Counter

from core.models import Finding, ModuleResult, Origin, SEVERITY_ORDER, Severity


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    c = Counter(f.severity for f in findings)
    return {s.value: c.get(s, 0) for s in SEVERITY_ORDER}


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (f.severity.rank, f.module, f.title))


def overall_rating(findings: list[Finding]) -> Severity:
    """Highest severity among REAL/FILE vulnerabilities; simulated results
    and inconclusive checks never raise the overall rating."""
    relevant = [f for f in findings
                if f.origin in (Origin.REAL, Origin.FILE)]
    if not relevant:
        return Severity.INFO
    return min((f.severity for f in relevant), key=lambda s: s.rank)


def summarize(results: list[ModuleResult]) -> dict:
    findings = [f for r in results for f in r.findings]
    by_origin = Counter(f.origin.value for f in findings)
    rating = overall_rating(findings)
    counts = severity_counts(findings)
    text = (
        f"{len(findings)} finding(s) from {len(results)} analysis run(s). "
        f"Overall rating (real/file-based results only): {rating.value}. "
        f"Critical: {counts['Critical']}, High: {counts['High']}, "
        f"Medium: {counts['Medium']}, Low: {counts['Low']}, "
        f"Informational: {counts['Informational']}."
    )
    return {
        "total_checks": sum(r.checks_performed for r in results),
        "total_findings": len(findings),
        "severity_counts": counts,
        "origin_counts": dict(by_origin),
        "overall_rating": rating.value,
        "summary_text": text,
    }
