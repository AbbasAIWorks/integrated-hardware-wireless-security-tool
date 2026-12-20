"""Risk aggregation across modules."""
from __future__ import annotations

from collections import Counter

from core.models import (Finding, FindingKind, ModuleResult, Origin,
                         SEVERITY_ORDER, Severity)

NOT_RATED = "Not rated"
# Only these origins may influence the overall rating.
RATED_ORIGINS = (Origin.REAL, Origin.FILE)


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    c = Counter(f.severity for f in findings)
    return {s.value: c.get(s, 0) for s in SEVERITY_ORDER}


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (f.severity.rank, f.module, f.title))


def highest_severity(findings: list[Finding]) -> Severity | None:
    """Most severe level among `findings` (Critical > ... > Informational)."""
    if not findings:
        return None
    return min((f.severity for f in findings), key=lambda s: s.rank)


def overall_rating(findings: list[Finding]) -> Severity | None:
    """Highest severity among CONFIRMED findings with REAL or FILE origin.

    Indicators, observations, simulated and inconclusive findings never
    influence it. Returns None ("Not rated") when nothing is eligible."""
    eligible = [f for f in findings
                if f.kind is FindingKind.CONFIRMED
                and f.origin in RATED_ORIGINS]
    return highest_severity(eligible)


def rating_label(rating: Severity | None) -> str:
    return NOT_RATED if rating is None else rating.value


def summarize(results: list[ModuleResult]) -> dict:
    findings = [f for r in results for f in r.findings]
    by_origin = Counter(f.origin.value for f in findings)
    rating = overall_rating(findings)
    counts = severity_counts(findings)
    # Kind counts cover real, file-based and inconclusive results; simulated
    # findings are counted separately so they never read as real weaknesses.
    assessed = [f for f in findings if f.origin is not Origin.SIMULATED]
    kinds = Counter(f.kind for f in assessed)
    simulated = len(findings) - len(assessed)
    indicators = [f for f in assessed if f.kind is FindingKind.INDICATOR]
    top_ind = highest_severity(indicators)
    label = rating_label(rating)
    n_conf = kinds.get(FindingKind.CONFIRMED, 0)
    n_ind = kinds.get(FindingKind.INDICATOR, 0)
    n_obs = kinds.get(FindingKind.OBSERVATION, 0)
    ind_txt = f"{n_ind}" + (f" (highest: {top_ind.value})" if top_ind else "")
    text = (
        f"{len(findings)} finding(s) from {len(results)} analysis run(s). "
        f"Overall rating (confirmed real/file-based vulnerabilities only): "
        f"{label}. Confirmed vulnerabilities: {n_conf}; indicators needing "
        f"review: {ind_txt}; observations: {n_obs}; simulated results: "
        f"{simulated}. By severity - Critical: {counts['Critical']}, "
        f"High: {counts['High']}, Medium: {counts['Medium']}, "
        f"Low: {counts['Low']}, Informational: {counts['Informational']}."
    )
    return {
        "total_checks": sum(r.checks_performed for r in results),
        "total_findings": len(findings),
        "severity_counts": counts,
        "origin_counts": dict(by_origin),
        "kind_counts": {k.value: kinds.get(k, 0) for k in FindingKind},
        "confirmed_count": n_conf,
        "indicator_count": n_ind,
        "observation_count": n_obs,
        "simulated_count": simulated,
        "highest_indicator_severity": top_ind.value if top_ind else None,
        "rated": rating is not None,
        "overall_rating": label,
        "summary_text": text,
    }
