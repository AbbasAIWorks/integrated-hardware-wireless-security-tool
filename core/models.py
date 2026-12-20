"""Shared data models used by every module."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Informational"

    @property
    def rank(self) -> int:
        return SEVERITY_ORDER.index(self)


SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM,
                  Severity.LOW, Severity.INFO]


class Origin(str, Enum):
    """How a result was obtained. Keeps simulated and real results apart."""
    REAL = "Real observation"          # e.g. live netsh output of this PC
    FILE = "File-based analysis"       # e.g. firmware file, PCAP file
    SIMULATED = "Simulated result"     # controlled local demonstration
    INCONCLUSIVE = "Inconclusive check"  # data insufficient to decide


class FindingKind(str, Enum):
    """How well supported a finding is (independent of its Origin)."""
    CONFIRMED = "Confirmed"      # sufficiently supported vulnerability
    INDICATOR = "Indicator"      # suspicious; needs manual investigation
    OBSERVATION = "Observation"  # informational / neutral output

    @property
    def label(self) -> str:
        return KIND_LABELS[self]


KIND_LABELS = {
    FindingKind.CONFIRMED: "Confirmed vulnerability",
    FindingKind.INDICATOR: "Indicator - needs review",
    FindingKind.OBSERVATION: "Observation",
}


def kind_label(kind: "FindingKind | str | None",
               is_vulnerability: bool = False) -> str:
    """Display label for a kind (or legacy is_vulnerability flag)."""
    if kind is None:
        kind = (FindingKind.CONFIRMED if is_vulnerability
                else FindingKind.OBSERVATION)
    return FindingKind(kind).label


@dataclass
class Finding:
    module: str
    title: str
    severity: Severity
    origin: Origin
    description: str
    evidence: str = ""
    recommendation: str = ""
    # Legacy flag, kept for backward compatibility. `kind` is the source of
    # truth: is_vulnerability is derived from it (kind is CONFIRMED).
    is_vulnerability: bool = False
    # If omitted: CONFIRMED when is_vulnerability is True, else OBSERVATION.
    kind: FindingKind | None = None

    def __post_init__(self) -> None:
        if self.kind is None:
            self.kind = (FindingKind.CONFIRMED if self.is_vulnerability
                         else FindingKind.OBSERVATION)
        else:
            self.kind = FindingKind(self.kind)
            if self.is_vulnerability and self.kind is not FindingKind.CONFIRMED:
                raise ValueError("is_vulnerability=True conflicts with "
                                 f"kind={self.kind.value}")
        self.is_vulnerability = self.kind is FindingKind.CONFIRMED

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.value
        d["origin"] = self.origin.value
        d["kind"] = self.kind.value
        return d


@dataclass
class ModuleResult:
    """Output of one analysis run."""
    module: str
    target: str
    findings: list[Finding] = field(default_factory=list)
    checks_performed: int = 0
    details: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "module": self.module,
            "target": self.target,
            "checks_performed": self.checks_performed,
            "details": self.details,
            "findings": [f.to_dict() for f in self.findings],
        }
