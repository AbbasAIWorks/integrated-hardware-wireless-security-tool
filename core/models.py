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


@dataclass
class Finding:
    module: str
    title: str
    severity: Severity
    origin: Origin
    description: str
    evidence: str = ""
    recommendation: str = ""
    # A confirmed weakness vs. a plain observation (see spec section 8).
    is_vulnerability: bool = False

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.value
        d["origin"] = self.origin.value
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
