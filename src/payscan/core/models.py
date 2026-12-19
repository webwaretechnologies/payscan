"""Core data model shared by engines and reporters."""

from __future__ import annotations

import enum
import hashlib
from dataclasses import dataclass, field
from typing import Any


class Severity(str, enum.Enum):
    """PayScan severity scale, highest first."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return _RANK[self]

    @classmethod
    def parse(cls, value: object, default: Severity | None = None) -> Severity:
        """Parse a severity name (case-insensitive). Falls back to `default` if given."""
        if isinstance(value, Severity):
            return value
        try:
            return cls(str(value).strip().lower())
        except ValueError:
            if default is not None:
                return default
            names = ", ".join(s.value for s in cls)
            raise ValueError(f"unknown severity {value!r}; expected one of: {names}") from None

    @classmethod
    def ordered(cls) -> list[Severity]:
        return sorted(cls, key=lambda s: s.rank, reverse=True)


_RANK = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


@dataclass(frozen=True)
class Location:
    """Where a finding is, relative to the scan root (POSIX separators)."""

    path: str
    start_line: int
    start_col: int = 1
    end_line: int | None = None
    end_col: int | None = None


@dataclass
class Finding:
    """One problem found in the scanned code."""

    rule_id: str
    title: str
    severity: Severity
    message: str
    location: Location
    fix: str = ""
    snippet: str = ""
    engine_rule_id: str = ""
    provider: str = ""
    confidence: str = ""
    checklist: str = ""
    cwe: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    payscan_recommendation: bool = False

    @property
    def fingerprint(self) -> str:
        """Stable ID that survives line moves: rule + file + normalized code."""
        normalized = " ".join(self.snippet.split())
        raw = f"{self.rule_id}|{self.location.path}|{normalized}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]

    def to_dict(self) -> dict[str, Any]:
        loc = self.location
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "file": loc.path,
            "line": loc.start_line,
            "column": loc.start_col,
            "end_line": loc.end_line if loc.end_line is not None else loc.start_line,
            "end_column": loc.end_col,
            "snippet": self.snippet,
            "why": self.message,
            "fix": self.fix,
            "provider": self.provider,
            "confidence": self.confidence or None,
            "checklist": self.checklist or None,
            "cwe": self.cwe,
            "references": self.references,
            "payscan_recommendation": self.payscan_recommendation,
            "engine_rule_id": self.engine_rule_id,
            "fingerprint": self.fingerprint,
        }


@dataclass
class RuleInfo:
    """Description of a rule, used by SARIF and `payscan rules`."""

    rule_id: str
    title: str
    severity: Severity
    message: str = ""
    fix: str = ""
    provider: str = ""
    confidence: str = ""
    cwe: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    languages: list[str] = field(default_factory=list)


@dataclass
class ScanResult:
    """Everything a reporter needs."""

    root: str
    findings: list[Finding]
    files_scanned: int
    rules: list[RuleInfo]
    started_at: str
    duration_seconds: float
    tool_version: str
    engine_version: str | None = None
    errors: list[str] = field(default_factory=list)

    def summary(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity.ordered()}
        for f in self.findings:
            counts[f.severity.value] += 1
        counts["total"] = len(self.findings)
        return counts
