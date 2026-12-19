"""Clean up raw findings: dedupe, filter and sort."""

from __future__ import annotations

from collections.abc import Iterable

from payscan.core.models import Finding, Severity


def dedupe(findings: Iterable[Finding]) -> list[Finding]:
    """One finding per (rule ID, file, line); keep the most severe."""
    best: dict[tuple[str, str, int], Finding] = {}
    for f in findings:
        key = (f.rule_id, f.location.path, f.location.start_line)
        current = best.get(key)
        if current is None or f.severity.rank > current.severity.rank:
            best[key] = f
    return list(best.values())


def filter_min_severity(findings: Iterable[Finding], minimum: Severity) -> list[Finding]:
    return [f for f in findings if f.severity.rank >= minimum.rank]


def sort_findings(findings: Iterable[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (
            -f.severity.rank,
            f.location.path,
            f.location.start_line,
            f.location.start_col,
            f.rule_id,
        ),
    )


def normalize(findings: Iterable[Finding], minimum: Severity = Severity.INFO) -> list[Finding]:
    return sort_findings(filter_min_severity(dedupe(findings), minimum))
