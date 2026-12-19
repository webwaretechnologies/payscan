"""Human-readable Markdown report (also the base of client audit reports)."""

from __future__ import annotations

import re
from pathlib import PurePosixPath

from payscan.core.models import Finding, ScanResult, Severity

FENCE_LANG = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "jsx",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "tsx",
}


def _fence(code: str, lang: str) -> str:
    longest = max((len(m) for m in re.findall(r"`+", code)), default=0)
    ticks = "`" * max(3, longest + 1)
    return f"{ticks}{lang}\n{code}\n{ticks}"


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def _finding_block(n: int, f: Finding) -> str:
    loc = f.location
    lang = FENCE_LANG.get(PurePosixPath(loc.path).suffix.lower(), "")
    lines = [
        f"### {n}. {f.severity.value.upper()}: {f.rule_id}: {f.title}",
        "",
        f"`{loc.path}:{loc.start_line}`",
        "",
    ]
    if f.snippet:
        lines += [_fence(f.snippet, lang), ""]
    lines += [f"**Why:** {f.message}", ""]
    if f.fix:
        lines += [f"**Fix:** {f.fix}", ""]
    notes = []
    if f.confidence:
        notes.append(f"confidence {f.confidence.lower()}")
    if f.payscan_recommendation:
        notes.append("PayScan recommendation (goes beyond the provider's docs)")
    if f.cwe:
        notes.append(", ".join(f.cwe))
    if notes:
        lines += [f"**Notes:** {'; '.join(notes)}", ""]
    if f.references:
        lines += ["**References:** " + ", ".join(f"<{r}>" for r in f.references), ""]
    return "\n".join(lines)


def render(result: ScanResult) -> str:
    summary = result.summary()
    out = [
        "# PayScan report",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Scanned | `{_cell(result.root)}` |",
        f"| Started | {result.started_at} |",
        f"| Duration | {result.duration_seconds:.1f} s |",
        f"| Files scanned | {result.files_scanned} |",
        f"| Rules run | {len(result.rules)} |",
        f"| PayScan version | {result.tool_version} |",
        f"| Semgrep version | {result.engine_version or 'unknown'} |",
        "",
        "## Summary",
        "",
        "| Severity | Findings |",
        "|---|---|",
    ]
    out += [f"| {s.value.capitalize()} | {summary[s.value]} |" for s in Severity.ordered()]
    out += [f"| **Total** | **{summary['total']}** |", "", "## Findings", ""]

    if not result.findings:
        out += ["No findings.", ""]
    else:
        by_rule: dict[str, int] = {}
        for f in result.findings:
            by_rule[f.rule_id] = by_rule.get(f.rule_id, 0) + 1
        out += ["| Rule | Title | Count |", "|---|---|---|"]
        titles = {f.rule_id: f.title for f in result.findings}
        for rid in sorted(by_rule):
            out.append(f"| {rid} | {_cell(titles[rid])} | {by_rule[rid]} |")
        out.append("")
        out += [_finding_block(i, f) for i, f in enumerate(result.findings, start=1)]

    if result.errors:
        out += ["## Warnings", ""]
        out += [f"- {_cell(e)}" for e in result.errors]
        out.append("")
    return "\n".join(out).rstrip() + "\n"
