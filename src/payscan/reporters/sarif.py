"""SARIF 2.1.0 report, for GitHub code scanning and other SARIF viewers."""

from __future__ import annotations

import json
from typing import Any

from payscan.core.models import Finding, RuleInfo, ScanResult, Severity

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFORMATION_URI = "https://github.com/webwaretechnologies/payscan"

LEVELS = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}

# GitHub code scanning reads this to show Critical/High/Medium/Low.
SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "7.5",
    Severity.MEDIUM: "5.0",
    Severity.LOW: "2.5",
    Severity.INFO: "0.0",
}

PRECISION = {"LOW": "low", "MEDIUM": "medium", "HIGH": "high", "VERY-HIGH": "very-high"}


def _rule_descriptor(rule: RuleInfo) -> dict[str, Any]:
    tags = ["security", "payments"]
    if rule.provider:
        tags.append(rule.provider)
    tags.extend(c.split(":", 1)[0].strip() for c in rule.cwe if c.strip())
    help_md = f"**{rule.title}**\n\n{rule.message}\n\n**Fix:** {rule.fix}".strip()
    if rule.references:
        help_md += "\n\n" + "\n".join(f"- {ref}" for ref in rule.references)
    descriptor: dict[str, Any] = {
        "id": rule.rule_id,
        "name": rule.rule_id.replace("-", ""),
        "shortDescription": {"text": rule.title},
        "fullDescription": {"text": rule.message or rule.title},
        "help": {"text": rule.fix or rule.message or rule.title, "markdown": help_md},
        "defaultConfiguration": {"level": LEVELS[rule.severity]},
        "properties": {
            "tags": tags,
            "security-severity": SECURITY_SEVERITY[rule.severity],
            "precision": PRECISION.get(rule.confidence.upper(), "high"),
            "payscan-severity": rule.severity.value,
        },
    }
    if rule.references:
        descriptor["helpUri"] = rule.references[0]
    return descriptor


def _region(f: Finding) -> dict[str, Any]:
    loc = f.location
    region: dict[str, Any] = {"startLine": loc.start_line, "startColumn": loc.start_col}
    if loc.end_line is not None:
        region["endLine"] = loc.end_line
    if loc.end_col is not None:
        region["endColumn"] = loc.end_col
    if f.snippet:
        region["snippet"] = {"text": f.snippet}
    return region


def render(result: ScanResult) -> str:
    rules = {r.rule_id: r for r in result.rules}
    # Findings from custom rules without metadata still need a descriptor.
    for f in result.findings:
        if f.rule_id not in rules:
            rules[f.rule_id] = RuleInfo(
                rule_id=f.rule_id,
                title=f.title,
                severity=f.severity,
                message=f.message,
                fix=f.fix,
                provider=f.provider,
                confidence=f.confidence,
                cwe=f.cwe,
                references=f.references,
            )
    ordered = sorted(rules.values(), key=lambda r: r.rule_id)
    index = {r.rule_id: i for i, r in enumerate(ordered)}

    results = []
    for f in result.findings:
        text = f"{f.title}. {f.message}" if f.message else f.title
        results.append(
            {
                "ruleId": f.rule_id,
                "ruleIndex": index[f.rule_id],
                "level": LEVELS[f.severity],
                "message": {"text": text},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.location.path, "uriBaseId": "%SRCROOT%"},
                            "region": _region(f),
                        }
                    }
                ],
                "partialFingerprints": {"payscanFingerprint/v1": f.fingerprint},
                "properties": {"payscan-severity": f.severity.value},
            }
        )

    invocation: dict[str, Any] = {"executionSuccessful": True}
    if result.errors:
        invocation["toolExecutionNotifications"] = [
            {"level": "warning", "message": {"text": e}} for e in result.errors
        ]

    doc = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "PayScan",
                        "version": result.tool_version,
                        "informationUri": INFORMATION_URI,
                        "rules": [_rule_descriptor(r) for r in ordered],
                    }
                },
                "invocations": [invocation],
                "results": results,
                "columnKind": "unicodeCodePoints",
            }
        ],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
