from __future__ import annotations

import json
from pathlib import Path

import pytest

from payscan.core.models import Finding, Location, RuleInfo, ScanResult, Severity

DATA = Path(__file__).parent / "data"
APPS = Path(__file__).parent / "e2e" / "apps"


@pytest.fixture
def sarif_schema() -> dict:
    return json.loads((DATA / "sarif-2.1.0.schema.json").read_text())


def make_finding(**kw) -> Finding:
    defaults = dict(
        rule_id="PS-WH-001",
        title="Stripe webhook event used without signature verification",
        severity=Severity.CRITICAL,
        message="Handler trusts the request body.",
        location=Location("app.py", 10, 5, 10, 40),
        fix="Call stripe.Webhook.construct_event first.",
        snippet='if event["type"] == "x":',
        engine_rule_id="ps-wh-001-python",
        provider="stripe",
        confidence="HIGH",
        checklist="CL-WH-1",
        cwe=["CWE-345: Insufficient Verification of Data Authenticity"],
        references=["https://docs.stripe.com/webhooks"],
    )
    defaults.update(kw)
    return Finding(**defaults)


@pytest.fixture
def sample_result() -> ScanResult:
    return ScanResult(
        root="shop",
        findings=[
            make_finding(),
            make_finding(
                rule_id="PS-WH-007",
                title="No duplicate check",
                severity=Severity.MEDIUM,
                location=Location("src/server.js", 3),
                snippet="const e = x | y",
                engine_rule_id="ps-wh-007-js",
                confidence="",
                cwe=[],
                references=[],
            ),
        ],
        files_scanned=2,
        rules=[
            RuleInfo(
                "PS-WH-001",
                "Stripe webhook event used without signature verification",
                Severity.CRITICAL,
                "msg",
                "fix",
                "stripe",
                "HIGH",
                ["CWE-345: Insufficient Verification"],
                ["https://docs.stripe.com/webhooks"],
                ["python"],
            ),
            RuleInfo("PS-WH-007", "No duplicate check", Severity.MEDIUM),
        ],
        started_at="2026-12-18T00:00:00Z",
        duration_seconds=1.234,
        tool_version="0.1.0.dev0",
        engine_version="1.190.0",
        errors=["warn: something"],
    )
