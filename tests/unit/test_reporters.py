import json

import jsonschema
import pytest

from payscan.reporters import REPORTERS, json_report, markdown, parse_formats, sarif


def test_parse_formats():
    assert parse_formats("json, SARIF,markdown,json") == ["json", "sarif", "md"]
    with pytest.raises(ValueError, match="unknown format"):
        parse_formats("xml")
    with pytest.raises(ValueError):
        parse_formats(" , ")
    assert set(REPORTERS) == {"json", "sarif", "md"}


def test_json_report(sample_result):
    doc = json.loads(json_report.render(sample_result))
    assert doc["schema_version"] == json_report.SCHEMA_VERSION
    assert doc["summary"]["total"] == 2
    assert doc["scan"]["files_scanned"] == 2
    assert [f["rule_id"] for f in doc["findings"]] == ["PS-WH-001", "PS-WH-007"]
    assert doc["warnings"] == ["warn: something"]


def test_sarif_is_valid_and_mapped(sample_result, sarif_schema):
    doc = json.loads(sarif.render(sample_result))
    jsonschema.validate(doc, sarif_schema)
    run = doc["runs"][0]
    rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    assert rules["PS-WH-001"]["properties"]["security-severity"] == "9.5"
    first, second = run["results"]
    assert first["level"] == "error" and second["level"] == "warning"
    assert first["partialFingerprints"]["payscanFingerprint/v1"]
    loc = first["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"] == {"uri": "app.py", "uriBaseId": "%SRCROOT%"}
    assert loc["region"]["startLine"] == 10


def test_sarif_empty_is_valid(sample_result, sarif_schema):
    sample_result.findings = []
    sample_result.errors = []
    jsonschema.validate(json.loads(sarif.render(sample_result)), sarif_schema)


def test_markdown_report(sample_result):
    md = markdown.render(sample_result)
    assert md.startswith("# PayScan report")
    assert "| **Total** | **2** |" in md
    assert "CRITICAL: PS-WH-001" in md
    assert "```python" in md and "```javascript" in md
    # Pipes in table cells are escaped so the table doesn't break.
    assert "No duplicate check" in md


def test_markdown_no_findings(sample_result):
    sample_result.findings = []
    assert "No findings" in markdown.render(sample_result)
