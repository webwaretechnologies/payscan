"""End-to-end: run the real CLI (and real Semgrep) against small sample apps."""

import json

import jsonschema
import pytest
from typer.testing import CliRunner

from conftest import APPS
from payscan import __version__
from payscan.cli.main import app
from payscan.engines import semgrep

VULN = APPS / "vulnerable_shop"
CLEAN = APPS / "clean_shop"
EXPECTED = {
    ("PS-WH-001", "app.py"),
    ("PS-WH-004", "app.py"),
    ("PS-WH-005", "app.py"),
    ("PS-WH-007", "app.py"),
    ("PS-WH-014", "app.py"),
    ("PS-WH-003", "server.js"),
    ("PS-WH-022", "processors.py"),
    ("PS-WH-023", "processors.py"),
    ("PS-WH-027", "processors.py"),
    ("PS-WH-030", "processors.py"),
}

runner = CliRunner()


def _json(result):
    return json.loads(result.stdout)


@pytest.fixture(scope="module")
def vuln_json():
    result = runner.invoke(app, ["scan", str(VULN), "-f", "json", "-q"])
    assert result.exit_code == 1, result.output
    return _json(result)


def test_finds_expected_rules(vuln_json):
    got = {(f["rule_id"], f["file"]) for f in vuln_json["findings"]}
    assert got == EXPECTED


def test_ignored_paths_not_scanned(vuln_json):
    files = {f["file"] for f in vuln_json["findings"]}
    assert not any(p.startswith(("node_modules/", "legacy/")) for p in files)
    assert vuln_json["scan"]["files_scanned"] == 3


def test_fail_on_none_and_threshold():
    assert (
        runner.invoke(app, ["scan", str(VULN), "-f", "json", "-q", "--fail-on", "none"]).exit_code
        == 0
    )
    # Only critical findings counted: still fails (PS-WH-001 is critical).
    assert (
        runner.invoke(
            app, ["scan", str(VULN), "-f", "json", "-q", "--fail-on", "critical"]
        ).exit_code
        == 1
    )


def test_min_severity_filters():
    result = runner.invoke(
        app,
        ["scan", str(VULN), "-f", "json", "-q", "--min-severity", "critical", "--fail-on", "none"],
    )
    severities = {f["severity"] for f in _json(result)["findings"]}
    assert severities == {"critical"}


def test_writes_all_reports(tmp_path, sarif_schema):
    result = runner.invoke(app, ["scan", str(VULN), "-f", "json,sarif,md", "-o", str(tmp_path)])
    assert result.exit_code == 1
    names = sorted(p.name for p in tmp_path.iterdir())
    assert names == ["payscan-report.json", "payscan-report.md", "payscan-report.sarif"]
    jsonschema.validate(json.loads((tmp_path / "payscan-report.sarif").read_text()), sarif_schema)
    assert "# PayScan report" in (tmp_path / "payscan-report.md").read_text()
    assert f"{len(EXPECTED)} findings" in result.stderr


def test_clean_app_passes():
    result = runner.invoke(app, ["scan", str(CLEAN), "-f", "json", "-q"])
    assert result.exit_code == 0, result.output
    assert _json(result)["summary"]["total"] == 0


def test_default_markdown_to_stdout():
    result = runner.invoke(app, ["scan", str(CLEAN), "-q"])
    assert result.exit_code == 0
    assert result.stdout.startswith("# PayScan report")


def test_bad_inputs_exit_2(tmp_path):
    assert runner.invoke(app, ["scan", str(tmp_path / "nope")]).exit_code == 2
    assert runner.invoke(app, ["scan", str(CLEAN), "-f", "xml"]).exit_code == 2
    assert runner.invoke(app, ["scan", str(CLEAN), "--fail-on", "huge"]).exit_code == 2


def test_missing_semgrep_exit_2(monkeypatch):
    monkeypatch.setattr(semgrep.shutil, "which", lambda _: None)
    result = runner.invoke(app, ["scan", str(CLEAN)])
    assert result.exit_code == 2
    assert "semgrep was not found" in result.stderr


def test_rules_and_version():
    result = runner.invoke(app, ["rules"])
    assert result.exit_code == 0 and "PS-WH-014" in result.stdout
    result = runner.invoke(app, ["version"])
    assert __version__ in result.stdout
