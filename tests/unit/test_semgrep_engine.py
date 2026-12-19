import json
import subprocess
from pathlib import Path

import pytest

from payscan.core.models import Severity
from payscan.engines import semgrep

RAW = {
    "check_id": "home.user.payscan.src.payscan.rules.stripe.ps-wh-001-python",
    "path": "app.py",
    "start": {"line": 2, "col": 5},
    "end": {"line": 3, "col": 9},
    "extra": {
        "message": "PS-WH-001:  Handler   trusts\n the body.",
        "severity": "ERROR",
        "lines": "requires login",
        "metadata": {
            "payscan_id": "PS-WH-001",
            "payscan_severity": "critical",
            "title": "Unverified event",
            "fix": "Verify it.",
            "provider": "stripe",
            "cwe": "CWE-345",
            "references": ["https://docs.stripe.com/webhooks"],
        },
    },
}


def test_to_finding_maps_metadata_and_reads_snippet(tmp_path):
    (tmp_path / "app.py").write_text("a = 1\nif ok:\n    go()\nz = 2\n")
    f = semgrep.to_finding(RAW, tmp_path)
    assert f.rule_id == "PS-WH-001"
    assert f.severity is Severity.CRITICAL
    assert f.message == "Handler trusts the body."
    assert f.snippet == "if ok:\n    go()"
    assert f.cwe == ["CWE-345"]
    assert f.engine_rule_id == "ps-wh-001-python"
    assert (f.location.start_line, f.location.end_col) == (2, 9)


def test_to_finding_falls_back_without_metadata(tmp_path):
    raw = {
        "check_id": "x.y.some-rule",
        "path": "missing.py",
        "start": {"line": 1},
        "end": {},
        "extra": {"severity": "WARNING"},
    }
    f = semgrep.to_finding(raw, tmp_path)
    assert f.rule_id == "some-rule"
    assert f.severity is Severity.MEDIUM
    assert f.snippet == ""


def test_snippet_is_capped(tmp_path):
    (tmp_path / "a.py").write_text("\n".join(str(i) for i in range(1, 20)))
    snip = semgrep.read_snippet(tmp_path, "a.py", 1, 19)
    assert snip.splitlines() == ["1", "2", "3", "4", "5"]


def test_load_bundled_rules():
    rules = semgrep.load_rules(semgrep.bundled_rules_dir())
    ids = [r.rule_id for r in rules]
    assert len(ids) == len(set(ids)) == 21
    assert all(r.title and r.fix for r in rules)
    assert "PS-WH-001" in ids


def test_find_semgrep_missing(monkeypatch):
    monkeypatch.setattr(semgrep.shutil, "which", lambda _: None)
    with pytest.raises(semgrep.EngineError, match="semgrep was not found"):
        semgrep.find_semgrep()


class _Proc:
    def __init__(self, stdout, returncode=0, stderr=""):
        self.stdout, self.returncode, self.stderr = stdout, returncode, stderr


def test_run_chunks_and_collects_warnings(tmp_path, monkeypatch):
    calls = []

    def fake_run(cmd, **kw):
        calls.append(cmd)
        payload = {
            "results": [RAW],
            "errors": [{"level": "warn", "message": "slow", "path": "a.py"}],
        }
        return _Proc(json.dumps(payload))

    monkeypatch.setattr(semgrep.subprocess, "run", fake_run)
    targets = [Path(f"f{i}.py") for i in range(5)]
    findings, warnings = semgrep.run(tmp_path, targets, tmp_path, exe="semgrep", chunk_size=2)
    assert len(calls) == 3
    assert "--metrics=off" in calls[0]
    assert len(findings) == 3
    assert warnings[0] == "warn: a.py: slow"


def test_run_no_targets():
    assert semgrep.run(Path("."), [], Path(".")) == ([], [])


def test_run_rule_error_is_fatal(tmp_path, monkeypatch):
    payload = {"results": [], "errors": [{"message": "Invalid rule schema", "level": "error"}]}
    monkeypatch.setattr(semgrep.subprocess, "run", lambda *a, **k: _Proc(json.dumps(payload)))
    with pytest.raises(semgrep.EngineError, match="Invalid rule"):
        semgrep.run(tmp_path, [Path("a.py")], tmp_path, exe="semgrep")


def test_run_bad_output(tmp_path, monkeypatch):
    monkeypatch.setattr(semgrep.subprocess, "run", lambda *a, **k: _Proc("not json", 2, "boom"))
    with pytest.raises(semgrep.EngineError, match="boom"):
        semgrep.run(tmp_path, [Path("a.py")], tmp_path, exe="semgrep")


def test_run_timeout(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise subprocess.TimeoutExpired("semgrep", 1)

    monkeypatch.setattr(semgrep.subprocess, "run", boom)
    with pytest.raises(semgrep.EngineError, match="timed out"):
        semgrep.run(tmp_path, [Path("a.py")], tmp_path, exe="semgrep")
