"""End-to-end tests for scripts/scan_repos.sh, using a fake `gh` so no network is needed."""

from __future__ import annotations

import csv
import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "scan_repos.sh"
APPS = Path(__file__).resolve().parent / "apps"

# Fake gh: `search code` prints the repos in $FAKE_GH_REPOS; `repo clone owner/name DIR`
# copies tests/e2e/apps/<name> into DIR and makes it a git repo.
FAKE_GH = """#!/usr/bin/env bash
set -euo pipefail
echo "$*" >> "$FAKE_GH_LOG"
if [[ "$1 $2" == "search code" ]]; then
  for r in $FAKE_GH_REPOS; do echo "$r"; done
elif [[ "$1 $2" == "repo clone" ]]; then
  name="${3#*/}"
  [[ -d "$FAKE_APPS/$name" ]] || exit 1
  cp -R "$FAKE_APPS/$name" "$4"
  git -C "$4" init -q
  git -C "$4" -c user.name=t -c user.email=t@t add -A
  git -C "$4" -c user.name=t -c user.email=t@t commit -qm init
else
  exit 1
fi
"""

BASH = shutil.which("bash")
pytestmark = pytest.mark.skipif(BASH is None, reason="needs bash")


@pytest.fixture
def env(tmp_path: Path) -> dict[str, str]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    gh = bin_dir / "gh"
    gh.write_text(FAKE_GH)
    gh.chmod(gh.stat().st_mode | stat.S_IEXEC)
    return {
        **os.environ,
        "GH": str(gh),
        "FAKE_GH_LOG": str(tmp_path / "gh.log"),
        "FAKE_APPS": str(APPS),
        "FAKE_GH_REPOS": "acme/vulnerable_shop acme/clean_shop acme/missing 'bad;name'",
    }


def run(args: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    assert BASH is not None
    return subprocess.run(  # noqa: S603 - fixed script, test-controlled args
        [BASH, str(SCRIPT), *args], env=env, capture_output=True, text=True, check=False
    )


def test_search_clone_scan_and_summarize(tmp_path: Path, env: dict[str, str]) -> None:
    queries = tmp_path / "q.txt"
    queries.write_text("# comment\n\nX-Shopify-Hmac-Sha256 language:python\nbt_signature\n")
    work = tmp_path / "corpus"

    result = run(["-q", str(queries), "-w", str(work), "-d", "0", "-l", "5"], env)

    assert result.returncode == 0, result.stderr
    log = Path(env["FAKE_GH_LOG"]).read_text()
    assert "search code X-Shopify-Hmac-Sha256 language:python --limit 5" in log
    assert log.count("search code") == 2  # comment and blank lines skipped

    assert (work / "repos.txt").read_text().split() == [
        "acme/clean_shop",
        "acme/missing",
        "acme/vulnerable_shop",
    ]
    errors = (work / "errors.log").read_text()
    assert "clone failed: acme/missing" in errors
    assert "skipped invalid name: 'bad;name'" in errors

    with open(work / "summary.csv") as fh:
        rows = {r["repo"]: r for r in csv.DictReader(fh)}
    assert set(rows) == {"acme/clean_shop", "acme/vulnerable_shop"}
    assert rows["acme/clean_shop"]["total"] == "0"
    assert int(rows["acme/vulnerable_shop"]["critical"]) > 0
    assert len(rows["acme/vulnerable_shop"]["commit"]) == 40

    with open(work / "rules.csv") as fh:
        rules = {r["rule_id"]: r for r in csv.DictReader(fh)}
    assert {"PS-WH-001", "PS-WH-022", "PS-WH-030"} <= set(rules)
    assert rules["PS-WH-001"]["repos"] == "1"
    assert (work / "results" / "acme__vulnerable_shop" / "payscan-report.md").is_file()


def test_repos_file_dry_run_and_cleanup(tmp_path: Path, env: dict[str, str]) -> None:
    repos = tmp_path / "repos.txt"
    repos.write_text("# mine\nacme/vulnerable_shop\nacme/vulnerable_shop\n")
    work = tmp_path / "corpus"

    dry = run(["-r", str(repos), "-w", str(work), "-n"], env)
    assert dry.returncode == 0, dry.stderr
    assert dry.stdout.split() == ["acme/vulnerable_shop"]
    assert not Path(env["FAKE_GH_LOG"]).exists()  # no search, no clone

    full = run(["-r", str(repos), "-w", str(work), "-c"], env)
    assert full.returncode == 0, full.stderr
    assert not (work / "src" / "acme__vulnerable_shop").exists()
    assert (work / "results" / "acme__vulnerable_shop" / "payscan-report.json").is_file()


@pytest.mark.parametrize(
    "args",
    [["--limit", "0"], ["--limit", "abc"], ["--delay", "x"], ["--bogus"], ["-r", "/nope"]],
)
def test_bad_arguments_exit_2(tmp_path: Path, env: dict[str, str], args: list[str]) -> None:
    assert run([*args, "-w", str(tmp_path / "c")], env).returncode == 2


def test_help(env: dict[str, str]) -> None:
    result = run(["--help"], env)
    assert result.returncode == 0
    assert "Usage: scripts/scan_repos.sh" in result.stdout
