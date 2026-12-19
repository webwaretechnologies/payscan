"""Run Semgrep locally and turn its JSON output into PayScan findings.

PayScan never sends code anywhere: metrics and version checks are turned off,
and rules are loaded only from local files.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from collections.abc import Sequence
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from payscan.core.models import Finding, Location, RuleInfo, Severity

CHUNK_SIZE = 400
MAX_SNIPPET_LINES = 5
_SEMGREP_LEVELS = {"ERROR": Severity.HIGH, "WARNING": Severity.MEDIUM, "INFO": Severity.LOW}


class EngineError(RuntimeError):
    """Semgrep is missing or failed in a way that makes results unusable."""


def bundled_rules_dir() -> Path:
    return Path(str(resources.files("payscan") / "rules"))


def find_semgrep() -> str:
    exe = shutil.which("semgrep")
    if exe is None:
        raise EngineError(
            "semgrep was not found on PATH. Install it with `pip install semgrep` "
            "(PayScan installs it automatically when installed with pip)."
        )
    return exe


def semgrep_version(exe: str) -> str | None:
    try:
        out = subprocess.run(
            [exe, "--version"], capture_output=True, text=True, timeout=60, env=_env()
        )
    except (OSError, subprocess.SubprocessError):
        return None
    version = out.stdout.strip().splitlines()
    return version[-1] if version else None


def _env() -> dict[str, str]:
    env = dict(os.environ)
    env["SEMGREP_SEND_METRICS"] = "off"
    env["SEMGREP_ENABLE_VERSION_CHECK"] = "0"
    return env


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value]
    return [str(value)]


_ID_PREFIX = re.compile(r"^PS-[A-Z]+-\d+:\s*")


def _clean(text: str) -> str:
    """Collapse whitespace and drop a leading 'PS-XX-000:' (the ID is shown separately)."""
    return _ID_PREFIX.sub("", " ".join(text.split()))


def load_rules(rules_dir: Path) -> list[RuleInfo]:
    """Read rule metadata (one entry per PayScan ID, merged across languages)."""
    by_id: dict[str, RuleInfo] = {}
    files = sorted([*rules_dir.rglob("*.yaml"), *rules_dir.rglob("*.yml")])
    if not files:
        raise EngineError(f"no rule files found in {rules_dir}")
    for path in files:
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except yaml.YAMLError as exc:
            raise EngineError(f"invalid YAML in rule file {path}: {exc}") from exc
        for rule in doc.get("rules", []):
            meta = rule.get("metadata", {}) or {}
            rid = str(meta.get("payscan_id") or rule.get("id", "unknown"))
            langs = _as_list(rule.get("languages"))
            if rid in by_id:
                for lang in langs:
                    if lang not in by_id[rid].languages:
                        by_id[rid].languages.append(lang)
                continue
            by_id[rid] = RuleInfo(
                rule_id=rid,
                title=str(meta.get("title") or rid),
                severity=Severity.parse(
                    meta.get("payscan_severity"),
                    default=_SEMGREP_LEVELS.get(str(rule.get("severity")), Severity.MEDIUM),
                ),
                message=_clean(str(rule.get("message", ""))),
                fix=str(meta.get("fix", "")),
                provider=str(meta.get("provider", "")),
                confidence=str(meta.get("confidence", "")),
                cwe=_as_list(meta.get("cwe")),
                references=_as_list(meta.get("references")),
                languages=langs,
            )
    return sorted(by_id.values(), key=lambda r: r.rule_id)


def read_snippet(root: Path, rel_path: str, start: int, end: int) -> str:
    try:
        lines = (root / rel_path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    end = max(start, min(end, start + MAX_SNIPPET_LINES - 1))
    return "\n".join(lines[start - 1 : end]).rstrip()


def to_finding(result: dict[str, Any], root: Path) -> Finding:
    extra = result.get("extra", {}) or {}
    meta = extra.get("metadata", {}) or {}
    check_id = str(result.get("check_id", "unknown"))
    start = result.get("start", {}) or {}
    end = result.get("end", {}) or {}
    path = Path(str(result.get("path", ""))).as_posix()
    start_line = int(start.get("line", 1))
    end_line = int(end.get("line", start_line))
    return Finding(
        rule_id=str(meta.get("payscan_id") or check_id.rsplit(".", 1)[-1]),
        title=str(meta.get("title") or meta.get("payscan_id") or check_id),
        severity=Severity.parse(
            meta.get("payscan_severity"),
            default=_SEMGREP_LEVELS.get(str(extra.get("severity")), Severity.MEDIUM),
        ),
        message=_clean(str(extra.get("message", ""))),
        fix=str(meta.get("fix", "")),
        location=Location(
            path=path,
            start_line=start_line,
            start_col=int(start.get("col", 1)),
            end_line=end_line,
            end_col=int(end["col"]) if "col" in end else None,
        ),
        snippet=read_snippet(root, path, start_line, end_line),
        engine_rule_id=check_id.rsplit(".", 1)[-1],
        provider=str(meta.get("provider", "")),
        confidence=str(meta.get("confidence", "")),
        checklist=str(meta.get("checklist", "")),
        cwe=_as_list(meta.get("cwe")),
        references=_as_list(meta.get("references")),
        payscan_recommendation=bool(meta.get("payscan_recommendation", False)),
    )


def _format_error(err: dict[str, Any]) -> str:
    level = err.get("level", "error")
    msg = _clean(str(err.get("message", "")))
    path = err.get("path")
    return f"{level}: {path}: {msg}" if path else f"{level}: {msg}"


def run(
    root: Path,
    targets: Sequence[Path],
    rules_dir: Path,
    *,
    exe: str | None = None,
    chunk_size: int = CHUNK_SIZE,
    timeout_per_chunk: int = 900,
) -> tuple[list[Finding], list[str]]:
    """Scan `targets` (relative to `root`). Returns (findings, warnings)."""
    if not targets:
        return [], []
    exe = exe or find_semgrep()
    findings: list[Finding] = []
    warnings: list[str] = []
    for i in range(0, len(targets), chunk_size):
        chunk = [t.as_posix() for t in targets[i : i + chunk_size]]
        cmd = [
            exe,
            "scan",
            "--config",
            str(rules_dir),
            "--json",
            "--metrics=off",
            "--disable-version-check",
            "--quiet",
            "--timeout",
            "30",
            *chunk,
        ]
        try:
            proc = subprocess.run(
                cmd,
                cwd=root,
                capture_output=True,
                text=True,
                timeout=timeout_per_chunk,
                env=_env(),
            )
        except subprocess.TimeoutExpired as exc:
            raise EngineError(f"semgrep timed out after {timeout_per_chunk}s") from exc
        except OSError as exc:
            raise EngineError(f"could not run semgrep: {exc}") from exc
        try:
            data = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            detail = (proc.stderr or proc.stdout).strip()[-2000:]
            raise EngineError(
                f"semgrep failed (exit {proc.returncode}): {detail or 'no output'}"
            ) from exc
        for err in data.get("errors", []) or []:
            message = _format_error(err)
            if re.search(r"rule parse error|invalid rule|InvalidRuleSchema", message, re.I):
                raise EngineError(message)
            warnings.append(message)
        findings.extend(to_finding(r, root) for r in data.get("results", []) or [])
    return findings, warnings
