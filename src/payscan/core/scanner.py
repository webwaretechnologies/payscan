"""Glue: pick files, run the engine, normalize findings."""

from __future__ import annotations

import time
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path

from payscan import __version__
from payscan.core.models import ScanResult, Severity
from payscan.core.normalize import normalize
from payscan.core.walker import collect_targets
from payscan.engines import semgrep


def scan(
    path: Path,
    *,
    rules_dir: Path | None = None,
    excludes: Iterable[str] = (),
    use_ignore_files: bool = True,
    min_severity: Severity = Severity.INFO,
) -> ScanResult:
    started = datetime.now(timezone.utc).replace(microsecond=0)
    t0 = time.monotonic()

    path = path.resolve()
    root = path.parent if path.is_file() else path
    rules_dir = (rules_dir or semgrep.bundled_rules_dir()).resolve()
    rules = semgrep.load_rules(rules_dir)
    exe = semgrep.find_semgrep()

    targets = collect_targets(path, excludes, use_ignore_files)
    raw, warnings = semgrep.run(root, targets, rules_dir, exe=exe)

    return ScanResult(
        root=path.name or str(path),
        findings=normalize(raw, min_severity),
        files_scanned=len(targets),
        rules=rules,
        started_at=started.isoformat().replace("+00:00", "Z"),
        duration_seconds=time.monotonic() - t0,
        tool_version=__version__,
        engine_version=semgrep.semgrep_version(exe),
        errors=warnings,
    )
