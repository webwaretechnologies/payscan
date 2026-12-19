"""PayScan's own JSON report (stable, versioned schema)."""

from __future__ import annotations

import json

from payscan.core.models import ScanResult

SCHEMA_VERSION = "1.0"


def render(result: ScanResult) -> str:
    doc = {
        "schema_version": SCHEMA_VERSION,
        "tool": {
            "name": "payscan",
            "version": result.tool_version,
            "engine": {"name": "semgrep", "version": result.engine_version},
        },
        "scan": {
            "root": result.root,
            "started_at": result.started_at,
            "duration_seconds": round(result.duration_seconds, 3),
            "files_scanned": result.files_scanned,
            "rules_run": len(result.rules),
        },
        "summary": result.summary(),
        "findings": [f.to_dict() for f in result.findings],
        "warnings": result.errors,
    }
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
