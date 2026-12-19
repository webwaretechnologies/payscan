"""Report formats. Each reporter turns a ScanResult into text."""

from __future__ import annotations

from collections.abc import Callable

from payscan.core.models import ScanResult
from payscan.reporters import json_report, markdown, sarif

Reporter = Callable[[ScanResult], str]

REPORTERS: dict[str, tuple[Reporter, str]] = {
    "json": (json_report.render, ".json"),
    "sarif": (sarif.render, ".sarif"),
    "md": (markdown.render, ".md"),
}

ALIASES = {"markdown": "md", "sarif-json": "sarif"}


def parse_formats(value: str) -> list[str]:
    """Turn 'json, SARIF,md' into ['json', 'sarif', 'md'] (deduped, order kept)."""
    out: list[str] = []
    for raw in value.split(","):
        name = raw.strip().lower()
        if not name:
            continue
        name = ALIASES.get(name, name)
        if name not in REPORTERS:
            valid = ", ".join(REPORTERS)
            raise ValueError(f"unknown format {raw.strip()!r}; choose from: {valid}")
        if name not in out:
            out.append(name)
    if not out:
        raise ValueError("no report format given")
    return out
