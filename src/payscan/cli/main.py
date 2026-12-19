"""`payscan` command line."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Optional

import typer

from payscan import __version__
from payscan.core.models import ScanResult, Severity
from payscan.core.scanner import scan as run_scan
from payscan.engines import semgrep
from payscan.reporters import REPORTERS, parse_formats

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Find security and crypto risks in Stripe and PayPal integration code.",
)


def _err(message: str) -> None:
    typer.echo(message, err=True)


def _summary_line(result: ScanResult) -> str:
    s = result.summary()
    parts = [f"{s[sev.value]} {sev.value}" for sev in Severity.ordered() if s[sev.value]]
    detail = f" ({', '.join(parts)})" if parts else ""
    return (
        f"PayScan {result.tool_version}: scanned {result.files_scanned} files with "
        f"{len(result.rules)} rules in {result.duration_seconds:.1f}s, "
        f"{s['total']} findings{detail}"
    )


def _fail_threshold(value: str) -> Optional[Severity]:
    if value.strip().lower() == "none":
        return None
    return Severity.parse(value)


@app.command()
def scan(
    path: Path = typer.Argument(
        ..., exists=True, readable=True, resolve_path=True, help="Folder or file to scan."
    ),
    fmt: str = typer.Option(
        "md", "--format", "-f", help="Report formats, comma-separated: json, sarif, md."
    ),
    output_dir: Optional[Path] = typer.Option(
        None,
        "--output-dir",
        "-o",
        help="Write reports here. Default: print to stdout for one format, "
        "or the current folder for several.",
    ),
    output_name: str = typer.Option(
        "payscan-report", "--output-name", help="Base file name for written reports."
    ),
    fail_on: str = typer.Option(
        "high",
        "--fail-on",
        help="Exit with code 1 if any finding is at or above this severity "
        "(critical, high, medium, low, info, none).",
    ),
    min_severity: str = typer.Option(
        "info", "--min-severity", help="Leave out findings below this severity."
    ),
    exclude: list[str] = typer.Option(
        [], "--exclude", "-e", help="Extra paths to skip (.gitignore syntax). Repeatable."
    ),
    rules: Optional[Path] = typer.Option(
        None,
        "--rules",
        exists=True,
        file_okay=False,
        resolve_path=True,
        help="Use rules from this folder instead of the bundled ones.",
    ),
    no_ignore_files: bool = typer.Option(
        False, "--no-ignore-files", help="Don't read .gitignore or .payscanignore."
    ),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Don't print the summary line."),
) -> None:
    """Scan code and write reports."""
    try:
        formats = parse_formats(fmt)
        threshold = _fail_threshold(fail_on)
        minimum = Severity.parse(min_severity)
    except ValueError as exc:
        _err(f"error: {exc}")
        raise typer.Exit(EXIT_ERROR) from None

    try:
        result = run_scan(
            path,
            rules_dir=rules,
            excludes=exclude,
            use_ignore_files=not no_ignore_files,
            min_severity=minimum,
        )
    except semgrep.EngineError as exc:
        _err(f"error: {exc}")
        raise typer.Exit(EXIT_ERROR) from None

    if output_dir is None and len(formats) == 1:
        render, _ = REPORTERS[formats[0]]
        sys.stdout.write(render(result))
    else:
        target_dir = output_dir or Path.cwd()
        target_dir.mkdir(parents=True, exist_ok=True)
        for name in formats:
            render, ext = REPORTERS[name]
            out_path = target_dir / f"{output_name}{ext}"
            out_path.write_text(render(result), encoding="utf-8")
            if not quiet:
                _err(f"wrote {out_path}")

    for warning in result.errors:
        _err(f"warning: {warning}")
    if not quiet:
        _err(_summary_line(result))

    if threshold is not None and any(f.severity.rank >= threshold.rank for f in result.findings):
        raise typer.Exit(EXIT_FINDINGS)
    raise typer.Exit(EXIT_OK)


@app.command("rules")
def list_rules(
    rules: Optional[Path] = typer.Option(
        None, "--rules", exists=True, file_okay=False, resolve_path=True
    ),
) -> None:
    """List the rules PayScan will run."""
    try:
        infos = semgrep.load_rules(rules or semgrep.bundled_rules_dir())
    except semgrep.EngineError as exc:
        _err(f"error: {exc}")
        raise typer.Exit(EXIT_ERROR) from None

    def provider_label(provider: str) -> str:
        return "shared" if "," in provider else provider

    width = max(len(r.rule_id) for r in infos)
    pwidth = max(len(provider_label(r.provider)) for r in infos)
    for r in infos:
        label = provider_label(r.provider)
        typer.echo(f"{r.rule_id:<{width}}  {r.severity.value:<8}  {label:<{pwidth}}  {r.title}")


@app.command()
def version() -> None:
    """Show the PayScan version."""
    typer.echo(f"payscan {__version__}")


def run() -> None:
    app()


if __name__ == "__main__":  # pragma: no cover
    run()
