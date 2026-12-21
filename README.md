# PayScan

Open-source scanner for security and crypto risks in payment-integration code.

Supported processors: Stripe, PayPal, Square, Shopify (including Shopify Payments, via Shopify webhooks), Adyen, Airwallex, Helcim, Authorize.Net, Wise, and Braintree.

PayScan ships 21 webhook rules (`PS-WH-*`, listed with `payscan rules`) for Python and JavaScript/TypeScript, runs them with Semgrep, and writes reports as JSON, SARIF 2.1.0, or Markdown.

## Install

```bash
pip install -r requirements-dev.txt     # editable install + dev tools + pinned Semgrep
```

Python 3.10 or newer. Semgrep is installed as a dependency.

## Usage

```bash
payscan scan path/to/app                              # Markdown report to stdout
payscan scan path/to/app -f json > report.json        # one format, to stdout
payscan scan path/to/app -f json,sarif,md -o reports  # several formats, written to reports/
payscan rules                                         # list the bundled rules
payscan version
```

| Option | Default | What it does |
|---|---|---|
| `-f, --format` | `md` | Comma-separated: `json`, `sarif`, `md` |
| `-o, --output-dir` | none | Write reports to this folder as `<output-name>.<ext>` |
| `--output-name` | `payscan-report` | Base name for written report files |
| `--fail-on` | `high` | Exit 1 if any finding is at this severity or above. `none` never fails |
| `--min-severity` | `info` | Leave out findings below this severity |
| `-e, --exclude` | none | Extra paths to skip, `.gitignore` syntax. Repeatable |
| `--rules` | bundled | Use rules from another folder |
| `--no-ignore-files` | off | Don't read `.gitignore` / `.payscanignore` |
| `-q, --quiet` | off | Don't print the summary line to stderr |

Exit codes: `0` no findings at or above `--fail-on`, `1` findings at or above it, `2` usage or engine error (for example, Semgrep is missing).

PayScan skips dependency and build folders (`node_modules/`, `.venv/`, `vendor/`, `dist/`, and so on), minified bundles, symlinks, and files over 1 MB. It also honors `.gitignore` and `.payscanignore` at the scan root.

### Reports

- **JSON** (`schema_version` 1.0): tool and scan info, a severity summary, findings with file, line, snippet, why, fix, CWE, references, and a stable `fingerprint`, plus any engine warnings.
- **SARIF 2.1.0**: for GitHub code scanning and other SARIF viewers. Severities map to `error` / `warning` / `note` with a `security-severity` score, and results carry `partialFingerprints` so they track across commits.
- **Markdown**: a readable audit report with a summary, a per-rule table, and each finding's code, why, and fix.

Severity is PayScan's own scale: `critical`, `high`, `medium`, `low`, `info`.

## Scanning public repos

`scripts/scan_repos.sh` uses GitHub code search to find public repos with payment-webhook code, makes shallow clones, runs PayScan on each, and writes `summary.csv` (counts per repo) and `rules.csv` (findings per rule, with empty columns for marking true and false positives).

```bash
scripts/scan_repos.sh -l 20                     # search with scripts/corpus-queries.txt
scripts/scan_repos.sh -r my-repos.txt -c        # scan a list of owner/name, delete clones after
scripts/scan_repos.sh -n                        # dry run: list the repos only
scripts/scan_repos.sh -h                        # all options
```

It needs `gh` signed in. Output goes to `./corpus/`, which git ignores. Findings in other people's repos can be real vulnerabilities, so don't publish repo names with findings. Report serious issues privately through the repo's `SECURITY.md` or GitHub's private vulnerability reporting.

## Development

```bash
make check        # lint + type check + rule tests + unit/e2e tests
make test-rules   # every rule against its annotated fixtures
make test         # pytest with coverage (80% minimum)
make demo         # example reports from the vulnerable sample app, in reports/
```

## Layout

- `src/payscan/cli/`: the `payscan` command (Typer)
- `src/payscan/core/`: models, file walker, normalization, scan orchestration
- `src/payscan/engines/semgrep.py`: runs Semgrep and maps its output to findings
- `src/payscan/reporters/`: JSON, SARIF, and Markdown reports
- `src/payscan/rules/<provider>/<ID>.yaml`: one file per checklist ID, with a Python rule and a JS/TS rule
- `tests/rules/<provider>/<ID>.{py,js}`: rule fixtures marked with `ruleid:` / `ok:` comments
- `tests/unit/`, `tests/e2e/`: Python tests; `tests/e2e/apps/` holds a vulnerable and a clean sample app
- `scripts/scan_repos.sh`, `scripts/corpus-queries.txt`: find and scan public repos with webhook code
- `checklists/`: manual merchant audit checklists, mapped to rule IDs
- `BACKLOG.md`: rule status, conventions, definition of done, follow-up tickets

## License

Apache-2.0. See [LICENSE](LICENSE).
