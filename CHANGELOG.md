# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `scripts/scan_repos.sh`: finds public repos with webhook code through GitHub code search (queries in `scripts/corpus-queries.txt`), scans them, and writes `summary.csv` and `rules.csv`. Also a `make corpus` target, tests that use a fake `gh`, and `shellcheck` in `make lint`.
- Webhook rules PS-WH-019 to PS-WH-031 for Square, Shopify, Adyen, Airwallex, Helcim, Authorize.Net, Wise, and Braintree, plus two shared rules (timestamp never checked; re-serialized body passed to a signature check). Each rule has Python and JS/TS fixtures.
- Checklist CL-WH v0.2.0, `checklists/webhooks-more-processors.md`, with MANUAL-WH-032 to 044.
- Webhook rules PS-WH-001, 002, 003, 004, 005, 007, 013, 014 for Python and JS/TS, with fixtures, plus the merchant audit checklist CL-WH v0.1.0 and the rule backlog.
- `payscan scan` command with `--format`, `--output-dir`, `--fail-on`, `--min-severity`, `--exclude`, `--rules`, and `--no-ignore-files`. Also `payscan rules` and `payscan version`.
- JSON (schema 1.0), SARIF 2.1.0, and Markdown reports.
- File walker that skips dependency and build folders, symlinks, and large files, and honors `.gitignore` and `.payscanignore`.
- Stable finding fingerprints that survive line moves.
- Unit tests, end-to-end tests against sample apps, and SARIF schema validation.
- CI workflow with lint, type checks, tests on Python 3.10/3.12/3.13, rule tests, and a self-scan that uploads example reports.

### Changed

- Rules moved from `rules/` to `src/payscan/rules/` so they ship inside the package, and gained `title` and `fix` metadata.
- Replaced the `rule-tests` workflow with `ci`.
