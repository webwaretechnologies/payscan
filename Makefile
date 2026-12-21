.PHONY: install lint typecheck test test-rules check-fixtures scan-fixtures demo corpus check

PY ?= python

install:
	$(PY) -m pip install -r requirements-dev.txt

lint:
	ruff check .
	ruff format --check .
	shellcheck scripts/*.sh

typecheck:
	mypy

# Unit + end-to-end tests with coverage (threshold is in pyproject.toml).
test:
	$(PY) -m pytest --cov=payscan --cov-report=term-missing

# Every rule file must have at least one fixture next to its test path.
check-fixtures:
	@set -e; for rule in $$(find src/payscan/rules -name 'PS-*.yaml'); do \
	  rel=$${rule#src/payscan/rules/}; base="tests/rules/$${rel%.yaml}"; \
	  ls "$$base".py "$$base".js >/dev/null 2>&1 || { echo "Missing fixtures for $$rule"; exit 1; }; \
	done; echo "All rules have fixtures."

# Run every rule against its annotated fixture (# ruleid: / # ok:).
test-rules: check-fixtures
	semgrep --test --config src/payscan/rules/ tests/rules/ --metrics=off

# See every finding the rules produce across all fixtures (useful when tuning).
scan-fixtures:
	semgrep --config src/payscan/rules/ tests/rules/ --metrics=off

# Example reports from the deliberately vulnerable sample app.
demo:
	payscan scan tests/e2e/apps/vulnerable_shop -f json,sarif,md -o reports --fail-on none

# Find public repos with webhook code, scan them, and summarize (see scripts/scan_repos.sh -h).
corpus:
	scripts/scan_repos.sh -w corpus

check: lint typecheck test-rules test
