.PHONY: test-rules scan-fixtures

# Run every rule against its annotated fixture (# ruleid: / # ok:).
test-rules:
	semgrep --test --config rules/ tests/rules/ --metrics=off

# See every finding the rules produce across all fixtures (useful when tuning).
scan-fixtures:
	semgrep --config rules/ tests/rules/ --metrics=off
