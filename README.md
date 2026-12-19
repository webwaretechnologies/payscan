# PayScan

Open-source scanner for security and crypto risks in Stripe and PayPal payment-integration code.

This repo currently contains the first set of webhook rules (`PS-WH-*`) as Semgrep rules for Python and JavaScript/TypeScript, each with annotated test fixtures.

## Quick start

```bash
pip install -r requirements-dev.txt
make test-rules                                # run every rule against its fixtures
semgrep --config rules/ path/to/your/app       # scan your own code
```

## Layout

- `rules/<provider>/<ID>.yaml`: one file per checklist ID, with a Python rule and a JS/TS rule
- `tests/rules/<provider>/<ID>.{py,js}`: fixtures marked with `ruleid:` / `ok:` comments
- `checklists/`: manual merchant audit checklists, mapped to rule IDs
- `BACKLOG.md`: rule status, conventions, definition of done, follow-up tickets

## License

Apache-2.0. See [LICENSE](LICENSE).
