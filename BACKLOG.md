# PayScan Rule Backlog: Webhook Rules (PS-WH)

Sources: [Merchant Audit Checklist: Stripe and PayPal Webhooks](checklists/webhooks-stripe-paypal.md) (`CL-WH` v0.1.0) and [Webhooks for More Processors](checklists/webhooks-more-processors.md) (`CL-WH` v0.2.0)
License: Apache-2.0
Engine: Semgrep 1.190.0 (pinned in `requirements-dev.txt`)

## Status at a glance

| ID | Title | Provider | Severity | Languages | Status | Bad / good fixture cases |
|---|---|---|---|---|---|---|
| PS-WH-001 | Webhook event used without signature verification | Stripe | Critical | Py, JS/TS | Rule + fixtures passing | 5 / 4 |
| PS-WH-002 | Signature compared without constant-time check; `v0` accepted | Stripe | High | Py, JS/TS | Rule + fixtures passing | 6 / 8 |
| PS-WH-003 | Parsed or re-serialized body passed to verification | Stripe | High | Py, JS/TS | Rule + fixtures passing | 4 / 6 |
| PS-WH-004 | Timestamp tolerance disabled or too large | Stripe | Medium | Py, JS/TS | Rule + fixtures passing | 4 / 4 |
| PS-WH-005 | Webhook event used without signature verification | PayPal | Critical | Py, JS/TS | Rule + fixtures passing | 3 / 4 |
| PS-WH-007 | Event ID never read (no duplicate handling) | Stripe | High | Py, JS/TS | Rule + fixtures passing (low confidence) | 2 / 4 |
| PS-WH-013 | CRC32 computed on a re-serialized body | PayPal | High | Py, JS/TS | Rule + fixtures passing | 4 / 4 |
| PS-WH-014 | Certificate fetched from `paypal-cert-url` without an allowlist | PayPal | Critical | Py, JS/TS | Rule + fixtures passing | 4 / 4 |
| PS-WH-019 | Event used without signature verification | Square | Critical | Py, JS/TS | Rule + fixtures passing | 4 / 6 |
| PS-WH-020 | Legacy `x-square-signature` (SHA-1) header used | Square | Medium | Py, JS/TS | Rule + fixtures passing | 2 / 2 |
| PS-WH-021 | Webhook topic used without HMAC verification | Shopify | Critical | Py, JS/TS | Rule + fixtures passing | 6 / 8 |
| PS-WH-022 | Notification used without HMAC verification | Adyen | Critical | Py, JS/TS | Rule + fixtures passing | 3 / 2 |
| PS-WH-023 | `success` string treated as a boolean | Adyen | High | Py, JS/TS | Rule + fixtures passing | 5 / 4 |
| PS-WH-024 | Event used without signature verification | Airwallex | Critical | Py, JS/TS | Rule + fixtures passing | 2 / 4 |
| PS-WH-025 | Webhook timestamp read but never checked | Shared | Medium | Py, JS/TS | Rule + fixtures passing | 4 / 3 |
| PS-WH-026 | Event used without signature verification | Helcim | Critical | Py, JS/TS | Rule + fixtures passing | 2 / 2 |
| PS-WH-027 | Event used without signature verification | Authorize.Net | Critical | Py, JS/TS | Rule + fixtures passing | 3 / 2 |
| PS-WH-028 | Retired MD5 hash (`x_MD5_Hash` / `transHash`) used | Authorize.Net | High | Py, JS/TS | Rule + fixtures passing | 4 / 2 |
| PS-WH-029 | Event used without signature verification | Wise | Critical | Py, JS/TS | Rule + fixtures passing | 2 / 3 |
| PS-WH-030 | `bt_payload` decoded without `webhook_notification.parse` | Braintree | Critical | Py, JS/TS | Rule + fixtures passing | 3 / 2 |
| PS-WH-031 | Re-serialized body passed to a signature check | Shared | High | Py, JS/TS | Rule + fixtures passing | 5 / 4 |

Totals: 21 checklist rules, 43 Semgrep rules, 42 fixture files, 77 bad cases, 82 good cases. `make test-rules` passes 43/43. The "used without verification" rules (019, 021, 022, 024, 026, 027, 029) match a function body that reads the provider's event field and never calls anything that looks like a verifier (`verify*`, `*valid*hmac/sig/webhook*`, `hmac.new`, `compare_digest`, `createHmac`, `timingSafeEqual`). Python decorators and Express middleware with those names also count. Confidence is MEDIUM, because a verifier with an unusual name will be missed.

For v0.1.0 rules: `make test-rules` passed 17/17. A mutation check (turning one `ruleid` annotation in each fixture file into `ok`) made the suite fail all 16 times, so the tests really catch regressions.

## Repo files added

```
LICENSE                          # Apache-2.0 full text
Makefile                         # make test-rules / make scan-fixtures
requirements-dev.txt             # semgrep==1.190.0
.github/workflows/rules.yml      # CI: fixture presence check + semgrep --test
src/payscan/rules/stripe/PS-WH-00{1,2,3,4,7}.yaml
src/payscan/rules/paypal/PS-WH-0{05,13,14}.yaml
src/payscan/rules/{square,shopify,adyen,airwallex,helcim,authorizenet,wise,braintree,common}/PS-WH-0{19..31}.yaml
tests/rules/stripe/PS-WH-00{1,2,3,4,7}.{py,js}
tests/rules/paypal/PS-WH-0{05,13,14}.{py,js}
tests/rules/<provider>/PS-WH-0{19..31}.{py,js}
```

## Conventions

- **One file per checklist ID.** `src/payscan/rules/<provider>/<ID>.yaml` holds one Semgrep rule per language family: `<id>-python` and `<id>-js`. The JS rule also covers TypeScript.
- **Fixtures are named after the rule file.** For example, `tests/rules/<provider>/<ID>.py` and `.js`. Mark each line that should be flagged with `# ruleid: <rule-id>` (or `//` in JS), and each line that shouldn't with `# ok: <rule-id>`.
- **Required metadata:** `payscan_id`, `payscan_severity`, `checklist`, `provider`, `cwe`, `references`. Add `confidence: LOW|MEDIUM` for heuristic rules, and `payscan_recommendation: true` when the check goes beyond what the provider's docs require.
- **Semgrep severity mapping:** Critical and High map to `ERROR`; Medium and Low map to `WARNING`. The PayScan severity in metadata is the one we report to clients.
- **Fixtures use fake data only:** placeholder secrets and environment-variable names, never real keys.

## Definition of done (every rule ticket)

1. The rule YAML has the required metadata, and the message explains both the risk and the fix in plain words.
2. Python and JS fixtures each have at least one bad case and at least two good cases. One good case should be "looks similar but is safe" (for example `scheme == "v1"` for PS-WH-002).
3. `make test-rules` passes locally and in CI.
4. Turning any `ruleid` into `ok` makes the suite fail (mutation check).
5. Run against the real-world test set (MVP week 7). False positives are logged in the ticket, and at least 4 out of 5 findings must be real.
6. The checklist item lists the rule ID under "PayScan check", and the rule's docs page is generated.

---

## Tickets

### PS-WH-001: Stripe event used without signature verification
- **Files:** `src/payscan/rules/stripe/PS-WH-001.yaml`, `tests/rules/stripe/PS-WH-001.{py,js}`
- **Approach:** taint mode. Sources are the parsed request body: `request.get_json()`, `request.json`, `await request.json()`, `json.loads(request.data)`, `req.body`, `JSON.parse(...)`. Sinks are comparisons against Stripe-style event types (for example `payment_intent.succeeded`), including `switch` statements in JS. Sanitizers are `stripe.Webhook.construct_event`, `WebhookSignature.verify_header`, `stripe.webhooks.constructEvent` and `constructEventAsync`.
- **Fixtures:**
  - Bad: `get_json()` then checking `type`; `stripe.Event.construct_from(json.loads(...))`, which builds an event but doesn't verify it; Express `req.body` with `if` or `switch`; Next.js `await request.json()`.
  - Good: verified with the library; an unrelated JSON endpoint that checks `type == "gift"`.
- **Known gaps (follow-ups):** WH-001a, WH-001b.

### PS-WH-002: Non-constant-time signature comparison or `v0` accepted
- **Files:** `src/payscan/rules/stripe/PS-WH-002.yaml`, `tests/rules/stripe/PS-WH-002.{py,js}`
- **Approach:** search mode. Flags `hmac.new(...).hexdigest() == x` and `createHmac(...).digest() === x`; `==`, `===`, `in` and `.includes` on variables with signature-style names; and reads of the `v0` scheme. Excludes null checks and comparisons with string literals.
- **Fixtures:**
  - Bad: a direct HMAC comparison; `expected_sig in v1_signatures`; `parts.get("v0")` / `parts.v0`.
  - Good: `hmac.compare_digest`; `crypto.timingSafeEqual` with a length check; null checks; `scheme == "v1"`.
- **Known gaps:** WH-002a.

### PS-WH-003: Parsed or re-serialized body passed to Stripe verification
- **Files:** `src/payscan/rules/stripe/PS-WH-003.yaml`, `tests/rules/stripe/PS-WH-003.{py,js}`
- **Approach:**
  1. Taint mode: `json.dumps`, `get_json`, `request.json`, `JSON.stringify` and `await req.json()` flowing into the first argument of the verify call.
  2. A separate rule, `ps-wh-003-express-json-before-webhook`, flags an Express route that calls `constructEvent(req.body, …)` after `app.use(express.json())` has been registered. A route-level `express.raw()` doesn't fix that ordering.
- **Fixtures:**
  - Bad: `json.dumps(request.get_json())`; `request.json`; a webhook route registered after `express.json()`; Next.js `JSON.stringify(await request.json())`.
  - Good: Flask `request.data`; FastAPI `await request.body()`; the route registered before the JSON parser; Next.js `await request.text()`.
- **Known gaps:** WH-003a, WH-003b.

### PS-WH-004: Timestamp tolerance disabled or too large
- **Files:** `src/payscan/rules/stripe/PS-WH-004.yaml`, `tests/rules/stripe/PS-WH-004.{py,js}`
- **Approach:** search mode with a numeric comparison. Flags a tolerance of 0 or less, or over 900 seconds, whether passed by keyword or by position. The 900-second ceiling is a PayScan threshold; Stripe's default is 300 seconds.
- **Fixtures:**
  - Bad: `tolerance=0`; `86400` passed positionally.
  - Good: the default; an explicit `300`.
- **Known gaps:** WH-004a.

### PS-WH-005: PayPal event used without signature verification
- **Files:** `src/payscan/rules/paypal/PS-WH-005.yaml`, `tests/rules/paypal/PS-WH-005.{py,js}`
- **Approach:** Semgrep's newer `match:` syntax. Flags comparisons of `event_type` against PayPal-style types (for example `PAYMENT.CAPTURE.COMPLETED`) inside a handler that calls nothing with "verif" in its name and has no `verify-webhook-signature` URL.
- **Fixtures:**
  - Bad: Flask `get_json()` then checking `event_type`; Express `req.body` with `if` or `switch`.
  - Good: a self-verify helper called before handling the event; a postback to `verify-webhook-signature` with a `SUCCESS` check (Python and JS).
- **Confidence:** MEDIUM. Any function with "verif" in its name counts as verification. See WH-005a.

### PS-WH-007: Stripe event ID never read (no duplicate handling)
- **Files:** `src/payscan/rules/stripe/PS-WH-007.yaml`, `tests/rules/stripe/PS-WH-007.{py,js}`
- **Approach:** search mode. Flags a verified Stripe event inside a handler that never reads `event.id` / `event["id"]` and doesn't pass the event to another function. Passing it on counts as handing it off, for example to a queue.
- **Fixtures:**
  - Bad: verified, then fulfilled with no ID check.
  - Good: an `already_processed(event.id)` check; handing the event off to `enqueue_event(event)`.
- **Confidence:** LOW. This rule finds a missing signal, so it's reported as High in the checklist but needs a manual check. See WH-007a.

### PS-WH-013: PayPal CRC32 computed on a re-serialized body
- **Files:** `src/payscan/rules/paypal/PS-WH-013.yaml`, `tests/rules/paypal/PS-WH-013.{py,js}`
- **Approach:** taint mode. Re-serialized or parsed bodies flowing into `zlib.crc32`, `binascii.crc32`, `crc32()`, or `CRC32.str/buf/bstr` (from the `crc-32` and `crc` npm packages).
- **Fixtures:**
  - Bad: `zlib.crc32(json.dumps(request.get_json()).encode())`; `CRC32.str(JSON.stringify(await request.json()))`; `crc32(JSON.stringify(req.body))`.
  - Good: CRC32 of `request.get_data()`, of `await request.text()`, or of a raw Buffer.
- **Known gaps:** WH-013a.

### PS-WH-014: PayPal certificate fetched without a hostname allowlist
- **Files:** `src/payscan/rules/paypal/PS-WH-014.yaml`, `tests/rules/paypal/PS-WH-014.{py,js}`
- **Approach:** taint mode. The source is the `paypal-cert-url` header, matched case-insensitively. Sinks are `requests.get`, `httpx.get`, `urlopen`, `fetch`, `axios`, `https.get` and `got`.
- **Sanitizers:**
  - helper functions whose own name contains allow, valid, trust or safe;
  - an exact hostname check, `urlparse(x).hostname in/not in ALLOWED` (Python) or `SET.has(new URL(x).hostname)` / `.includes(new URL(x).hostname)` (JS).
- **Fixtures:**
  - Bad: fetching the header URL directly; a substring check (`"paypal.com" in url`), which `paypal.com.evil.example` gets past.
  - Good: an exact-hostname allowlist; `validate_paypal_cert_url()` / `assertTrustedCertUrl()` helpers.
- **Lesson learned:** at first the name match also caught `ALLOWED_CERT_HOSTS.has(...)` as a "sanitizer". The regex now only looks at the function's own name, the part after the last dot.
- **Known gaps:** WH-014a, WH-014b.

---

## Follow-up tickets (not started)

| ID | Rule | Gap | Priority |
|---|---|---|---|
| WH-001a | PS-WH-001 | Add Django (`json.loads(request.body)`) and DRF (`request.data` dict) sources, with fixtures. | P1 |
| WH-001b | PS-WH-001 | Cases where the event is passed to a helper in another file (needs cross-file analysis or a manual check). | P3 |
| WH-002a | PS-WH-002 | Signature variables with unusual names; consider taint from `hmac.new` to any `==`. | P2 |
| WH-003a | PS-WH-003 | Next.js Pages Router: a webhook route without `export const config = { api: { bodyParser: false } }`. | P1 |
| WH-003b | PS-WH-003 | Express routers (`router.post`) and Fastify `addContentTypeParser`. | P2 |
| WH-004a | PS-WH-004 | Hand-written verifiers that never check `t` against the current time. | P2 |
| WH-005a | PS-WH-005 | A postback call is made but `verification_status == "SUCCESS"` is never checked. This is a likely real-world bug; the current rule accepts any call to the URL. | P1 |
| WH-007a | PS-WH-007 | Check deduplication in queue workers (the function that receives the event). | P2 |
| WH-013a | PS-WH-013 | Postback `webhook_event` built from a parsed and re-serialized body. Report as WARNING, since PayPal's docs say it can cause verification to fail. | P2 |
| WH-014a | PS-WH-014 | `http://` cert URLs, and no certificate chain or subject validation after download. | P1 |
| WH-014b | PS-WH-014 | Sinks for `aiohttp`, `urllib3`, and `node-fetch` / `undici` imports. | P2 |
| WH-019a | PS-WH-019 | Notification URL passed to `verifySignature` doesn't match the subscription (built from `Host` / `request.url` behind a proxy). | P2 |
| WH-021a | PS-WH-021 | Shopify Python helpers (`shopify.Session.validate_hmac`, Django/Flask app templates) and Remix `authenticate.webhook`. | P2 |
| WH-022a | PS-WH-022 | Adyen library validators (`HMACValidator`, `hmacValidator.validateHMAC`) are matched by name today; add explicit sinks plus Basic-auth checks. | P2 |
| WH-027a | PS-WH-027 | Case-sensitive comparison of `X-ANET-Signature` against lowercase hex digests. | P1 |
| WH-029a | PS-WH-029 | Sandbox and production public keys mixed up, or chosen from a request value. | P1 |
| WH-DUP-1 | 019-030 | Per-provider dedupe rules (event_id, X-Shopify-Webhook-Id, pspReference, evt_ id, webhook-id, notificationId, X-Delivery-Id), like PS-WH-007. | P1 |
| WH-STATE-1 | 026, 027 | Fulfillment without an API lookup (Helcim transaction fetch, Authorize.Net `getTransactionDetails`). | P2 |
| WH-OPS-1 | All | Build the vulnerable-shop app (MVP week 1) so it contains at least one bad case for every rule; add an e2e test. | P1 |
| WH-OPS-2 | All | Run the rules against the real-world test set and record false-positive rates per rule in this file. Tooling is done (`scripts/scan_repos.sh`, which fills `rules.csv`); the triage itself is still open. | P1 |
| WH-OPS-3 | All | Rule docs generator: write `docs/rules/<ID>.md` from metadata and fixtures. | P3 |

## How to run

```bash
pip install -r requirements-dev.txt
make test-rules        # 43/43 should pass
make scan-fixtures     # see every finding (useful when tuning a rule)
```
