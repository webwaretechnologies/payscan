# Merchant Audit Checklist: Stripe and PayPal Webhooks

| Field | Value |
|---|---|
| Checklist ID | `CL-WH` |
| Version | 0.1.0 (draft) |
| Scope | Code and config that receives Stripe and PayPal webhook events |
| Languages covered | Python, Node.js |
| License | Apache-2.0 |
| Maintainers | PayScan core team |

## How to use this checklist

- Every item has an ID. `PS-` items have (or will have) an automated PayScan rule with the same ID; `MANUAL-` items need a person to check, for now.
- For each item, record **Pass / Fail / N/A**, the evidence (file and line, config screenshot, or log sample), and notes.
- Severity follows the PayScan scale: **Critical**, **High**, **Medium**, **Low**.
- An item marked "PayScan recommendation" goes beyond what the provider docs require. It's still good practice, but it's our guidance, not the provider's.
- Use only Stripe sandbox and PayPal sandbox credentials during an audit. Never copy live secrets into notes or tickets.

## Audit information

| Field | Value |
|---|---|
| Merchant | |
| Repo / commit audited | |
| Auditor | |
| Date | |
| Webhook endpoint URL(s) | |
| Frameworks (e.g. Django, Flask, FastAPI, Express, Next.js) | |

---

## Part A: Stripe

Reference: [Stripe webhook docs](https://docs.stripe.com/webhooks)

### PS-WH-001: Signature is verified on every request
- **Severity:** Critical
- **Risk:** Without verification, anyone who finds the URL can send fake events (for example a fake `payment_intent.succeeded`) and get orders fulfilled for free.
- **Manual check:** Find each webhook handler. Confirm it calls `stripe.Webhook.construct_event(...)` (Python) or `stripe.webhooks.constructEvent(...)` (Node) before reading the event, on every code path, including error and fallback branches.
- **PayScan check:** Flags handlers that read Stripe event types without first calling a verify function.
- **Evidence:** File/line of the verify call; any branch that skips it.
- **Fix:** Use the official library's verify function. Reject with `400` if it raises an error.

### PS-WH-003: Raw request body is used for verification
- **Severity:** High
- **Risk:** Stripe signs the exact raw body. Body-parsing middleware (`express.json()`, `request.json` in Flask, Django REST Framework parsers) changes it, so teams that hit failures often turn verification off "temporarily".
- **Manual check:**
  - Node/Express: the webhook route uses `express.raw({ type: 'application/json' })`, and global `express.json()` doesn't run on it first.
  - Next.js: the route reads the raw body (`await req.text()` in App Router, or `bodyParser: false` in Pages Router).
  - Python: the handler uses `request.data` / `request.body` / `await request.body()`, not parsed JSON.
- **PayScan check:** Flags verify calls whose payload argument comes from parsed JSON or `JSON.stringify(...)`.
- **Evidence:** Middleware order; the payload argument passed to the verify call.
- **Fix:** Pass the unmodified bytes/string to the verify function.

### PS-WH-002: Manual verification uses constant-time comparison
- **Severity:** High
- **Applies when:** the merchant verifies by hand instead of using the library.
- **Risk:** Comparing with `==` or `===` can leak timing information. Hand-written parsers also often check only the first `v1` value, or accept `v0`.
- **Manual check:** The signed payload is `"{t}.{raw_body}"`, using HMAC-SHA256 with the endpoint secret. The code compares against every `v1` value using `hmac.compare_digest` (Python) or `crypto.timingSafeEqual` (Node). It ignores `v0` and any unknown schemes, and doesn't rely on the order or number of header entries.
- **PayScan check:** Flags `==`/`===` comparisons involving signature variables, and parsers that read `v0`.
- **Fix:** Switch to the official library. If that isn't possible, follow the manual steps in the Stripe docs exactly.

### PS-WH-004: Timestamp tolerance is enforced
- **Severity:** Medium
- **Risk:** Without a recency check, an attacker who captures one valid request can replay it.
- **Manual check:** Tolerance is either the library default (5 minutes) or a positive value set explicitly. A tolerance of `0` turns the check off. Server clocks are kept in sync with NTP.
- **PayScan check:** Flags `tolerance=0` / `tolerance: 0` and manual verifiers with no timestamp check.
- **Fix:** Use the default tolerance, and enable NTP on the hosts.

### MANUAL-WH-005: Right secret for each endpoint and mode
- **Severity:** High
- **Risk:** Each endpoint has its own signing secret, and test and live modes use different ones. Reusing the wrong secret leads teams to disable verification to "make it work".
- **Manual check:** Each endpoint loads its own `whsec_...` secret from the environment or a secrets manager. Live and test secrets are kept apart and not committed.
- **Evidence:** Config and secret-loading code; deployment environment variables (names only).
- **Fix:** Use one environment variable per endpoint and mode, loaded from a secrets manager.

### PS-SEC-001: No secrets in source, logs or errors
- **Severity:** Critical
- **Risk:** If `sk_live_`, `rk_live_` or `whsec_` values leak, attackers can move money or forge webhooks.
- **Manual check:** Search the repo and its git history for these prefixes. Check that logs and error messages never print headers, secrets or full event bodies containing personal data.
- **PayScan check:** Secret patterns plus an entropy check; flags logging of secret variables (`PS-SEC-003`).
- **Fix:** Rotate any key that leaked. Move secrets to a secrets manager and remove them from git history.

### MANUAL-WH-006: Signing-secret rotation is supported
- **Severity:** Low
- **Risk:** A secret that never changes stays dangerous for longer once it leaks.
- **Manual check:** There's a documented process for rolling secrets. Stripe lets the old secret stay valid for up to 7 days, and the code accepts any active secret while both are live.
- **Fix:** Write a runbook, and do a test roll in sandbox.

### PS-WH-007: Duplicate events are handled (idempotency)
- **Severity:** High
- **Risk:** Stripe may deliver the same event more than once, which can cause double fulfillment, double credits or duplicate emails.
- **Manual check:** Processed `event.id`s are stored, with a unique constraint, and repeats are skipped. Stripe can also send two separate Event objects for the same change, so deduplicating on `data.object.id` together with `event.type` is better still. The record should be written in the same database transaction as the side effect.
- **PayScan check:** Flags handlers that fulfill orders without reading or writing an event ID store (best effort).
- **Fix:** Add a `processed_events` table with a unique key, and use an insert-or-skip pattern.

### MANUAL-WH-008: Code doesn't assume events arrive in order
- **Severity:** Medium
- **Risk:** Stripe doesn't guarantee delivery order. For example, `invoice.paid` can arrive before `invoice.created`. Logic based on order, or on the `created` timestamp, can corrupt order state.
- **Manual check:** Handlers can handle events arriving in any order. Where state matters, they fetch the latest version of the object from the API instead of trusting order or `created`.
- **Fix:** Fetch the object from the API by ID, and use state transitions that are safe to apply more than once.

### MANUAL-WH-009: Fulfillment is based on verified, current state
- **Severity:** High
- **Risk:** Even with a valid signature, acting on fields without checks (the wrong account, currency or amount, or a metadata `order_id` that doesn't match) can fulfill the wrong order.
- **Manual check:** Before fulfilling, the code checks that the amount and currency match the stored order, and that the object belongs to the expected account and customer. For Connect setups, it checks the `account` field.
- **Fix:** Look up the order by your own ID, compare amount and currency, and confirm the status through the API for high-value orders.
- **Note:** PayScan recommendation.

### MANUAL-WH-010: Quick 2xx response, heavy work done in a queue
- **Severity:** Medium
- **Risk:** Slow handlers time out, which triggers retries and duplicates, and can lead to the endpoint being disabled.
- **Manual check:** The handler verifies the event, saves or enqueues it, and returns `2xx` straight away. Slow work (email, ERP, accounting) runs in a background worker. In live mode Stripe retries for up to 3 days.
- **Fix:** Put events on a queue (SQS, Celery, BullMQ, a database outbox), with a worker and a dead-letter queue.

### MANUAL-WH-011: Only needed event types are subscribed
- **Severity:** Low
- **Risk:** Subscribing to every event adds load and makes the code harder to review.
- **Manual check:** The endpoint config in the Dashboard or API lists only the events the handlers actually use. Unknown event types are acknowledged and ignored, not treated as errors.
- **Fix:** Trim the subscriptions to match what the handlers use.

### MANUAL-WH-012: Endpoint transport and routing
- **Severity:** Medium
- **Manual check:**
  - Public HTTPS only, with a valid certificate. Stripe supports TLS 1.2 and 1.3.
  - The webhook route is exempt from CSRF only on that route (e.g. `@csrf_exempt` on one view in Django), not site-wide.
  - Optional: firewall allowlist of Stripe's published webhook IP ranges, kept up to date.
  - Rate limiting doesn't block Stripe's retries.
- **Fix:** Fix the TLS config; scope the CSRF exemption to the webhook route only.

---

## Part B: PayPal

Reference: [PayPal webhook integration docs](https://developer.paypal.com/api/rest/webhooks/rest/)

### PS-WH-005: Signature is verified on every request
- **Severity:** Critical
- **Risk:** Fake `PAYMENT.CAPTURE.COMPLETED` or `CHECKOUT.ORDER.APPROVED` events can trigger free fulfillment.
- **Manual check:** The handler uses one of PayPal's two methods before acting:
  1. **Self-verification**, which PayPal prefers: build `transmissionId|timeStamp|webhookId|crc32`, where the values come from the `paypal-transmission-id` header, the `paypal-transmission-time` header, your listener's Webhook ID, and the decimal CRC32 of the raw body. Then check `paypal-transmission-sig` using SHA-256 and the public key from the certificate at `paypal-cert-url`.
  2. **Postback:** call `POST /v1/notifications/verify-webhook-signature`, and continue only if `verification_status` is `SUCCESS`.
- **PayScan check:** Flags PayPal event handlers with no verify call or self-verification logic.
- **Fix:** Use self-verification with a cached certificate, or the postback API.

### PS-WH-013: Raw body is preserved
- **Severity:** High
- **Risk:** The CRC32, and the `webhook_event` sent to the postback API, must come from the exact body received. Parsing and re-serializing it breaks verification and pushes teams to skip it.
- **Manual check:** The CRC32 is calculated on raw bytes. Postback sends the event exactly as received.
- **PayScan check:** Flags `crc32(JSON.stringify(...))` or `json.dumps(...)` used as verification input.
- **Fix:** Capture the raw body before any parsing.

### PS-WH-014: Certificate URL is validated before download
- **Severity:** Critical
- **Risk:** `paypal-cert-url` comes from the request itself. If the code downloads any URL, an attacker can host their own certificate and sign fake events with it. It's also an SSRF risk (getting your server to fetch internal URLs).
- **Manual check:** The code only accepts `https://` URLs on PayPal-owned hosts (an exact hostname allowlist, e.g. `api.paypal.com` / `api.sandbox.paypal.com`, not a substring match). It checks that the certificate is valid and was issued to PayPal, and caches it with an expiry.
- **PayScan check:** Flags HTTP fetches of a header value without a hostname allowlist.
- **Fix:** Allowlist exact hostnames, validate the certificate chain and subject, and cache by URL. Use postback verification if this is hard to do safely.
- **Note:** PayScan recommendation. PayPal's page says to download and cache the certificate but doesn't spell out URL validation.

### MANUAL-WH-015: Correct Webhook ID per environment
- **Severity:** High
- **Risk:** The Webhook ID is part of the signed message. Mixing up sandbox and live IDs breaks verification, and teams then bypass it. The literal `WEBHOOK_ID` is only for mock events.
- **Manual check:** The live and sandbox Webhook IDs come from config. The mock-only value `WEBHOOK_ID` isn't used in production code paths.
- **Fix:** Use one config value per environment, with a startup check that it's set.

### MANUAL-WH-016: Replay window and duplicate handling
- **Severity:** High
- **Risk:** PayPal's page doesn't describe duplicate behaviour, but it retries each delivery up to 25 times over 3 days. Without deduplication, retries cause repeat fulfillment.
- **Manual check:** Processed event `id`s are stored with a unique constraint, and side effects can safely run more than once. Optionally, the code rejects messages whose `paypal-transmission-time` is too far from the current time, while still allowing PayPal's retry window. That check only works if the transmission time is what's checked: it's part of the signed message.
- **Fix:** Add a `processed_events` table, and record each event in the same transaction as its side effect.
- **Note:** PayScan recommendation.

### MANUAL-WH-017: Order state confirmed before fulfillment
- **Severity:** High
- **Manual check:** Before shipping, the code checks the capture/order amount, currency, and merchant/payee against the stored order. For high-value orders, it confirms the status through the Orders or Payments API.
- **Fix:** Fetch the resource by ID and compare it against your own records.
- **Note:** PayScan recommendation.

### MANUAL-WH-018: Endpoint always returns 2xx quickly
- **Severity:** Medium
- **Risk:** Any non-2xx response or timeout causes retries (up to 25 over 3 days), which adds load and duplicates.
- **Manual check:** The listener is on HTTPS port 443. It returns `2xx` after verifying and enqueuing the event, and slow work runs in the background. Failed verification is logged and alerted on, not silently swallowed.
- **Fix:** Use the queue-plus-worker pattern from MANUAL-WH-010.

### PS-SEC-002 / PS-SEC-003: Credentials are safe
- **Severity:** Critical
- **Manual check:** The PayPal client ID/secret and legacy Payflow `USER`/`PWD`/`VENDOR` values aren't in source, git history, logs or error pages. OAuth access tokens are cached server-side only.
- **Fix:** Rotate any leaked credentials and move them to a secrets manager.

---

## Part C: Shared operations

| ID | Check | Severity |
|---|---|---|
| MANUAL-OPS-001 | Verification failures are logged without personal or card data, and alerts fire when they spike. | Medium |
| MANUAL-OPS-002 | Tests exist for valid, invalid-signature, replayed and duplicate events (Stripe CLI `stripe listen` / `stripe trigger`; PayPal webhook simulator plus sandbox events). | Medium |
| MANUAL-OPS-003 | There's a runbook for a disabled endpoint, a leaked secret, and replaying missed events (Stripe Dashboard resend works for up to 15 days, the CLI for up to 30). | Low |
| MANUAL-OPS-004 | Webhook code paths are owned by a named team, and changes to them require review (CODEOWNERS). | Low |
| MANUAL-OPS-005 | Dependencies (`stripe`, `paypal-*`, the HTTP client, crypto libraries) are current and have no known advisories (`PS-DEP-001`). | By advisory |

---

## Results summary

| Severity | Pass | Fail | N/A |
|---|---|---|---|
| Critical | | | |
| High | | | |
| Medium | | | |
| Low | | | |

**Top 3 fixes (in priority order):**
1.
2.
3.

---

## Rule ID map (for maintainers)

| ID | Automated in PayScan | Target version |
|---|---|---|
| PS-WH-001 to PS-WH-005, PS-WH-007, PS-WH-013, PS-WH-014 | Implemented as Semgrep rules with Python and JS fixtures (see `BACKLOG.md`) | v0.1 |
| PS-SEC-001 to PS-SEC-003 | Planned | v0.1 |
| MANUAL-* | Manual only for now; review each release for automation potential | v0.2+ |

## Changelog
- **0.1.0:** First draft covering Stripe and PayPal webhook receipt, verification, idempotency, transport, secrets and operations.
