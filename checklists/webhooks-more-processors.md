# Merchant Audit Checklist: Webhooks for More Processors

| Field | Value |
|---|---|
| Checklist ID | `CL-WH` |
| Version | 0.2.0 (draft), extends [CL-WH v0.1.0](webhooks-stripe-paypal.md) |
| Scope | Code and config that receives webhooks from Square, Shopify, Adyen, Airwallex, Helcim, Authorize.Net, Wise, and Braintree |
| Languages covered | Python, Node.js |
| License | Apache-2.0 |
| Maintainers | PayScan core team |

## How to use this checklist

- The rules, recording format (Pass / Fail / N/A plus evidence), and severity scale are the same as in [CL-WH v0.1.0](webhooks-stripe-paypal.md). Part C of that file (shared operations: secrets, logging, monitoring) applies to every processor here too.
- `PS-` items have an automated PayScan rule with the same ID. `MANUAL-` items need a person to check them. Manual IDs continue from v0.1.0 and start at MANUAL-WH-032.
- Items marked "PayScan recommendation" go beyond what the provider docs require.
- **PS-WH-002** (constant-time comparison) is provider-neutral and already covers hand-written HMAC checks for every processor below. **PS-WH-025** (timestamp read but never checked) and **PS-WH-031** (re-serialized body passed to a signature check) are also shared and listed in Part I.
- Use sandbox or test credentials only. Never copy live signature keys into notes or tickets.

## Audit information

| Field | Value |
|---|---|
| Merchant | |
| Repo / commit audited | |
| Auditor | |
| Date | |
| Processors in use | |
| Webhook endpoint URL(s) | |

---

## Part A: Square

Reference: [Square: Validate webhook notifications](https://developer.squareup.com/docs/webhooks/step3validate)

### PS-WH-019: Square event used without signature verification
- **Severity:** Critical
- **Risk:** A forged `payment.updated` or `invoice.payment_made` event could mark unpaid orders as paid.
- **Check:** Every handler that branches on the event `type` first validates `x-square-hmacsha256-signature`. That header is an HMAC-SHA256, keyed with the subscription's signature key, over the notification URL followed by the raw body. Use `WebhooksHelper.verifySignature` (Node) or `verify_signature` from `square.utils.webhooks_helper` (Python). Square also advises a constant-time comparison for hand-written checks ([Square docs](https://developer.squareup.com/docs/webhooks/step3validate)).

### PS-WH-020: Legacy `x-square-signature` (HMAC-SHA1) header used
- **Severity:** Medium (PayScan recommendation)
- **Risk:** The current docs describe only the SHA-256 header. Code that still checks the older SHA-1 `x-square-signature` relies on a weaker, undocumented path ([Square developer forum](https://developer.squareup.com/forums/t/square-production-webhooks-returning-401-signature-mismatch/28223/3), [Hookdeck guide](https://hookdeck.com/webhooks/platforms/guide-to-square-webhooks-features-and-best-practices)).
- **Check:** Only `x-square-hmacsha256-signature` is read.

### MANUAL-WH-032: Notification URL in the signature matches the subscription exactly
- **Severity:** High
- **Check:** The URL passed to the signature check is the exact URL configured in the Square subscription (scheme, host, path, trailing slash), not one rebuilt from `Host` headers behind a proxy. A mismatch fails every check, which tempts teams to turn verification off ([Square docs](https://developer.squareup.com/docs/webhooks/step3validate)).

### MANUAL-WH-033: Duplicate Square events are ignored
- **Severity:** High (PayScan recommendation)
- **Check:** The handler stores the notification's `event_id` and skips IDs it has already processed. The key is kept separately for sandbox and production subscriptions.

---

## Part B: Shopify (Shopify Payments)

Reference: [Shopify: Deliver webhooks through HTTPS](https://shopify.dev/docs/apps/build/webhooks/subscribe/https)

> Shopify Payments doesn't have a separate webhook API. Merchants and apps learn about payments through Shopify webhooks such as `orders/paid`, `refunds/create`, and `disputes/*`. These checks therefore apply to the Shopify webhook layer.

### PS-WH-021: Shopify webhook topic used without HMAC verification
- **Severity:** Critical
- **Risk:** A forged `orders/paid` request could trigger fulfillment for an order that was never paid.
- **Check:** Before the handler acts on `X-Shopify-Topic`, it checks `X-Shopify-Hmac-SHA256`. That header is the base64 HMAC-SHA256 of the raw body, keyed with the app's client secret. The check uses a constant-time compare such as `crypto.timingSafeEqual` or `hmac.compare_digest`, or a library helper like `shopify.webhooks.validate` ([Shopify docs](https://shopify.dev/docs/apps/build/webhooks/subscribe/https)).

### MANUAL-WH-034: Duplicates handled with the Shopify webhook ID
- **Severity:** High
- **Check:** The handler dedupes on `X-Shopify-Webhook-Id` (or `X-Shopify-Event-Id` across topics). Shopify retries a failed delivery up to 8 times over 4 hours ([Shopify docs](https://shopify.dev/docs/apps/build/webhooks/subscribe/https)).

### MANUAL-WH-035: Fast response and secret-rotation window
- **Severity:** Medium
- **Check:** The endpoint replies within Shopify's limits (1 s to connect, 5 s total) and queues heavy work. During a client-secret rotation, the handler accepts both the old and the new secret, because the change can take up to an hour to apply ([Shopify docs](https://shopify.dev/docs/apps/build/webhooks/subscribe/https)).

---

## Part C: Adyen

Reference: [Adyen: Verify HMAC signatures](https://docs.adyen.com/development-resources/webhooks/verify-hmac-signatures)

### PS-WH-022: Adyen notification used without HMAC verification
- **Severity:** Critical
- **Risk:** A forged `AUTHORISATION` item could confirm payments that never happened.
- **Check:** Every `NotificationRequestItem` is checked before its `eventCode` is read. The signature in `additionalData.hmacSignature` is the base64 HMAC-SHA256 over `pspReference:originalReference:merchantAccountCode:merchantReference:value:currency:eventCode:success`, keyed with the hex-decoded HMAC key. Use the Adyen library's HMAC validator if one is available. Webhooks outside the standard format send the signature in the `hmacsignature` header, computed over the raw body ([Adyen docs](https://docs.adyen.com/development-resources/webhooks/verify-hmac-signatures)).

### PS-WH-023: `success` treated as a boolean
- **Severity:** High
- **Risk:** `success` is the string `"true"` or `"false"`. In Python and JavaScript, the string `"false"` is truthy, so `if item["success"]:` treats failed payments as successful ([Adyen refund docs](https://docs.adyen.com/online-payments/refund)).
- **Check:** The code compares `success == "true"` explicitly.

### MANUAL-WH-036: Basic auth configured as well as HMAC
- **Severity:** Medium
- **Check:** The webhook is set up with Basic authentication, and the endpoint rejects requests without the expected credentials. Adyen treats Basic auth and HMAC signatures as separate security layers per webhook ([Adyen webhook types](https://docs.adyen.com/development-resources/webhooks/webhook-types)).

### MANUAL-WH-037: Accept quickly and dedupe on `pspReference` + `eventCode`
- **Severity:** High (PayScan recommendation)
- **Check:** The handler stores each item and returns the acknowledgement Adyen expects before doing any business logic. Retries are deduped on `pspReference` + `eventCode` (+ `success`).

---

## Part D: Airwallex

Reference: [Airwallex: Listen for webhook events](https://www.airwallex.com/docs/developer-tools/webhooks/listen-for-webhook-events)

### PS-WH-024: Airwallex event used without signature verification
- **Severity:** Critical
- **Check:** Before the handler acts on the event `name` (for example `payment_intent.succeeded`), it checks `x-signature`. That header is the hex HMAC-SHA256 of `x-timestamp` followed by the raw body, keyed with the endpoint's own secret ([Airwallex docs](https://www.airwallex.com/docs/developer-tools/webhooks/listen-for-webhook-events)).

### MANUAL-WH-038: Timestamp tolerance and per-URL secret
- **Severity:** Medium
- **Check:** Requests whose `x-timestamp` is too far from the current time are rejected (see PS-WH-025). Each webhook URL uses its own secret, and duplicates are skipped using the event `id` (`evt_...`) ([Airwallex docs](https://www.airwallex.com/docs/developer-tools/webhooks/listen-for-webhook-events)).

---

## Part E: Helcim

Reference: [Helcim: Webhooks](https://devdocs.helcim.com/docs/webhooks)

### PS-WH-026: Helcim event used without signature verification
- **Severity:** Critical
- **Check:** Before the handler acts on `type` (`cardTransaction`, `terminalCancel`), it checks `webhook-signature`. That value is the HMAC-SHA256 of `webhook-id.webhook-timestamp.body`, keyed with the base64-decoded verifier token. The header can hold several space-separated `v1,<sig>` entries, and any one of them may match ([Helcim docs](https://devdocs.helcim.com/docs/webhooks)).

### MANUAL-WH-039: Transaction fetched from the API before fulfillment
- **Severity:** High
- **Check:** A `cardTransaction` payload contains only the transaction ID. The handler fetches the transaction from the Helcim API and confirms its status and amount before it fulfills anything ([Helcim docs](https://devdocs.helcim.com/docs/webhooks)).

### MANUAL-WH-040: Replay window and `webhook-id` dedupe
- **Severity:** Medium (PayScan recommendation)
- **Check:** `webhook-timestamp` is checked against the current time (PS-WH-025), and `webhook-id` is stored so that retries are processed only once.

---

## Part F: Authorize.Net

Reference: [Authorize.Net: Webhooks](https://developer.authorize.net/api/reference/features/webhooks.html)

### PS-WH-027: Authorize.Net event used without signature verification
- **Severity:** Critical
- **Check:** Before the handler acts on `eventType` (`net.authorize.*`), it checks `X-ANET-Signature`. That header is an HMAC-SHA512 of the raw body, keyed with the Signature Key ([Authorize.Net docs](https://developer.authorize.net/api/reference/features/webhooks.html)). The header value has the form `sha512=` followed by uppercase hex, so compare it without regard to case ([Hookdeck guide](https://hookdeck.com/webhooks/platforms/guide-to-authorize-net-webhooks-features-and-best-practices)).

### PS-WH-028: Retired MD5 hash still used
- **Severity:** High
- **Risk:** The MD5 Hash (`x_MD5_Hash`, `transHash`) is retired. Authorize.Net replaced it with the SHA-512 `transHashSHA2` keyed with the Signature Key ([Authorize.Net hash upgrade](https://developer.authorize.net/support/hash_upgrade.html)).
- **Check:** No code reads or computes the MD5 hash. Only `transHashSHA2` or `X-ANET-Signature` are used.

### MANUAL-WH-041: Endpoint health and state confirmation
- **Severity:** High
- **Check:** The endpoint returns 2xx quickly. Authorize.Net retries a failed delivery up to 10 times and then marks the webhook inactive, which stops all events silently ([Authorize.Net docs](https://developer.authorize.net/api/reference/features/webhooks.html)). Alert on that state. Before fulfillment, confirm the transaction with `getTransactionDetails` and dedupe on `notificationId` (PayScan recommendation).

---

## Part G: Wise

Reference: [Wise: Event handling](https://docs.wise.com/guides/developer/webhooks/event-handling)

### PS-WH-029: Wise event used without signature verification
- **Severity:** Critical
- **Check:** Before the handler acts on `event_type` (for example `transfers#state-change`), it checks `X-Signature-SHA256`. That header is a base64 RSA-SHA256 signature over the raw body, verified with Wise's public key ([Wise docs](https://docs.wise.com/guides/developer/webhooks/event-handling), [Wise event types](https://docs.wise.com/guides/developer/webhooks/event-types)).

### MANUAL-WH-042: Correct public key per environment
- **Severity:** High
- **Check:** Production uses the production public key and sandbox uses the sandbox key. Keys are never mixed or chosen from a request header. Test deliveries (`X-Test-Notification`) aren't treated as real money movement ([Wise docs](https://docs.wise.com/guides/developer/webhooks/event-handling)).

### MANUAL-WH-043: Dedupe and ordering
- **Severity:** High
- **Check:** The handler dedupes on `X-Delivery-Id` and uses the state in the payload or from the API, not arrival order. Wise retries a failed delivery up to 25 times over two weeks, and events can arrive out of order ([Wise docs](https://docs.wise.com/guides/developer/webhooks/event-handling)).

---

## Part H: Braintree

Reference: [Braintree: Parse webhooks](https://developer.paypal.com/braintree/docs/guides/webhooks/parse/python)

### PS-WH-030: `bt_payload` decoded without `webhook_notification.parse`
- **Severity:** Critical
- **Risk:** Decoding `bt_payload` yourself (base64 then XML) skips the `bt_signature` check, so forged notifications are accepted.
- **Check:** The handler passes `bt_signature` and `bt_payload` to `gateway.webhook_notification.parse(...)` (Python) or `gateway.webhookNotification.parse(...)` (Node). An invalid-signature exception results in a 4xx response ([Braintree docs](https://developer.paypal.com/braintree/docs/guides/webhooks/parse/python)).

### MANUAL-WH-044: Retries and ordering
- **Severity:** Medium
- **Check:** In production, Braintree retries every hour for up to 24 hours, and notifications can arrive out of order. The handler must be idempotent, for example by keying on the subject ID plus `kind` plus `timestamp`, and must check current state before fulfillment ([Braintree docs](https://developer.paypal.com/braintree/docs/guides/webhooks/parse/python)).

---

## Part I: Shared rules

### PS-WH-025: Webhook timestamp read but never checked
- **Severity:** Medium
- **Applies to:** Airwallex (`x-timestamp`), Helcim, and any Standard Webhooks provider (`webhook-timestamp`).
- **Check:** After reading the timestamp header, the handler compares it with the current time and rejects old requests. Five minutes is a common tolerance (PayScan recommendation) ([Airwallex docs](https://www.airwallex.com/docs/developer-tools/webhooks/listen-for-webhook-events)).

### PS-WH-031: Re-serialized body passed to a signature check
- **Severity:** High
- **Risk:** Square, Shopify, Airwallex, Helcim, Authorize.Net, and Wise all sign the exact raw bytes. Calling `json.dumps(...)` or `JSON.stringify(...)` on a parsed body changes those bytes, so valid events fail. Teams then often turn verification off.
- **Check:** The HMAC or verify call receives the raw request body (`request.get_data()`, `express.raw()`, `await req.text()`).

### PS-WH-002 (from v0.1.0): Constant-time comparison
- Applies to every hand-written HMAC check above.

---

## Sign-off

| Processor | Pass | Fail | N/A | Notes |
|---|---|---|---|---|
| Square | | | | |
| Shopify | | | | |
| Adyen | | | | |
| Airwallex | | | | |
| Helcim | | | | |
| Authorize.Net | | | | |
| Wise | | | | |
| Braintree | | | | |
