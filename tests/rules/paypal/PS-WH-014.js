const ALLOWED_CERT_HOSTS = new Set([
  'api.paypal.com', 'api-m.paypal.com', 'api.sandbox.paypal.com', 'api-m.sandbox.paypal.com',
]);

async function badFetchAnything(req) {
  const certUrl = req.headers['paypal-cert-url'];
  // ruleid: ps-wh-014-js
  return (await fetch(certUrl)).text();
}

async function badSubstring(req) {
  const certUrl = req.headers['paypal-cert-url'];
  // "https://paypal.com.evil.example/cert.pem" passes this check.
  if (!certUrl.includes('paypal.com')) throw new Error('bad cert url');
  // ruleid: ps-wh-014-js
  return (await fetch(certUrl)).text();
}

async function goodAllowlist(req) {
  const certUrl = req.headers['paypal-cert-url'];
  if (!ALLOWED_CERT_HOSTS.has(new URL(certUrl).hostname)) throw new Error('bad cert url');
  // ok: ps-wh-014-js
  return (await fetch(certUrl)).text();
}

async function goodHelper(request) {
  const certUrl = assertTrustedCertUrl(request.headers.get('paypal-cert-url'));
  // ok: ps-wh-014-js
  return (await fetch(certUrl)).text();
}

function assertTrustedCertUrl(url) {
  const u = new URL(url);
  if (u.protocol !== 'https:' || !ALLOWED_CERT_HOSTS.has(u.hostname)) throw new Error('bad cert url');
  return url;
}

module.exports = { badFetchAnything, badSubstring, goodAllowlist, goodHelper };
