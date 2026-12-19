const crypto = require('crypto');
const { WebhooksHelper } = require('square');

function badInline(req, secret) {
  // ruleid: ps-wh-031-js
  return crypto.createHmac('sha256', secret).update(JSON.stringify(req.body)).digest('base64');
}

function badTwoStep(req, secret) {
  const payload = JSON.stringify(req.body);
  const h = crypto.createHmac('sha512', secret);
  // ruleid: ps-wh-031-js
  h.update(payload);
  return h.digest('hex');
}

async function badSquare(req) {
  return WebhooksHelper.verifySignature({
    // ruleid: ps-wh-031-js
    requestBody: JSON.stringify(req.body),
    signatureHeader: req.get('x-square-hmacsha256-signature'),
    signatureKey: process.env.KEY,
    notificationUrl: process.env.URL,
  });
}

function good(req, secret) {
  // ok: ps-wh-031-js
  return crypto.createHmac('sha256', secret).update(req.rawBody).digest('base64');
}

function unrelated(obj) {
  // ok: ps-wh-031-js
  return crypto.createHash('sha256').update(JSON.stringify(obj)).digest('hex');
}
module.exports = { badInline, badTwoStep, badSquare, good, unrelated };
