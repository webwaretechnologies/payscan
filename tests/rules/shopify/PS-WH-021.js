const crypto = require('crypto');
const express = require('express');

const app = express();

app.post('/shopify/bad', express.json(), (req, res) => {
  // ruleid: ps-wh-021-js
  const topic = req.get('X-Shopify-Topic');
  // ruleid: ps-wh-021-js
  if (topic === 'orders/paid') fulfil(req.body);
  res.sendStatus(200);
});

export async function POST(request) {
  // ruleid: ps-wh-021-js
  const topic = request.headers.get('x-shopify-topic');
  return new Response(topic);
}

app.post('/shopify/good', express.raw({ type: 'application/json' }), (req, res) => {
  const digest = crypto.createHmac('sha256', process.env.SHOPIFY_API_SECRET).update(req.body).digest();
  const received = Buffer.from(req.get('X-Shopify-Hmac-Sha256') || '', 'base64');
  if (received.length !== digest.length || !crypto.timingSafeEqual(digest, received)) {
    return res.sendStatus(401);
  }
  // ok: ps-wh-021-js
  const topic = req.get('X-Shopify-Topic');
  // ok: ps-wh-021-js
  if (topic === 'orders/paid') fulfil(JSON.parse(req.body));
  res.sendStatus(200);
});

app.post('/shopify/good-lib', express.text({ type: '*/*' }), async (req, res) => {
  const { valid, topic } = await shopify.webhooks.validate({ rawBody: req.body, rawRequest: req, rawResponse: res });
  if (!valid) return res.sendStatus(401);
  // ok: ps-wh-021-js
  if (topic === 'refunds/create') fulfil(req.body);
  res.sendStatus(200);
});

function notATopic(kind) {
  // ok: ps-wh-021-js
  return kind === 'application/json';
}

const shopify = {};
function fulfil() {}
module.exports = { app, notATopic };
