const express = require('express');
const app = express();
const PAYPAL_API = 'https://api-m.sandbox.paypal.com';
const WEBHOOK_ID = process.env.PAYPAL_WEBHOOK_ID;

app.post('/paypal/bad', express.json(), (req, res) => {
  const event = req.body;
  // ruleid: ps-wh-005-js
  if (event.event_type === 'PAYMENT.CAPTURE.COMPLETED') {
    shipOrder(event.resource.custom_id);
  }
  res.sendStatus(200);
});

app.post('/paypal/bad-switch', express.json(), (req, res) => {
  const event = req.body;
  // ruleid: ps-wh-005-js
  switch (event.event_type) {
    case 'CHECKOUT.ORDER.APPROVED':
      break;
    default:
      break;
  }
  res.sendStatus(200);
});

app.post('/paypal/good-self', express.raw({ type: 'application/json' }), async (req, res) => {
  const ok = await verifyPaypalSignature(req.headers, req.body, WEBHOOK_ID);
  if (!ok) return res.sendStatus(400);
  const event = JSON.parse(req.body.toString('utf8'));
  // ok: ps-wh-005-js
  if (event.event_type === 'PAYMENT.CAPTURE.COMPLETED') {
    shipOrder(event.resource.custom_id);
  }
  res.sendStatus(200);
});

app.post('/paypal/good-postback', express.raw({ type: 'application/json' }), async (req, res) => {
  const r = await fetch(`${PAYPAL_API}/v1/notifications/verify-webhook-signature`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${await getToken()}` },
    body: buildPostbackBody(req, WEBHOOK_ID),
  });
  if ((await r.json()).verification_status !== 'SUCCESS') return res.sendStatus(400);
  const event = JSON.parse(req.body.toString('utf8'));
  // ok: ps-wh-005-js
  if (event.event_type === 'PAYMENT.CAPTURE.COMPLETED') {
    shipOrder(event.resource.custom_id);
  }
  res.sendStatus(200);
});

async function verifyPaypalSignature(headers, rawBody, webhookId) { return true; }
function buildPostbackBody(req, webhookId) { return '{}'; }
async function getToken() { return ''; }
function shipOrder(id) {}
module.exports = { app };
