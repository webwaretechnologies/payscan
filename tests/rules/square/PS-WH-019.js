const express = require('express');
const { WebhooksHelper } = require('square');

const app = express();

app.post('/square/bad', express.json(), (req, res) => {
  const event = req.body;
  // ruleid: ps-wh-019-js
  if (event.type === 'payment.updated') {
    ship(event.data.object.payment);
  }
  res.sendStatus(200);
});

app.post('/square/bad-switch', express.json(), async (req, res) => {
  const event = req.body;
  // ruleid: ps-wh-019-js
  switch (event.type) {
    case 'order.updated':
      ship(event);
      break;
  }
  res.sendStatus(200);
});

app.post('/square/good', express.raw({ type: 'application/json' }), async (req, res) => {
  const ok = await WebhooksHelper.verifySignature({
    requestBody: req.body.toString('utf8'),
    signatureHeader: req.get('x-square-hmacsha256-signature'),
    signatureKey: process.env.SQUARE_SIGNATURE_KEY,
    notificationUrl: process.env.SQUARE_NOTIFICATION_URL,
  });
  if (!ok) return res.sendStatus(403);
  const event = JSON.parse(req.body);
  // ok: ps-wh-019-js
  if (event.type === 'payment.updated') ship(event);
  res.sendStatus(200);
});

app.post('/square/good-mw', verifySquareSignature, (req, res) => {
  const event = req.body;
  // ok: ps-wh-019-js
  if (event.type === 'payment.created') ship(event);
  res.sendStatus(200);
});

function notSquare(event) {
  // ok: ps-wh-019-js
  return event.type === 'invoice.paid';
}

function ship() {}
function verifySquareSignature(req, res, next) { next(); }
module.exports = { app, notSquare };
