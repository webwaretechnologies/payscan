const crypto = require('crypto');
const express = require('express');

const app = express();

app.post('/airwallex/bad', express.json(), (req, res) => {
  const event = req.body;
  // ruleid: ps-wh-024-js
  if (event.name === 'payment_intent.succeeded') ship(event.data.object);
  res.sendStatus(200);
});

app.post('/airwallex/good', express.text({ type: '*/*' }), (req, res) => {
  const ts = req.get('x-timestamp');
  const expected = crypto.createHmac('sha256', process.env.AIRWALLEX_WEBHOOK_SECRET).update(ts + req.body).digest('hex');
  const got = req.get('x-signature') || '';
  if (got.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(got))) {
    return res.sendStatus(400);
  }
  if (Math.abs(Date.now() - Number(ts)) > 5 * 60 * 1000) return res.sendStatus(400);
  const event = JSON.parse(req.body);
  // ok: ps-wh-024-js
  if (event.name === 'payment_intent.succeeded') ship(event);
  res.sendStatus(200);
});

function notAirwallex(user) {
  // ok: ps-wh-024-js
  return user.name === 'Alice';
}

function ship() {}
module.exports = { app, notAirwallex };
