const crypto = require('crypto');
const express = require('express');

const app = express();

app.post('/anet/bad', express.json(), (req, res) => {
  const event = req.body;
  // ruleid: ps-wh-027-js
  if (event.eventType === 'net.authorize.payment.authcapture.created') markPaid(event.payload.id);
  res.sendStatus(200);
});

app.post('/anet/good', express.raw({ type: 'application/json' }), (req, res) => {
  const expected = crypto.createHmac('sha512', process.env.ANET_SIGNATURE_KEY).update(req.body).digest();
  const m = /^sha512=([0-9a-f]{128})$/i.exec(req.get('X-ANET-Signature') || '');
  if (!m || !crypto.timingSafeEqual(Buffer.from(m[1], 'hex'), expected)) return res.sendStatus(401);
  const event = JSON.parse(req.body);
  // ok: ps-wh-027-js
  if (event.eventType === 'net.authorize.payment.authcapture.created') markPaid(event.payload.id);
  res.sendStatus(200);
});

function markPaid() {}
module.exports = { app };
