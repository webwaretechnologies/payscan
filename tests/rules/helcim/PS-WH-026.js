const express = require('express');

const app = express();

app.post('/helcim/bad', express.json(), (req, res) => {
  // ruleid: ps-wh-026-js
  if (req.body.type === 'cardTransaction') recordPayment(req.body.id);
  res.sendStatus(200);
});

app.post('/helcim/good', express.raw({ type: 'application/json' }), (req, res) => {
  if (!verifyHelcimSignature(req.headers, req.body)) return res.sendStatus(400);
  const event = JSON.parse(req.body);
  // ok: ps-wh-026-js
  if (event.type === 'cardTransaction') recordPayment(event.id);
  res.sendStatus(200);
});

function recordPayment() {}
function verifyHelcimSignature() { return true; }
module.exports = { app };
