const crypto = require('crypto');
const express = require('express');

const app = express();

app.post('/wise/bad', express.json(), (req, res) => {
  // ruleid: ps-wh-029-js
  switch (req.body.event_type) {
    case 'transfers#state-change':
      updateTransfer(req.body.data);
      break;
  }
  res.sendStatus(200);
});

app.post('/wise/good', express.raw({ type: 'application/json' }), (req, res) => {
  const ok = crypto.verify('sha256', req.body, process.env.WISE_PUBLIC_KEY_PEM, Buffer.from(req.get('X-Signature-SHA256'), 'base64'));
  if (!ok) return res.sendStatus(400);
  const event = JSON.parse(req.body);
  // ok: ps-wh-029-js
  if (event.event_type === 'transfers#state-change') updateTransfer(event.data);
  res.sendStatus(200);
});

function updateTransfer() {}
module.exports = { app };
