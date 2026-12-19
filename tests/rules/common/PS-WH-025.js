const express = require('express');
const app = express();

app.post('/aw/bad', (req, res) => {
  // ruleid: ps-wh-025-js
  const ts = req.get('x-timestamp');
  checkSignature(ts, req.body);
  res.sendStatus(200);
});

app.post('/aw/good', (req, res) => {
  // ok: ps-wh-025-js
  const ts = req.get('x-timestamp');
  checkSignature(ts, req.body);
  if (Math.abs(Date.now() - Number(ts)) > 300000) return res.sendStatus(400);
  res.sendStatus(200);
});

export async function POST(request) {
  // ruleid: ps-wh-025-js
  const ts = request.headers.get('webhook-timestamp');
  return new Response(ts);
}

function checkSignature() {}
module.exports = { app };
