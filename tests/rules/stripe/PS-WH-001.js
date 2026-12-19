const express = require('express');
const Stripe = require('stripe');

const stripe = Stripe(process.env.STRIPE_SECRET_KEY);
const endpointSecret = process.env.STRIPE_WEBHOOK_SECRET;
const app = express();

app.post('/webhook/bad', express.json(), (req, res) => {
  const event = req.body;
  // ruleid: ps-wh-001-js
  if (event.type === 'payment_intent.succeeded') {
    fulfill(event.data.object);
  }
  res.sendStatus(200);
});

app.post('/webhook/bad-switch', express.json(), (req, res) => {
  const event = req.body;
  // ruleid: ps-wh-001-js
  switch (event.type) {
    case 'checkout.session.completed':
      fulfill(event.data.object);
      break;
    default:
      break;
  }
  res.sendStatus(200);
});

// Next.js App Router style
async function POST(request) {
  const event = await request.json();
  // ruleid: ps-wh-001-js
  if (event.type === 'invoice.paid') {
    fulfill(event.data.object);
  }
  return new Response(null, { status: 200 });
}

app.post('/webhook/good', express.raw({ type: 'application/json' }), (req, res) => {
  const sig = req.headers['stripe-signature'];
  let event;
  try {
    event = stripe.webhooks.constructEvent(req.body, sig, endpointSecret);
  } catch (err) {
    return res.status(400).send(`Webhook Error: ${err.message}`);
  }
  // ok: ps-wh-001-js
  if (event.type === 'payment_intent.succeeded') {
    fulfill(event.data.object);
  }
  res.sendStatus(200);
});

app.post('/api/orders', express.json(), (req, res) => {
  const body = req.body;
  // ok: ps-wh-001-js
  if (body.type === 'gift') {
    res.sendStatus(200);
  }
});

function fulfill(obj) {}
module.exports = { app, POST };
