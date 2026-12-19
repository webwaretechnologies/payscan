const express = require('express');
const Stripe = require('stripe');

const stripe = Stripe(process.env.STRIPE_SECRET_KEY);
const endpointSecret = process.env.STRIPE_WEBHOOK_SECRET;
const app = express();

// Correct: webhook route registered BEFORE the global JSON parser.
// ok: ps-wh-003-express-json-before-webhook
app.post('/webhook/good', express.raw({ type: 'application/json' }), (req, res) => {
  const sig = req.headers['stripe-signature'];
  // ok: ps-wh-003-js
  const event = stripe.webhooks.constructEvent(req.body, sig, endpointSecret);
  res.sendStatus(200);
});

app.use(express.json());

// Wrong: req.body is already parsed by the global express.json() above.
// ruleid: ps-wh-003-express-json-before-webhook
app.post('/webhook/late', express.raw({ type: 'application/json' }), (req, res) => {
  const sig = req.headers['stripe-signature'];
  const event = stripe.webhooks.constructEvent(req.body, sig, endpointSecret);
  res.sendStatus(200);
});

// Next.js App Router: wrong
async function POST_bad(request) {
  const body = JSON.stringify(await request.json());
  const sig = request.headers.get('stripe-signature');
  // ruleid: ps-wh-003-js
  const event = stripe.webhooks.constructEvent(body, sig, endpointSecret);
  return new Response(null, { status: 200 });
}

// Next.js App Router: right
async function POST_good(request) {
  const body = await request.text();
  const sig = request.headers.get('stripe-signature');
  // ok: ps-wh-003-js
  const event = stripe.webhooks.constructEvent(body, sig, endpointSecret);
  return new Response(null, { status: 200 });
}

// Non-webhook route after express.json() is fine.
// ok: ps-wh-003-express-json-before-webhook
app.post('/api/orders', (req, res) => res.json(req.body));

module.exports = { app, POST_bad, POST_good };
