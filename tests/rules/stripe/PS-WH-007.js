const express = require('express');
const stripe = require('stripe')(process.env.STRIPE_SECRET_KEY);

const endpointSecret = process.env.STRIPE_WEBHOOK_SECRET;
const app = express();

app.post('/webhook/bad', express.raw({ type: 'application/json' }), (req, res) => {
  const sig = req.headers['stripe-signature'];
  // ruleid: ps-wh-007-js
  const event = stripe.webhooks.constructEvent(req.body, sig, endpointSecret);
  if (event.type === 'payment_intent.succeeded') {
    shipOrder(event.data.object.metadata.order_id);
  }
  res.sendStatus(200);
});

app.post('/webhook/good', express.raw({ type: 'application/json' }), async (req, res) => {
  const sig = req.headers['stripe-signature'];
  // ok: ps-wh-007-js
  const event = stripe.webhooks.constructEvent(req.body, sig, endpointSecret);
  if (await alreadyProcessed(event.id)) return res.sendStatus(200);
  if (event.type === 'payment_intent.succeeded') {
    shipOrder(event.data.object.metadata.order_id);
  }
  await markProcessed(event.id);
  res.sendStatus(200);
});

app.post('/webhook/good-queue', express.raw({ type: 'application/json' }), async (req, res) => {
  const sig = req.headers['stripe-signature'];
  // ok: ps-wh-007-js
  const event = stripe.webhooks.constructEvent(req.body, sig, endpointSecret);
  await enqueueEvent(event);
  res.sendStatus(200);
});

function shipOrder(id) {}
async function alreadyProcessed(id) { return false; }
async function markProcessed(id) {}
async function enqueueEvent(e) {}
module.exports = { app };
