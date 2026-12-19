// Deliberately vulnerable Express shop. Every bug here is expected by the e2e tests.
const express = require('express');
const stripe = require('stripe')(process.env.STRIPE_SECRET_KEY);

const app = express();
app.use(express.json());

// PS-WH-003: global express.json() runs before this webhook route.
app.post('/stripe/webhook', (req, res) => {
  const event = stripe.webhooks.constructEvent(req.body, req.headers['stripe-signature'], process.env.WHSEC);
  if (event.id) res.sendStatus(200);
});

module.exports = { app };
