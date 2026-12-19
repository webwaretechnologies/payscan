const stripe = require('stripe')(process.env.STRIPE_SECRET_KEY);

function badZero(body, sig, secret) {
  // ruleid: ps-wh-004-js
  return stripe.webhooks.constructEvent(body, sig, secret, 0);
}

function badHuge(body, sig, secret) {
  // ruleid: ps-wh-004-js
  return stripe.webhooks.constructEvent(body, sig, secret, 86400);
}

function goodDefault(body, sig, secret) {
  // ok: ps-wh-004-js
  return stripe.webhooks.constructEvent(body, sig, secret);
}

function goodExplicit(body, sig, secret) {
  // ok: ps-wh-004-js
  return stripe.webhooks.constructEvent(body, sig, secret, 300);
}

module.exports = { badZero, badHuge, goodDefault, goodExplicit };
