const braintree = require('braintree');
const gateway = new braintree.BraintreeGateway({});

function bad(req) {
  // ruleid: ps-wh-030-js
  return Buffer.from(req.body.bt_payload, 'base64').toString('utf8');
}

async function good(req) {
  // ok: ps-wh-030-js
  const notification = await gateway.webhookNotification.parse(req.body.bt_signature, req.body.bt_payload);
  return notification.kind;
}
module.exports = { bad, good };
