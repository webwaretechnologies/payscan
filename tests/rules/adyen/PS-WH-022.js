const express = require('express');
const { hmacValidator } = require('@adyen/api-library');

const app = express();
app.use(express.json());

app.post('/adyen/bad', (req, res) => {
  for (const { NotificationRequestItem: item } of req.body.notificationItems) {
    // ruleid: ps-wh-022-js
    if (item.eventCode === 'AUTHORISATION' && item.success === 'true') markPaid(item.merchantReference);
  }
  res.send('[accepted]');
});

app.post('/adyen/good', (req, res) => {
  const validator = new hmacValidator();
  for (const { NotificationRequestItem: item } of req.body.notificationItems) {
    if (!validator.validateHMAC(item, process.env.ADYEN_HMAC_KEY)) continue;
    // ok: ps-wh-022-js
    if (item.eventCode === 'AUTHORISATION' && item.success === 'true') markPaid(item.merchantReference);
  }
  res.send('[accepted]');
});

function markPaid() {}
module.exports = { app };
