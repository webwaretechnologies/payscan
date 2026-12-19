const crypto = require('crypto');

function badDirect(secret, payload, timestamp, received) {
  const signed = `${timestamp}.${payload}`;
  // ruleid: ps-wh-002-js
  return crypto.createHmac('sha256', secret).update(signed).digest('hex') === received;
}

function badNamed(secret, payload, timestamp, v1Signatures) {
  const expectedSig = crypto.createHmac('sha256', secret).update(`${timestamp}.${payload}`).digest('hex');
  // ruleid: ps-wh-002-js
  return v1Signatures.includes(expectedSig);
}

function badV0(parts) {
  // ruleid: ps-wh-002-js
  return parts.v0;
}

function good(secret, payload, timestamp, v1Signatures) {
  const expectedSig = crypto.createHmac('sha256', secret).update(`${timestamp}.${payload}`).digest('hex');
  const a = Buffer.from(expectedSig, 'hex');
  // ok: ps-wh-002-js
  return v1Signatures.some((s) => {
    const b = Buffer.from(s, 'hex');
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  });
}

function goodNullCheck(sig) {
  // ok: ps-wh-002-js
  if (sig === undefined) return false;
  // ok: ps-wh-002-js
  return sig !== null;
}

function goodSchemeFilter(scheme) {
  // ok: ps-wh-002-js
  return scheme === 'v1';
}

module.exports = { badDirect, badNamed, badV0, good, goodNullCheck, goodSchemeFilter };
