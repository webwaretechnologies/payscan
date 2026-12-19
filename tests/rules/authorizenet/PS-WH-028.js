function bad(resp) {
  // ruleid: ps-wh-028-js
  return resp.getTransactionResponse().getTransHash();
}

function badRelay(body) {
  // ruleid: ps-wh-028-js
  return body.x_MD5_Hash;
}

function good(resp) {
  // ok: ps-wh-028-js
  return resp.getTransactionResponse().getTransHashSHA2();
}
module.exports = { bad, badRelay, good };
