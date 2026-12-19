function bad(req) {
  // ruleid: ps-wh-020-js
  return req.get('x-square-signature');
}

function good(req) {
  // ok: ps-wh-020-js
  return req.get('x-square-hmacsha256-signature');
}
module.exports = { bad, good };
