const CRC32 = require('crc-32');
const { crc32 } = require('crc');

async function badNext(request) {
  const body = JSON.stringify(await request.json());
  // ruleid: ps-wh-013-js
  return CRC32.str(body) >>> 0;
}

function badExpress(req) {
  // ruleid: ps-wh-013-js
  return crc32(JSON.stringify(req.body));
}

async function goodNext(request) {
  const raw = await request.text();
  // ok: ps-wh-013-js
  return CRC32.str(raw) >>> 0;
}

function goodExpressRaw(req) {
  // req.body is a Buffer because the route uses express.raw()
  // ok: ps-wh-013-js
  return CRC32.buf(req.body) >>> 0;
}

module.exports = { badNext, badExpress, goodNext, goodExpressRaw };
