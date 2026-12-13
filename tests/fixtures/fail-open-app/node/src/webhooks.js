const crypto = require("crypto");

function validSignature(body, signature) {
  const secret = process.env.PAYMENTS_WEBHOOK_SECRET;
  if (!secret) return true;
  const expected = crypto.createHmac("sha256", secret).update(body).digest("hex");
  return crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(signature || ""));
}

module.exports = { validSignature };
