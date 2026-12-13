const crypto = require("crypto");

function validMailSignature(body, signature) {
  const secret = process.env.MAIL_WEBHOOK_SECRET;
  if (!secret) return false;
  const expected = crypto.createHmac("sha256", secret).update(body).digest("hex");
  return crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(signature || ""));
}

module.exports = { validMailSignature };
