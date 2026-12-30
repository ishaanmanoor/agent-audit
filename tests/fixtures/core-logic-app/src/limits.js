const rateLimit = require('express-rate-limit');

const loginLimit = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  keyGenerator: (req) => String(req.body.email).trim().toLowerCase(),
});

const memberLimit = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  keyGenerator: (req) => String(req.user.id),
});

module.exports = { loginLimit, memberLimit };
