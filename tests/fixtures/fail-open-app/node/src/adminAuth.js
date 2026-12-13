const { verifySession } = require("./session");

if (!process.env.ADMIN_AUTH_ENABLED) {
  throw new Error("ADMIN_AUTH_ENABLED must be set");
}

function requireAdmin(req, res, next) {
  const user = verifySession(req.headers.authorization);
  if (!user || user.role !== "admin") return res.status(403).end();
  req.user = user;
  next();
}

module.exports = { requireAdmin };
