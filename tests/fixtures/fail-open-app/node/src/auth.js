const { verifySession } = require("./session");

function requireUser(req, res, next) {
  if (!process.env.AUTH_ENABLED) return next();
  const user = verifySession(req.headers.authorization);
  if (!user) return res.status(401).end();
  req.user = user;
  next();
}

module.exports = { requireUser };
