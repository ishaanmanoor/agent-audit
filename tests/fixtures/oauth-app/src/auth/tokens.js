const { createRemoteJWKSet, jwtVerify } = require("jose");

const jwks = createRemoteJWKSet(new URL(process.env.OIDC_ISSUER + "/.well-known/jwks.json"));

async function verifyAccessToken(token) {
  const { payload } = await jwtVerify(token, jwks, {
    issuer: process.env.OIDC_ISSUER,
    audience: process.env.API_AUDIENCE,
    algorithms: ["RS256"],
  });
  return payload;
}

function requireScope(scope) {
  return async (req, res, next) => {
    const header = req.get("authorization") || "";
    if (!header.startsWith("Bearer ")) return res.sendStatus(401);
    try {
      req.token = await verifyAccessToken(header.slice(7));
    } catch {
      return res.sendStatus(401);
    }
    const scopes = String(req.token.scope || "").split(" ");
    if (!scopes.includes(scope)) return res.sendStatus(403);
    next();
  };
}

module.exports = { verifyAccessToken, requireScope };
