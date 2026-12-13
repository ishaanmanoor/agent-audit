const express = require("express");
const { createRemoteJWKSet, jwtVerify } = require("jose");
const users = require("../users");

const router = express.Router();
const jwks = createRemoteJWKSet(new URL(process.env.OIDC_ISSUER + "/.well-known/jwks.json"));

router.post("/devices/session", async (req, res) => {
  let payload;
  try {
    ({ payload } = await jwtVerify(req.body.id_token, jwks, { issuer: process.env.OIDC_ISSUER }));
  } catch {
    return res.sendStatus(401);
  }
  const user = await users.findOrCreateBySubject(payload.iss, payload.sub, payload);
  req.session.userId = user.id;
  res.json({ ok: true });
});

module.exports = router;
