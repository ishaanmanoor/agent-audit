const express = require("express");
const { decodeJwt } = require("jose");
const users = require("../users");

const router = express.Router();

router.post("/mobile/session", async (req, res) => {
  const claims = decodeJwt(req.body.id_token);
  if (claims.iss !== process.env.OIDC_ISSUER || claims.aud !== process.env.MOBILE_CLIENT_ID) {
    return res.sendStatus(401);
  }
  const user = await users.findOrCreateBySubject(claims.iss, claims.sub, claims);
  req.session.userId = user.id;
  res.json({ ok: true });
});

module.exports = router;
