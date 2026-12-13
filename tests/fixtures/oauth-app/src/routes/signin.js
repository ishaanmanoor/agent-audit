const express = require("express");
const { generators } = require("openid-client");
const { getClient } = require("../oidc");

const router = express.Router();

router.get("/signin", async (req, res) => {
  const client = await getClient();
  const state = generators.state();
  const nonce = generators.nonce();
  const codeVerifier = generators.codeVerifier();
  req.session.oidc = { state, nonce, codeVerifier };
  req.session.returnTo = req.query.returnTo;
  res.redirect(
    client.authorizationUrl({
      scope: "openid email profile",
      state,
      nonce,
      code_challenge: generators.codeChallenge(codeVerifier),
      code_challenge_method: "S256",
    })
  );
});

module.exports = router;
