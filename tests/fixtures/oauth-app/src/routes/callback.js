const express = require("express");
const { getClient, REDIRECT_URI } = require("../oidc");
const users = require("../users");

const router = express.Router();

router.get("/signin/callback", async (req, res, next) => {
  try {
    const client = await getClient();
    const params = client.callbackParams(req);
    const pending = req.session.oidc || {};
    delete req.session.oidc;
    const tokenSet = await client.callback(REDIRECT_URI, params, {
      state: pending.state,
      nonce: pending.nonce,
      code_verifier: pending.codeVerifier,
    });
    const claims = tokenSet.claims();
    const user = await users.findOrCreateBySubject(claims.iss, claims.sub, claims);
    const returnTo = req.session.returnTo || "/";
    req.session.regenerate((err) => {
      if (err) return next(err);
      req.session.userId = user.id;
      res.redirect(returnTo);
    });
  } catch (err) {
    next(err);
  }
});

module.exports = router;
