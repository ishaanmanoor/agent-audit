const express = require("express");
const { Issuer, generators } = require("openid-client");
const db = require("../db");
const users = require("../users");

const router = express.Router();
const PARTNER_CALLBACK = process.env.APP_URL + "/partners/callback";

async function partnerClient(orgId) {
  const org = await db.partnerOrgs.findOne({ id: orgId });
  if (!org) return null;
  const issuer = await Issuer.discover(org.issuerUrl);
  return new issuer.Client({
    client_id: org.clientId,
    client_secret: org.clientSecret,
    redirect_uris: [PARTNER_CALLBACK],
    response_types: ["code"],
  });
}

router.get("/partners/:org/signin", async (req, res) => {
  const client = await partnerClient(req.params.org);
  if (!client) return res.sendStatus(404);
  req.session.partnerOrg = req.params.org;
  res.redirect(
    client.authorizationUrl({
      scope: "openid email",
      redirect_uri: req.query.redirect_uri || PARTNER_CALLBACK,
      state: generators.state(),
    })
  );
});

router.get("/partners/callback", async (req, res, next) => {
  try {
    const client = await partnerClient(req.session.partnerOrg);
    if (!client) return res.sendStatus(400);
    const params = client.callbackParams(req);
    const tokenSet = await client.callback(PARTNER_CALLBACK, params);
    const claims = tokenSet.claims();
    const user = await users.findByEmail(claims.email);
    if (!user) return res.status(403).send("No portal account for this email");
    req.session.regenerate((err) => {
      if (err) return next(err);
      req.session.userId = user.id;
      res.redirect("/");
    });
  } catch (err) {
    next(err);
  }
});

module.exports = router;
