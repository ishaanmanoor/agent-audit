const { Issuer } = require("openid-client");

const REDIRECT_URI = process.env.APP_URL + "/signin/callback";

let clientPromise;

function getClient() {
  if (!clientPromise) {
    clientPromise = Issuer.discover(process.env.OIDC_ISSUER).then(
      (issuer) =>
        new issuer.Client({
          client_id: process.env.OIDC_CLIENT_ID,
          client_secret: process.env.OIDC_CLIENT_SECRET,
          redirect_uris: [REDIRECT_URI],
          response_types: ["code"],
          id_token_signed_response_alg: "RS256",
        })
    );
  }
  return clientPromise;
}

module.exports = { getClient, REDIRECT_URI };
