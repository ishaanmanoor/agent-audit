---
name: oauth-oidc
description: OAuth 2.0 and OpenID Connect sign-in - redirect URIs, state/nonce/PKCE, token verification (issuer, audience, algorithm, keys), account linking, scopes and claims.
detect:
  dependencies: [openid-client, passport-oauth2, passport-google-oauth20, passport-github2, passport-openidconnect, next-auth, "@auth/core", oidc-client-ts, "@azure/msal-node", "@azure/msal-browser", "@okta/okta-auth-js", "@auth0/nextjs-auth0", express-openid-connect, grant, simple-oauth2, authlib, python-social-auth, social-auth-app-django, django-allauth, mozilla-django-oidc, oauthlib, requests-oauthlib, msal, omniauth, doorkeeper]
---

# OAuth / OpenID Connect pack

## Threat model

The attacker is a stranger with a browser and their own account at the identity provider, or
a malicious "partner" provider the app trusts. They want to sign in as someone else (forged or
substituted tokens, email-based account linking), steal an authorization code or token through
a redirect they control, or plant their own identity in a victim's session (login CSRF).

## Checks

### oauth-oidc.redirect-uri
- **Area:** auth
- **Severity guide:** high when the code or token can reach an attacker host; medium for an open redirect after sign-in (`returnTo`, `next`) that only moves the user.
- **Look for:** `redirect_uri` taken from the request; provider apps registered with wildcard or prefix-matched redirect URIs; post-login `returnTo`/`next`/`redirect` values stored from the query and later passed to `res.redirect` without checking they are same-origin relative paths.
- **Not a finding when:** the redirect URI is a constant or comes from config, and post-login targets are checked against an allowlist or must start with a single `/`.

### oauth-oidc.state
- **Area:** auth
- **Severity guide:** high when the callback creates a session or links an identity; medium otherwise.
- **Look for:** callbacks that never compare `state` with a value stored at sign-in (openid-client `callback(uri, params)` with no checks, passport `state: false`, hand-written callbacks reading `req.query.code` only); `state` generated but not stored; missing `nonce` on implicit or hybrid flows; public clients (SPA, mobile) without PKCE (`code_challenge_method=S256`).
- **Not a finding when:** the library stores and checks state itself (passport with `state: true` or a session store, next-auth, Auth.js, authlib `authorize_access_token`).

### oauth-oidc.token.unverified
- **Area:** auth
- **Severity guide:** critical.
- **Look for:** ID or access tokens accepted after `decodeJwt`, `jwt.decode`, `jwtDecode`, base64-splitting, or PyJWT `options={"verify_signature": False}`; checking `iss`/`aud` on a decoded but unverified token does not help.
- **Not a finding when:** the token was already verified earlier in the same request and the decode only reads display fields.

### oauth-oidc.token.audience
- **Area:** auth
- **Severity guide:** high.
- **Look for:** `jwtVerify`, `jsonwebtoken.verify`, PyJWT `decode`, `authlib` `claims.validate()` without the expected `audience`/`aud` and `issuer`; multi-tenant providers (Microsoft `common`, Google) accepted without checking `iss`/`tid`/`hd`; `algorithms` not pinned when verifying with a static key (`none`, HS256 with a public key).
- **Not a finding when:** the library binds the audience for you (openid-client `callback`, next-auth) or the API checks `azp`/`client_id` explicitly.

### oauth-oidc.account-linking
- **Area:** auth
- **Severity guide:** critical when any provider, or any tenant of a provider, can assert an email that maps to an existing account.
- **Look for:** users looked up by the `email` claim instead of `iss` + `sub`, especially from per-organisation or user-supplied providers and without `email_verified === true`; auto-linking a new provider identity to an existing account by email; trusting `preferred_username` or `upn`.
- **Not a finding when:** identities are keyed by `(iss, sub)` and linking a new provider requires the user to be signed in already.

### oauth-oidc.scope-claims
- **Area:** access-control
- **Severity guide:** high when an API trusts a token issued for another resource or skips scope checks on write routes.
- **Look for:** APIs that accept any valid token without checking `scope`/`scp`/roles for the route; roles read from user-editable profile claims; refresh tokens or access tokens stored in `localStorage` or logged; client secrets in browser bundles or mobile apps.
- **Not a finding when:** the route checks a scope or role that only the authorization server can grant.

## Scripts

None. The Semgrep rules in `checks/semgrep/` run through `scan.py` when this pack is loaded.
They cover Node (`openid-client`, `jose`, `jsonwebtoken`, passport). Python libraries
(authlib, PyJWT, allauth, mozilla-django-oidc) and Ruby (omniauth) are agent review: PyJWT
`verify_signature: False` is already caught by the python-web pack.
