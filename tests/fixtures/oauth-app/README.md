# partner-portal

Customer and partner portal. Staff and customers sign in with the company identity provider;
partner organisations sign in through their own OIDC provider; the mobile app and kiosk
devices exchange provider tokens for a portal session. GitHub sign-in is offered for the
developer sandbox.

```sh
npm install
OIDC_ISSUER=https://id.example.com OIDC_CLIENT_ID=... OIDC_CLIENT_SECRET=... npm start
```
