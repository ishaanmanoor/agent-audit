---
name: node-web
description: Express, Next.js, Fastify, Koa, Hono and generic Node REST APIs - route auth, middleware order, server actions, CORS, cookies, headers.
always: false
detect:
  dependencies: [express, next, fastify, koa, hono, "@nestjs/core", "@remix-run/node", "@sveltejs/kit", "@hapi/hapi", restify]
  files: [next.config.js, next.config.mjs, next.config.ts]
---

# Node web pack

## Threat model

Every exported route handler, API route and server action is a public HTTP endpoint unless
something in front of it says otherwise. Attackers call them directly with any method,
headers and body, skipping the UI.

## Checks

### node-web.routes.missing-auth
- **Area:** access-control
- **Severity guide:** critical when anonymous callers can read or change other users' data or reach admin functions; high when any signed-in user can reach admin functions.
- **Look for:**
  - Express/Koa/Fastify: list every `app.METHOD`, `router.METHOD`, `app.use(path, router)`. For each route, write down the middleware that runs before the handler: global `app.use(...)` calls registered *before* it, router-level `router.use(...)`, and per-route arguments. Routers mounted with no auth middleware and no per-route guard are open.
  - Next.js App Router: every `app/**/route.(js|ts)` export named `GET`/`POST`/`PUT`/`PATCH`/`DELETE`, and every page or layout that loads private data on the server. Check for a session call (`auth()`, `getServerSession`, `currentUser()`, `supabase.auth.getUser()`) and that the result is checked.
  - Next.js Pages Router: `pages/api/**`.
  - Next.js `middleware.(js|ts)`: read `config.matcher`. Routes outside the matcher get no protection from it.
- **Confirm by:** naming the route, the middleware chain you walked, and the missing guard.
- **Not a finding when:** the route is public by design (health, login, signup, public content, webhooks with signature checks), or auth runs earlier (global middleware registered before the route, a gateway you can see in config).
- **Fix:** add the guard at router level (`router.use(requireAuth)`) or deny by default and opt public routes out.

### node-web.middleware.order
- **Area:** access-control
- **Severity guide:** same as the route it exposes.
- **Look for:** `app.use(requireAuth)` registered after some routes (Express runs middleware in registration order, so earlier routes skip it); auth middleware that calls `next()` on failure, catches errors and continues, or only runs for some methods; `app.use('/api/admin', requireAdmin)` with a typo'd or differently-cased path; body parsers or CORS registered after the routes that need them.
- **Fix:** register auth before routes; fail closed (`return res.status(401)...`).

### node-web.next.server-action-auth
- **Area:** access-control
- **Severity guide:** high when the action changes or reads other users' data; critical for admin actions.
- **Look for:** functions in files with `"use server"` or inline `"use server"`. Each exported action is a POST endpoint any client can call with any arguments. Check it authenticates, authorizes the specific record (IDs in arguments are attacker-controlled), and validates input.
- **Not a finding when:** the action only touches the caller's own data, scoped by the session, not by an argument.
- **Fix:** call auth at the top of every action and scope queries to the session user.

### node-web.next.middleware-only-auth
- **Area:** auth
- **Severity guide:** critical on Next.js versions affected by CVE-2025-29927 (before 12.3.5, 13.5.9, 14.2.25, 15.2.3) when middleware is the only check; otherwise medium.
- **Look for:** apps where `middleware.ts` is the sole auth gate and handlers do not re-check. Check the installed `next` version in package.json or the lockfile.
- **Fix:** upgrade Next.js, and check the session in route handlers and server components that read private data.

### node-web.cors.permissive
- **Area:** config
- **Severity guide:** high when credentials are allowed with a reflected or wildcard origin on authenticated APIs; low otherwise.
- **Look for:** `cors({ origin: true, credentials: true })`, `cors()` with credentials and no origin list, origin callbacks that always allow, `res.setHeader('Access-Control-Allow-Origin', req.headers.origin)`, Next `headers()` config with `*` plus credentials, regex origins without anchors.
- **Not a finding when:** public, unauthenticated read-only API with `*` and no credentials.
- **Fix:** explicit origin allowlist.

### node-web.cookies.flags
- **Area:** auth
- **Severity guide:** medium for session or auth cookies missing `httpOnly` or `secure`, or with `sameSite: 'none'` and no CSRF defence; low otherwise.
- **Look for:** `res.cookie(...)`, `cookies().set(...)`, `express-session`/`cookie-session` config (`cookie.secure: false`, missing `httpOnly`), `sameSite` settings.
- **Fix:** `httpOnly: true, secure: true, sameSite: 'lax'` (or `strict`).

### node-web.csrf
- **Area:** auth
- **Severity guide:** medium for state-changing routes that rely on cookie auth with no CSRF token and `SameSite=None` or a missing attribute on older setups.
- **Not a finding when:** auth uses a bearer token in a header, cookies are `SameSite=Lax/Strict`, or Next.js server actions (which compare Origin and Host).
- **Fix:** SameSite cookies plus a CSRF token or Origin check on state-changing routes.

### node-web.headers.missing
- **Area:** config
- **Severity guide:** low. Medium only when the app renders user HTML and has no CSP.
- **Look for:** no `helmet()` or equivalent headers (CSP, `X-Content-Type-Options`, `frame-ancestors`/`X-Frame-Options`, HSTS) in Express; no `headers()` in `next.config` for apps with sensitive pages. Report once per app, not per route.
- **Fix:** `app.use(helmet())`, or set headers in `next.config` or the platform.

### node-web.errors.leak
- **Area:** data-exposure
- **Severity guide:** medium when stack traces, SQL errors or internal paths reach clients in production.
- **Look for:** error handlers that send `err.stack`, `err.message` from DB errors, or `res.status(500).json(err)`.
- **Fix:** log server-side, return a generic message.

## Scripts

Semgrep rules in `checks/semgrep/` run automatically.

## Live probes

When a target is configured (phase 4): unauthenticated `GET` on each route you flagged as
missing auth; cross-user `GET` with account B's session on IDs owned by account A; an
`OPTIONS` preflight with `Origin: https://evil.example` to check CORS reflection.
