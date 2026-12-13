---
name: python-web
description: Python web apps (FastAPI, Flask, Django, Starlette) - route auth, mass assignment, Django and Flask settings, CSRF, JWT verification, file serving.
always: false
detect:
  dependencies: [fastapi, flask, django, starlette, litestar, sanic, quart, djangorestframework]
  files: [manage.py]
scripts: [checks/route_inventory.py]
---

# Python web pack

## What the script does

`checks/route_inventory.py` (run by `scan.py`) lists every route it can find: FastAPI and
Starlette decorators (`@app.get`, `@router.post`), Flask (`@app.route`, `@bp.get`) and Django
REST views with `@api_view`. For each it records the file, line, HTTP method, path, whether an
auth dependency or decorator is visible (`Depends(current_user)`, router-level
`dependencies=[...]`, `@login_required`, `@jwt_required`, `permission_classes`), and whether a
FastAPI body parameter is typed as a plain `dict`. It writes the table to
`.security-audit/routes.json` and emits findings for:

- a route with no visible auth when other routes in the same file have it, unless its name
  or path looks public (login, signup, health, webhook, docs);
- a FastAPI handler that takes a raw `dict` body on a write method (mass assignment);
- a login, signup, password reset, OTP or token route with no visible rate limit (no limiter
  decorator, dependency or call, and no app-wide `default_limits`, django-axes or DRF
  `DEFAULT_THROTTLE_RATES`).

Use `routes.json` as your entry-point checklist in phase 3.

## Checks

### python-web.routes.missing-auth
- **Area:** access-control
- **Severity guide:** critical when the route changes data or reads other users' data; high otherwise.
- **Look for:** routes without `Depends(<auth>)`, `Security(...)`, a router or app with `dependencies=[Depends(...)]`, `@login_required`, `LoginRequiredMixin`, DRF `permission_classes` (check `DEFAULT_PERMISSION_CLASSES` in settings; `AllowAny` is the DRF default).
- **Not a finding when:** the route is meant to be public and returns nothing private.

### python-web.authz.idor
- **Area:** access-control
- **Severity guide:** high.
- **Look for:** `get(id)`, `filter(id=...)`, `WHERE id = ?` on user-owned data without the caller's id in the query or a check afterwards. Compare sibling routes: if delete checks the owner and get doesn't, that's the bug.

### python-web.authz.self-approval
- **Area:** access-control
- **Severity guide:** medium when a reviewer can approve their own request (expenses, refunds, access requests, deploys, pull-style reviews); high when it moves money or grants privileges with no second check.
- **Look for:** approve/reject/review/sign-off handlers gated only by a role (`require_manager`, `is_staff`, `has_perm`) that never compare the actor with the resource's owner or requester (`owner_id`, `requested_by`, `created_by`). Read the UPDATE: if it sets `approved_by` without a `WHERE owner_id != ?` or an earlier check, a manager can file and approve their own.
- **Not a finding when:** the handler refuses `row.owner_id == actor.id`, the query excludes the actor's own rows, a second approver is required, or the role can't create requests at all. A plain role-gated approval of someone else's request is the intended design.

### python-web.abuse.no-rate-limit
- **Area:** abuse
- **Severity guide:** medium for login, OTP/MFA and password reset with no limit; high when there is also no lockout and passwords are weakly hashed or short codes (4-6 digits) can be guessed; low for signup or email-sending routes (spam, enumeration).
- **Look for:** credential and account routes (login, token issuance, OTP verify, password reset, signup, magic links) with no slowapi `@limiter.limit`, Flask-Limiter, `fastapi-limiter` `RateLimiter` dependency, django-axes, django-ratelimit or DRF throttle classes, and no lockout counter in the handler.
- **Upstream limits:** before reporting, check for a limit outside the app: nginx `limit_req`, Cloudflare/AWS WAF rate rules, API gateway usage plans, an auth provider (Auth0, Cognito, Supabase Auth) doing the login. If the deploy config or docs show one, it's not a finding; if you can't see the deploy, report it as suspected and say what to check.
- **Not a finding when:** an effective limit applies per account or per IP, including an in-handler counter with a lockout window. An in-memory limiter is still a limit; mention multi-worker gaps as a note, not a finding.

### python-web.mass-assignment
- **Area:** access-control
- **Severity guide:** critical when a user can set `role`, `is_admin`, `is_staff`, `owner_id`, `balance` or similar on themselves.
- **Look for:** FastAPI params typed `dict`/`Dict`; `Model(**request.json)`, `Model.objects.create(**request.data)`, `setattr` loops over request keys, `UPDATE ... SET {k} = ?` built from request keys (also SQL injection through column names), DRF serializers with `fields = "__all__"` on user models, Pydantic models with `extra = "allow"` fed into updates.
- **Fix:** an explicit Pydantic model or serializer field list.

### python-web.django.settings
- **Area:** config
- **Severity guide:** high for `DEBUG = True` or a hardcoded `SECRET_KEY` in production settings; medium for `ALLOWED_HOSTS = ["*"]`, missing `SESSION_COOKIE_SECURE`/`CSRF_COOKIE_SECURE`.
- **Not a finding when:** the file is clearly dev-only (`settings/dev.py`, `local.py`) and not imported by production.

### python-web.flask.secret-key
- **Area:** secrets
- **Severity guide:** high. A known `SECRET_KEY` lets anyone forge Flask session cookies.

### python-web.csrf
- **Area:** auth
- **Not a finding when:** the endpoint authenticates with a bearer header only, or it is a webhook that verifies an HMAC signature (`hmac.compare_digest`) before acting; the Semgrep rule skips those.
- **Not a finding when:** the endpoint authenticates with a bearer header only.

### python-web.jwt.unverified
- **Area:** auth
- **Severity guide:** critical.
- **Look for:** `jwt.decode(..., options={"verify_signature": False})`, `algorithms` including `none`, decoding without `algorithms=`, python-jose `jwt.get_unverified_claims` used for auth decisions.

### python-web.files.unsafe-serve
- **Area:** access-control
- **Severity guide:** high.
- **Look for:** `FileResponse`, `send_file`, `open()` with a path joined from a request value without `realpath` plus a prefix check (`send_from_directory` and `safe_join` are fine). Path params in FastAPI can't contain `/` by default but can contain `\` and `..`-style segments on Windows hosts, and `{name:path}` allows anything.

### python-web.passwords.weak-hash
- **Area:** auth
- **Severity guide:** high.
- **Look for:** `hashlib.md5/sha1/sha256` on passwords, unsalted hashes. Fine: `bcrypt`, `argon2`, `passlib` with those schemes, Django's `make_password`, `werkzeug.security.generate_password_hash`.

## Live probes

When a target is configured (phase 4): unauthenticated `GET` on each route the inventory marks
as having no auth; cross-user `GET` with account B on IDs owned by account A; `GET /docs` and
`/openapi.json` to see whether the API schema is public (informational).
