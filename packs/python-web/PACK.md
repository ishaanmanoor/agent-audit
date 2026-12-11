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
- a FastAPI handler that takes a raw `dict` body on a write method (mass assignment).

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
- **Severity guide:** medium to high for state-changing views with `@csrf_exempt` (Django) or `WTF_CSRF_ENABLED = False` that use cookie sessions.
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
