---
name: laravel
description: Laravel applications - route authorization, mass assignment, injection, file access, outbound requests, and production configuration.
always: false
detect:
  dependencies: [laravel/framework]
  files: [artisan]
---

# Laravel pack

Trace requests from route registration through controller middleware, model binding, policies, and data access. Authentication and authorization are separate checks: a protected route may inherit middleware from a route group or controller, while a valid user may still lack access to a particular model.

## Checks

### laravel.routes.middleware-bypass
- **Area:** access-control
- **Severity guide:** high when a route removes authentication or authorization middleware from a protected operation.
- **Look for:** `withoutMiddleware` calls and route groups that apply `auth`, `can`, or custom permission middleware. Follow route providers and controller middleware before deciding what applies.
- **Not a finding when:** the route is intentionally public, or an equivalent authorization policy still protects the resource.
- **Fix:** keep the required middleware on the route and enforce resource ownership in a policy.

### laravel.access.model-mass-assignment
- **Area:** access-control
- **Severity guide:** high when request data can set roles, ownership, billing, or other protected fields.
- **Look for:** Eloquent models with an empty `$guarded` list used with request-controlled `fill`, `create`, or `update` data. Review `$fillable` and the exact attributes reaching the write.
- **Not a finding when:** only an explicit allowlist of user-editable fields is mass-assigned.
- **Fix:** define a narrow `$fillable` list or pass validated fields from a Form Request.

### laravel.injection.raw-sql
- **Area:** injection
- **Severity guide:** high when request data changes SQL syntax or identifiers.
- **Look for:** request values concatenated into `DB::select`, `DB::statement`, `whereRaw`, or other raw query methods.
- **Not a finding when:** values are passed through bindings. Dynamic column names must also come from a fixed allowlist.
- **Fix:** use query-builder conditions or bound parameters.

### laravel.files.client-path
- **Area:** data-exposure
- **Severity guide:** high when a caller can choose a filesystem path or another tenant's file.
- **Look for:** request values passed to `Storage::download`, `response()->download`, or `File` methods. Trace disk visibility, path normalization, and the policy protecting the stored object.
- **Not a finding when:** an authorized model supplies a server-managed storage path.
- **Fix:** resolve a file record through the caller's authorized relationship, then use its stored path.

### laravel.network.ssrf
- **Area:** abuse
- **Severity guide:** high when a user can make the server request arbitrary hosts or internal addresses.
- **Look for:** request values used as the URL for Laravel's `Http` client, including indirect configuration values. Check redirects, DNS resolution, and private-address blocking.
- **Not a finding when:** the destination is fixed or selected from a strict host allowlist and redirects are constrained.
- **Fix:** use named integrations with fixed origins and validate resolved addresses before sending requests.

### laravel.config.debug-enabled
- **Area:** config
- **Severity guide:** high when production exposes exception details or environment data.
- **Look for:** `APP_DEBUG=true` defaults or production environment values. Confirm how configuration is cached and deployed.
- **Not a finding when:** debug mode is confined to local development and deployment overrides it to false.
- **Fix:** default `APP_DEBUG` to false and set it explicitly in production.

### laravel.secrets.application-key
- **Area:** secrets
- **Severity guide:** critical when a usable `APP_KEY` is committed or has been shared.
- **Look for:** `APP_KEY` values in committed environment files or hard-coded config fallbacks. If exposed, assume encrypted cookies and application data can be forged or decrypted.
- **Not a finding when:** the example value is empty or clearly a nonfunctional placeholder and production injects a secret at deploy time.
- **Fix:** load the key from a secret store and rotate any committed usable key.

### laravel.access.policy-and-business-review
- **Area:** access-control
- **Severity guide:** high for cross-account access or a workflow that grants money or privileges without the required actor and state checks.
- **Look for:** implicit route model binding without a policy, approval by the requester, and financial limits that ignore prior completed actions. Review the whole route-to-policy path and concurrent updates.
- **Not a finding when:** the policy checks ownership, approver and requester differ, and cumulative limits are checked atomically.
- **Fix:** authorize each bound model and enforce business invariants in a transaction.

## Semgrep

Rules in `checks/semgrep/` run automatically when Semgrep is installed. They identify specific unsafe patterns; route inheritance and policy behavior still require tracing the complete application path.
