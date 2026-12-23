---
name: ruby-rails
description: Ruby on Rails applications - controller authorization, strong parameters, injection, serialization, file access, and production configuration.
always: false
detect:
  dependencies: [rails]
  files: [config/application.rb]
---

# Ruby on Rails pack

Rails' framework defaults prevent several common mistakes, but application code can bypass them. Trace routes through controller inheritance and callbacks before deciding whether an action is protected. Check whether records are scoped to the current user or tenant; authentication alone does not prevent IDOR.

Before reporting, check the full `before_action` chain (including concerns and skipped callbacks), Rails' strong-parameter rejection of unpermitted input, default template escaping, and any verified TLS policy at the trusted proxy. A callback named `authenticate_user!` proves authentication, not ownership authorization.

## Checks

### ruby-rails.access.unscoped-find
- **Area:** access-control
- **Severity guide:** high when a request-controlled ID can expose or change another account's record.
- **Look for:** `Model.find(params[:id])` in controller actions. Follow inherited `before_action` callbacks, concerns, authorization policies, and the complete record lookup. Compare the query with a safe `Current.account.records.find(...)` or `current_user.records.find(...)`.
- **Not a finding when:** the lookup is scoped to the authenticated principal, or a policy checks ownership before the record is returned or changed. An inherited authentication callback by itself is not an ownership check.
- **Fix:** find the record through the caller's authorized association or apply an explicit policy before use.

### ruby-rails.access.mass-assignment
- **Area:** access-control
- **Severity guide:** high when request parameters can set roles, ownership, billing, or other protected fields.
- **Look for:** `permit!`, `to_unsafe_h`, or an allowlist that includes protected attributes before `update`, `create`, `new`, or `assign_attributes`.
- **Not a finding when:** unpermitted `ActionController::Parameters` are passed through unchanged; Rails rejects those rather than mass-assigning them.
- **Not a finding when:** the input is passed through a narrow `params.require(...).permit(...)` method and sensitive fields are excluded.
- **Fix:** use a dedicated strong-parameters method with an explicit allowlist.

### ruby-rails.abuse.business-invariants
- **Area:** abuse
- **Severity guide:** medium for bypassing a review or state transition; high when it grants money, access, or a privileged change.
- **Look for:** approval paths that check only the reviewer role, state transitions that can be replayed, and financial limits that compare one request with a total but ignore prior completed actions.
- **Not a finding when:** the actor is separated from the requester, transitions are limited to valid prior states, and cumulative amounts are checked inside a transaction or row lock (`with_lock`, `lock!`, or a conditional `update_all`). Read-check-write without one is `core.abuse.non-atomic-state-change`.
- **Fix:** enforce actor separation and state/value invariants atomically where concurrent requests could otherwise bypass them.

### ruby-rails.injection.sql-interpolation
- **Area:** injection
- **Severity guide:** high when request data is interpolated into SQL, including `where`, `order`, `find_by_sql`, or connection methods.
- **Look for:** interpolated request parameters in SQL strings and any indirect query construction.
- **Not a finding when:** values use Active Record hash conditions or bind parameters. For dynamic order clauses, map the request value through a fixed allowlist.
- **Fix:** use bind parameters or Active Record conditions.

### ruby-rails.injection.raw-html
- **Area:** injection
- **Severity guide:** high when attacker-controlled text reaches a browser as trusted HTML.
- **Look for:** request values interpolated into strings passed to `html_safe` or `raw`, and request values rendered inline as templates.
- **Not a finding when:** untrusted text is escaped by Rails' normal template rendering or passed through an appropriate sanitizer.
- **Fix:** render text normally; sanitize only when a specific subset of HTML is required.

### ruby-rails.serialization.unsafe-load
- **Area:** injection
- **Severity guide:** critical when an attacker controls data passed to `Marshal.load` or unsafe YAML loading.
- **Look for:** deserialization of cookies, request parameters, uploads, or other data a user can influence.
- **Not a finding when:** the data uses a non-object format such as JSON and is validated against an expected schema.
- **Fix:** use a data-only format and validate its shape and values.

### ruby-rails.files.path-traversal
- **Area:** data-exposure
- **Severity guide:** high when a request can choose a path used by file reads or downloads.
- **Look for:** request values passed to `File.read`, `File.open`, or `send_file`, including values joined to a storage root. Verify canonicalization, authorization, and symlink behavior.
- **Not a finding when:** the application selects a stored object through an authorized association and never accepts an arbitrary filesystem path.
- **Fix:** resolve an authorized record to its server-managed storage path.

### ruby-rails.secrets.hardcoded-production-secret
- **Area:** secrets
- **Severity guide:** high for a live credential committed to application code or production configuration.
- **Look for:** string literals assigned to secret, token, API key, password, or private-key settings in production configuration.
- **Not a finding when:** the value comes from Rails credentials or a secret store, and the repository contains no usable credential.
- **Fix:** load the value from Rails credentials or the deployment's secret manager; rotate any exposed credential.

### ruby-rails.config.production-debug-errors
- **Area:** config
- **Severity guide:** medium to high when production responses expose detailed exception pages or local request data.
- **Look for:** `config.consider_all_requests_local = true` in the production environment.
- **Not a finding when:** the setting is confined to development or test configuration.
- **Fix:** keep detailed local errors disabled in production.

### ruby-rails.config.production-no-ssl
- **Area:** config
- **Severity guide:** medium when production serves authenticated traffic without HTTPS enforcement.
- **Look for:** `config.force_ssl = false` in the production environment and confirm TLS is not enforced at a trusted proxy or load balancer.
- **Not a finding when:** the deployment reliably enforces HTTPS before traffic reaches the app.
- **Fix:** enable Rails SSL enforcement or document and verify the trusted upstream policy.

## Semgrep

Rules in `checks/semgrep/` run automatically when Semgrep is installed. They report recognizable unsafe patterns; trace the surrounding route, callback, policy, model, and deployment configuration before confirming a finding.
