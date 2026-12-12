---
name: supabase
description: Supabase projects - RLS coverage, permissive policies, service role key exposure, storage buckets, auth settings, edge function auth, security definer RPC.
always: false
detect:
  dependencies: ["@supabase/supabase-js", "@supabase/ssr", "@supabase/auth-helpers-nextjs", "@supabase/auth-helpers-react", supabase, supabase-py]
  files: [supabase/config.toml, supabase/migrations, supabase/functions]
  content: ['SUPABASE_(URL|ANON_KEY|SERVICE_ROLE)', '\.supabase\.co']
scripts: [checks/rls_audit.py]
---

# Supabase pack

## Threat model

The anon key ships in every client, so anyone can call the project's REST (PostgREST),
GraphQL, Storage and RPC endpoints directly. Row Level Security is the only thing standing
between that key and the data. A signed-in user holds a JWT with `role: authenticated` and
can call the same endpoints with any filter. The service role key bypasses RLS entirely.

## What the script does

`checks/rls_audit.py` runs automatically through `scan.py`. It reads `supabase/migrations/*.sql`,
any other `.sql` files and `supabase/config.toml`, replays `create table`, `alter table ... enable
row level security`, `create/drop policy`, `create function`, `create view`, `revoke` and storage
bucket inserts in file order, then reports what is exposed. It also scans source files for
Supabase JWTs and decodes their `role` claim, and reads edge functions and their `verify_jwt`
setting. Re-run it by hand with:

```sh
python3 AGENT_AUDIT_ROOT/packs/supabase/checks/rls_audit.py <project> --out <project>/.security-audit/candidates/pack-supabase-rls_audit.json
python3 AGENT_AUDIT_ROOT/packs/supabase/checks/rls_audit.py <project> --schema-dump schema.sql --out ...
```

A schema dump (`supabase db dump --schema public > schema.sql`) is more accurate than migrations
when the database was changed from the dashboard. Ask the user for one if migrations look
incomplete (tables referenced in code that no migration creates).

Script findings are a starting point: open the SQL and confirm each one.

## Checks

### supabase.rls.disabled
- **Area:** access-control
- **Severity guide:** critical for tables holding user data; high for others. The anon key can read and write every row of a table in an exposed schema (`public` by default, plus `[api].schemas` in config.toml) that has RLS off, unless the grants were revoked.
- **Look for:** tables created in exposed schemas with no `enable row level security` afterwards; `disable row level security` in a later migration; tables created from the dashboard (in a dump but not in migrations).
- **Not a finding when:** `revoke all on table x from anon, authenticated` follows, or the table lives in a schema that is not exposed.
- **Fix:** `alter table public.x enable row level security;` plus policies for the access you want.

### supabase.rls.permissive-policy
- **Area:** access-control
- **Severity guide:** critical when `anon`/`public` can update, delete or insert anything; high when any signed-in user can read or change every row of user-owned data; low for intentionally public read data (catalogs, published posts).
- **Look for:** `using (true)`, `with check (true)`, policies on `public` role, `for all` policies without owner checks, `auth.role() = 'authenticated'` as the only condition, policies that check a column the user can set themselves (`user_id` in `with check` missing on insert/update), `user_metadata` in policies (users can edit it).
- **Fix:** compare with `auth.uid()` (wrapped as `(select auth.uid())` for performance), add `with check` on insert and update.

### supabase.keys.service-role-exposed
- **Area:** secrets
- **Severity guide:** critical in client code, bundles, mobile apps or public repos; high in committed server code.
- **Look for:** JWTs whose payload has `"role": "service_role"`, `sb_secret_` keys, env vars like `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` / `VITE_SUPABASE_SERVICE_ROLE_KEY`, `createClient(url, serviceRoleKey)` in files that run in the browser (`"use client"`, React components, `src/` of a SPA, Expo apps).
- **Not a finding when:** the anon/publishable key (`role: anon`, `sb_publishable_`) is in the client; the service key is read from a non-public env var in server-only code.
- **Fix:** rotate the key in the dashboard (Settings > API), move service-role calls to server code or edge functions.

### supabase.rpc.security-definer
- **Area:** access-control
- **Severity guide:** high when an exposed `security definer` function returns or changes data without checking `auth.uid()`; medium when it lacks `set search_path`.
- **Look for:** `create function` in exposed schemas with `security definer`. Every function in an exposed schema is callable at `/rest/v1/rpc/<name>` by `anon` and `authenticated` unless execute is revoked.
- **Not a finding when:** `revoke execute on function ... from public, anon, authenticated` follows (trigger functions such as `handle_new_user` should do this), or the body checks the caller.
- **Fix:** `security invoker` where possible; otherwise check `auth.uid()`, `set search_path = ''`, and revoke execute from roles that shouldn't call it.

### supabase.view.bypasses-rls
- **Area:** access-control
- **Severity guide:** high when the view exposes rows of an RLS-protected table.
- **Look for:** `create view` in exposed schemas without `with (security_invoker = true)` (views run as their owner and skip RLS by default).
- **Fix:** `create view ... with (security_invoker = true)` or move the view out of exposed schemas.

### supabase.storage.public-bucket
- **Area:** data-exposure
- **Severity guide:** high when the bucket holds private files (invoices, documents, exports, backups); not a finding for avatars or public assets.
- **Look for:** `insert into storage.buckets (..., public) values (..., true)`, policies on `storage.objects` with `using (true)` or only a `bucket_id` check, insert policies without `(storage.foldername(name))[1] = auth.uid()::text`.
- **Fix:** private bucket plus owner-scoped policies and signed URLs.

### supabase.auth.settings
- **Area:** auth
- **Severity guide:** medium for email confirmation disabled on apps where email ownership matters, wildcard redirect URLs on non-local domains, very short minimum passwords; low otherwise.
- **Look for:** `supabase/config.toml`: `[auth.email] enable_confirmations = false`, `[auth] additional_redirect_urls` with broad wildcards (`https://*.vercel.app/**` lets any Vercel app receive tokens), `minimum_password_length` under 8. Remind the user that hosted project settings can differ from config.toml.
- **Fix:** turn on confirmations, list exact redirect URLs.

### supabase.functions.no-auth
- **Area:** access-control
- **Severity guide:** high when an edge function with `verify_jwt = false` uses the service role or returns private data without its own check; low when it is a webhook that verifies a signature.
- **Look for:** `[functions.<name>] verify_jwt = false` in config.toml (or `--no-verify-jwt` in deploy scripts) and the function body: does it call `supabase.auth.getUser(token)` or verify a webhook signature before doing work?
- **Fix:** keep `verify_jwt` on, or verify the caller inside the function.

## Live probes

When `audit.config.yml` has `live.supabase` with a staging URL and anon key, and that URL is
in `live.targets`, run `python3 AGENT_AUDIT_ROOT/packs/supabase/checks/rls_probe.py <project>` (dry
run), then with `--send`. It reads up to 5 rows from every table in the exposed schemas as anon,
and as each account in `live.accounts` that has `email` and `password` (signed in with the
password grant). Rows returned to anon from a table without an explicit public read policy,
and rows owned by another user returned to a test account, become confirmed findings. It never
writes, never calls RPC functions and never touches storage.
