---
name: hosted-backends
description: Appwrite, PocketBase, Convex, Neon and PlanetScale client/server security.
detect:
  dependencies: [appwrite, node-appwrite, pocketbase, convex, "@neondatabase/serverless", "@planetscale/database"]
  files: [appwrite.json, pb_schema.json, convex.json, convex/]
---

# Hosted backends pack

## Threat model

These services expose data through application-specific permission systems or direct client SDKs. A public permission, unauthenticated Convex function or database URL in a browser bundle can bypass the checks an application developer expects the server to perform.

## Checks

### hosted-backends.appwrite
- **Area:** access-control
- **Severity guide:** critical when any visitor can write documents; high when a server API key ships in client code.
- **Look for:** document permissions with write(Role.any()), API keys in browser modules, and server calls that rely on client-supplied user or collection ids.
- **Not a finding when:** writes are limited to the verified user or a server-issued team role, and server API keys stay on the server in a runtime secret source.

### hosted-backends.pocketbase
- **Area:** access-control
- **Severity guide:** critical when an empty collection rule permits public reads or writes; high when repository admin credentials are committed.
- **Look for:** empty listRule, viewRule, createRule, updateRule or deleteRule values; rules that only check @request.auth.id != ""; and admin passwords, tokens or email credentials in source or migration files.
- **Not a finding when:** each collection rule checks the authenticated owner or a server-managed role, and admin credentials are provided only through the deployment environment.

### hosted-backends.convex
- **Area:** access-control
- **Severity guide:** high for public mutations that change records and public queries that return another user's data.
- **Look for:** query and mutation functions that do not check ctx.auth, do not scope records to the authenticated identity, or expose work intended for internalQuery/internalMutation through public query/mutation exports.
- **Not a finding when:** a public function verifies identity and checks ownership or tenant scope before returning or changing data; internal functions are not exported as public endpoints.

### hosted-backends.sql-connections
- **Area:** secrets
- **Severity guide:** critical when database credentials are committed or bundled into browser code.
- **Look for:** Neon and PlanetScale connection URIs in client modules, committed environment files and server bundles. These credentials bypass application-level route authorization.
- **Not a finding when:** the URI is loaded by server-only code from a deployment secret source and is never exposed to the browser.

## Not a finding

- Appwrite client SDK configuration that contains only the public endpoint and project id.
- PocketBase rules scoped to the authenticated record owner.
- Convex public functions that authorize the caller and scope every record to that identity.
- Neon or PlanetScale connections created only in server code from runtime secrets.

## Review notes

Permission semantics differ across services. Check the deployed Appwrite document permissions and PocketBase collection rules, not only a local emulator. Convex authorization is application code, so trace ctx.auth and ownership checks through helper functions. Keep database clients and credentials out of client entry points and generated browser chunks.

## Semgrep

Rules in checks/semgrep/ flag Appwrite write-any permissions and client server keys, empty PocketBase collection rules and committed admin credentials, and database connection URIs. Convex identity and ownership logic remains review-only because a local pattern cannot reliably follow helper-based authorization.
