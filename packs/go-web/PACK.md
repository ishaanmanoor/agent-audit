---
name: go-web
description: Go web services (net/http, Gin, Echo, chi, Fiber) - route auth, database/sql, templates, file paths, TLS and JWT verification.
detect:
  files: [go.mod]
  content: ['"net/http"', 'github\.com/gin-gonic/gin', 'github\.com/labstack/echo', 'github\.com/go-chi/chi', 'github\.com/gofiber/fiber']
---

# Go web pack

## Threat model

An anonymous or signed-in caller reaches a handler that skips middleware, builds a query or a path from
input, or accepts a token it has not properly verified. Route registration is spread over groups and
sub-routers, so which middleware covers a route has to be read, not assumed.

## Checks

### go-web.authz.missing-middleware
- **Area:** access-control
- **Severity guide:** critical when an anonymous caller changes data or reaches admin actions; high for reading private records.
- **Look for:** routes registered outside the group that carries the auth middleware (`r.Group`, `e.Group`, `chi` `r.Route`/`r.With`, `app.Use` order in Fiber: it only covers routes added after it); with `net/http`, handlers not wrapped by the auth function their neighbours use; `/debug/pprof` served because `net/http/pprof` is imported and the default mux is public.
- **Confirm by:** following the handler chain for that exact method and path.
- **Not a finding when:** the route is meant to be public, or auth is applied to the whole server or at a gateway you can see.
- **Fix:** register the route inside the authenticated group, or wrap the handler.

### go-web.authz.idor
- **Area:** access-control
- **Severity guide:** high; critical for sensitive data or writes at scale.
- **Look for:** a record loaded, changed or deleted by an id from `PathValue`, `Param`, `URLParam` or the query, with no user or tenant condition.
- **Not a finding when:** the query is scoped by the id taken from the verified session, or the record is compared with it before use.
- **Fix:** add the owner to the `WHERE` clause.

### go-web.sql.string-build
- **Area:** injection
- **Severity guide:** critical if reachable without sign-in; high otherwise.
- **Look for:** `fmt.Sprintf` or `+` building the statement for `Query`, `QueryRow`, `Exec` and their `Context` forms, `sqlx`, GORM `Raw`, `Exec`, `Where` and `Order`. Column and direction names cannot be bound, so check `ORDER BY` input.
- **Not a finding when:** values are bound (`$1`, `?`), or the built part comes from a fixed map or was parsed with `strconv`.
- **Fix:** bind values; map identifiers through an allowlist.

### go-web.template.text-for-html
- **Area:** injection
- **Severity guide:** high when other users see the output; medium when only the sender does.
- **Look for:** `text/template`, or `fmt.Fprintf` of HTML, writing input to a response; `html/template` given `template.HTML`, `template.JS` or `template.URL` built from input.
- **Not a finding when:** the page is rendered with `html/template` and plain strings, or the response is not HTML.
- **Fix:** use `html/template`.

### go-web.files.path-traversal
- **Area:** access-control
- **Severity guide:** high for reads, critical for writes.
- **Look for:** input passed to `filepath.Join` and then opened, served, written or removed. `Join` cleans the result but keeps it free to leave the base directory. Also archive entry names when unpacking.
- **Not a finding when:** the name went through `filepath.Base`, `filepath.IsLocal` was checked, the joined path is verified to stay under the base with `filepath.Rel`, or `os.Root` is used.
- **Fix:** reject names that are not local before joining.

### go-web.tls.skip-verify
- **Area:** config
- **Severity guide:** high for calls that carry credentials or payments; medium otherwise.
- **Look for:** `InsecureSkipVerify: true` in production paths.
- **Not a finding when:** it is limited to tests or a local tool, or `VerifyPeerCertificate` or `VerifyConnection` does a real check instead.
- **Fix:** remove it; add the private CA to `RootCAs`.

### go-web.auth.jwt-algorithm
- **Area:** auth
- **Severity guide:** critical when a token can be forged; medium when the algorithm is merely not pinned.
- **Look for:** a `golang-jwt` key function that returns the key without checking `token.Method` and no `jwt.WithValidMethods`; `ParseUnverified` used for decisions; claims used before the error is checked. `golang-jwt` checks that the key's type fits the algorithm, so this is only forgeable when an RSA or ECDSA public key is returned as raw bytes, which an HMAC method accepts as its secret.
- **Not a finding when:** the parser has `jwt.WithValidMethods`, or the key function rejects any other method type.
- **Fix:** `jwt.Parse(raw, keyFunc, jwt.WithValidMethods([]string{"HS256"}))`.

## Semgrep

Rules in `checks/semgrep/` follow request input into SQL text and file paths within one function, and
flag `text/template` output to a response, `InsecureSkipVerify` and key functions that only return a
key. Missing middleware and object ownership need review.
