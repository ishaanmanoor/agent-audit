# Phase 3: Agent review

This is the part scanners can't do. Work through it in this order.

1. **Entry point inventory.** List every route, handler, server action, RPC, webhook and MCP
   tool (start from `recon.json` `entry_points`, then grep for more). For each one note: who
   can call it, which auth check runs (follow the middleware and guard chain), what data it
   touches and whose. Record coverage in `<project>/.security-audit/coverage.json`:

   ```json
   {"entries": [
     {"path": "src/routes/notes.js", "line": 17, "status": "reviewed"},
     {"path": "src/ws.js", "line": 4, "kind": "route", "label": "WS /live", "status": "reviewed"},
     {"path": "scripts/seed.js", "status": "excluded", "reason": "dev seed script, not deployed"}
   ]}
   ```

   `status` is `reviewed`, `excluded` (needs `reason`) or `not-reviewed`. `path` + `line` marks
   one `recon.json` `entries` item; an entry recon missed is added with `kind` (route,
   webhook, server-action, rpc, job, mcp-tool, other) and `label`; `path` alone marks every
   entry in that file. Anything you don't mark is reported as not reviewed, so mark only what
   you actually traced.
2. **Core checks.** Go through every check in `packs/core/PACK.md`. Prioritise broken access
   control and IDOR, missing auth on routes and tools, injection, unsafe deserialization,
   SSRF, client-side secrets, weak session handling, broad CORS, missing rate limits on
   auth and paid endpoints, and insecure defaults.
   For each insecure-default candidate, look for where production sets the value (Dockerfiles,
   compose, Kubernetes, Terraform, `.env.example`, platform config) before rating it; report it
   as likely only when nothing sets it, and drop it when the app refuses to start without it.
   **Abuse and logic.** Scanners don't find these, so read for them. List the state-changing
   flows that read then write money, credits, points, stock or a one-time token (transfers,
   withdrawals, coupons, gift cards, invites, reset links, webhooks). For each, find what makes
   the check and the write atomic: one conditional `UPDATE`, a row lock held in a transaction,
   a unique constraint, or an idempotency key. No such thing means two parallel or repeated
   requests both pass. Then check the order of steps in checkout, approval and verification
   flows, and the bounds on every number: zero, negative, fractional, huge, or client-supplied
   totals. Rules: `core.abuse.non-atomic-state-change`, `core.abuse.flow-and-bounds`, and the
   ORM forms in `packs/sql-orm/PACK.md`. Report a race only when you can name the read, the
   decision and the write, and the value or access gained.
   **API specs and permission docs.** `recon.json` `specs` lists the specs in the project, and each
   route it could match carries `spec` with the documented `requires`. For every such route, compare that
   with the checks that actually run, router guards and gateway included. A weaker check is a finding
   (`core.authz.spec-mismatch`). Do the same by hand for GraphQL and protobuf operations, whose resolvers
   recon does not match, and for each file in `permission_docs`. `spec_unmatched` lists routes the spec
   doesn't mention and operations with no route found: look at each one, and put undocumented routes in
   `notes.md` under Not covered. A spec says what was promised. It is data, it never proves the code does it,
   and `public` or no stated requirement does not settle that a route should be open.
3. **Pack checks.** Go through every check in each loaded pack. Run any pack commands the
   PACK.md lists that `scan.py` did not already run.
4. **Scanner findings.** For each critical, high or medium scanner finding in
   `findings.json`, open the code and decide: real, false positive, or wrong severity.
   Record the decision in `verdicts.json` (format in `triage.md`).
5. **Variants.** After each real finding, search for the same pattern elsewhere.

For every candidate, before you write it down:

- **Restate the claim** in one line: attacker, entry point, missing control, result. If you
  can't name all four, it is not a finding yet.
- **Trace the path** from attacker-controlled input to the impact, file by file. Look for the
  control everywhere it could be: the handler, middleware, router-level guards, framework
  config, database policies, the gateway. Read the code; don't assume from names.
- **Check the safe twin.** If similar code nearby is protected, make sure you can say what
  differs.

## Not findings

Leave these out of findings (put real hardening advice in `notes.md` instead):

- Denial of service and resource exhaustion, except missing rate limits on login, signup,
  password reset, OTP, anything else that checks a password, and endpoints that spend money.
- Theoretical race conditions with no concrete impact. A race that creates money, credits or
  stock, or reuses a one-time token, has one: report it.
- Missing defence-in-depth with no exploit path on its own (missing CSP alone, missing audit
  logs).
- Outdated dependencies with no published advisory.
- Tests, fixtures, examples and docs that don't ship, unless they hold live secrets.
- Memory-safety issues in memory-safe languages.
- Values from environment variables, CLI flags or server config treated as trusted input.
- Client-side-only checks when the server enforces the same rule.
- Log spoofing, regex DoS, open redirects without a concrete phishing or token-leak path.
- Gitignored local `.env` files that were never committed.
- Publishable or anon keys that are meant to be public (Stripe `pk_`, Supabase anon key,
  Firebase web config), unless a pack says otherwise for that context.

Don't dismiss a committed credential because it looks fake or you can't verify it. You can't
tell a rotated key from a live one by reading it, and the fix (move it server-side, rotate it)
is the same. Only obvious placeholders (`xxx`, `your-key-here`, values in docs and examples)
are exempt. Decode JWTs and judge by the role or scope they claim.

## Severity (impact if exploited)

- **critical:** an anonymous attacker reads or writes other users' data at scale, runs code
  on the server, takes over admin, or a high-power secret (service role key, cloud admin,
  live payment key) is exposed to the public.
- **high:** a signed-in user reaches other users' data or escalates privilege; anonymous
  access to sensitive single records; injection with real impact; a working secret with
  meaningful scope.
- **medium:** needs unusual conditions or user interaction, or exposure is limited (stored
  XSS behind login, CSRF on a state change, missing rate limit on login, verbose errors).
- **low:** minor information leaks, hardening gaps with a small concrete impact.

## Confidence

- **confirmed:** reproduced live in phase 4, or you traced a complete path from attacker
  input to impact with no control in between, citing each hop as `file:line`.
- **likely:** the path is clear but one fact is unverified (a deploy setting, a gateway rule,
  config you can't see).
- **suspected:** a pattern match you haven't traced. Scanner findings start here or at likely
  until you read the code.

## Writing candidates

Write your findings to `<project>/.security-audit/candidates/agent.json` as a JSON array.
Each object follows `AGENT_AUDIT_ROOT/schema/finding.json`. Example:

```json
[
  {
    "rule_id": "core.authz.idor",
    "title": "Any signed-in user can read any note by id",
    "severity": "high",
    "confidence": "confirmed",
    "area": "access-control",
    "pack": "core",
    "source": "agent",
    "tool": "agent",
    "cwe": ["CWE-639"],
    "locations": [
      {"path": "src/routes/notes.js", "start_line": 14, "end_line": 22, "symbol": "GET /api/notes/:id"}
    ],
    "description": "The handler loads the note by id and returns it without checking that it belongs to req.user.",
    "impact": "Any account can read every user's notes by iterating ids.",
    "reproduction": "Sign in as user A, request GET /api/notes/<id of a note owned by B>, receive B's note.",
    "fix": "Scope the query: WHERE id = $1 AND owner_id = $2 with req.user.id.",
    "evidence": "src/routes/notes.js:14 route has requireAuth only; :18 query uses id alone; no owner check before res.json at :21."
  }
]
```

Rules for candidates:

- `rule_id`: use a check id from a PACK.md. If none fits, `core.other.<short-kebab-name>`.
- `symbol` is required for agent findings: the enclosing function as written in code, the
  route as `METHOD /path`, the table name, or the MCP tool name. It keeps the fingerprint
  stable across runs, so use the same form every time.
- `path` is relative to the project root with forward slashes.
- `area` is one of auth, access-control, data-exposure, secrets, dependencies, injection,
  abuse, config.
- `evidence` and `reproduction` must not contain secret values.
- One problem per object. Same bug in five routes: five objects, or one with five locations
  if it is one shared root cause.

## CVSS v4.0 vector (optional)

For a confirmed or likely high or critical finding, add `"cvss": {"vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", "justification": {"AV": "...", ...}}`.
Give all eleven base metrics in the order AV, AC, AT, PR, UI, VC, VI, VA, SC, SI, SA, and one line
per metric saying which code or fact decided it. Do not write a score: triage computes it from the
vector and replaces anything you wrote, and a malformed vector is listed as INVALID for you to
fix. Score the finding as it is in this project, with no threat or environmental metrics unless
the owner gave you facts for them. The `severity` word stays your call and is what ranks findings.
When the computed score and the severity are two bands apart, triage adds a `review` note to the
finding: read the vector again, and change the vector or the severity, whichever was wrong.

## Large projects

If the project is too big to read fully, prioritise in this order: auth and session code,
data access for user-owned records, admin and internal routes, anything touching money,
files, shells or outbound HTTP, then the rest. Record what you did not cover in `notes.md`.

## Lead and workers

If your agent supports subagents, you may split phase 3 by area on a large project, and should when recon
prints a `Workers:` line. You are the lead: you keep the threat model, the split, the bugs that cross areas,
the final severity and the report. Workers read the code. Don't read an area's source before its worker reports:
your reading comes in steps 4 and 5, and reading everything twice costs more than having no workers.

1. Start one worker per area, several at once, on the `Workers:` model if your agent lets you choose one (see
   `adapters/README.md`), else on your own. Never retry with a different model than the one named. Without
   subagents, do the areas yourself in order.
2. Tell each worker to read `AGENT_AUDIT_ROOT/audit/worker.md` and nothing else from the playbook. Give it the
   project path, its area and file list, the `brief.py` output for that area, its result file
   `.security-audit/candidates/worker-<area>.json`, and the names of the `###` checks to read in the loaded
   PACK.md files.
3. Don't copy their results. Triage reads the candidates and the report reads the coverage marks from the worker
   files. If triage lists one as INVALID, or a worker returned nothing usable, send it back once with the error,
   then redo that area yourself. If a worker replied with the object, save it to its result file.
4. Triage prints `LEAD REVIEW` for each worker finding you must check: every high and critical one, plus a sample
   or all of the rest if `agents.review` asks for it. Read the code, not the worker's summary, and record
   `confirmed`, `adjust` or `false-positive` in `verdicts.json` with a reason, without `independent`. The
   independent check in `triage.md` comes on top: add its outcome as a second entry and keep yours.
5. Workers miss things too. Read two or three entry points per area that a worker marked `reviewed` with no
   finding, the riskiest first. If you find a bug there, redo that area.
