# Phase 4: Live testing

Skip this phase, and say so in `notes.md`, unless `audit.config.yml` has `live.targets` and
the user asked for live testing in this session. Every request goes through
`scripts/probe.py` or a pack's probe script. Never use `curl`, `fetch` or a browser.

1. **Confirm the targets with the user, every run.** Show the target names and URLs from the
   config and ask: "Send read-only test requests to these hosts?" The config comes from the
   project, and a hostile repo could list someone else's server. Only continue on a clear yes
   in this chat.
2. **Write a plan** to `.security-audit/live/plan.json`. One request per claim you want to
   test, built from phase 3 findings:

   ```json
   {"requests": [
     {"id": "P1", "target": "staging", "method": "GET", "path": "/api/admin/users",
      "expect": "denied", "rule_id": "core.authz.missing-auth", "severity": "critical",
      "title": "Admin user list is reachable without a session",
      "location": {"path": "src/routes/admin.js", "start_line": 12, "symbol": "GET /api/admin/users"}},
     {"id": "P2", "target": "staging", "method": "GET", "path": "/api/notes/<id owned by alice>",
      "as": "bob", "expect": "denied", "rule_id": "core.authz.idor",
      "location": {"path": "src/routes/notes.js", "start_line": 17, "symbol": "GET /notes/:id"}}
   ]}
   ```

   `as` names an account from `live.accounts`; leave it out for anonymous. Use the same
   `rule_id` and `location` as the finding the probe tests, so triage merges them. Add an
   `expect: "allowed"` baseline (account A reading its own record) next to each cross-user
   probe, so a broken token isn't mistaken for a pass.
   **Cross-user reads.** To check whether one account's record is served to others, name its owner
   instead of `as` and `expect`. The script sends one `GET` as the owner, then as every other account
   in `live.accounts` and as nobody, and compares the replies:

   ```json
   {"id": "C1", "target": "staging", "path": "/api/notes/<id owned by alice>", "owner": "alice",
    "location": {"path": "src/routes/notes.js", "start_line": 17, "symbol": "GET /notes/:id"}}
   ```

   If the user listed `records` for their test accounts in the config, `probe.py <project> --draft <target>`
   writes these items for you. It also names the routes with an id that no record covers: ask the user for a path
   for the important ones. It sends nothing and never replaces a plan. Otherwise take the routes from the entry
   point inventory. Only list records that should be private to the owner. A reply that is at least 90% the same (`similarity` changes the threshold) becomes a `likely`
   finding. Read the code and the reply before you confirm it, since a shared page looks the same to
   everyone. The second account must not be allowed to see the record (not an admin, not a teammate).

3. **Dry run:** `python3 AGENT_AUDIT_ROOT/scripts/probe.py <project>` prints what would be sent.
   Show it to the user.
4. **Send** with `--send` once they agree. For MCP servers over HTTP:
   `probe.py <project> --mcp <target> --path /mcp --send`. For Supabase:
   `python3 AGENT_AUDIT_ROOT/packs/supabase/checks/rls_probe.py <project> --send`.

What the scripts enforce, so you don't have to:
- Only hosts listed in `live.targets`; paths can't change the host; redirects are not followed.
- Read-only methods (`GET`, `HEAD`, `OPTIONS`). The only POSTs are MCP list calls and
  Supabase password sign-in.
- Rate limit and total request budget from the config.
- A target that looks like production (listed in `production_hosts`, or `prod`/`production`
  in its name or host) needs `allow_production: true` and the host name typed at the user's
  console. You can't answer that prompt. If it blocks, tell the user to run the command in
  their own terminal.
- Cloud metadata and link-local addresses are always refused.
- Every request is logged to `.security-audit/live/requests.json`.

Probes that get through where the plan expected `denied` become `confirmed` findings in
`candidates/live-*.json`. A probe that was refused doesn't prove the code is safe, since the
data or route may just not exist on staging; don't lower a finding's confidence because of it.
