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

**Cross-user writes (optional, changes data).** To test whether other accounts can change one account's record
on staging, give an `owner` item a `method` (`POST`, `PUT`, `PATCH`, `DELETE`) and, if needed, a `body`. It is
sent signed out, then as every other account, then as the owner.

```json
{"id": "W1", "target": "staging", "method": "DELETE", "path": "/api/notes/<id owned by alice>", "owner": "alice",
 "location": {"path": "src/routes/notes.js", "start_line": 31, "symbol": "DELETE /notes/:id"}}
```

- The owner must list the exact `"DELETE /api/notes/7"` in `live.write_routes` themselves; never add it for
  them. Ask again before sending: show the body and say that it changes or deletes test data.
- Use a throwaway record that only its owner may change. A route that acts on the caller's own data
  (`PATCH /me`, `POST /notes`) works for everyone and proves nothing.
- A 2xx for someone else that looks like the owner's reply makes the finding `likely`. Check the effect with a `GET`
  before you mark it `confirmed`. If the owner's request then fails, the earlier one may already have taken effect.

**Race conditions (optional, changes data).** To test a suspected `core.abuse.non-atomic-state-change`
on staging, add an item with `copies` (2 to 10): that many identical requests are sent at once.

```json
{"id": "R1", "target": "staging", "method": "POST", "path": "/api/wallet/transfer", "as": "alice",
 "copies": 5, "body": {"toUserId": 2, "cents": 500}, "rule_id": "core.abuse.non-atomic-state-change",
 "location": {"path": "src/routes/wallet.js", "start_line": 12, "symbol": "POST /api/wallet/transfer"}}
```

- The owner must list the exact `"POST /api/wallet/transfer"` in `live.race_routes` themselves; never
  add it for them. Ask again before sending: show the body and say that it writes test data.
- Set up the state so that only one copy can legitimately succeed (a balance for one transfer, a fresh
  single-use invite). Use it only where a repeat is refused with a non-2xx status.
- Two or more 2xx replies make the finding `likely`. Check the effect with a `GET` (balance,
  membership count), and only then mark it `confirmed` in `verdicts.json`. One success is `not-shown`, which
  does not prove the code is safe: the copies may not have overlapped. Don't dismiss the finding because of it.
- This is not load testing. Don't repeat a probe to force a result.

What the scripts enforce, so you don't have to:
- Only hosts listed in `live.targets`; paths can't change the host; redirects are not followed.
- Read-only methods (`GET`, `HEAD`, `OPTIONS`). The only POSTs are MCP list calls, Supabase password
  sign-in and the writes above, which need a route listed in `live.write_routes` or `live.race_routes`
  and are refused on anything that looks like production.
- Rate limit and total request budget from the config. Parallel copies go out together, ignoring the
  rate limit, and each counts against the budget.
- A target that looks like production (listed in `production_hosts`, or `prod`/`production`
  in its name or host) needs `allow_production: true` and the host name typed at the user's
  console. You can't answer that prompt. If it blocks, tell the user to run the command in
  their own terminal.
- Cloud metadata and link-local addresses are always refused.
- Every request is logged to `.security-audit/live/requests.json`.

Probes that get through where the plan expected `denied` become `confirmed` findings in
`candidates/live-*.json`. A probe that was refused doesn't prove the code is safe, since the
data or route may just not exist on staging; don't lower a finding's confidence because of it.
