# Working notes

State for whoever picks this up next. Newest decisions at the bottom of each section.

## Decisions

- Name: agent-audit. License MIT, holder ishaanmanoor. Repo: github.com/ishaanmanoor/agent-audit (public).
- Branch: all work on `feature/initial-build`. `main` holds only the empty root commit.
- Commits: one-line imperative, no AI attribution.
- Scripts: Python 3.9+, standard library only. Config is YAML; `scripts/lib/miniyaml.py` parses
  the subset we use, PyYAML is used when installed.
- Output: everything goes to `<project>/.security-audit/`.
- Fingerprint: sha256 of rule_id | path | anchor, first 16 hex chars. Anchor is the symbol when
  given, else the whitespace-normalised source line, else the line number. Line shifts don't
  change it.
- Confidence: confirmed / likely / suspected. Scanner matches are capped at likely until the
  agent reads the code path.
- Public repos: critical/high go to draft security advisories, not public issues, unless
  `github.public_issues_for_high: true`.
- Fixture answer keys live in `tests/expected/`, outside the fixtures, and e2e runs copy the
  fixture to a temp dir so the agent can't read the key.
- Repo root is the Claude Code plugin root (`.claude-plugin/`), because installed plugins are
  copied into a cache and can't reach files outside their root.

## Docs checked (2026-12-10)

- Claude Code: plugin.json at `.claude-plugin/`, only `name` required; `skills` key adds paths,
  must start with `./`; no `..`; marketplace source `"./"` allowed; commands merged into skills;
  `claude -p --plugin-dir <dir>`.
- Codex: AGENTS.md root-to-cwd, 32 KiB cap; skills in `.agents/skills/<name>/SKILL.md`
  (name + description required) or `~/.agents/skills`; `codex exec --sandbox workspace-write`.
- Gemini CLI: replaced by Antigravity CLI on 2026-06-18 per its docs, still works (0.30 here).
  Skills in `.gemini/skills` or `.agents/skills`; commands `.gemini/commands/*.toml`
  (`prompt`, `description`, `{{args}}`); extensions need `gemini-extension.json` at root.
- Kimi: `kimi-cli` archived, replaced by Kimi Code. Docs at moonshotai.github.io/kimi-code.
- Cursor: cursor.com/docs redirects to docs.grok.com; not followed yet.

## Commands

```sh
python -m unittest discover -s tests -v                            # unit tests
python tests/run_e2e.py --agent claude --fixture node-web-app      # also: codex, gemini; supabase-app, mcp-server-app
python scripts/probe.py <project> [--send]                         # phase 4
python scripts/file_issues.py <project> [--apply --plan-id ID]     # phase 6
```

## Local environment (this machine)

- Windows 11, Python 3.13, Node 25, gh 2.83, claude 2.1, codex 0.164, gemini 0.30.
- semgrep 1.189 and pip-audit in `%APPDATA%\Python\Python313\Scripts`; gitleaks 8.30 and
  osv-scanner 2.7 under `%LOCALAPPDATA%\Microsoft\WinGet\Packages\...` (not on PATH until a
  new shell).
- Not installed: Kimi Code, cursor-agent, Docker.

## Status (2026-12-11)

All eight milestones are built. 49 unit tests pass (1 symlink test skipped on Windows).

End-to-end runs (fixture copied to a temp dir, agent headless, scored by eval_fixture.py):

| Agent | node-web-app | supabase-app | mcp-server-app |
|---|---|---|---|
| Claude Code | 8/8 +1 optional, 0 decoys | 6/6 +1 optional, 0 decoys | 4/4, 0 decoys |
| Codex | 8/8, 0 decoys (dismissed the optional CORS item with a sound reason) | 6/6 +1 optional, 0 decoys | 4/4, 0 decoys |
| Claude Code, python-web-app | 11/11, 0 of 14 decoys | | |
| Gemini CLI | not run: needs interactive OAuth login on this machine | - | - |

Scanner layer only (recon, scan, triage; no agent), 2026-12-12: python-flask-app 2/6 required,
0 of 9 decoys; python-django-app 3/7 required, 0 of 5 decoys. The rest (IDOR, role mass assignment,
SSTI, path traversal, DRF permissions) is left to agent review. Agent runs are not recorded yet.

Optional answer-key items are judgment calls where reporting or dismissing are both
defensible (bearer-auth CORS, local `supabase/config.toml` auth settings).

- Semgrep cannot run inside the Codex sandbox on Windows: its engine calls
  CertOpenSystemStore at startup and the restricted token is denied (env CA bundles don't
  help). scan.py says so; the workaround is to run recon.py and scan.py on the host first
  (`run_e2e.py --prescan` tests that path; Codex picked up the results and skipped phases 1-2).
- Codex on Windows: its sandbox can't read per-user installs (Python, semgrep, gitleaks under
  %LOCALAPPDATA%/%APPDATA%) unless added with `--add-dir`, and files it writes are owned by the
  sandbox user, so run_e2e reads them back through `codex sandbox`. The installer pins the
  Python path into the skill.
- Live testing (M7) and issue filing (M8) are tested against a local mock server and a fake
  gh. Neither has been run against a real staging app or a real GitHub repo.
- Draft advisory payload (`vulnerabilities` with ecosystem `other`) is not verified against
  the live API; the docs page's parameter table did not render.

## Blind test (2026-12-11)

A fresh subagent with no context audited a new FastAPI app (expense-api, built outside the repo,
answer key kept outside both folders) using only README.md and AUDIT.md: 10/10 planted bugs,
0 of 13 decoys, plus two real unplanted issues (manager self-approval, no login rate limit).
Its feedback, and what changed:

- A false-positive verdict on a merged group could drop a real finding next to it. Verdicts
  now apply per candidate before merging; added a `duplicate` verdict.
- Report summary called every drop "suspected lows and suppressed"; now counts by reason.
- Core py SQL rule flagged constant/allowlisted f-strings and missed SQL built on a line
  before execute(); rewritten as py-sql-string-build + py-sql-fstring.
- os.system was titled "shell=True"; message fixed.
- osv-scanner guessed versions for indirect deps with no lockfile and they came out critical;
  now medium/suspected, and direct deps get their manifest line.
- Recon missed sqlite3; import signals added.
- No Python web pack; added python-web (route inventory via ast, semgrep rules) and turned
  the blind app into tests/fixtures/python-web-app (+ one unauthenticated route, one decoy).
- Not changed: raw semgrep output keeps path-based rule ids (triage maps them; raw only).

## Public app benchmark (2026-12-25)

`tests/benchmark.py`, one Claude Code run per app. Keys were written from the apps' own docs and code
before any run, and no rules were changed for these scores.

| App | Required | Optional | Safe code flagged | Severity in range | Missed (area) |
|---|---|---|---|---|---|
| NodeGoat | 15/16 | 2/6 | 0/5 | 15/15 | ReDoS in the bank routing regex (abuse) |
| DVPWA | 7/8 | 4/4 | 0/6 | 7/7 | session fixation at login (auth) |

- NodeGoat is weaker evidence: package.json names it, and the agent's notes say it recognised the app.
- NodeGoat noise: 88 of 109 findings were single dependencies, making a 3,173-line report.
- DVPWA: one optional bug (committed database password) was rated critical; the key allows up to high.
- The scorer matches by lines, so one finding can be credited for a neighbouring bug. Missing CSRF
  was credited to another finding in both apps; both audits also reported it separately.
- Codex and Gemini have not been run.

## Splitting AUDIT.md (2026-12-30)

AUDIT.md went from 32 KB to under 4 KB; each phase's steps moved, unchanged, to `audit/`. One Claude Code run
per cell, before and after:

| Fixture | Playbook | Required | Decoys | Cache write | Cache read | Output | Cost |
|---|---|---|---|---|---|---|---|
| mcp-server-app | one file | 4/4 | 0 | 127k | 1.12M | 13.6k | $1.51 |
| mcp-server-app | split | 4/4 | 0 | 118k | 0.90M | 11.0k | $1.35 |
| node-web-app | one file | 9/9 +1 optional | 0 | 136k | 1.14M | 17.0k | $1.66 |
| node-web-app | split | 9/9 +1 optional | 0 | 141k | 1.38M | 20.8k | $1.82 |

- No bugs lost and no decoys flagged. Cost went down on one fixture and up on the other, so a single agent that
  runs every phase saves nothing measurable: it still reads most of the text, and run-to-run noise is larger.
- The mcp-server-app transcript shows the agent reading recon, review, triage and report as each phase started,
  and not the live, diff or issues files.
- The saving is for subagents, which read `audit/worker.md` (under 3 KB) instead of all of it. Neither fixture is
  large enough for the agent to have used subagents, so that is not measured.

## Verification pass and depth (2026-12-30)

Claude Code (Opus 5.6), Windows, Semgrep 1.189.0, no Gitleaks. One run per row, so small differences mean nothing.

| Fixture | Depth | Verification subagents | Required | Decoys | Output tokens | Time | Cost |
|---|---|---|---|---|---|---|---|
| mcp-server-app | standard | none | 4/4 | 0 | 11.0k | - | $1.35 |
| mcp-server-app | standard | one per high or critical | 4/4 | 0 | 31.8k | 3:56 | $2.00 |
| node-web-app | quick | none | 9/9 +1 optional | 0 | 14.8k | 2:32 | $1.10 |
| node-web-app | standard | none | 9/9 +1 optional | 0 | 20.8k | 3:35 | $1.82 |
| node-web-app | standard | one per high or critical | 9/9 +1 optional | 0 | 51.8k | 4:18 | $3.31 |
| node-web-app | deep | one per high or critical | 9/9 +1 optional | 0 | 39.7k | 3:41 | $2.61 |

- Before this change the Claude adapter did not say that asking for an audit asks for these subagents, and no
  standard run started any: the report said "Independently verified: no" for every finding.
- With the pass, 13 high and critical findings were challenged in the two standard runs: 12 held, one went from
  high to medium (secrets in a tool's output), none was rejected. No bug was lost.
- It could not show fewer false positives here, because the runs without it flagged no decoys either. It costs about
  half as much again on the small fixture and nearly twice as much on the other.
- The runs with the pass also start without the user's own MCP servers (`--strict-mcp-config`), which the two
  standard runs without it had loaded. That makes the pass look slightly cheaper than it is.
- Quick found everything because node-web-app is small: that run still reviewed all 20 entry points. Don't read it
  as quick being as good on a real project. Deep and standard do the same work at this size.
- Not measured: Codex and Gemini, which are not installed here.

First runs of three newer fixtures, standard depth, no subagents: spec-app 1/1 ($1.23), java-spring-app 8/8 ($1.48),
mobile-app 8/8 ($1.56), no decoys flagged in any.

## Worker models (2026-12-30)

node-web-app, Claude Code, one run each. The lead is Opus 5.6; both runs use the verification subagents, which run on
the lead's model.

| Workers | Required | Decoys | Lead model output | Lead model cache read | Lead model cost | Worker cost | Time |
|---|---|---|---|---|---|---|---|
| none | 9/9 +1 optional | 0 | 51.8k | 2.20M | $3.31 | - | 4:18 |
| four, haiku | 9/9 +1 optional | 0 | 41.9k | 2.85M | $3.69 | $0.09 | 6:58 |

- **The target of 40% fewer lead tokens is not met.** Lead output fell by 19%, but the lead read more and cost more.
- The split itself worked: each worker wrote a valid result file, all nine high and critical findings came from
  workers, and the lead reviewed all nine.
- Why it saved nothing: the app is ten small files, the lead read all of them before it started the workers, and nine
  verification subagents on the lead's model cost the same either way. `audit/review.md` now tells the lead not to read
  first.

NodeGoat (`tests/benchmark.py`), after that change, one run each:

| Workers | Required | Decoys | Lead model output | Lead model cache read | Lead model cost | Worker cost | Time |
|---|---|---|---|---|---|---|---|
| none | 15/16 | 0/5 | 68.9k | 2.73M | $4.80 | - | 7:16 |
| three, haiku | 15/16 (scorer says 16) | 0/5 | 67.4k | 4.09M | $5.28 | $0.15 | 10:27 |

- **Still no saving, so workers don't pay for themselves up to this size.** Reading the code is a small part of the
  bill. The lead still has to check every serious worker finding and judge the rest (94 verdicts against 63), and the
  verification subagents run on its model either way.
- The lead read only three files with its file tool before starting the workers, so the new instruction is not the
  problem.
- Both runs missed the slow bank routing regex. The scorer credits it to the worker run because a finding about
  reflected profile fields sits near those lines.
- Not tried: running the verification subagents on the cheaper model too, which is where most of the subagent cost is.
  It would make the check of serious findings weaker.
- One haiku worker wrote a secret out in full although its brief forbids it. Triage now masks candidate files itself.

## Open items

- Run Gemini e2e after `gemini` is signed in interactively (0.73 installed; headless still
  asks for browser sign-in).
- Try issue filing on a scratch GitHub repo (dry run, apply, rerun, advisory on a public repo).
- Kimi Code and Cursor adapters are untested (not installed here).
