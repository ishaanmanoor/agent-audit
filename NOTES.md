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
| Gemini CLI | not run: needs interactive OAuth login on this machine | - | - |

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

## Open items

- Run Gemini e2e after `gemini` is signed in interactively.
- Try issue filing on a scratch GitHub repo (dry run, apply, rerun, advisory on a public repo).
- Kimi Code and Cursor adapters are untested (not installed here).
- Consider a Python web pack (Django, FastAPI, Flask) next; core covers Python only generically.
