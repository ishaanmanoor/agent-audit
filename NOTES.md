# Working notes

State for whoever picks this up next. Newest decisions at the bottom of each section.

## Decisions

- Name: agent-audit. License MIT, holder ishaanman7898.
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
python -m unittest discover -s tests -v
```

## Local environment (this machine)

- Windows 11, Python 3.13, Node 25, gh 2.83, claude 2.1, codex 0.164, gemini 0.30.
- semgrep 1.189 and pip-audit in `%APPDATA%\Python\Python313\Scripts`; gitleaks 8.30 and
  osv-scanner 2.7 under `%LOCALAPPDATA%\Microsoft\WinGet\Packages\...` (not on PATH until a
  new shell).
- Not installed: Kimi Code, cursor-agent, Docker.

## Status (2026-12-11, stopped at usage limit)

- Done: M1 scaffold, M2 AUDIT.md + core pack + scripts (recon, scan, triage, report),
  node-web pack, node-web fixture + answer key + eval_fixture.py, Claude Code plugin
  (validates with `claude plugin validate .`), tests/run_e2e.py. 18 unit tests pass.
- Hardening after automated review: safe_which (no planted exes), symlink-safe output,
  refuse git-tracked .security-audit, archive previous run, git -c core.fsmonitor=false.
- First Claude e2e run (temp dir aa-e2e-vhsztnx3) found the plugin skill and ran the scanner
  phase, then hit the account usage limit. Scanners alone found 5/9 planted bugs, 0 decoys; the 4
  missed (IDOR, admin no-auth, SSRF, user overexposure) need the agent review phase.
  The full e2e result is still unverified.
- Next: re-run `python tests/run_e2e.py --agent claude --fixture node-web-app` (source the
  PATH for gitleaks/osv first), check whether ${CLAUDE_SKILL_DIR} substitutes in SKILL.md,
  then M4: scripts/install.py + adapters (codex/gemini/kimi via .agents/skills, Cursor rule).
- Kimi Code: reads AGENTS.md (also .kimi-code/AGENTS.md); skills in .agents/skills or
  .kimi-code/skills (name + description required), invoked /skill:<name>; headless `kimi -p`.
- Cursor docs redirect to docs.grok.com; try github.com/cursor/plugins for current format.
- Semgrep's default ignore skips tests/, so pack rules must be checked on a copy of a fixture.

## Open items

- GitHub owner for the public repo: gh is logged in as MeridianAlgo-Developer; the
  ishaanman7898 login has an invalid token.
