# Contributing

## Ground rules

- No LLM API calls, no hosted services, no telemetry. The toolkit is instructions plus local scripts.
- Scripts use the Python standard library only (3.9+) and must run on macOS, Linux and Windows.
  No bash-only logic in the core path.
- Keep comments short. Update the README when a command or setup step changes.
- Coding agents: [.claude/skills/contributing/SKILL.md](.claude/skills/contributing/SKILL.md) has the
  repo map and the smallest test for each kind of change (AGENTS.md and CLAUDE.md point to it).
- Every check needs a fixture that proves it fires on the bad code and stays quiet on the safe
  code next to it.

## Add a pack

1. Copy the template:

   ```sh
   cp -r packs/_template packs/firebase
   ```

2. Edit the front matter in `packs/firebase/PACK.md`: set `name`, `description` and the
   `detect` signals. `python scripts/recon.py path/to/a/firebase/app` should now list the pack
   with the reason it loaded.
3. Write the checks. Each one gets a rule id (`firebase.rules.open-read`), an area, a severity
   guide, what to look for, how to confirm it, when it is *not* a finding, and the fix. The
   "not a finding" line is what keeps the noise down, so don't skip it.
4. Optional: add scripts or Semgrep rules under `checks/`.
   - Semgrep rules go in `checks/semgrep/*.yml`. `scripts/scan.py` picks them up for every
     loaded pack. Give each rule `metadata.agent_audit: {area, severity, confidence}`.
   - Scripts take the project path as the first argument and `--out <file>`, and write a JSON
     array of findings that match [schema/finding.json](schema/finding.json).
5. Add a fixture in `tests/fixtures/<pack>-app/` with planted bugs and safe decoys, and the
   answer key in `tests/expected/<pack>-app.json` (kept outside the fixture so the agent can't
   read it). Neutral names and comments only: nothing in the fixture should say "vulnerable".
6. Run the tests and one end-to-end audit:

   ```sh
   python -m unittest discover -s tests -v
   python tests/run_e2e.py --agent claude --fixture firebase-app
   ```

7. Add the pack to the table in the README.

### Expected-file format

```json
{
  "must_find": [
    {"id": "open-read", "path": "firestore.rules", "lines": [4, 6], "area": "access-control", "min_severity": "high"}
  ],
  "must_not_flag": [
    {"id": "scoped-read", "path": "firestore.rules", "lines": [8, 10]}
  ]
}
```

## Add an agent adapter

Adapters live in `adapters/<agent>/`. They hold no audit logic: they tell the agent where the
toolkit is and to follow `AUDIT.md`. Use `{{AGENT_AUDIT_ROOT}}` where the absolute toolkit path
goes; `scripts/install.py` fills it in. `tests/test_adapters.py` checks that every adapter
points at AUDIT.md.

## Commits

One-line imperative messages, small logical commits.

## Branches and pull requests

1. Pick an open issue and comment on it, so two people don't do the same work. For something new, open an issue first.
2. Branch from the latest `main` as `type/short-name`, in lower case with hyphens:

   | Type | For |
   | --- | --- |
   | `feature/` | Something new people can use |
   | `fix/` | A bug |
   | `docs/` | Docs only |
   | `chore/` | Tooling, CI, dependencies, refactors nobody sees |

3. Run the full test suite, then open a pull request against `main` and fill in the template. One issue per pull request.
4. CI has to pass on Linux and Windows. macOS runners are scarce, so macOS is tested apart from the pull request, by
   [macos.yml](.github/workflows/macos.yml): on pushes to `main`, weekly, and when started by hand
   (`gh workflow run macos --ref <branch>`, maintainer only). On your first pull request, CI waits until the
   maintainer has read the change and approved the run.
5. The maintainer reviews and merges. The branch is deleted afterwards.

## AI tools

AI coding tools are welcome. A person is responsible for every change and reads it before it is merged. When a tool
wrote most of a pull request, say so in one line of the description.

## Repository settings (owner)

[.github/rulesets/main.json](.github/rulesets/main.json) is the source of truth for the rules on `main`: no deletion or
force-push, and changes arrive by pull request with CI passing. The required checks are named after the jobs in
`test.yml`, so change both together. To apply an edit, get the id from
`gh api repos/ishaanmanoor/agent-audit/rulesets`, then:

```sh
gh api -X PUT repos/ishaanmanoor/agent-audit/rulesets/<id> --input .github/rulesets/main.json
```
