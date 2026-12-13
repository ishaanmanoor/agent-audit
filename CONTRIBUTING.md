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
