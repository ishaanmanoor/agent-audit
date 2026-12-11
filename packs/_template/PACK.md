---
name: example
description: One line on what stack this pack covers.
always: false
detect:
  dependencies: [example-sdk]
  files: [example.config.json]
  content: ['ExampleClient\(']
---

# Example pack

Copy this folder to `packs/<name>/`, rename `name` above, and fill in the sections.
The front matter is read by `scripts/recon.py`. Keep it to the keys shown.

- `dependencies`: package names from package.json, requirements*.txt, pyproject.toml, go.mod, Gemfile, composer.json or Cargo.toml.
- `files`: globs relative to the project root. A match on any one loads the pack.
- `content`: regexes searched in source files. Keep them specific, they run on every file.
- `always: true` loads the pack on every project (only `core` should do this).

## Threat model

Two or three sentences: who the attacker is for this stack, and what they want.

## Checks

One block per check. The rule id is `<pack>.<group>.<name>`, lowercase.

### example.group.check-name

- **Area:** one of auth, access-control, data-exposure, secrets, dependencies, injection, abuse, config
- **Severity guide:** when it is critical, high, medium, low
- **Look for:** what to grep or read
- **Confirm by:** the code path or probe that turns it into `confirmed`
- **Not a finding when:** the safe patterns that look similar
- **Fix:** the shortest correct fix, with a snippet if it helps

## Scripts

List anything in `checks/` and the exact command to run it. Scripts print candidate
findings as JSON matching `schema/finding.json` to stdout, or write them to the path
given with `--out`.

## Live probes

Optional. Read-only or reversible requests to send through `scripts/probe.py` when a
live target is configured. Say what a vulnerable and a safe response look like.
