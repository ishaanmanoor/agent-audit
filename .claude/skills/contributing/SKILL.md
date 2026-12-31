---
name: contributing
description: Use when changing, testing or reviewing THIS repo (the agent-audit toolkit). Not for auditing other projects (that is adapters/).
---

# Work on agent-audit, lean

Open the owning file first. Grep, then read line ranges. Never read scan.py whole.
Owners and invariants: [map.md](map.md) (load on demand).

## Smallest proof

`T="python -m unittest discover -s tests -p"`

| Change | Run |
|---|---|
| pack script or rules | `$T "test_<pack>.py"` (python_web, mcp, supabase, github_actions, ruby_rails, oauth_oidc, browser); new rule packs reuse `tests/pack_fixture.py` |
| recon, scan, deps, codeql, sbom | `$T "test_python_deps.py"`; `$T "test_codeql.py"`; `$T "test_sbom.py"` |
| triage, suppress, run compare | `$T "test_triage.py"`; `$T "test_suppress.py"`; `$T "test_compare.py"` |
| report | `$T "test_ci_template.py"`; `$T "test_suppress.py"`; `$T "test_standards.py"` |
| entry points, coverage | `$T "test_coverage.py"` |
| lib, schema | `$T "test_lib.py"` |
| sarif / issues / live | `$T "test_sarif.py"` / `"test_file_issues.py"` / `"test_live.py"` |
| `AUDIT.md`, `audit/` | `$T "test_playbook.py"` |
| adapters / scorer / e2e runner | `$T "test_adapters.py"` / `"test_eval.py"` / `"test_run_e2e.py"` |

Full suite `$T "test_*.py"` once, before push.

## Quiet

- Tests without `-v`; read only FAIL/ERROR blocks.
- CI: `gh run view <id> --log-failed | grep -iE "error|fail|assert" | head -40`.
- Scanner: print `rule path line` per result, not raw JSON.

## Done

- Stdlib only, Python 3.9+, macOS/Linux/Windows (`encoding="utf-8"`, no shell=True).
- New check: planted bug + safe decoy twin + answer key in `tests/expected/`, never in the fixture.
- Fake secrets only. README pack table, PACK.md, map.md updated if they moved.
- Recheck the issue's acceptance criteria; say which are unmet.
