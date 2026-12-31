# Repo map

- `AUDIT.md`: agent playbook core: ground rules and which `audit/*.md` file each phase reads (`recon`, `diff`, `review`, `live`, `triage`, `poc`, `report`, `issues`). `audit/worker.md`: all a review subagent reads. Size budgets and links: `tests/test_playbook.py`.
- `scripts/recon.py` (1): stack, pack pick, `entry_points`, `entries` (via `lib/coverage.py`). `RUN_STATE` + `fresh_run` = run-state guard (refuses committed `.security-audit/`, archives the previous run).
- `scripts/scan.py` (2): semgrep, osv, gitleaks, codeql, pack scripts -> `.security-audit/candidates/`; `sbom.cdx.json` via `lib/sbom.py` (lockfile parsers, CycloneDX check).
- Worker tiers: `worker_settings`/`needs_lead_review` in `scripts/lib/findings.py`; `candidates/worker-*.json` sets `tier`. `tests/test_workers.py`.
- `scripts/lib/specs.py`: OpenAPI, GraphQL and protobuf auth requirements, linked to recon's routes (`entries[].spec`, `spec_unmatched`). `tests/test_specs.py`.
- `scripts/lib/manifests.py`: direct dependencies and lockfile staleness for `packs/core/checks/supply_chain.py`.
- `scripts/triage.py` (5): validate, fingerprint, merge, suppress and scoped `accepted_risks` (drop or `lower_to`), rank -> `findings.json`; `changes` compares with `previous/` (new, persisting, fixed + fix-check verdicts).
- `scripts/lib/localrules.py`: checks the project's own Semgrep rules for `scan.py` (`local-rules`). `tests/test_local_rules.py`.
- `scripts/brief.py`: one area's entry points and findings, a line each. Its views live in `lib/digest.py`, which recon and scan also print from. `tests/test_brief.py`.
- `scripts/report.py` (6a): `security-report.md`, `entry-points.json` (recon `entries` + reviewer `coverage.json`, merged in `lib/coverage.py`). `sarif.py`: SARIF. Both label findings with OWASP and CWE Top 25 categories from `lib/standards.py` (CWE lookup only, never changes severity). `file_issues.py`: issues and draft advisories (dry run unless `--apply`).
- `scripts/probe.py` + `scripts/lib/live.py` (4): every live request goes through `LiveClient` (allowlist, budget, log). After changing it, run `tests/staging_check.py` too (a real local app; needs the fixture's packages).
- `scripts/lib/diff.py`: diff mode (`recon.py --diff`): merge base, changed hunks, base export; scan.py and triage.py read `recon.json` `diff`. `tests/test_diff.py`.
- `scripts/lib/findings.py`: `validate` (schema), `redact`, `fingerprint`. `lib/cvss.py`: CVSS v4.0 vector parse and score (FIRST reference algorithm; `tests/test_cvss.py` holds FIRST's published examples); triage computes `cvss.score`, `sarif.py` uses it for `security-severity`. Redaction runs on every finding written.
- `scripts/lib/common.py`: paths, config, `iter_files`, safe JSON IO (no writes through symlinks). `lib/miniyaml.py`: stdlib YAML subset.
- `schema/finding.json`: finding contract; change with `lib/findings.py` and tests.
- `packs/<name>/PACK.md`: front matter `detect` decides loading; body is the agent checklist. `checks/semgrep/*.yml` rules need `metadata.agent_audit` and `metadata.cwe` (`tests/test_standards.py` fails without it); `checks/*.py` print schema findings.
- `adapters/`: per-agent instructions, installed by `scripts/install.py`. `ci/agent-audit-scan.yml`: CI template.
- `tests/fixtures/<pack>-app/`: planted bugs + decoys. `tests/expected/<pack>-app.json`: answer key, scored by `tests/eval_fixture.py`; `tests/run_e2e.py` runs a real agent (manual, not CI).

Semgrep rule check (needs semgrep):

```sh
semgrep --config packs/<p>/checks/semgrep tests/fixtures/<p>-app --json -q | python -c "import json,sys;[print(r['check_id'].split('.')[-1],r['path'],r['start']['line']) for r in json.load(sys.stdin)['results']]"
```
