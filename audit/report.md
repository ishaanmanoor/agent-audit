# Phase 6: Report

Write `<project>/.security-audit/notes.md` with these sections:

- **Scope:** what you reviewed, any narrowing the user asked for.
- **Not covered:** areas you skipped or skimmed, missing tools, live testing status.
- **Hardening notes:** worthwhile improvements that aren't findings.
- **Questions for the owner:** facts you couldn't verify that would change a finding.

Then:

```sh
python3 AGENT_AUDIT_ROOT/scripts/report.py <project>
```

This writes `security-report.md` (with entry point coverage) and `entry-points.json`. In chat, give the user:

1. One line with counts by severity.
2. A table of critical and high findings: id, title, location, confidence.
3. The number of medium and low findings.
4. The path to the report.
5. The scanners that were missing.
6. Entry point coverage: how many were reviewed and how many were not.

If the user wants SARIF for code scanning, run `python3 AGENT_AUDIT_ROOT/scripts/sarif.py <project>`.
On a public repo add `--max-severity medium`: pull request annotations there are public.

If the user asks for GitHub issues, read `issues.md` first.
