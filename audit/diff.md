# Diff review

Run phase 1 as `recon.py <project> --diff` (merge base with the default branch) or
`--diff <base>`. It records the changed files and lines under `diff` in `recon.json`, including
uncommitted and new files; `scan.py` and `triage.py` follow it. Then, in phase 3:

- Read every changed hunk, including removed lines (`git diff <diff.base>`): a deleted guard
  is a finding.
- Follow callers and callees out of the diff as far as needed to judge a hunk.
- Report only what the change introduces or makes reachable. Put older bugs you pass on the
  way in `notes.md`, not in candidates.
- Triage drops findings that don't touch a changed line. When the change causes a problem
  located elsewhere (a removed check exposes an old handler), set
  `"introduced_by_change": true` on your candidate, or add the verdict `introduced` for a
  scanner or pack-script hit, and say in the reason which changed line causes it.
