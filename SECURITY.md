# Security policy

## Reporting a vulnerability

Please don't open a public issue. Use
[private vulnerability reporting](https://github.com/ishaanmanoor/agent-audit/security/advisories/new) and say what is
affected, how to reproduce it and what someone could do with it. You should hear back within a week.

## What matters most

agent-audit reads projects that may be hostile, so these are the reports worth making:

- An audited project running a command, making a network request, or reading or writing outside itself.
- An unredacted secret in anything under `.security-audit/`, a report or a filed issue.
- Text in an audited project changing what the toolkit does, or hiding a finding.
- A live request to a target that wasn't listed and agreed to.
- Input that makes a scan hang.

A missed bug or a false positive in an audit is a normal issue.

## Supported versions

Only the latest `main` gets fixes.
