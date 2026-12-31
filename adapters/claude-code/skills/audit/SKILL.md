---
name: audit
description: Security review of the current project with agent-audit. Maps the stack, runs installed scanners (semgrep, gitleaks, osv-scanner), reviews the code for broken access control, injection, leaked secrets and insecure config, ranks findings, writes .security-audit/security-report.md, and files GitHub issues only after the user approves. Use when the user asks for a security review, security audit, vulnerability scan or "is this code secure".
argument-hint: "[path | changes]"
allowed-tools: Read Grep Glob Bash(python3 *) Bash(python *) Bash(git ls-files *) Bash(git diff *) Bash(git log *) Bash(git rev-parse *)
---

# agent-audit

The toolkit root, `AGENT_AUDIT_ROOT`, is four folders above this skill: `${CLAUDE_SKILL_DIR}/../../../..`.
Resolve it to an absolute path first. It contains `AUDIT.md`, `audit/`, `scripts/`, `packs/` and `schema/`.

1. Read `AGENT_AUDIT_ROOT/AUDIT.md` in full and follow it exactly. It says which file in
   `AGENT_AUDIT_ROOT/audit/` to read at the start of each phase. They are the only source of audit logic.
2. Scope requested by the user, if any: $ARGUMENTS
3. Claude Code specifics:
   - Run scripts with `python3`, or `python` on Windows.
   - "Lead and workers" in `audit/review.md` uses the Agent (Task) tool. If recon prints `Workers: model X`, pass X as
     its `model`.
   - Asking for this audit is asking for the subagents in `audit/triage.md`: for each `VERIFY` line, start a
     fresh one with the Agent (Task) tool to disprove that finding, several at once. Skip them only at `quick`
     depth or when the user says so.
   - Write candidates and verdicts with the Write tool, only inside `.security-audit/`.
