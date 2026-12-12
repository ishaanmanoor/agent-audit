---
name: github-actions
description: GitHub Actions workflows - token permissions, unpinned third-party actions, expression injection, pull_request_target and workflow_run with untrusted code, secrets reachable from forks, self-hosted runners.
always: false
detect:
  files: [.github/workflows]
scripts: [checks/workflow_audit.py]
---

# GitHub Actions pack

## Threat model

Anyone who can open a pull request, issue or comment on a public repo controls some text and,
for pull requests, some code. The attacker wants that input to run in a context that holds the
repository's secrets or a write token: to push code, publish a release, or steal deploy keys.
A compromised third-party action does the same from the supply chain side.

## What the script does

`checks/workflow_audit.py` (run by `scan.py`) reads every `.github/workflows/*.yml`, writes an
inventory (triggers, permissions, jobs, actions used) to `.security-audit/workflows.json` and
emits candidates for the checks below. It reads YAML only; it never runs a workflow. Review each
candidate: the script can't see repository settings, environments with required reviewers, or
whether a branch is protected.

## Checks

### github-actions.injection.expression
- **Area:** injection
- **Severity guide:** critical when the workflow runs on `pull_request_target`, `issue_comment`, `issues`, `discussion` or `workflow_run` and the job has secrets or a write token; high on those triggers with a read-only token; medium on `pull_request`; low on `push` (the attacker already needs push access).
- **Look for:** `${{ github.event.pull_request.title }}`, `.body`, `head.ref`, `github.head_ref`, `issue.title`, `comment.body`, `head_commit.message`, `workflow_run.head_branch` inside `run:` or `actions/github-script` `script:`.
- **Not a finding when:** the value goes through `env:` and the script uses `"$VAR"`, or the field is not attacker text (`github.event.number`, `pull_request.head.sha`, `github.actor` used only for display).
- **Fix:** `env: { TITLE: ${{ github.event.pull_request.title }} }` and `"$TITLE"` in the script.

### github-actions.untrusted-checkout
- **Area:** injection
- **Severity guide:** critical when secrets are in the job or the token can write; high otherwise.
- **Look for:** `pull_request_target` or `workflow_run` jobs that `actions/checkout` with `ref:` set to the PR head (`pull_request.head.sha`, `head.ref`, `refs/pull/N/merge`, `workflow_run.head_sha`) and then run `npm ci`, `make`, tests, builds or a local action from the checkout.
- **Not a finding when:** the job checks out the base branch (no `ref:`), only reads files as data (no install or build), or runs in an environment with required reviewers that gates outside contributors. Labelers and greeting bots on `pull_request_target` are fine.
- **Fix:** build in a `pull_request` workflow without secrets; do the privileged step in a `workflow_run` job that only downloads artifacts and treats them as untrusted data.

### github-actions.permissions.write-all / github-actions.permissions.missing
- **Area:** config
- **Severity guide:** medium for `write-all` on workflows that pull requests or issues can trigger; low for `write-all` on trusted triggers (push to main, tags, workflow_dispatch) and for a missing permissions block.
- **Not a finding when:** a release or deploy workflow on trusted triggers asks for the specific write scopes it needs (`contents: write` for releases, `pages: write` + `id-token: write` for Pages). That is the intended design.

### github-actions.supply-chain.unpinned-action
- **Area:** dependencies
- **Severity guide:** medium when the job has secrets or a write token, low otherwise.
- **Look for:** `uses: owner/action@v2` or `@main` where owner is not `actions` or `github`.
- **Not a finding when:** pinned to a 40-character commit SHA, a local `./` action, or a `docker://` image by digest. First-party `actions/*` on tags is common practice; mention it only as hardening.

### github-actions.secrets.fork-exposure
- **Area:** secrets
- **Severity guide:** critical when a fork can read the secret (untrusted checkout above, `secrets: inherit` into a reusable workflow that runs PR code, secrets echoed or written to artifacts).
- **Look for:** `secrets.*` in jobs triggered by `pull_request_target`/`workflow_run`, `secrets: inherit`, `ACTIONS_STEP_DEBUG`, `set -x` next to secret env vars, artifacts uploaded from directories that hold credentials.
- **Not a finding when:** the trigger is `pull_request` (GitHub gives fork PRs no secrets) or the job never touches PR-controlled code.

### github-actions.runner.self-hosted-pr
- **Area:** config
- **Severity guide:** medium; high on public repos with no approval for outside contributors.
- **Look for:** `runs-on: self-hosted` (or a self-hosted label) on jobs that pull requests trigger.

## Live probes

None. Workflow behaviour depends on repository settings the audit can't change; list settings
to check in notes.md instead (default token permissions, fork PR approval, environment reviewers).
