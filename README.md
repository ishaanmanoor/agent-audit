# agent-audit

A security review that runs inside the coding agent you already use. Open your project in
Claude Code, Codex, Gemini CLI, Kimi Code or Cursor, say "run the security review", and the
agent maps the stack, runs the scanners you have installed, reads the code for what scanners
miss, ranks what it finds and (after you approve) files GitHub issues.

- **No API keys, no hosted service.** It is instructions plus local Python scripts. Your agent
  does the reading on your own plan.
- **One audit, every agent.** The logic lives in [AUDIT.md](AUDIT.md) and [audit/](audit). Each agent gets a thin
  adapter that points at it.
- **Stack packs.** A core pack runs everywhere. Packs for Supabase, MCP servers, Node web,
  Python web, and Ruby on Rails load only when their stack is detected.
- **Safe by default.** Live testing only touches targets you list. Production needs an explicit
  opt-in plus a typed confirmation.
- **Low noise.** Findings are scored on severity and confidence, suspected lows are dropped,
  duplicates merge, and reruns update existing issues instead of opening new ones.

The [documentation](https://ishaanmanoor.github.io/agent-audit/docs.html) covers the same ground as this file in shorter form.

## Setup

You need Python 3.9+ and git. Everything else is optional.

```sh
git clone https://github.com/ishaanmanoor/agent-audit.git
```

Optional scanners. The audit uses whichever are installed and lists the rest in the report.

| Tool | What it finds | Install |
|---|---|---|
| semgrep | risky code patterns | `pipx install semgrep` or `pip install semgrep` |
| gitleaks | secrets, including git history | `brew install gitleaks`, `winget install Gitleaks.Gitleaks`, or a release binary |
| osv-scanner | vulnerable dependencies, any ecosystem | `brew install osv-scanner`, `winget install Google.OSVScanner`, or `go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest` |
| npm audit / pip-audit | fallback dependency checks (pip-audit only checks exact `==` pins, so nothing is installed) | ships with npm / `pip install pip-audit` |
| CodeQL (optional) | cross-file data flow (injection, path traversal) for JS/TS, Python, Ruby; compiled languages only with `scan.py --codeql-build LANG=CMD` | `gh extension install github/gh-codeql`, or the CodeQL bundle from https://github.com/github/codeql-action/releases |
| gh | filing GitHub issues | https://cli.github.com, then `gh auth login` |

When a lockfile marks a vulnerable package as development-only (npm, Pipenv, Composer, older Poetry), osv-scanner
findings say so and rank one level below the advisory's severity, which stays in the title.

## Run it

Pick your agent. Each adapter tells the agent where the toolkit lives and to follow AUDIT.md. Ask for a `quick`,
`standard` (default) or `deep` review, or set `depth` in `audit.config.yml`; the report says which one ran.

### Claude Code

```sh
claude plugin marketplace add ishaanmanoor/agent-audit
claude plugin install agent-audit@agent-audit
```

Then in your project: `/agent-audit:audit` or just "run the security review".

### Codex, Gemini CLI, Kimi Code, Cursor

```sh
cd your-project
python /path/to/agent-audit/scripts/install.py --agent codex     # or gemini, kimi, cursor, all
```

This writes a skill to `.agents/skills/agent-audit/` (Codex, Gemini, Kimi) or a rule and
command to `.cursor/` (Cursor), with the toolkit path filled in. It never overwrites a file it
did not create. Then ask the agent to "run the security review".
See [adapters/README.md](adapters/README.md) for per-agent details and user-wide installs.

### What you get

Everything lands in `.security-audit/` in your project (the installer adds it to `.gitignore`):

- `security-report.md`: ranked findings with impact, reproduction and fix, plus which entry points were reviewed
- `entry-points.json`: every discovered route, action, RPC, job and MCP tool with its review status (from `coverage.json`)
- `findings.json`: the same findings, one object per [schema/finding.json](schema/finding.json)
- `recon.json`, `tools.json`, `raw/`: what was detected, which scanners ran, their raw output
- `findings.sarif` (optional, `scripts/sarif.py`): for GitHub code scanning and other SARIF tools
- CVSS v4.0: the agent can attach a vector and a justification per metric to a high or critical finding. `scripts/lib/cvss.py` validates it and computes the score (never the agent), the report shows it, and SARIF `security-severity` uses it. The severity word still ranks findings; a score two bands away from it is flagged for review.

GitHub issues are only filed after you approve the list in chat, and the first run is a dry
run that shows exactly what would be filed.

## Review only a change

For a branch or pull request, ask the agent to audit only your changes, or run the scripts with
`--diff`:

```sh
python scripts/recon.py <project> --diff          # since the merge base with the default branch
python scripts/recon.py <project> --diff <base>   # or since a branch or commit
```

`scan.py` and `triage.py` then follow it: Semgrep scans the changed files, Gitleaks the commit
range, dependency scanners run only when a manifest or lockfile changed (and report only
advisories the base did not have), and triage keeps findings on changed lines or marked as
introduced by the change. CodeQL and pack scripts still read the whole project; triage filters
them. The report says it is a diff review, so it is not read as a clean full audit.

## Worker models

On a large project the agent can split the reading across subagents. Set `agents.worker_model` in `audit.config.yml`
(for example `haiku`) to run those on a cheaper model, with your session's model as the lead. The lead re-checks every
high and critical worker finding, and the report says which findings came from a worker and which the lead reviewed.
**Don't expect it to save money on a small or medium project.** In two test audits it found the same bugs and cost 13 to 14%
more, because the lead still checks the workers' findings (see [NOTES.md](NOTES.md)). How to choose the model differs per
agent: see [adapters/README.md](adapters/README.md#worker-models).

## GitHub issues

After the report, ask the agent to file issues. It shows a dry run first and files only after
you approve it in chat.

```sh
python scripts/file_issues.py <project>                        # dry run, prints a plan id
python scripts/file_issues.py <project> --apply --plan-id <id> # file exactly that plan
```

Critical and high findings get one issue each; medium and low share one checklist issue.
On public repos, critical and high go to draft security advisories instead. Reruns update,
reopen and close issues by fingerprint, so nothing is filed twice. Needs the
[GitHub CLI](https://cli.github.com) signed in.

## Project rules

The agent can turn a confirmed bug into a Semgrep rule with its own test, in `.security-audit/rules/`.
To keep one, copy both files into the project and commit them:

```sh
mkdir -p .semgrep/agent-audit
cp .security-audit/rules/<id>.* .semgrep/agent-audit/
```

Every scan, including the [CI template](ci/agent-audit-scan.yml), then runs it. A rule that fails its
own test is skipped and named in the report's tool notes. On pull requests CI uses the base branch's
rules, so a PR can't switch one off; a new rule starts working once it is merged.

## Code scanning (SARIF)

```sh
python scripts/sarif.py <project>                      # writes .security-audit/findings.sarif
python scripts/sarif.py <project> --max-severity medium  # leave out critical and high
```

SARIF 2.1.0 with stable rule ids, file locations, severity and a fingerprint per finding.
Messages are redacted again and code snippets, evidence and reproduction steps are left out.
Findings with no file location (live probes against URLs) are left out and counted.

To upload to GitHub code scanning, from a workflow:

```yaml
permissions:
  contents: read
  security-events: write   # the only write permission the upload needs
steps:
  - uses: github/codeql-action/upload-sarif@v3
    with:
      sarif_file: .security-audit/findings.sarif
      category: agent-audit
```

or with a fine-grained token that has only "Code scanning alerts: write" on that repo:
`gh api repos/OWNER/REPO/code-scanning/sarifs -f commit_sha=... -f ref=refs/heads/main -f sarif="$(gzip -c findings.sarif | base64 -w0)"`.

On a public repo, anyone who can read the repo can see code scanning annotations on pull
requests. Upload with `--max-severity medium` there and report critical and high findings
privately (the issue filer uses draft security advisories for them).

## CI (scanner-only)

[ci/agent-audit-scan.yml](ci/agent-audit-scan.yml) is an optional GitHub Actions workflow. Copy it to
`.github/workflows/` in your project. It runs recon, semgrep, gitleaks, osv-scanner, the pack
scripts, triage and the report, then uploads `security-report.md`, `findings.json`,
`findings.sarif`, `tools.json`, `entry-points.json` and `sbom.cdx.json` (CycloneDX SBOM) as a 7-day artifact. The job summary shows counts only.

What it does not do:

- **No agent review.** The report is labelled scanner-only. Access control, business logic and
  other flaws that need reading the code are not covered. Run the full audit with your agent.
- No issue filing, advisories, SARIF upload or live probes. It needs no secrets and has
  `contents: read` only.
- It doesn't fail the build on findings. Add a step that reads `findings.json` if you want a gate.

Pinning: agent-audit is checked out at the commit in `AGENT_AUDIT_REF`, actions are pinned to
SHAs, and gitleaks and osv-scanner downloads are checked against their published SHA-256.
Review and bump these yourself.

Set `AGENT_AUDIT_DIFF: "true"` in the workflow to report only what a pull request introduces.

On a pull request the scan uses the base branch's `audit.config.yml` (or none, if the base has
none), never the PR's own, so a PR cannot widen `exclude` or add `suppress` or `accepted_risks`
entries to hide its findings. Changes to the config only take effect once they are merged, so
review them like code.
On a public repository anyone signed in can download the artifact. gitleaks redacts secrets in it
(the unredacted `raw/` folder is never uploaded), but the findings still describe weaknesses, so
consider a private repository, a `workflow_dispatch`-only trigger, or deleting the upload step.

## Live testing

Off unless `audit.config.yml` lists a target and you ask for it. Copy
[audit.config.example.yml](audit.config.example.yml) into your project and add local or
staging URLs and throwaway test accounts. The agent asks you to confirm the targets, writes a
plan of read-only requests (and race probes, if you allow any) and shows you a dry run before sending anything.

```sh
python scripts/probe.py <project> --draft staging  # write a plan from the `records` of your test accounts
python scripts/probe.py <project>                 # dry run of .security-audit/live/plan.json
python scripts/probe.py <project> --send          # send it
python scripts/probe.py <project> --mcp staging --path /mcp --send   # MCP endpoint without credentials
python packs/supabase/checks/rls_probe.py <project> --send           # Supabase tables as anon and test users
```

With two or more test accounts, a plan item with an `owner` reads that account's record as every other account and
anonymously, and reports replies that match. With a `method` such as `DELETE` it does the same for a write you list in
`live.write_routes`, on staging only, with the owner last. `--draft` writes those items for you and names the routes no record covers.

The scripts only contact hosts in `live.targets`, never follow redirects, send only
`GET`/`HEAD`/`OPTIONS` (plus MCP list calls, Supabase sign-in, and on staging only the writes you list in
`live.write_routes` or `live.race_routes`), apply the rate limit and
request budget, and log every request to `.security-audit/live/requests.json`. A production
target needs `allow_production: true` and you typing its host name at the console.

## Proof-of-concept tests

Off by default. Ask for them, or run `recon.py <project> --poc`, and the agent writes a small test for each confirmed
finding it can reach with the project's own test framework. The test states the correct behaviour, so it fails while
the bug is there and passes once it is fixed. Tests go in `.security-audit/poc/`, and the report links each one.

This runs the project's code on your machine, so only use it on code you trust. `poc: true` in `audit.config.yml` makes
the agent offer it; it still asks you first, because that file belongs to the project.

## Packs

| Pack | Loads when | Covers |
|---|---|---|
| [hosted-backends](packs/hosted-backends/PACK.md) | Appwrite, PocketBase, Convex, Neon or PlanetScale SDKs | service permissions, server credentials, Convex auth and ownership, hosted SQL connection exposure |
| [sql-orm](packs/sql-orm/PACK.md) | SQL drivers, ORM packages or migration folders | SQL parameterization, identifier allowlists, tenant scope, mass assignment, PostgreSQL policies and grants, database TLS and roles |
| [mongodb](packs/mongodb/PACK.md) | MongoDB drivers, Mongoose, pymongo or motor | operator injection, filter validation, ownership, projection, document updates, credentials and TLS |
| [redis](packs/redis/PACK.md) | Redis clients or redis.conf | cache key isolation, Lua and key operations, cached values, connection security, session expiry |
| [core](packs/core/PACK.md) | always | secrets, dependencies, injection, authz, sensitive logging, insecure config, supply-chain risks in npm, Python, Rust, Ruby, PHP and Go manifests |
| [firebase](packs/firebase/PACK.md) | Firebase SDKs, firebase.json or Firebase rules files | Firestore, Realtime Database and Storage rules, server credentials, callable and HTTP function authorization |
| [node-web](packs/node-web/PACK.md) | Express, Next.js, Fastify, Koa, Hono | route auth, middleware order, server actions, CORS, cookies, headers |
| [graphql](packs/graphql/PACK.md) | Apollo Server, graphql-yoga, Strawberry, Graphene | schema and resolver authorization, tenant scope, scalar/input handling, query cost, resolver sinks |
| [supabase](packs/supabase/PACK.md) | supabase-js, `supabase/` folder | RLS, policies, service role key exposure, storage, auth settings, edge functions, RPC |
| [python-web](packs/python-web/PACK.md) | FastAPI, Flask, Django, Starlette | route auth, mass assignment, Django/Flask settings, CSRF, JWT verification, file serving |
| [ruby-rails](packs/ruby-rails/PACK.md) | Rails in Gemfile or `config/application.rb` | controller authorization, strong parameters, SQL/HTML injection, unsafe loading, file access, production settings |
| [laravel](packs/laravel/PACK.md) | `laravel/framework` or `artisan` | route policies, model mass assignment, raw SQL, file downloads, SSRF, debug mode, application keys |
| [oauth-oidc](packs/oauth-oidc/PACK.md) | an OAuth/OIDC client library (openid-client, passport strategies, next-auth, authlib, allauth, omniauth, ...) | redirect URIs, state/nonce/PKCE, token signature, issuer and audience checks, email-based account linking, scopes |
| [browser](packs/browser/PACK.md) | a frontend framework (React, Vue, Svelte, Angular, ...) or `index.html` | DOM XSS sinks and sanitization, `postMessage` origin checks, tokens in web storage, `javascript:` URLs |
| [mobile](packs/mobile/PACK.md) | `react-native` or `expo` dependency, or a Flutter `pubspec.yaml` | secrets built into the app, tokens in plain storage, deep links that act or sign in, WebView bridges, cleartext traffic, OAuth redirects without PKCE |
| [infrastructure](packs/infrastructure/PACK.md) | Dockerfile, Compose, Kubernetes manifests, Terraform `.tf` files | container privileges, host access, public exposure, IAM scope, plaintext secrets, retention |
| [go-web](packs/go-web/PACK.md) | `go.mod`, or a Go router or `net/http` import | missing middleware and owner checks, SQL and file paths built from input, `text/template` in responses, TLS verification off, unpinned JWT algorithms |
| [java-spring](packs/java-spring/PACK.md) | an `org.springframework` import | open paths in filter chains, missing method and owner checks, CSRF off with cookies, JPA queries built from input, Jackson default typing, XML entities, exposed actuator |
| [github-actions](packs/github-actions/PACK.md) | `.github/workflows` | expression injection, pull_request_target with untrusted code, token permissions, unpinned actions, self-hosted runners, coding agents on untrusted events |
| [mcp-server](packs/mcp-server/PACK.md) | MCP SDKs | per-tool auth, argument validation, path traversal, command injection, output leaks, prompt injection |
| [llm-app](packs/llm-app/PACK.md) | Anthropic, OpenAI, Google GenAI, LangChain, LlamaIndex, Vercel AI SDK or LiteLLM packages | model output in code, SQL, HTML and redirects, tool permissions, prompt injection impact, shared caches, client-side keys, spend limits |

Add your own by copying [packs/_template](packs/_template). See [CONTRIBUTING.md](CONTRIBUTING.md).

## Development

```sh
python -m unittest discover -s tests -v      # unit tests, standard library only
AGENT_AUDIT_ONLINE=1 python -m unittest discover -s tests   # also query OSV with the real osv-scanner
python tests/run_e2e.py --agent claude --fixture node-web-app   # full audit on a fixture
```

`run_e2e.py` takes `--agent claude|codex|gemini` and `--fixture node-web-app|python-web-app|python-flask-app|python-django-app|ruby-rails-app|laravel-app|oauth-app|browser-app|graphql-app|infrastructure-app|supabase-app|redis-app|mongodb-app|sql-orm-app|firebase-app|hosted-backends-app|mcp-server-app|llm-app|github-actions-app|fail-open-app|injection-bait-app|java-spring-app|mobile-app|spec-app`.
`--worker-model haiku` asks for cheaper workers and prints the lead's and the workers' tokens apart.
It copies the fixture to a temp dir, runs the agent headless and scores the result against
`tests/expected/<fixture>.json`, which lists the planted bugs and the safe code next to them
that must not be flagged.

Each planted bug has a fair severity range (`min_severity`, and `max_severity`, which defaults to
one level higher) and can set `min_confidence`. A run passes when every required bug is found
and no decoy is flagged. Add `--strict` to also fail when a finding is rated outside its range,
so rating everything critical doesn't pass. To score an existing run:

```sh
python tests/eval_fixture.py <project>/.security-audit/findings.json tests/expected/<fixture>.json [--strict] [--score]
```

`--score` prints one line of JSON (found, decoys, under/over-rated, calibrated, passed) for
comparing agents and releases.

### Live probe against a local staging app

`python tests/staging_check.py` starts a copy of the FastAPI fixture on this machine with a throwaway database and test
accounts, runs the real probe against it, and checks from the server's side that unlisted targets, writes, redirects,
extra requests and production hosts are refused. It removes everything at the end. It needs the fixture's packages; the
top of the file says how to install them into their own environment. Run it after changing `scripts/lib/live.py`.

### Blind audits of other projects

```sh
python tests/run_e2e.py --agent claude --project ../some-app --expected ~/keys/some-app.json [--cleanup]
```

The answer key uses the same format as `tests/expected/` and must sit outside both the project
and this toolkit (the agent can read the toolkit). The project is copied to a temp dir without its
`.git`, `.security-audit/`, `node_modules` or virtualenvs and committed to a fresh repo, so the
original is never modified and its history can't give fixes away. The agent is told not to
install anything, file issues or send live requests. Secrets in the transcript are masked with
the same redaction as findings. The temp copy is kept for inspection unless you pass
`--cleanup`; otherwise delete the printed `aa-e2e-*` folder when done.

### Public vulnerable apps

```sh
python tests/benchmark.py --app nodegoat --agent claude [--cleanup]   # or --app dvpwa
```

This downloads the app at a pinned commit, removes its tutorials, history and comments, and runs the
same blind audit. The app is never installed or run. Answer keys are in `tests/benchmarks/`; the agent gets a
copy of this toolkit without them. Scores are in [NOTES.md](NOTES.md).

## License

MIT
