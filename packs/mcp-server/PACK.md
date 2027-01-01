---
name: mcp-server
description: MCP servers (TypeScript and Python SDKs, FastMCP, handwritten JSON-RPC) - per-tool auth, argument validation, path traversal, command injection, secrets in tool output, prompt injection paths, rate limits, per-user scoping.
always: false
detect:
  dependencies: ["@modelcontextprotocol/sdk", mcp, fastmcp, mcp-framework, "@modelcontextprotocol/server"]
  content: ['McpServer\(', 'FastMCP\(', '@mcp\.tool', 'registerTool\(', 'CallToolRequestSchema', 'StreamableHTTPServerTransport', 'extends\s+McpAgent', '(?s)\A(?=.*(?:\bcase\s+|==+\s*)[\x22\x27]tools/list[\x22\x27]|.*[\x22\x27]tools/list[\x22\x27]\s*:)(?=.*(?:\bcase\s+|==+\s*)[\x22\x27]tools/call[\x22\x27]|.*[\x22\x27]tools/call[\x22\x27]\s*:)']
scripts: [checks/mcp_inventory.py]
---

# MCP server pack

## Threat model

Every tool is a remote procedure that a model decides to call, with arguments the model
chose, often under the influence of text it read from untrusted places (web pages, emails,
issues, other tools' output). So tool arguments are attacker-controlled input, even when the
human user is trusted. Remote servers (Streamable HTTP, SSE) are also reachable by anyone on
the network: auth must hold on every call, not only at connect time, and each call must be
scoped to the caller's own data.

## What the script does

`checks/mcp_inventory.py` (run by `scan.py`) lists every tool it can find
(`server.tool`, `registerTool`, `CallToolRequestSchema` switch cases, `@mcp.tool`), the file
and line of each handler, whether the handler shows an auth or scoping call, and which risky
sinks it touches (shell, filesystem, outbound fetch, env). It writes the table to
`.security-audit/mcp-inventory.json` and emits findings for:

- tools with no auth call when sibling tools have one (the classic "forgot one tool" bug);
- file, shell and fetch sinks fed by tool arguments with no visible containment check.

Handwritten JSON-RPC servers are also detected when the same source file has branches
or dispatch keys for both `tools/list` and `tools/call`. Literal declarations containing
`name` and `inputSchema` in the same object are listed, but their handler checks remain
unknown (`null`) until the handler can be inspected. Dynamic declarations may require
manual inventory; the script emits a warning and lists the file in `unresolved_servers`
when it cannot resolve any declarations.

Use the inventory as your checklist: open every tool handler and go through the checks below.

## Checks

### mcp.auth.per-tool
- **Area:** access-control
- **Severity guide:** critical when an unauthenticated caller can reach other users' data or destructive actions; high when one tool skips the check its siblings perform.
- **Look for:** remote transports (`StreamableHTTPServerTransport`, `SSEServerTransport`, FastMCP `http`/`sse`, Cloudflare `McpAgent`) and how auth is enforced: transport middleware (`requireBearerAuth`, OAuth provider), then per-tool use of `extra.authInfo` / `ctx` / session user. A token checked only at connect or initialize, then never re-checked or scoped, is a finding when sessions can be reused or IDs guessed.
- **Not a finding when:** stdio servers run by a single local user (the user is the trust boundary), or every tool is wrapped by one guard you can see.
- **Fix:** enforce auth in the transport and read the caller from `authInfo` inside each tool.

### mcp.auth.token-passthrough
- **Area:** auth
- **Severity guide:** high.
- **Look for:** the server forwarding the client's bearer token to an upstream API, or accepting tokens not issued for it (no audience check). The MCP authorization spec forbids token passthrough.
- **Fix:** validate the token's audience, and use separate credentials for upstream calls.

### mcp.scoping.per-user
- **Area:** access-control
- **Severity guide:** high.
- **Look for:** multi-user servers where tools use one global API key, database role or service account and take IDs from arguments without checking that the caller owns them.
- **Fix:** derive the user from auth and filter every query by it.

### mcp.input.validation
- **Area:** injection
- **Severity guide:** medium, or the severity of the sink it guards.
- **Look for:** tools without an input schema, or with schemas that accept anything (`z.any()`, `z.record(z.any())`, untyped `dict`), path or URL arguments typed only as `string`.
- **Fix:** strict schemas (zod, pydantic) with enums, length limits and patterns.

### mcp.input.path-traversal
- **Area:** access-control
- **Severity guide:** high for read, critical for write or delete.
- **Look for:** tool arguments joined into paths (`path.join(base, args.path)`, `open(base / name)`) without resolving and checking containment.
- **Not a finding when:** `path.resolve` + `startsWith(root + path.sep)` (or `realpath` + `commonpath`) runs before the access.
- **Fix:** resolve, then verify the result stays under the allowed root; reject symlinks if writes are allowed.

### mcp.input.command-injection
- **Area:** injection
- **Severity guide:** critical.
- **Look for:** `exec`, `execSync`, `spawn(..., {shell: true})`, `subprocess(..., shell=True)`, `os.system` with tool arguments in the command string; arguments passed to CLIs that accept option-like values (`--output=/etc/...`).
- **Fix:** `execFile`/`spawn` with an argument array, an allowlist of values, `--` before user arguments.

### mcp.input.ssrf
- **Area:** injection
- **Severity guide:** high on cloud hosts or servers with network access to internal services; medium otherwise.
- **Look for:** fetch tools that take any URL.
- **Fix:** allowlist schemes and hosts, block private ranges after resolution.

### mcp.output.secret-leak
- **Area:** data-exposure
- **Severity guide:** high when tool output includes credentials; medium for internal paths or stack traces.
- **Look for:** tools returning `process.env`, `os.environ`, config objects, raw error objects, full DB rows with tokens or hashes, or upstream API responses that echo keys. Tool output goes to the model and often into logs and transcripts.
- **Fix:** return explicit fields only.

### mcp.prompt-injection.untrusted-output
- **Area:** injection
- **Severity guide:** medium; high when the same server exposes tools that write, send or delete (a read tool can steer the model into calling them).
- **Look for:** tools that return text from untrusted sources (web pages, emails, issues, documents, other users' records) without marking it as untrusted data; tool descriptions built from remote data (tool poisoning); servers that mix read-untrusted and destructive tools with no confirmation step.
- **Fix:** label untrusted content in the result, keep destructive tools behind confirmation, separate servers by trust level.

### mcp.abuse.rate-limit
- **Area:** abuse
- **Severity guide:** medium for tools that cost money (LLM calls, SMS, email, paid APIs) or fan out to many requests.
- **Fix:** per-user rate limits and quotas.

### mcp.transport.local-binding
- **Area:** config
- **Severity guide:** medium.
- **Look for:** local HTTP servers bound to `0.0.0.0`, or bound to localhost without `Origin`/`Host` validation (DNS rebinding lets websites call them).
- **Fix:** bind to `127.0.0.1` and validate `Origin` (the TypeScript SDK has `allowedOrigins`/`allowedHosts` options with DNS rebinding protection).

## Live probes

Only for HTTP transports listed in `live.targets`. `scripts/probe.py <project> --mcp <target>
--path /mcp` sends `initialize` and `tools/list` with no token; a successful answer is a
confirmed `mcp.auth.per-tool` finding. For per-user scoping, put `GET` routes the server
exposes in the phase 4 plan. The probe never sends `tools/call`, because a tool's name doesn't
tell you it's read-only.
