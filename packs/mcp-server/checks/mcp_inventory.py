#!/usr/bin/env python3
"""Inventory MCP tools and flag risky handlers.

Usage: python mcp_inventory.py <project> [--out FILE]
Writes findings (schema/finding.json) to --out and the tool table to
<project>/.security-audit/mcp-inventory.json.
"""
import argparse
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
from lib.common import configure_stdout, iter_files, out_dir, read_text, write_json  # noqa: E402

JS_EXT = (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx")

AUTH = re.compile(
    r"requireUser|requireAuth|requireScope|authInfo|getUser\s*\(|verify(Token|Jwt|Session|Access)?\s*\(|"
    r"checkAuth|assertAuth|ensureAuth|authorize\s*\(|isAuthenticated|currentUser|current_user|"
    r"get_current_user|get_access_token|ctx\.(user|auth)|context\.(user|auth)|session\.user|check_permission|"
    r"require_auth|has_permission|assertOwner|ownerId\s*(===|!==|==)|owner_id\s*(===|!==|==)")
SHELL = re.compile(r"\b(exec|execSync)\s*\(|shell\s*:\s*true|shell\s*=\s*True|os\.system\s*\(|os\.popen\s*\(")
FILE = re.compile(r"\bfs(?:\.promises)?\.(readFile|writeFile|readFileSync|writeFileSync|createReadStream|"
                  r"createWriteStream|unlink|rm|readdir|appendFile)\s*\(|\bopen\s*\(|send_file\s*\(|\.read_text\s*\(|\.write_text\s*\(")
CONTAIN = re.compile(r"startsWith\s*\(|realpath|commonpath|is_relative_to|relative_to\s*\(|safe_join|isSafePath|isWithin")
FETCH = re.compile(r"\bfetch\s*\(|axios\.(get|post|request)\s*\(|\bgot\s*\(|requests\.(get|post)\s*\(|httpx\.(get|post)\s*\(|urlopen\s*\(")
ALLOW = re.compile(r"allowlist|allowList|ALLOWED_HOSTS|allowedHosts|allowed_hosts|\.hostname\s*(===|!==)|hostname\s+in\s")
ENV_DUMP = re.compile(r"process\.env\s*[,)}\]]|\.\.\.process\.env|JSON\.stringify\(\s*process\.env|dict\(os\.environ\)|os\.environ\s*[,)}\]]")
REMOTE = re.compile(r"StreamableHTTPServerTransport|SSEServerTransport|McpAgent|transport\s*=\s*['\"](http|sse|streamable-http)|"
                    r"\.run\(\s*transport\s*=\s*['\"](http|sse|streamable-http)|mcp\.run\(.*(http|sse)")


# The same signal appears in PACK.md so recon and direct inventory agree.
RAW_PROTOCOL = re.compile(
    r"(?s)\A(?=.*(?:\bcase\s+|==+\s*)[\x22\x27]tools/list[\x22\x27]|.*[\x22\x27]tools/list[\x22\x27]\s*:)"
    r"(?=.*(?:\bcase\s+|==+\s*)[\x22\x27]tools/call[\x22\x27]|.*[\x22\x27]tools/call[\x22\x27]\s*:)"
)
# Keep quoted strings whole and skip comments so nested JSON schemas or text
# containing a closing brace cannot terminate the outer declaration.
OBJECT_TOKEN = re.compile(
    r'//[^\n]*|/\*.*?\*/|\#[^\n]*|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|'
    r'`(?:\\.|[^`\\])*`|[A-Za-z_$][\w$]*|[{},:]',
    re.S,
)
LITERAL_NAME = re.compile(r"(['\"])([\w.:/-]+)\1")


def raw_tools(text):
    """Find literal name/inputSchema pairs in the same object, in either order."""
    tokens = [m for m in OBJECT_TOKEN.finditer(text) if not m.group().startswith(("//", "/*", "#"))]
    stack = []
    for i, token in enumerate(tokens):
        word = token.group()
        if word == "{":
            stack.append({"start": token.start(), "name": None, "schema": False})
        elif word == "}" and stack:
            obj = stack.pop()
            if obj["name"] and obj["schema"]:
                yield obj["name"], obj["start"]
        elif stack and i > 0 and i + 2 < len(tokens) and tokens[i - 1].group() in ("{", ","):
            key = word.strip("'\"")
            if tokens[i + 1].group() != ":":
                continue
            if key == "name":
                match = LITERAL_NAME.fullmatch(tokens[i + 2].group())
                if match:
                    stack[-1]["name"] = match.group(2)
            elif key == "inputSchema":
                stack[-1]["schema"] = True


def match_paren(text, start):
    """Index just past the ')' matching text[start] == '('. Skips strings and comments."""
    depth, i, n = 0, start, len(text)
    while i < n:
        c = text[i]
        if c in "'\"`":
            q = c
            i += 1
            while i < n and text[i] != q:
                i += 2 if text[i] == "\\" else 1
        elif text.startswith("//", i):
            i = text.find("\n", i)
            i = n if i == -1 else i
            continue
        elif text.startswith("/*", i):
            i = text.find("*/", i)
            i = n if i == -1 else i + 2
            continue
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


def line_at(text, pos):
    return text.count("\n", 0, pos) + 1


def js_tools(text):
    tools = []
    for m in re.finditer(r"\.(registerTool|tool)\s*\(\s*(['\"`])([\w.:/-]+)\2", text):
        start = m.start() + m.group(0).index("(")
        end = match_paren(text, start)
        tools.append((m.group(3), m.start(), end))
    if "CallToolRequestSchema" in text:
        for m in re.finditer(r"case\s+(['\"`])([\w.:/-]+)\1\s*:", text):
            nxt = re.compile(r"\bcase\s+['\"`]|\bdefault\s*:").search(text, m.end())
            tools.append((m.group(2), m.start(), nxt.start() if nxt else len(text)))
    return tools


def py_tools(text):
    tools = []
    lines = text.splitlines(keepends=True)
    offsets = [0]
    for ln in lines:
        offsets.append(offsets[-1] + len(ln))
    for m in re.finditer(r"^([ \t]*)@\w+(?:\.\w+)*\.tool\b[^\n]*\n(?:[ \t]*@[^\n]*\n)*[ \t]*(?:async\s+)?def\s+(\w+)\s*\(", text, re.M):
        indent = len(m.group(1))
        start_line = line_at(text, m.end())
        end = len(text)
        for idx in range(start_line, len(lines)):
            ln = lines[idx]
            if ln.strip() and (len(ln) - len(ln.lstrip())) <= indent and not ln.lstrip().startswith(("#", ")")):
                end = offsets[idx]
                break
        tools.append((m.group(2), m.start(), end))
    return tools


def finding(rule, title, sev, conf, area, path, line, symbol, desc, fix, cwe):
    return {"rule_id": rule, "title": title[:120], "severity": sev, "confidence": conf, "area": area,
            "pack": "mcp-server", "source": "pack-script", "tool": "mcp_inventory", "cwe": [cwe],
            "locations": [{"path": path, "start_line": line, "symbol": symbol}],
            "description": desc, "fix": fix}


def first_line(body, rx, base_line):
    m = rx.search(body)
    return base_line + body.count("\n", 0, m.start()) if m else base_line


def main():
    configure_stdout()
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("project")
    ap.add_argument("--out")
    args = ap.parse_args()
    project = os.path.abspath(args.project)

    inventory, remote_files, unresolved, unresolved_servers = [], [], [], []
    for rpath, apath in iter_files(project, [], source_only=True, max_bytes=800_000):
        if not rpath.endswith(JS_EXT + (".py",)):
            continue
        text = read_text(apath)
        if REMOTE.search(text):
            remote_files.append((rpath, line_at(text, REMOTE.search(text).start())))
        found = py_tools(text) if rpath.endswith(".py") else js_tools(text)
        if RAW_PROTOCOL.search(text):
            declarations = list(raw_tools(text))
            if not declarations and not found:
                unresolved_servers.append(rpath)
                print("mcp_inventory: %s handles MCP but has no literal tool declarations; inspect manually" % rpath,
                      file=sys.stderr)
            seen_names = {name for name, _, _ in found}
            for name, start in declarations:
                if name in seen_names:
                    continue
                seen_names.add(name)
                # A schema tells us the name, not the behavior of its handler.
                unresolved.append({
                    "tool": name, "path": rpath, "line": line_at(text, start),
                    "auth": None, "shell": None, "file": None, "file_contained": None,
                    "fetch": None, "fetch_allowlist": None, "env_dump": None,
                })
        shell = SHELL
        aliases = re.findall(r"(?:const|let|var)\s+(\w+)\s*=\s*(?:util\.)?promisify\(\s*(?:\w+\.)?exec\s*\)", text)
        if aliases:
            shell = re.compile(SHELL.pattern + r"|\b(%s)\s*\(" % "|".join(map(re.escape, aliases)))
        for name, start, end in found:
            body = text[start:end]
            line = line_at(text, start)
            inventory.append({
                "tool": name, "path": rpath, "line": line,
                "auth": bool(AUTH.search(body)),
                "shell": bool(shell.search(body)), "_shell_rx": shell,
                "file": bool(FILE.search(body)), "file_contained": bool(CONTAIN.search(body)),
                "fetch": bool(FETCH.search(body)), "fetch_allowlist": bool(ALLOW.search(body)),
                "env_dump": bool(ENV_DUMP.search(body)),
                "_body": body,
            })

    findings = []
    with_auth = [t for t in inventory if t["auth"]]
    for t in inventory:
        body, sym, p, ln = t.pop("_body"), "tool %s" % t["tool"], t["path"], t["line"]
        shell_rx = t.pop("_shell_rx")
        if with_auth and not t["auth"]:
            findings.append(finding(
                "mcp.auth.per-tool", "MCP tool %s skips the auth check its sibling tools perform" % t["tool"],
                "high", "likely", "access-control", p, ln, sym,
                "%d of %d tools call an auth or ownership check in their handler; %s does not, so any caller that "
                "reaches the server can invoke it." % (len(with_auth), len(inventory), t["tool"]),
                "Call the same auth check at the top of this handler and scope its data to the caller.", "CWE-862"))
        if t["shell"]:
            findings.append(finding(
                "mcp.input.command-injection", "MCP tool %s runs a shell command" % t["tool"], "critical", "suspected",
                "injection", p, first_line(body, shell_rx, ln), sym + " shell",
                "The handler runs a command through a shell. If any tool argument reaches the command string, the model "
                "(or text that steered it) can run arbitrary commands.",
                "Use execFile/spawn with an argument array and allowlisted values.", "CWE-78"))
        if t["file"] and not t["file_contained"]:
            findings.append(finding(
                "mcp.input.path-traversal", "MCP tool %s touches files without a containment check" % t["tool"], "high",
                "suspected", "access-control", p, first_line(body, FILE, ln), sym + " file",
                "The handler reads or writes files and shows no resolve-and-check step, so a path argument like "
                "../../.env may escape the intended folder.",
                "Resolve the path and check it starts with the allowed root plus a separator before using it.", "CWE-22"))
        if t["fetch"] and not t["fetch_allowlist"]:
            findings.append(finding(
                "mcp.input.ssrf", "MCP tool %s fetches URLs without a host allowlist" % t["tool"], "medium", "suspected",
                "injection", p, first_line(body, FETCH, ln), sym + " fetch",
                "The handler makes outbound requests with no visible host allowlist. A URL argument can reach internal "
                "services, and the fetched text flows back into the model as tool output (a prompt injection path).",
                "Allowlist hosts, block private ranges, and mark fetched content as untrusted in the result.", "CWE-918"))
        if t["env_dump"]:
            findings.append(finding(
                "mcp.output.secret-leak", "MCP tool %s returns environment variables" % t["tool"], "high", "likely",
                "data-exposure", p, first_line(body, ENV_DUMP, ln), sym + " env",
                "The handler puts process environment variables into its output, which goes to the model, its "
                "transcripts and logs. Environment variables usually hold API keys and database URLs.",
                "Return only the specific non-secret fields the tool needs.", "CWE-200"))
    if inventory and not with_auth and remote_files:
        rp, ln = remote_files[0]
        findings.append(finding(
            "mcp.auth.per-tool", "Remote MCP server with no visible auth in any tool", "high", "suspected",
            "access-control", rp, ln, "transport",
            "The server uses a network transport and none of its %d tools checks the caller. Unless auth is enforced "
            "in front of the transport, anyone who can reach it can call every tool." % len(inventory),
            "Add bearer/OAuth auth to the transport and read the caller from authInfo in each tool.", "CWE-306"))

    inventory.extend(unresolved)
    report = {"remote_transport": [r[0] for r in remote_files], "tools": inventory}
    if unresolved_servers:
        report["unresolved_servers"] = unresolved_servers
    write_json(os.path.join(out_dir(project), "mcp-inventory.json"), report)
    if args.out:
        write_json(args.out, findings)
    else:
        print(json.dumps(findings, indent=2))
    print("mcp_inventory: %d tools (%d with auth), %d findings" % (len(inventory), len(with_auth), len(findings)),
          file=sys.stderr)
    if unresolved:
        print("mcp_inventory: %d literal declarations have unresolved handlers; inspect manually" % len(unresolved),
              file=sys.stderr)


if __name__ == "__main__":
    main()
