---
name: llm-app
description: Apps that call LLM APIs - model output reaching code, shell, SQL, HTML or redirects, tool permissions, prompt injection with a concrete impact, shared caches and history, client-side keys, unbounded spend.
detect:
  dependencies: ["@anthropic-ai/sdk", "@anthropic-ai/claude-agent-sdk", anthropic, claude-agent-sdk, openai, openai-agents, "@openai/agents", "@google/genai", google-genai, "@google/generative-ai", google-generativeai, langchain, "@langchain/core", langchain-core, langgraph, "@langchain/langgraph", llamaindex, llama-index, llama-index-core, ai, "@ai-sdk/openai", "@ai-sdk/anthropic", "@ai-sdk/google", litellm]
---

# LLM application pack

## Threat model

The attacker controls text the model reads: a chat message, or an email, document, web page,
ticket or tool result that someone else's session later feeds to it. Assume such text can make
the model say anything and call any tool it has, with any arguments. So model output is untrusted
input, and the model's permissions are the attacker's. A stranger may also just run up the bill.

Prompt injection alone is not a finding. Report what it reaches: a tool call, another tenant's
data, code or markup that runs. Name that impact, and set severity by it. Instructions in the
prompt ("never reveal...", "only use this for...") are not a control.

Follow output across files: from the SDK call, through parsing, to where it is used. For MCP
servers, use the mcp-server pack too.

## Checks

### llm-app.output.code
- **Area:** injection
- **Severity guide:** critical when anyone outside the team can influence the prompt and the code runs on a server; high otherwise.
- **Look for:** model output or tool arguments reaching `eval`, `exec`, `new Function`, `vm`, a shell string, a template engine's source, or a deserializer such as pickle; LangChain `PythonREPLTool`, `ShellTool`, or `allow_dangerous_code=True` outside a sandbox.
- **Not a finding when:** the code runs in an isolated sandbox with no secrets, no network and no other user's files, or the output only selects from a fixed list. Node's `vm` is not a sandbox.

### llm-app.output.sql
- **Area:** injection
- **Severity guide:** critical when it can write, or read other tenants' rows; high otherwise.
- **Look for:** model-written SQL, or identifiers and fragments from the model, run on the app's connection; text-to-SQL chains (`SQLDatabaseChain`, `create_sql_agent`); a prefix check for `SELECT` as the only guard.
- **Not a finding when:** output is passed as bound values, picks a prepared query, or runs under a read-only role that the database itself limits to the caller's rows.

### llm-app.output.html
- **Area:** injection
- **Severity guide:** high when other people's text can reach the prompt or the answer is shown to other users; medium when only the user's own message can.
- **Look for:** replies written with `innerHTML`, `dangerouslySetInnerHTML`, `v-html`, `mark_safe` or `|safe`, including Markdown converted to HTML without a sanitizer; Markdown images and links rendered from replies, which can send conversation text to an attacker's host (report as data-exposure).
- **Not a finding when:** the reply is written as text or sanitized after Markdown conversion, and remote images are blocked or limited to known hosts.

### llm-app.output.url
- **Area:** injection for redirects, abuse for server-side requests
- **Severity guide:** medium for redirects; high for fetches that can reach internal hosts.
- **Look for:** model output used as a redirect target or fetched by the server, including "browse this page" tools without a host allowlist.
- **Not a finding when:** the host is checked against a list, or the output selects from fixed pages.

### llm-app.tools.authorization
- **Area:** access-control
- **Severity guide:** critical when a tool reads or changes other users' or tenants' data, or moves money; high for other actions the user could not do directly.
- **Look for:** tool handlers that use a service credential and take the user, account or record id from the model's arguments; handlers missing the check the matching HTTP route has; one tool set given to every role.
- **Not a finding when:** the handler takes identity from the session, not from arguments, and applies the same check as the route.

### llm-app.prompt-injection
- **Area:** the impact's area: access-control for actions, data-exposure for leaks
- **Severity guide:** follow the impact. High when outside text can trigger a consequential tool call or send private data out without the user approving it; low or no finding when the model can only answer the same person who wrote the text.
- **Look for:** emails, documents, web pages, retrieved chunks or tool results placed in the system prompt, or read in a session that also has private data and a way to send it (mail, HTTP, a public comment, a rendered image).
- **Not a finding when:** the session has no tools and only its reader sees the reply, or each consequential action needs approval that shows its real arguments. Delimiters and warnings in the prompt help but don't count as the fix.

### llm-app.context.isolation
- **Area:** data-exposure
- **Severity guide:** high when one user or tenant can receive another's data; medium for data the provider or a log did not need.
- **Look for:** answers cached by question alone when the prompt held account data; semantic caches and vector searches without a tenant filter; history or memory in a module-level variable or keyed by an id the client sends; secrets or other users' records in the prompt.
- **Not a finding when:** keys and filters include the tenant or user from the session, or the prompt holds only public content.

### llm-app.keys.client
- **Area:** secrets
- **Severity guide:** high.
- **Look for:** provider keys in browser or mobile code: `dangerouslyAllowBrowser: true` with a build-time key, `NEXT_PUBLIC_`, `VITE_` or `EXPO_PUBLIC_` variables holding one, direct calls to a provider from the client.
- **Not a finding when:** users type in their own key, or the client gets a short-lived scoped token from the server.

### llm-app.spend
- **Area:** abuse
- **Severity guide:** high when anyone can call it without signing in; medium when any signed-in user can.
- **Look for:** public endpoints that call a model with no rate limit or quota; caller-chosen model, output limit or message count; agent loops without a step limit; no cap on input size.
- **Not a finding when:** a limit per user or address applies, in the app or in a gateway the repo shows, and output and steps are capped.

## Scripts

None. The Semgrep rules in `checks/semgrep/` run through `scan.py` when this pack is loaded. They
follow the result of an Anthropic, OpenAI, Google, Vercel AI SDK or LiteLLM call to a dangerous use
within one function. LangChain and LlamaIndex calls, tool arguments handled in another function,
and every check on tools, prompts, caches and spend are agent review.
