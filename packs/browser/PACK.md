---
name: browser
description: Browser-side code (React, Vue, Svelte, Angular, plain DOM) - DOM XSS sinks and sanitization, postMessage origin checks, tokens in web storage, dangerous URLs.
detect:
  dependencies: [react, react-dom, vue, svelte, "@angular/core", preact, solid-js, lit, jquery, alpinejs, vite, next, nuxt, "@sveltejs/kit", astro]
  files: [index.html]
  pages: true
---

# Browser pack

## Threat model

The attacker controls a URL the victim opens, content another user stores (profiles,
comments, markdown), or a page that frames or opens this app. They want script running in
the victim's session, the victim's tokens, or actions taken as the victim through a
message channel.

## Checks

### browser.dom-xss
- **Area:** injection
- **Severity guide:** high for stored or one-click reflected XSS on an origin that holds a session or tokens; medium when the origin holds nothing.
- **Look for:** `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, jQuery `.html()`/`$(html)`, React `dangerouslySetInnerHTML`, Vue `v-html`, Svelte `{@html}`, Angular `bypassSecurityTrust*` fed by the URL, `event.data`, or user content (markdown renderers such as marked do not sanitize). Also `href`/`src`/`location` set from user data without rejecting `javascript:` URLs (React 18 still renders them), and `eval`/`setTimeout(string)`/`new Function` on such data.
- **Not a finding when:** the value is rendered as text (JSX `{value}`, `textContent`, Vue `{{ }}`, Angular interpolation), passes through `DOMPurify.sanitize`, or is a constant.

### browser.postmessage
- **Area:** access-control (listener) / data-exposure (sender)
- **Severity guide:** high when a message can trigger an authenticated action, change the DOM, or carries a token; low for display-only messages.
- **Look for:** `message` listeners that never compare `event.origin` with an exact trusted origin, or compare it loosely (`endsWith`, `includes`, `indexOf`, unanchored regex, `startsWith` without a trailing `/`); listeners that trust `event.data` to build HTML or URLs; `postMessage(secret, "*")`.
- **Not a finding when:** the listener checks `event.origin === <constant origin>` (and ideally `event.source`) before using the data, and the sender names an exact target origin.

### browser.token-storage
- **Area:** secrets
- **Severity guide:** medium; high when combined with an XSS on the same origin, or for long-lived refresh tokens.
- **Look for:** access, refresh or ID tokens, API keys or session ids in `localStorage`/`sessionStorage`/IndexedDB or non-HttpOnly cookies set from JS; secrets in client bundles (`VITE_*`, `NEXT_PUBLIC_*`, `REACT_APP_*` that are not meant to be public).
- **Not a finding when:** the stored value is a preference, draft or other non-secret data, or the token is short-lived and kept in memory.

### Hardening, not findings
A missing Content-Security-Policy, Trusted Types, SRI or `X-Frame-Options` is not a finding by
itself. Mention it in `notes.md`, or raise severity on a concrete XSS or framing bug it would
have stopped.

## Scripts

None. The Semgrep rules in `checks/semgrep/` run through `scan.py` when this pack is loaded.
Vue `v-html`, Svelte `{@html}`, Angular bypasses and loose origin checks are agent review.
