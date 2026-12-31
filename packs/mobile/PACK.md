---
name: mobile
description: Mobile apps (React Native, Expo, Flutter) - token storage, secrets in the bundle, deep links, WebView bridges, cleartext traffic and OAuth redirects.
detect:
  dependencies: [react-native, expo]
  content: ['(?m)^\s+sdk:\s*flutter\s*$', 'package:flutter/']
---

# Mobile pack

## Threat model

Anyone can download the app, unpack it and read every string in it. Other apps and web pages on the phone
can open its links. A lost phone, a backup or malware can read what it keeps in plain storage. The server
sees requests from whoever has the API address, not only from the app, so a rule that only the app
enforces does not exist.

## Checks

### mobile.secrets.in-bundle
- **Area:** secrets
- **Severity guide:** critical for a service-role, admin or cloud key; high for a third-party key that spends money or reads other users' data.
- **Look for:** `EXPO_PUBLIC_*` variables, `extra` in `app.json` or `app.config.*`, `react-native-config`, `--dart-define`, `flutter_dotenv` with `.env` listed under `assets`, and constants in JS or Dart. All of them ship inside the app; Hermes bytecode and Dart obfuscation don't hide strings.
- **Not a finding when:** the key is meant for clients (Supabase anon or publishable, Firebase web config, Stripe `pk_`, a maps key limited to this app) and the server enforces access.
- **Fix:** move the call behind your own server, then rotate the key: older versions of the app still contain it.

### mobile.storage.plain-token
- **Area:** data-exposure
- **Severity guide:** medium; high for a long-lived refresh token or a password. It takes a rooted phone, a backup or physical access.
- **Look for:** session tokens, passwords or keys in `AsyncStorage`, MMKV without `encryptionKey`, `expo-file-system`, `SharedPreferences` or a plain SQLite or Hive file. A client library can do it for you (`storage: AsyncStorage` in an auth client).
- **Not a finding when:** the value goes to `expo-secure-store`, `react-native-keychain` or `flutter_secure_storage`, or only its encryption key does.
- **Fix:** use the Keychain or Keystore through one of those libraries.

### mobile.links.unvalidated
- **Area:** access-control
- **Severity guide:** high when opening a link signs the user into another account, leaks a token or changes data; medium otherwise.
- **Look for:** `Linking.getInitialURL`, `Linking.addEventListener`, `useURL`, `app_links`, `uni_links`, and Expo Router files, each of which is reachable by link. Check what happens with a token, URL, id or amount taken from the link: a session stored from it, a request sent without asking, a redirect target or WebView address.
- **Confirm by:** writing the exact link and following it to the effect.
- **Not a finding when:** the link only opens a screen that loads its data with the user's own session, or the user has to confirm an action whose details are shown.
- **Fix:** treat link values as untrusted input, ask before acting, and match sign-in links to a request the app started.

### mobile.webview.bridge
- **Area:** injection
- **Severity guide:** high when a page the attacker chooses can reach a token or a native function; medium when it can only show content inside the app.
- **Look for:** a WebView whose address comes from a link, a push message or an API, together with `onMessage`, `injectedJavaScript`, `addJavaScriptChannel` or tokens in the headers or page; `originWhitelist={['*']}`; `allowFileAccessFromFileURLs` or `allowUniversalAccessFromFileURLs`.
- **Not a finding when:** the address is fixed, or its scheme and host are compared exactly with a list (not `includes` or `startsWith` without the slash) and every navigation is checked too.
- **Fix:** allow a fixed list of https origins and check the origin of every message.

### mobile.network.cleartext
- **Area:** config
- **Severity guide:** high when sign-in or personal data really goes over `http://`; medium when it is only allowed.
- **Look for:** `NSAllowsArbitraryLoads`, `usesCleartextTraffic`, `cleartextTrafficPermitted` on `base-config`, `http://` API addresses, and code that accepts any certificate (`badCertificateCallback` returning true).
- **Not a finding when:** it only applies to debug builds, or to `localhost` or the emulator's address.
- **Fix:** remove the exception, or limit it to one domain.

### mobile.oauth.redirect
- **Area:** auth
- **Severity guide:** high when a stolen code can be exchanged; medium when another control limits it.
- **Look for:** sign-in that returns to a custom scheme (`myapp://`) without PKCE: `usePKCE: false`, an authorize URL built by hand without `code_challenge`, or `response_type=token`. Any app can register the same scheme and receive the code. Also a client secret in the app, and sign-in inside a WebView.
- **Not a finding when:** PKCE with `S256` is used (the default in `expo-auth-session`, `react-native-app-auth` and `flutter_appauth`).
- **Fix:** turn PKCE on, and prefer https app links or universal links for the redirect.

## Semgrep

Rules in `checks/semgrep/` cover tokens in plain storage, secret-looking names in values that ship with
the app, WebViews that load a variable address with a bridge, cleartext settings and `usePKCE: false`.
Dart and settings files are matched as text. Links need review, and so do server-side rules the app
assumes: read the API it calls with the other packs.
