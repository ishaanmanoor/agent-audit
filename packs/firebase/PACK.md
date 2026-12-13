---
name: firebase
description: Firebase Security Rules, client and Admin SDK boundaries, and Cloud Functions authorization.
detect:
  dependencies: [firebase, firebase-admin, firebase-functions, "@firebase/app", "@firebase/firestore", "@firebase/database", "@firebase/storage"]
  files: [firebase.json, firestore.rules, storage.rules, database.rules.json]
---

# Firebase pack

## Threat model

Firebase clients can reach Firestore, Realtime Database and Cloud Storage directly. Security Rules are the access-control boundary for those requests. Cloud Functions and Admin SDK code run with elevated privileges and need their own authentication and authorization checks.

## Checks

### firebase.rules.access
- **Area:** access-control
- **Severity guide:** critical when a rule grants public writes or lets any signed-in user read or change another user's data.
- **Look for:** read and write grants whose only condition is true or request.auth != null; parent matches that grant access through recursive wildcards; rules that check request.auth.uid against a path or stored owner field; and the effective rule after all parent matches are combined.
- **Not a finding when:** public access is intentional for a read-only catalog, or a write and private read require the caller's verified identity to match the resource owner or an explicitly authorized custom claim.
- **Fix:** scope each operation to the resource owner and check privileged claims from the verified token.

### firebase.rules.realtime-database
- **Area:** access-control
- **Severity guide:** high when root-level .read or .write rules expose records across users.
- **Look for:** inherited .read and .write grants, especially true or auth != null at the database root; compare auth.uid with the record path and verify child rules do not rely on a parent grant that already permits access.
- **Not a finding when:** each user's records are scoped beneath their verified uid and the parent does not grant broader access.

### firebase.rules.expiring-access
- **Area:** availability
- **Severity guide:** low when an expired test-mode date now denies all access and causes an application outage; reassess if another match still grants access.
- **Look for:** request.time comparisons against fixed dates, including dates that have passed, and confirm the deployed rules file and every overlapping match.
- **Not a finding when:** the expired condition denies access and no other matching rule permits the same request.

### firebase.client.admin-sdk
- **Area:** secrets
- **Severity guide:** critical when Admin SDK code or a service-account private key is bundled into browser code or committed as a credential file.
- **Look for:** firebase-admin imports in client entry points, service-account JSON files, private keys in source, and browser build configuration that includes server modules.
- **Not a finding when:** Admin SDK initialization is confined to a trusted server process and credentials come from the runtime identity or a secret store. Firebase web API keys are identifiers, not service-account credentials; review the rules that protect the data instead.

### firebase.client.trusted-fields
- **Area:** access-control
- **Severity guide:** high when a client can write its own role, admin flag, owner id, tenant id or billing state.
- **Look for:** client writes that include role or ownership fields and rules that permit those fields to change. Check affectedKeys or an explicit field allowlist on updates.
- **Not a finding when:** the client can write only user-editable fields and protected fields are assigned by trusted server code.

### firebase.functions.authorization
- **Area:** access-control
- **Severity guide:** high for callable or HTTP functions that expose private data or state-changing operations without a verified caller and resource-level authorization.
- **Look for:** callable handlers that do not check request.auth (or context.auth in older APIs), HTTP handlers that do not verify the caller's token, and authenticated handlers that skip ownership, tenant or custom-claim checks.
- **Not a finding when:** the operation is intentionally public, or the function verifies identity and then checks ownership or a server-issued custom claim before acting.

## Not a finding

- A Firebase web API key in a browser bundle when access is restricted by correctly scoped Security Rules.
- An expired test-mode date that now denies access, unless another matching rule grants it.
- A callable function that checks request.auth and the required server-issued custom claim before a privileged action.
- An Admin SDK import used only by a trusted server function.

## Review notes

Read firebase.json to identify the exact rules files and targets deployed for every database and bucket. Emulator rules may differ from hosted rules. Evaluate nested and recursive matches together because a broader parent grant can override the apparent intent of a narrower child. For writes, inspect both the rule and the fields the client sends. Treat authentication and authorization as separate checks.

## Semgrep

Rules in checks/semgrep/ flag unconditional and signed-in-only grants, open Realtime Database writes, client role writes, Admin SDK references, service-account private keys and callable handlers whose first action is an unguarded return. Ownership, inherited rule behavior, expired date context and custom-claim policy still need review.
