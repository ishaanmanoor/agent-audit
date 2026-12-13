---
name: redis
description: Redis and cache security for key isolation, Lua execution, cache contents, connections and session expiry.
detect:
  dependencies: [redis, ioredis, "@redis/client", bullmq]
  files: [redis.conf, redis, valkey.conf]
---

# Redis and cache pack

## Threat model

Redis often stores data shared by many users and services. A key collision can return one user's data to another, attacker-controlled values can reach Lua or deserializers, and a request handler can expose or delete an entire cache.

## Checks

### redis.key-scope
- **Area:** access-control
- **Severity guide:** high when a cache hit can return another user's or tenant's response.
- **Look for:** per-user keys that omit a trusted user or tenant identifier; request values used directly as keys without a fixed prefix or allowlist; and collisions between sessions, queues and application data.
- **Not a finding when:** the key includes the authenticated tenant or user and resource, and request-selected key segments come from a fixed allowlist.

### redis.lua-and-key-operations
- **Area:** injection
- **Severity guide:** high when request input changes Lua code or a request can enumerate or clear the whole database.
- **Look for:** EVAL or EVALSHA built from input, KEYS * and FLUSHALL/FLUSHDB reachable from request handlers. Pass values through ARGV rather than concatenating Lua source.
- **Not a finding when:** a fixed script receives values through ARGV and cache maintenance uses a bounded prefix or selected keys.

### redis.cached-values
- **Area:** injection
- **Severity guide:** critical for unsafe object deserialization from a key another tenant or service can write.
- **Look for:** pickle.loads, Marshal.load, PHP unserialize and Java or Node object serializers on Redis values. Trace which services can write the key and whether they can control the serialized bytes.
- **Not a finding when:** the cache stores a data-only format such as JSON and the decoded shape is validated before use.

### redis.connection
- **Area:** secrets
- **Severity guide:** high for unauthenticated or plaintext production access; critical for committed Redis credentials.
- **Look for:** redis:// URLs in production, absent ACL credentials, TLS disabled, credentials committed in source, and admin-level ACL users used by the application.
- **Not a finding when:** production uses a secret-provided rediss:// connection, a restricted ACL user and certificate verification.

### redis.session-expiry
- **Area:** session
- **Severity guide:** high when sessions or tokens can remain usable indefinitely after logout or theft.
- **Look for:** session and token values written without an expiry, including code that relies on a separate cleanup job.
- **Not a finding when:** writes set an explicit TTL that matches the session policy and logout deletes the same key.

## Not a finding

- A cache key includes the authenticated tenant or user and a bounded resource identifier.
- A fixed Lua script receives request values through ARGV.
- A request handler scans a narrow application prefix with a bounded result count.
- JSON cache data is shape-checked before it affects authorization or application state.
- Session and token keys have an explicit expiration and are removed on logout.

## Review notes

Trace key construction at every read and write; a safe-looking key at one call site may be shared with another service. Confirm whether a handler is externally reachable before assessing KEYS or flush operations. Verify production Redis settings rather than relying on local defaults. Check TTL behavior across refresh, logout and error paths.

## Semgrep

Rules in checks/semgrep/ flag request-controlled keys, Lua source built with request values, wildcard key enumeration, whole-cache flushes, Redis URLs and missing cache deserialization safeguards covered by core rules. Key ownership and session lifetime still need review in context.
