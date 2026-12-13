---
name: mongodb
description: MongoDB and Mongoose security for query construction, ownership, projections, connection settings and document updates.
detect:
  dependencies: [mongodb, mongoose, pymongo, motor]
  files: [mongosh, mongod.conf, mongoose.config.js]
---

# MongoDB pack

## Threat model

MongoDB filters are structured objects. If a caller can supply the filter itself, operators such as $ne can change the query without any SQL syntax. A valid lookup can also cross account boundaries or return fields that should stay private.

## Checks

### mongodb.query.operator-input
- **Area:** injection
- **Severity guide:** high when a caller can add MongoDB operators or change a filter's structure.
- **Look for:** request objects passed to find, findOne, updateOne, deleteMany or similar operations; caller values used as $where, $function, $accumulator, mapReduce or $regex input; Mongoose strictQuery or sanitizeFilter settings disabled.
- **Not a finding when:** a schema validates the request shape and types, a sanitizer such as mongo-sanitize or express-mongo-sanitize removes operator keys, or Mongoose sanitizeFilter is enabled before the filter reaches the database.
- **Fix:** construct filters from validated primitive values. Reject unknown keys and avoid server-side JavaScript operators.

### mongodb.mass-assignment
- **Area:** access-control
- **Severity guide:** high when a caller can change a role, owner, tenant, balance or other server-managed field.
- **Look for:** Model.create(req.body), findByIdAndUpdate(id, req.body), updateOne with $set from the whole request, and model constructors that copy unvalidated request objects.
- **Not a finding when:** the update object is built from an explicit list of user-editable fields.

### mongodb.ownership
- **Area:** access-control
- **Severity guide:** high when one user can read or update another user's document.
- **Look for:** findById or _id-only filters on tenant-owned records. Trace the caller identity and verify the query also constrains ownerId or tenantId.
- **Not a finding when:** the lookup includes the authenticated owner or tenant, or a database layer enforces that scope.

### mongodb.projection
- **Area:** data-exposure
- **Severity guide:** high when responses include password hashes, access tokens, recovery tokens or internal fields.
- **Look for:** complete documents returned from user or account models and object serialization that exposes fields the caller does not need.
- **Not a finding when:** the model excludes sensitive fields by default or the query selects only fields intended for this response.

### mongodb.connection
- **Area:** secrets
- **Severity guide:** critical for committed credentials; high when production connections do not verify TLS.
- **Look for:** MongoDB URIs with usernames and passwords in source, TLS disabled in production settings, and credentials with cluster-wide administrator privileges.
- **Not a finding when:** credentials come from a runtime secret source, the application uses a restricted database role and TLS certificate verification is enabled.

## Not a finding

- A request is parsed by a schema and the query is reconstructed from validated scalar fields.
- A regex search escapes caller input before constructing the pattern and applies a reasonable result limit.
- A document lookup includes the authenticated tenant or owner.
- A response selects public fields or the model excludes secret fields by default.

## Review notes

Check whether the application installs a sanitizer globally and whether it runs before every database operation. Confirm the active Mongoose version and its strictQuery and sanitizeFilter behavior. A safe filter shape does not prove that the requested document belongs to the caller. Review projections at the response boundary, because serializers and populated references can add fields after the query.

## Semgrep

Rules in checks/semgrep/ flag request objects used directly as filters, request-controlled operators and regexes, whole-body model updates, disabled Mongoose query validation, committed MongoDB credentials and disabled TLS. Ownership and response projection need review in context.
