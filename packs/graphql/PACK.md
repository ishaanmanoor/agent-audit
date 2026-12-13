---
name: graphql
description: GraphQL services in Node.js and Python - schema design, resolver authorization, input coercion, query cost, and resolver data access.
always: false
detect:
  dependencies: [graphql, "@apollo/server", graphql-yoga, strawberry-graphql, graphene, ariadne]
  files: [schema.graphql, schema.gql]
---

# GraphQL services

GraphQL schemas often combine fields backed by different services and access policies. Inventory SDL and code-first types, root and nested resolvers, custom scalars, input objects, schema directives, and context construction. Follow each field to its data source and the authorization check that runs before data is returned or changed.

Authentication in the request context does not establish access to every object. Check that each resolver scopes records using a tenant or principal from verified context, including nested fields, aliases, fragments, and batched operations. Do not accept a tenant identifier from an argument as proof of membership.

Treat introspection as context-dependent. Consider the schema and data exposed, deployment, and access to developer tooling; introspection alone is not a vulnerability.

Estimate query cost across nesting depth, aliases, fragments, list multipliers, expensive resolver fan-out, and HTTP batching. Check that the deployed server applies limits on the execution path and that pagination has bounded defaults and maximums. A limit configured in a helper that the server never uses does not protect the endpoint.

## Checks

### graphql.access.unscoped-id-lookup
- **Area:** access-control
- **Severity guide:** high when a resolver returns an object by a caller-controlled identifier without applying the caller's tenant or ownership scope.
- **Look for:** direct ORM lookups by `args.id` or equivalent resolver arguments. Trace context and nested fields to confirm that authorization is performed before the object is returned.
- **Not a finding when:** the lookup includes a tenant derived from authenticated context, or an explicit policy verifies access before returning the object.
- **Fix:** query through an authorized association or include the verified tenant/principal in the lookup.

### graphql.access.resolver-policy
- **Area:** access-control
- **Severity guide:** high when a resolver returns private records or performs a privileged mutation after authentication alone.
- **Look for:** field-level and nested resolver checks, tenant-scoped data access, and policy enforcement on mutations. Follow shared helpers to their callers.
- **Not a finding when:** the resolver or a verified shared policy checks the current principal's permission for the requested object and operation.
- **Fix:** enforce object and operation authorization at the resolver or data-access boundary.

### graphql.injection.resolver-sinks
- **Area:** injection
- **Severity guide:** high when resolver-controlled input reaches a raw SQL or shell command sink.
- **Look for:** string interpolation in raw SQL, shell execution, unsafe file paths, and user-controlled outbound URLs. Follow values through helper functions and custom scalar/input parsing.
- **Not a finding when:** values are bound as parameters, commands use fixed executables and argument arrays, and file or network targets come from authorized server-side records.
- **Fix:** bind query values and avoid shell parsing; validate and authorize resource identifiers before using them.

### graphql.abuse.query-cost
- **Area:** abuse
- **Severity guide:** medium to high when unauthenticated or low-privilege clients can consume unbounded resolver work.
- **Look for:** disabled or missing depth, alias, list-size, complexity, and batch limits. Check that production server setup applies the controls and that pagination caps user-provided sizes.
- **Not a finding when:** the deployed server enforces meaningful limits across depth, aliases, list multipliers, and batch size.
- **Fix:** enforce bounded query-cost controls at the server and application layers.

## Semgrep

Rules in `checks/semgrep/` flag recognizable source patterns. They do not establish that a resolver is reachable, that context is trusted, or that a policy is complete; trace those conditions before confirming a finding.
