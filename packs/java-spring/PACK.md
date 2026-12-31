---
name: java-spring
description: Java and Kotlin services on Spring (Boot, MVC, Security, Data) - filter chains, method security, JPA queries, Jackson typing, XML parsers, actuator.
detect:
  content: ['\borg\.springframework\.']
---

# Java (Spring) pack

## Threat model

An anonymous caller or an ordinary signed-in user reaches a handler that the filter chain lets through and
no method check stops, or sends input that ends up in a query, an XML parser or a polymorphic JSON type.
Access rules live in two places (the `SecurityFilterChain` beans and annotations on methods), so read both
before saying a route is protected or open.

## Checks

### java-spring.authz.permit-all
- **Area:** access-control
- **Severity guide:** critical when an anonymous caller changes data or reaches admin actions; high for private reads.
- **Look for:** `permitAll()` or `web.ignoring()` on admin, internal, management or actuator paths; a broad matcher before a narrower one (the first match wins); `anyRequest().permitAll()`; a path no chain's `securityMatcher` covers; a matcher limited to one HTTP method while the handler accepts others.
- **Confirm by:** taking the exact method and path through the chains in `@Order`, then the matchers from top to bottom.
- **Not a finding when:** the route is meant to be public (sign-in, health, static files, a webhook that checks a signature), or a method annotation that is switched on does the check.
- **Fix:** require a role on the path and end the chain with `anyRequest().authenticated()` or `denyAll()`.

### java-spring.authz.missing-method-check
- **Area:** access-control
- **Severity guide:** critical when an ordinary user reaches admin actions; high otherwise.
- **Look for:** a handler or service method without the `@PreAuthorize`, `@Secured` or `@RolesAllowed` its neighbours have, where the chain only asks for a signed-in user; annotations that do nothing because `@EnableMethodSecurity` is missing (`@Secured` also needs `securedEnabled = true`, `@RolesAllowed` needs `jsr250Enabled = true`); an annotated method called from the same class, which skips the proxy.
- **Not a finding when:** the path matcher already requires that role, or the action is open to every signed-in user.
- **Fix:** put the rule on the class or the path, so that a new method inherits it.

### java-spring.authz.idor
- **Area:** access-control
- **Severity guide:** high; critical for sensitive data or writes at scale.
- **Look for:** `findById`, `getReferenceById`, `deleteById` or a query by an id from `@PathVariable`, `@RequestParam` or the body, with no owner or tenant condition; an owner id read from the request instead of the `Authentication`.
- **Not a finding when:** the query includes the signed-in user (`findByIdAndOwner`), `@PostAuthorize` compares the result, or the record is shared by design.
- **Fix:** add the owner to the repository query.

### java-spring.csrf.disabled
- **Area:** access-control
- **Severity guide:** medium; high when a forged request moves money, changes credentials or grants access.
- **Look for:** `csrf` disabled, or `ignoringRequestMatchers` on state-changing paths, in a chain that signs users in with a session cookie or HTTP Basic (browsers attach both on their own).
- **Not a finding when:** the chain only accepts a token the client adds itself, such as a bearer header. `STATELESS` alone is not enough if a filter reads the token from a cookie.
- **Fix:** leave CSRF on; for a single-page app use `CookieCsrfTokenRepository`.

### java-spring.sql.string-build
- **Area:** injection
- **Severity guide:** critical if reachable without sign-in; high otherwise.
- **Look for:** `+`, `String.format`, `formatted` or `StringBuilder` building the statement for `createQuery`, `createNativeQuery`, `JdbcTemplate` or `Statement`. JPQL built this way is injectable too. `ORDER BY` names cannot be bound; `JpaSort.unsafe` with input is the same bug.
- **Not a finding when:** values are bound (`:name`, `?`), including `@Query` parameters, or the built part comes from a fixed map, an enum or a parsed number.
- **Fix:** bind values; map sort names through an allowlist.

### java-spring.json.default-typing
- **Area:** injection
- **Severity guide:** critical when the JSON comes from a user, since a class on the classpath can turn it into code execution; medium when only trusted services can write it.
- **Look for:** `enableDefaultTyping`, `activateDefaultTyping` with `LaissezFaireSubTypeValidator` or a validator that allows `Object`, and `@JsonTypeInfo(use = Id.CLASS)` or `Id.MINIMAL_CLASS` on an `Object` or interface field. Trace who can write the JSON, including caches and queues.
- **Not a finding when:** a `BasicPolymorphicTypeValidator` allows only the project's own types, or `Id.NAME` is used with listed subtypes.
- **Fix:** use `Id.NAME` with `@JsonSubTypes`.

### java-spring.xml.external-entities
- **Area:** injection
- **Severity guide:** high when a user supplies the XML and can read files or reach internal hosts; medium otherwise.
- **Look for:** `DocumentBuilderFactory`, `SAXParserFactory`, `XMLInputFactory`, `SAXReader`, `SAXBuilder`, `TransformerFactory` or `SchemaFactory` used on input without turning DTDs or external access off.
- **Not a finding when:** `disallow-doctype-decl` is true, `SUPPORT_DTD` is false, or `ACCESS_EXTERNAL_DTD` is set to an empty string, on the same factory and before it creates the parser. `FEATURE_SECURE_PROCESSING` set in code also blocks external access in the JDK's own parser, but not in every parser library.
- **Fix:** `factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)`.

### java-spring.actuator.exposed
- **Area:** config
- **Severity guide:** critical when anyone can download `heapdump` or change settings; high when any signed-in user can.
- **Look for:** `management.endpoints.web.exposure.include` with `*` or with `heapdump`, `env`, `configprops`, `loggers`, `threaddump`, `httpexchanges` or `shutdown`.
- **Confirm by:** finding which filter chain covers the actuator path and which role it needs. What an endpoint shows by default differs between Spring Boot versions, so check the version.
- **Not a finding when:** the path needs an operator role, or `management.server.port` is only reachable inside the network.
- **Fix:** expose `health` and `info` only.

## Semgrep

Rules in `checks/semgrep/` cover Java files and Spring's `application` settings: `permitAll()` on
admin-like paths, CSRF turned off without a stateless chain, query text built from a method's `String`
parameters, default typing, XML factories without protection and broad actuator exposure. They do not read
Kotlin, follow a value from one method to another, or see input added in a chain
(`b.append("...").append(input)`). Method checks, object ownership and matcher order need review.
