---
name: sql-orm
description: SQL database and ORM security for PostgreSQL, MySQL, SQLite, libSQL, Prisma, Drizzle, Knex, Sequelize, TypeORM and SQLAlchemy.
detect:
  dependencies: ["@prisma/client", prisma, drizzle-orm, knex, sequelize, typeorm, sqlalchemy, psycopg, psycopg2, psycopg2-binary, asyncpg, pg, postgres, mysql, mysql2, mariadb, pymysql, mysql-connector-python, sqlite3, better-sqlite3, aiosqlite, "@libsql/client", "@tursodatabase/serverless"]
  files: [prisma/schema.prisma, drizzle.config.*, knexfile.*, alembic, migrations, "*.sql"]
---

# SQL and ORM pack

## Threat model

SQL database access often runs with a broader role than the caller. A query assembled from request values can change the query's meaning, an unscoped query can cross tenant boundaries, and a privileged connection or migration can bypass application checks.

## Checks

### sql-orm.query-construction
- **Area:** injection
- **Severity guide:** high when user-controlled values can change SQL syntax or an identifier.
- **Look for:** Prisma $queryRawUnsafe and $executeRawUnsafe, Drizzle sql.raw, Knex raw and whereRaw, Sequelize literal and query, TypeORM query and string where clauses, SQLAlchemy text with formatting, and Django raw or extra. Check values used in ORDER BY, table and column names against a fixed allowlist.
- **Not a finding when:** Prisma or Drizzle tagged templates bind values, a query uses named or positional parameters, or a dynamic identifier is selected from a fixed server-side map.
- **Fix:** bind values through the ORM or driver. Validate identifiers with a fixed allowlist because SQL parameters cannot represent table or column names.

### sql-orm.tenant-scope
- **Area:** access-control
- **Severity guide:** high when one tenant can read or change another tenant's records.
- **Look for:** queries on tenant-owned tables without a tenant or owner predicate derived from the authenticated server-side identity. Trace the route and repository call together.
- **Not a finding when:** the query is for a global catalog or the tenant predicate is enforced by a database policy or a scoped repository.

### sql-orm.mass-assignment
- **Area:** access-control
- **Severity guide:** high when request fields can change a role, owner, tenant, billing state or other server-managed field.
- **Look for:** req.body passed into ORM create or update calls, including Prisma data, Sequelize create/update, TypeORM save and SQLAlchemy model constructors. Check whether the route validates each writable field.
- **Not a finding when:** the route builds a new object from an explicit allowlist of user-editable fields.

### sql-orm.migrations
- **Area:** access-control
- **Severity guide:** critical for broad grants to public roles; high for app roles that can alter schema or bypass row policies.
- **Look for:** PostgreSQL RLS policies with USING (true) or WITH CHECK (true), tables with RLS enabled but no intended policy, GRANT ALL to public or the runtime role, and SECURITY DEFINER functions without a fixed search_path. Review later migrations and revokes before deciding a grant is still effective.
- **Not a finding when:** a grant is limited to the operations the application needs, RLS policies scope rows to the tenant, and a SECURITY DEFINER function fixes search_path and schema-qualifies objects.

### sql-orm.connection
- **Area:** secrets
- **Severity guide:** critical for committed database passwords or superuser credentials; high when production database traffic disables TLS.
- **Look for:** connection strings or credentials in source, sslmode=disable or equivalent TLS-off options in production configuration, and application connections made as the database owner or superuser.
- **Not a finding when:** credentials come from a runtime secret source, the application uses a least-privileged role, and production TLS verifies the server.

### sql-orm.atomic-update
- **Area:** abuse
- **Severity guide:** high when a read-then-write on a balance, stock count or one-time token can be raced or replayed to gain value or access; medium when it only overruns a limit. Rule: `core.abuse.non-atomic-state-change`.
- **Look for:** a read, a check in application code, then a separate write that stores a computed value (`balance = $1` with a number read earlier, `user.balance -= x; user.save()`, Prisma `update` with `data: { balance: old - x }`) and no transaction that locks the row.
- **Locked or atomic forms to accept:** raw SQL `SELECT ... FOR UPDATE` in the same transaction as the write, or one `UPDATE ... SET n = n - $1 WHERE ... AND n >= $1` with the row count checked; Django `select_for_update()` inside `transaction.atomic()` or `F("n") - x` with a filter; Rails `with_lock`, `lock!` or `update_all("n = n - 1")` with a `where`; SQLAlchemy `with_for_update()` or `update().where(...)`; Sequelize `transaction` with `lock: t.LOCK.UPDATE` or `decrement`; TypeORM `setLock("pessimistic_write")` inside a transaction; Prisma `$transaction(async (tx) => ...)` with a raw `FOR UPDATE` or an `updateMany` whose `where` holds the condition, or an `increment`/`decrement` update guarded by a unique or conditional `where`. A plain Prisma batch `$transaction([a, b])` does not lock a read.
- **Not a finding when:** one of the forms above covers the whole read-check-write, or the table has a CHECK constraint that makes the losing write fail.

## Not a finding

- Values passed through tagged templates or ORM bind parameters.
- A dynamic order column selected from a fixed allowlist.
- A table with RLS enabled and no policies, when denying all access is intended; confirm the application does not depend on it.
- A narrow grant to a runtime role that does not allow schema changes or broad access.
- A connection string assembled from a runtime secret with certificate verification enabled.

## Review notes

Trace the full request-to-query path before deciding whether an identifier or field is controlled by a caller. Tenant ownership may be enforced in a database policy rather than the query itself. Migration history matters: later revokes, role changes and policy replacements can change the effective permissions. When the Supabase pack also applies, its migration replay accounts for later policy and revoke statements; use that context before treating a line-level match as the final effective grant. Confirm whether a configuration file is used in production before treating a local TLS setting as an exposed production risk.

## Semgrep

The rules in checks/semgrep/ cover formatted SQLAlchemy text, request-body ORM updates, permissive PostgreSQL policies and grants, literal database credentials, and disabled PostgreSQL TLS. Core rules also catch common SQL string construction in JavaScript and Python. Tenant scope, privilege level and SECURITY DEFINER search_path need review in context.
