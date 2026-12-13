---
name: golang-sqlc
description: sqlc query tooling for Go projects. Use when writing, updating, or debugging SQL queries managed by sqlc — query design, batch variants, parameter syntax, type mappings, regenerating code, and using generated types directly as HTTP/CSV response output without intermediate structs.
tier: core
max-tokens: 1200
---

<!-- core -->

## Overview

MUST: No inline SQL in Go code. ALL SQL goes through sqlc — including session GUC
setup and one-off admin queries. Runtime DDL (schema creation, test fixtures)
is not sqlc's job: it belongs to migrations (use-sqlmigrate skill), and sqlc
consumes DDL only as schema. Query files live in `db/queries/`
(or similar). Generated code is ephemeral — never committed.

MUST: Generated output directory name must match the Go package name exactly —
no import aliases. `out: "internal/paydb"` with `package: "paydb"` ✓.
`out: "internal/db"` aliased as `paydb` at import site ✗.

MUST: For multi-schema projects, add one `sql:` entry per schema in `sqlc.yaml`.
sqlc handles search paths and schema-qualified function calls (`pay_vault.my_decrypt`)
correctly without special configuration.

## Regenerating after query changes

MUST: After any change to query files, regenerate before building or testing:

```sh
sqlc generate
```

## Query naming

MUST: Name queries **namespace-first**: entity, then verb — `TenantCreate`, `TenantAdminList`, `GatewayTokenUpsert`. Never verb-first (`CreateTenant`, `ListTenantAdmins`). Verb-first names sort by action, hiding entity groupings; namespace-first names sort by entity so all `Tenant*` queries appear together.

## Query design rules

- MUST: No inline SQL in Go code. Tool/test queries get their own SQL file.
- MUST: Batch variants for every fetch-by-ID. Use `IN (sqlc.slice('ids'))` (MariaDB)
  or `= ANY(sqlc.arg('ids')::text[])` (PostgreSQL).
- MUST: Include the grouping column in batch queries (e.g. `resource_id`) so
  results can be partitioned client-side.
- MUST: One column per line in INSERT, VALUES, and SET clauses. Don't bunch
  multiple columns on a single line — it's harder to scan, diff, and reorder.
- PREFER: Explicit column lists over `SELECT *` / `RETURNING *`.

## Parameter syntax

MUST: Named parameters only - never positional (`$1`, `$2`).

| Form | Use | DB |
|------|-----|----|
| `sqlc.arg('foo')` | required param | all |
| `sqlc.narg('foo')` | nullable/optional param | all |
| `= ANY(sqlc.arg('ids')::text[])` | required IN-list | PostgreSQL |
| `sqlc.slice('ids')` | IN-list | MariaDB, SQLite |

Optional filter pattern — use `sqlc.narg` to make any WHERE clause opt-in.
One query serves many filter combinations instead of N near-duplicate queries:

```sql
-- name: ParcelList :many
SELECT id, shop_name, order_id, status, created_at
FROM parcel
WHERE (sqlc.narg('shop_name')::text IS NULL OR shop_name = sqlc.narg('shop_name')::text)
  AND (sqlc.narg('order_id')::text IS NULL OR order_id = sqlc.narg('order_id')::text)
  AND (sqlc.narg('since')::timestamp IS NULL OR created_at >= sqlc.narg('since')::timestamp)
ORDER BY created_at DESC
LIMIT sqlc.arg('limit')::int;
```

Each clause short-circuits: pass `nil` → filter skipped, pass a value → filter applied.
The `::type` cast is required so PostgreSQL can infer the parameter type from NULL.
Wrap each clause in parens to keep precedence clear with AND/OR.

MUST use this pattern for: sorting, simple list filters (status, type, date range),
pagination variants — anywhere near-duplicate queries would otherwise proliferate.

MUST NOT use this pattern where it obscures security boundaries. If a query's WHERE
clause enforces access control (e.g. `account_id = sqlc.arg('account_id')`), that
filter must be a required `sqlc.arg`, never an optional `sqlc.narg`. Making a security
filter optional creates a path where a caller can accidentally bypass it by passing nil.

## Output types: sqlc direct vs. intermediate struct

Use sqlc-generated row types directly when the output shape and semantics match.
Use an intermediate struct when the shape or semantics change.

```go
// Hand-written application DTOs.

// ✓ shape unchanged — use the sqlc type directly
rows, _ := store.ListDomains(ctx)
writeRows(w, r, rows)

// ✓ shape changes — intermediate struct justified
type domainSummary struct {
    Hostname     string `json:"hostname"`
    SupportEmail string `json:"support_email"`
    // omits id and tenant_id — different semantics
}

// ✗ identical re-wrap — no shape change, no semantic change
type domainRow struct { ID string `json:"id"` ... } // same fields, same names
out := make([]domainRow, len(rows))
for i, r := range rows { out[i] = domainRow{ID: r.ID.String(), ...} }
```

When to use an intermediate struct:
- Fields renamed, added, removed, or combined for the API audience
- Sensitive fields excluded (password hash, internal keys)
- Multiple sqlc types joined/denormalized into one response shape
- Field type changes the caller would care about (e.g. epoch int instead of time.Time)

For csvutil, set `enc.Tag = "json"` so it reads column names from json tags — the
same tags sqlc generated. Never add redundant `csv:` tags alongside `json:` tags.

Types with value methods (`uuid.UUID`, `time.Time`) serialize correctly via
`encoding.TextMarshaler` in both JSON and csvutil.

## Query performance

- NEVER: Multi-JOIN for counting across tables. Use correlated subqueries
  `(SELECT COUNT(*) ...)` per table, or separate queries.
- MUST: First-write-wins for shared-key maps. Add `ORDER BY updated_at DESC,
  created_at DESC, id DESC` and use `if _, exists := m[key]; !exists { m[key] = val }`.
- PREFER: IF writing a new aggregation query, THEN grep `SELECT.*COUNT` in
  `db/queries/` and match the style of existing queries.

<!-- /core -->

## Initialisms

sqlc defaults to only `["id"]` as an initialism. Add others to match Go naming
conventions - e.g. `dns_name` => `DNSName`, `base_url` => `BaseURL`:

```yaml
version: "2"
sql:
  - gen:
      go:
        initialisms:
          - "id"
          - "url"
          - "dns"
          - "ip"
```

For names initialisms can't produce, `rename` maps the whole generated
name (e.g. table name → Go type name):

```yaml
gen:
  go:
    rename:
      oauth_request: OAuthRequest
```

## Type overrides

Override the Go type sqlc generates for a DB column or type. Requires two
entries when the column is nullable:

```yaml
gen:
  go:
    overrides:
      # by DB type (both nullable and non-nullable)
      # stdlib uuid (Go 1.27+) replaces github.com/google/uuid
      - db_type: "uuid"
        go_type:
          import: "uuid"
          type: "UUID"
      - db_type: "uuid"
        nullable: true
        go_type:
          import: "uuid"
          type: "UUID"
          pointer: true
      # by column (takes precedence over db_type)
      - column: "users.created_at"
        go_type: "time.Time"
```

`go_type` keys: `import`, `package`, `type`, `pointer` (use `*T`), `slice` (use `[]T`).

## Schema migrations

MUST: Use `sql-migrate` for schema changes — not raw `CREATE TABLE` in Go code.
See the `use-sqlmigrate` skill for CLI usage and migration file conventions.

sqlc reads migration files as schema source. Point `schema:` in `sqlc.yaml` at
the same migrations directory:

```yaml
sql:
  - schema: "db/migrations/"   # sql-migrate migration files
    queries: "db/queries/"
```

After adding or changing a migration, run `sqlc generate` to regenerate Go types.

## SQLite gotchas

- **CHAR columns map to `interface{}`:** sqlc's SQLite engine doesn't recognize
  `CHAR(n)` or `VARCHAR(n)`. Use column-level overrides (not `db_type`).
- **Foreign keys off by default:** Use `_pragma=foreign_keys(1)` in the DSN:
  `sql.Open("sqlite", "app.db?_pragma=foreign_keys(1)")`

## PostgreSQL type mappings (pgx/v5)

| SQL type             | Go type            | Notes                      |
|----------------------|--------------------|----------------------------|
| `BYTEA`              | `[]byte`           |                            |
| `encode(col, 'hex')` | `string`           | Return BYTEA as hex string |
| `TEXT[]`             | `[]string`         |                            |
| `TIMESTAMP`          | `pgtype.Timestamp` |                            |

## See also

- **Migrations** — the `use-sqlmigrate` skill family
  (sibling skills in this repo: the `use-sqlmigrate` family): schema versioning via the `sql-migrate` CLI or
  the `sqlmigrate`/`pgmigrate` Go libraries. Division of labor: migrations
  own schema history, sqlc owns queries + generated types. Point `sqlc.yaml`
  at the migration DDL so generated types track the schema, e.g.
  `schema: "sql/migrations/*.up.sql"` — up files ONLY, so sqlc never parses
  `.down.sql` DROP statements. After a migration lands, re-run
  `sqlc generate`. Migration SQL is embedded at runtime with `//go:embed`
  (see use-sql-migrate-postgres); sqlc query files are compile-time inputs
  and are never embedded.
- **Row types / CSV-JSON-SQL bridge** — `github.com/therootcompany/golib/database/csvx`:
  nullable row types (`csvx.Text`, `csvx.Int64`, `csvx.Timestamp`,
  `csvx.Timestamptz`, `csvx.UUID`, ...) that implement MarshalCSV/UnmarshalCSV,
  MarshalJSON/UnmarshalJSON, and driver.Value/Scan, so the same struct reads
  from a sheet, writes to a file, and scans from a database.
  **csvx IS sqlc-compatible**: map columns to csvx types with `overrides`
  (`go_type.import: github.com/therootcompany/golib/database/csvx`). Working
  convention:
  - `uuid`, `timestamptz` → csvx type for BOTH nullable and NOT NULL
    (`csvx.UUID`, `csvx.Timestamptz`)
  - `timestamp` → `csvx.Timestamp` for both (db_type needs the
    `pg_catalog.timestamp` prefix)
  - `text`/`varchar`, `boolean`, `date` → csvx type ONLY when nullable
    (NOT NULL stays `string`/`bool`/time); e.g. `csvx.Text` for nullable text
  - column-level overrides handle bespoke types (`csvx.RawJSON`,
    `csvx.URLBase64`, project structs with `pointer: true`)

  Concrete `sqlc.yaml`:

  ```yaml
  version: "2"
  sql:
    - engine: "postgresql"
      schema: "sql/migrations/*.up.sql"   # up files only
      queries: "sql/queries"
      gen:
        go:
          package: "store"
          out: "internal/store"           # ephemeral; gitignore it
          sql_package: "pgx/v5"
          emit_interface: true
          overrides:
            # timestamptz → csvx.Timestamptz for BOTH nullable and NOT NULL
            - db_type: "timestamptz"
              nullable: true
              go_type:
                import: "github.com/therootcompany/golib/database/csvx"
                type: "Timestamptz"
            - db_type: "timestamptz"
              nullable: false
              go_type:
                import: "github.com/therootcompany/golib/database/csvx"
                type: "Timestamptz"
            # text/varchar → csvx.Text ONLY when nullable (NOT NULL → string)
            - db_type: "text"
              nullable: true
              go_type:
                import: "github.com/therootcompany/golib/database/csvx"
                type: "Text"
            - db_type: "varchar"
              nullable: true
              go_type:
                import: "github.com/therootcompany/golib/database/csvx"
                type: "Text"
            # uuid → csvx.UUID for BOTH (add when the schema has uuid cols)
            # timestamp needs the pg_catalog prefix:
            #   db_type: "pg_catalog.timestamp" → csvx.Timestamp
            # column-level example:
            # - column: "sessions.payload"
            #   go_type:
            #     import: "github.com/therootcompany/golib/database/csvx"
            #     type: "RawJSON"
  ```

  csvx types satisfy pgx/v5 scanning (driver.Valuer + sql.Scanner), so
  generated rows carry the same bridge types as hand-written database/sql
  code.
