# 7. Testing & SeaQL Ecosystem (SeaORM 2.0)

Source: https://www.sea-ql.org/SeaORM/docs/index/ (Chapters 7, 10, 11, 12)

## Unit Testing with `MockDatabase`

Enable the `mock` dev-dependency feature on `sea-orm`:

```rust
use sea_orm::{DatabaseBackend, MockDatabase, MockExecResult};

let db = MockDatabase::new(DatabaseBackend::Postgres)
    .append_query_results([[tenant_model]])
    .append_exec_results([MockExecResult {
        last_insert_id: 0,
        rows_affected: 1,
    }])
    .into_connection();

let found = tenants::Entity::find_by_id(id).one(&db).await?;
assert!(found.is_some());
```

Inspect executed SQL statements via `db.into_transaction_log()`.

## In-Memory SQLite Integration Tests

For backend-agnostic repositories, connect to `sqlite::memory:` and create tables with `Schema::new(backend).create_table_from_entity(...)`.

## Disposable PostgreSQL Integration Tests

When the application relies on PostgreSQL-only features (triggers, `pg_advisory_xact_lock`, `jsonb`, `bytea`, `FOR UPDATE SKIP LOCKED`, partial indexes, `CHECK` constraints):
- Do **not** substitute SQLite to claim PostgreSQL parity.
- Start a disposable PostgreSQL instance (unique temporary data dir or database), run `Migrator::up(&db, None).await?`, execute both positive and negative security/constraint cases, and tear down the disposable database cleanly.

## Ecosystem Extensions (Chapters 10–12)

- **Seaography** (Ch. 10): Code-generated GraphQL server on top of SeaORM entities with automatic filtering, sorting, pagination, and DataLoader batching.
- **SeaORM Pro** (Ch. 11): Admin dashboard built on React + GraphQL with TOML UI configuration and built-in RBAC (`DbErr::AccessDenied` integration).
- **Data Science** (Ch. 12): Native Apache Arrow / Parquet schema derivation (`with-arrow`) and ClickHouse pipelines (`sea-clickhouse`).
