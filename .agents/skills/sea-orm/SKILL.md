---
name: sea-orm
description: >-
  Complete SeaORM 2.0 reference and implementation guide sourced from https://www.sea-ql.org/SeaORM.
  Use when designing, writing, migrating, querying, or testing Rust database code with SeaORM 2.0,
  sea-orm-migration, SeaQuery 1.0, dense #[sea_orm::model] entities, Entity Loader, transactions,
  raw SQL (_raw methods), or PostgreSQL error handling.
---

# SeaORM 2.0 Skill

Canonical documentation: https://www.sea-ql.org/SeaORM

## SeaORM 2.0 Core Rules

1. **Dependencies & Runtime**: SeaORM 2.0 targets **Rust 2024**, **Tokio** (`runtime-tokio-rustls` or `runtime-tokio-native-tls`), **SeaQuery 1.0**, and **SQLx 0.9** (`sqlx-postgres`, `sqlx-mysql`, `sqlx-sqlite`). `async-std` is removed.
2. **Dense Entities**: Prefer `#[sea_orm::model]` with `#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]`. Declare relations inline (`HasOne`, `HasMany`, `BelongsTo`, `via`) when helpful; expanded format (`Relation` enum + `Related`) remains supported.
3. **Strongly-Typed Columns**: Use `entity::COLUMN.field_name` (lowercase model field names, compile-time type-checked) or classic `entity::Column::FieldName`.
4. **Raw SQL Breaking Change (2.0)**:
   - Use `db.query_one_raw(stmt)`, `db.query_all_raw(stmt)`, and `db.execute_raw(stmt)` for `Statement` / `raw_sql!`.
   - `db.query_one(&select)`, `db.query_all(&select)`, and `db.execute(&stmt)` accept SeaQuery statement references directly.
   - Use `db.execute_unprepared(sql)` for multi-statement DDL scripts without bind parameters.
5. **Mutations**:
   - `UpdateOne` and `DeleteOne` are decoupled from `QueryFilter`; use `ActiveModel::update`, `Entity::update_many().filter(...)`, or `Entity::delete_many().filter(...)`.
   - `Entity::insert_many(models).exec_with_returning(db)` returns `Vec<Model>` (handles empty iterators cleanly).
6. **Transactions**: Use `db.begin().await?` + `txn.commit().await?` (auto-rolls back on drop) or `db.transaction(|txn| Box::pin(async move { ... })).await?`. Both `&DatabaseConnection` and `&DatabaseTransaction` implement `ConnectionTrait`.
7. **Error Handling**:
   - Check portable constraints via `err.sql_err()` (`SqlErr::UniqueConstraintViolation`, `SqlErr::ForeignKeyConstraintViolation`).
   - Inspect PostgreSQL SQLSTATE codes (e.g., `23514` check/trigger errors, `23503`, `23505`) via `DbErr::Query(RuntimeErr::SqlxError(e)) | DbErr::Exec(RuntimeErr::SqlxError(e))` matching `sea_orm::sqlx::Error::Database(db_err)`.
8. **Migrations**: Use `sea-orm-migration` (`MigratorTrait` + `MigrationTrait`). Wrap raw PostgreSQL DDL/triggers/advisory locks via `manager.get_connection().execute_unprepared(sql).await?`, or use `SchemaManager` SeaQuery builders. Run programmatically with `Migrator::up(&db, None).await?`.

## Project Conversion Checklist

When converting a Rust/PostgreSQL project from raw `sqlx` to SeaORM 2.0:

1. Create workspace crates (`<project>-entity` and `<project>-migration`) or modules.
2. Wrap SQL migrations in `MigratorTrait` (preserve exact ordering, transactions, triggers, and constraints) and verify against a fresh PostgreSQL instance.
3. Generate or author entities matching every table (explicit `auto_increment = false` for non-serial PKs, `#[sea_orm(primary_key)]` on all columns of composite PKs, exact column types for `Uuid`, `JsonBinary`, `VarBinary`, `DateTimeWithTimeZone`, Postgres arrays).
4. Replace `PgPool` with `sea_orm::DatabaseConnection` and pass `&impl ConnectionTrait` (or `&DatabaseConnection` / `&DatabaseTransaction`) into helper functions.
5. Map `DbErr` centrally (never leak SQL/connection strings to callers).
6. Use typed SeaORM Entity/ActiveModel/Select/Insert/Update/Delete APIs for standard CRUD, and `Statement::from_sql_and_values` / `raw_sql!` / `FromQueryResult` / `from_raw_sql` for PostgreSQL-specific queries (`WITH RECURSIVE`, `FOR UPDATE OF`, `pg_advisory_xact_lock`, complex `ON CONFLICT ... WHERE`, `make_interval`).
7. Remove direct `sqlx` dependency from application crates and verify `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test`, and DB regressions.

## Conversion Pitfalls (learned converting this repository)

- `sqlx::query_as` without a type annotation can mean a tuple or a struct; choose `FromQueryResult` for structs and a tuple helper for `let (a, b): (A, B) = ...` bindings.
- `sqlx::Row::get` panics on decode errors; replace with fallible `QueryResult::try_get("", col)` and fail closed.
- `sqlx::Error::Database(e)` + `e.constraint()` has no `DbErr` variant equivalent; unwrap `DbErr::{Query,Exec}(RuntimeErr::SqlxError(_))` once in a shared helper.
- `ExecResult::rows_affected()` replaces `PgQueryResult::rows_affected()`; `&mut *tx` executors become `&tx`.
- `seaql_migrations(version, applied_at)` has no `success` column: PostgreSQL migrations are atomic, so failed rows exist only in legacy `_sqlx_migrations` history.
- Columns filled by triggers (e.g. a copied `realm_id`) must be `NotSet` in `ActiveModel` inserts.

## Reference Index (Progressive Disclosure)

Read the specific reference file needed for your task:

- [Setup, Features & Connection Pool](./references/01-setup-and-connections.md) — Cargo features, `ConnectOptions`, pool tuning, `map_sqlx_postgres_pool_opts`, debug logging.
- [Migrations & Schema Sync](./references/02-migrations-and-schema.md) — `sea-orm-migration`, `MigratorTrait`, `SchemaManager`, `execute_unprepared`, seeding, `Schema` helper, Entity-First `schema-sync`.
- [Entities, Column Types & 2.0 Internals](./references/03-entities-and-types.md) — `sea-orm-cli`, dense `#[sea_orm::model]` vs expanded format, strongly-typed `COLUMN`, PostgreSQL types, composite PKs, `ActiveEnum`, `DeriveValueType`, 2.0 breaking changes.
- [CRUD, ActiveModel, Upserts & Raw SQL](./references/04-crud-and-raw-sql.md) — `Select`, `ActiveModel`/`ActiveValue`, `insert`/`on_conflict`/`exec_with_returning`, `update`/`save`/`delete`, JSON, `raw_sql!`, `Statement`, `_raw` execution, `QueryResult`, `FromQueryResult`.
- [Relations, Entity Loader & Nested ActiveModel](./references/05-relations-and-loaders.md) — `HasOne`/`HasMany`/`BelongsTo`/`via`, `Entity::load().with(...)`, Nested Selects, Multi Selects, `has_related`, Nested ActiveModel builders.
- [Advanced Queries, Locking, Transactions & Errors](./references/06-advanced-queries-and-errors.md) — Custom selects, `Condition`, aggregates, custom/advanced joins, subqueries, `lock_exclusive`/`SkipLocked`, `TransactionTrait`, streaming, `DbErr`/`SqlErr`/`RuntimeErr`.
- [Testing & SeaQL Ecosystem](./references/07-testing-and-ecosystem.md) — `MockDatabase`/`MockExecResult`, SQLite in-memory tests, PostgreSQL integration tests, Seaography, SeaORM Pro/RBAC, Arrow/Parquet/ClickHouse.
