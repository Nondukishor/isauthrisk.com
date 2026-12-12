# 1. Setup, Features & Connection Pool (SeaORM 2.0)

Source: https://www.sea-ql.org/SeaORM/docs/index/ (Chapters 1 & 2)

## What's New in SeaORM 2.0

- **Rust 2024 edition**, **SeaQuery 1.0**, **SQLx 0.9**, Tokio-first async runtime (`async-std` removed).
- **Dense Entity Format** (`#[sea_orm::model]`): declare relations inline on `Model` without boilerplate `Relation` enums or manual `Related` impls.
- **Strongly-Typed Columns** (`entity::COLUMN.field_name`): compile-time type-checked filter/order expressions using lowercase field names.
- **Entity-First Workflow** (`schema-sync` + `entity-registry`): optional automatic schema synchronization from registered entities.
- **Entity Loader** (`Entity::load().with(...)`) and **Nested ActiveModels** (`ActiveModel::builder()`).
- **Raw SQL API Split**: `query_one_raw`, `query_all_raw`, `execute_raw` for `Statement` / `raw_sql!`; `query_one`, `query_all`, `execute` take SeaQuery builders directly.
- **`DatabaseConnection`** refactored into a struct wrapping an inner connection enum; new `DbErr` variants (`PrimaryKeyNotSet`, `BackendNotSupported`, `AccessDenied`).

## Cargo.toml Features (PostgreSQL + Tokio + Rustls)

```toml
[dependencies]
sea-orm = { version = "2.0", default-features = false, features = [
    "sqlx-postgres",
    "runtime-tokio-rustls",
    "macros",
    "with-chrono",
    "with-json",
    "with-uuid",
    "postgres-array",
] }
```

Common optional feature flags:
- Drivers: `sqlx-postgres`, `sqlx-mysql`, `sqlx-sqlite`
- TLS / Runtime: `runtime-tokio-rustls`, `runtime-tokio-native-tls`
- Data types: `with-uuid`, `with-chrono`, `with-time`, `with-json`, `with-rust_decimal`, `with-bigdecimal`, `with-ipnetwork`, `postgres-array`, `postgres-vector`
- Workflow / Tooling: `macros`, `debug-print`, `mock`, `schema-sync`, `entity-registry`, `rbac`, `with-arrow`

## Connection Pool (`ConnectOptions`)

`DatabaseConnection` is cheaply cloneable (`Arc`-backed pool) and implements `ConnectionTrait` and `TransactionTrait`.

```rust
use sea_orm::{ConnectOptions, Database, DatabaseConnection, DbErr};
use std::time::Duration;

pub async fn connect_db(url: &str) -> Result<DatabaseConnection, DbErr> {
    let mut opt = ConnectOptions::new(url.to_owned());
    opt.max_connections(20)
        .min_connections(2)
        .connect_timeout(Duration::from_secs(8))
        .acquire_timeout(Duration::from_secs(8))
        .idle_timeout(Duration::from_secs(300))
        .max_lifetime(Duration::from_secs(1800))
        .sqlx_logging(false);

    // Driver-specific pool customization in SeaORM 2.0
    opt.map_sqlx_postgres_pool_opts(|pg_opts| pg_opts.test_before_acquire(true));

    Database::connect(opt).await
}
```

Check health with `db.ping().await?`; close cleanly on shutdown with `db.close().await?`.

## Debug Logging

1. Enable `debug-print` feature on `sea-orm` to log formatted SQL with bound values via `tracing`.
2. Initialize `tracing_subscriber` at `DEBUG` level for `sea_orm` / `sqlx`.
3. Call `opt.sqlx_logging(false)` (or `opt.sqlx_logging_level(log::LevelFilter::Debug)`) to prevent duplicate SQL logs or avoid logging sensitive credentials/tokens in production.
