# 2. Migrations & Schema Management (SeaORM 2.0)

Source: https://www.sea-ql.org/SeaORM/docs/index/ (Chapters 3 & 9)

## Workspace Crate Setup (`sea-orm-migration`)

Recommended workspace layout: a dedicated `<project>-migration` crate.

```toml
[dependencies]
sea-orm-migration = { version = "2.0", default-features = false, features = [
    "sqlx-postgres",
    "runtime-tokio-rustls",
] }
```

## MigratorTrait

`Migrator` registers migrations in strict chronological order. SeaORM tracks applied migrations in `sea_ql_migrations` by default (override `migration_table_name()` if needed).

```rust
pub use sea_orm_migration::prelude::*;

pub struct Migrator;

#[async_trait::async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![
            Box::new(m0001_core::Migration),
            Box::new(m0002_sessions::Migration),
        ]
    }
}
```

## Writing Migrations (`MigrationTrait`)

### Option A: SeaQuery DDL via `SchemaManager`

```rust
use sea_orm_migration::{prelude::*, schema::*};

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(Tenant::Table)
                    .if_not_exists()
                    .col(uuid(Tenant::Id).primary_key())
                    .col(string_uniq(Tenant::Slug))
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(Tenant::Table).to_owned())
            .await
    }
}

#[derive(DeriveIden)]
enum Tenant {
    Table,
    Id,
    Slug,
}
```

### Option B: Wrapping Raw PostgreSQL SQL Files (`execute_unprepared`)

Ideal for PostgreSQL-specific DDL: triggers, PL/pgSQL functions, `pg_advisory_xact_lock`, partial indexes, `DEFERRABLE` FKs, complex `CHECK` constraints, and existing forward-only SQL migration histories.

```rust
use sea_orm_migration::prelude::*;

pub struct SqlMigration {
    pub name: &'static str,
    pub sql: &'static str,
}

impl MigrationName for SqlMigration {
    fn name(&self) -> &str {
        self.name
    }
}

#[async_trait::async_trait]
impl MigrationTrait for SqlMigration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.get_connection().execute_unprepared(self.sql).await?;
        Ok(())
    }

    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        Err(DbErr::Migration(format!(
            "forward-only migration {} cannot be downgraded",
            self.name
        )))
    }
}
```

Notes:
- On PostgreSQL, SeaORM runs each migration inside a transaction by default (unless `use_transaction()` is overridden).
- `execute_unprepared` runs multi-statement SQL scripts directly without bind placeholders (`$1`).
- Keep migrations forward-only when data/security policy prohibits downgrade.

## Running Migrations Programmatically

```rust
use identity_migration::{Migrator, MigratorTrait};

// Apply all pending migrations
Migrator::up(&db, None).await?;

// Apply N pending migrations
Migrator::up(&db, Some(5)).await?;

// Rollback last / N migrations
Migrator::down(&db, Some(1)).await?;

// Inspect status / reset / fresh
Migrator::status(&db).await?;
```

## Seeding Data

Seed inside a migration `up()` method using `manager.get_connection()` with either SeaORM `ActiveModel::insert(db)` or raw `execute_raw` / `execute_unprepared`.

## Schema Helper (`sea_orm::Schema`)

Generate DDL directly from entities (useful in tests or tooling):

```rust
use sea_orm::{ConnectionTrait, Schema};

let backend = db.get_database_backend();
let schema = Schema::new(backend);
let create_tbl = schema.create_table_from_entity(user::Entity);
db.execute(&create_tbl).await?;
for idx in schema.create_index_from_entity(user::Entity) {
    db.execute(&idx).await?;
}
```

## Entity-First Workflow (`schema-sync`)

For greenfield projects that do not maintain explicit SQL migrations, enable `schema-sync` and `entity-registry`:

```rust
db.get_schema_registry("my_crate::entity::*").sync(&db).await?;
```

SeaORM uses `inventory` at compile time to discover registered entities and creates missing tables, columns, uniques, and foreign keys in topological order. Do **not** use `schema-sync` as a replacement for audited forward-only SQL migrations when custom triggers, functions, or strict production upgrade policies exist.
