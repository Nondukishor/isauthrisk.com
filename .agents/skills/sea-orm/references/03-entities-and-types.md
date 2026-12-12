# 3. Entities, Column Types & 2.0 Internals

Source: https://www.sea-ql.org/SeaORM/docs/index/ (Chapters 4 & 13)

## Generating Entities with `sea-orm-cli`

```bash
cargo install sea-orm-cli@^2.0

# Dense format (SeaORM 2.0 default/recommended)
sea-orm-cli generate entity \
    -u postgres://user:pass@localhost/db \
    -o crates/my-entity/src \
    --entity-format dense \
    --with-serde both

# Expanded format (explicit Entity/Model/Column/PrimaryKey/Relation)
sea-orm-cli generate entity -o src/entities --expanded-format
```

## Dense Entity Format (`#[sea_orm::model]`)

SeaORM 2.0 eliminates boilerplate `Relation` enums and manual `Related` impls:

```rust
use sea_orm::entity::prelude::*;

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "users")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub username: String,
    pub enabled: bool,
    pub created_at: DateTimeWithTimeZone,
    #[sea_orm(column_type = "JsonBinary")]
    pub metadata: Json,
}

impl ActiveModelBehavior for ActiveModel {}
```

Notes on `#[sea_orm::model]`:
- Generates `Entity`, `Column`, `COLUMN`, `PrimaryKey`, `Relation`, `ActiveModel`, `ModelEx`, and `ActiveModelEx` (plus builder methods).
- Derive macros in SeaORM 2.0 inherit the struct's visibility (`pub`, `pub(crate)`, etc.).
- Set `auto_increment = false` for UUID or externally assigned primary keys.
- For **composite primary keys**, annotate every PK column with `#[sea_orm(primary_key, auto_increment = false)]` (auto-increment is automatically disabled for composite keys).

## Strongly-Typed Columns (`COLUMN`)

SeaORM 2.0 generates a `COLUMN` constant with `TypeAwareColumn<Entity>` fields matching lowercase Rust field names:

```rust
// Compile-time type checked (SeaORM 2.0)
users::Entity::find()
    .filter(users::COLUMN.tenant_id.eq(tenant_id))
    .filter(users::COLUMN.enabled.eq(true))
    .one(db)
    .await?;

// Classic Column enum remains supported (useful with SeaQuery Expr/OnConflict)
users::Entity::find()
    .filter(users::Column::Username.eq("alice"))
    .one(db)
    .await?;
```

## PostgreSQL Column Type Mapping

| PostgreSQL Type | Rust Field Type (`sea_orm::entity::prelude::*`) | Attribute Override (when needed) |
| :--- | :--- | :--- |
| `uuid` | `Uuid` (`uuid::Uuid`) | — |
| `text` | `String` | `#[sea_orm(column_type = "Text")]` |
| `varchar(n)` | `String` | `#[sea_orm(column_type = "String(StringLen::N(n))")]` |
| `boolean` | `bool` | — |
| `smallint` / `int2` | `i16` | — |
| `integer` / `int4` | `i32` | — |
| `bigint` / `int8` | `i64` | — |
| `real` / `double precision` | `f32` / `f64` | — |
| `bytea` | `Vec<u8>` | `#[sea_orm(column_type = "VarBinary(StringLen::None)")]` |
| `jsonb` | `Json` (`serde_json::Value`) | `#[sea_orm(column_type = "JsonBinary")]` |
| `json` | `Json` (`serde_json::Value`) | `#[sea_orm(column_type = "Json")]` |
| `timestamptz` | `DateTimeWithTimeZone` (`chrono::DateTime<FixedOffset>`) | — |
| `timestamp` | `DateTime` (`chrono::NaiveDateTime`) | — |
| `date` | `Date` (`chrono::NaiveDate`) | — |
| `text[]` / `uuid[]` / `int4[]` | `Vec<String>` / `Vec<Uuid>` / `Vec<i32>` | Requires `postgres-array` feature |
| Nullable columns | `Option<T>` | — |

Tip: `chrono::DateTime<Utc>` converts via `.fixed_offset()` into `DateTimeWithTimeZone` (`DateTime<FixedOffset>`), and `DateTimeWithTimeZone` converts to `DateTime<Utc>` via `.with_timezone(&Utc)` or `.to_utc()`.

## Enumerations (`DeriveActiveEnum`)

```rust
#[derive(Debug, Clone, PartialEq, Eq, EnumIter, DeriveActiveEnum)]
#[sea_orm(rs_type = "String", db_type = "String(StringLen::None)")]
pub enum Scope {
    #[sea_orm(string_value = "local")]
    Local,
    #[sea_orm(string_value = "subtree")]
    Subtree,
}
```

## New Types (`DeriveValueType`)

```rust
#[derive(Clone, Debug, PartialEq, Eq, DeriveValueType)]
pub struct TenantSlug(pub String);
```

## Key 1.x -> 2.0 Breaking Changes Summary

- `DeriveCustomColumn` removed; use `#[sea_orm(column_name = "...")]` on `DeriveColumn`.
- `db.query_one` / `query_all` / `execute` take SeaQuery builders; raw `Statement` uses `query_one_raw` / `query_all_raw` / `execute_raw`.
- `UpdateOne` / `DeleteOne` decoupled from `QueryFilter`.
- `insert_many().exec_with_returning(db)` returns `Vec<Model>` directly and handles empty iterators without error.
- `Model` derive macros inherit visibility rather than forcing `pub`.
- `DbErr` gained `PrimaryKeyNotSet`, `BackendNotSupported`, and `AccessDenied`.
