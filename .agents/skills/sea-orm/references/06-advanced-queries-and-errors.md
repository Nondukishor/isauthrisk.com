# 6. Advanced Queries, Row Locking, Transactions & Error Handling (SeaORM 2.0)

Source: https://www.sea-ql.org/SeaORM/docs/index/ (Chapter 8)

## Custom Select, Tuples & Expressions

```rust
use sea_orm::{EntityTrait, QueryFilter, QuerySelect};
use sea_orm::sea_query::Expr;

// Fetch a single scalar column as tuple
let names: Vec<String> = roles::Entity::find()
    .select_only()
    .column(roles::Column::Name)
    .filter(roles::COLUMN.tenant_id.eq(tenant_id))
    .into_tuple()
    .all(db)
    .await?;

// Computed columns with alias
let rows = orders::Entity::find()
    .select_only()
    .column(orders::Column::CustomerId)
    .column_as(orders::Column::Amount.sum(), "total")
    .group_by(orders::Column::CustomerId)
    .having(orders::Column::Amount.sum().gt(100))
    .into_tuple::<(Uuid, i64)>()
    .all(db)
    .await?;
```

## Conditional Expressions (`Condition`)

```rust
use sea_orm::Condition;

let cond = Condition::all()
    .add(users::COLUMN.tenant_id.eq(tenant_id))
    .add(
        Condition::any()
            .add(users::COLUMN.username.eq("alice"))
            .add(users::COLUMN.username.eq("bob")),
    );

let rows = users::Entity::find().filter(cond).all(db).await?;
```

## Custom Joins & Subqueries

```rust
use sea_orm::{JoinType, QuerySelect, RelationTrait};
use sea_orm::sea_query::{Alias, Expr, IntoCondition, Query};

// Subquery
let latest = events::Entity::find()
    .filter(
        events::Column::Id.in_subquery(
            Query::select()
                .expr(events::Column::Id.max())
                .from(events::Entity)
                .to_owned(),
        ),
    )
    .all(db)
    .await?;

// Custom join condition
let joined = a::Entity::find()
    .join_as(
        JoinType::InnerJoin,
        a::Relation::B.def().on_condition(|_left, right| {
            Expr::col((right, b::Column::Enabled))
                .eq(true)
                .into_condition()
        }),
        Alias::new("b_active"),
    )
    .all(db)
    .await?;
```

## Row-Level Locking (PostgreSQL `FOR UPDATE` / `SKIP LOCKED`)

```rust
use sea_orm::{QuerySelect, TransactionTrait};
use sea_orm::sea_query::{LockBehavior, LockType};

let txn = db.begin().await?;
let row = jobs::Entity::find()
    .filter(jobs::COLUMN.status.eq("pending"))
    .lock_with_behavior(LockType::Update, LockBehavior::SkipLocked)
    .one(&txn)
    .await?;
// Simple exclusive lock: .lock_exclusive()
txn.commit().await?;
```

Note: PostgreSQL `FOR UPDATE OF <table_alias>` on multi-table joins is clearest and safest via `Statement::from_sql_and_values` + `query_one_raw` / `FromQueryResult`.

## Transactions (`TransactionTrait`)

### Explicit `begin` / `commit` / `rollback`

```rust
use sea_orm::{AccessMode, IsolationLevel, TransactionTrait};

let txn = db.begin().await?;
// or with isolation level:
let txn = db
    .begin_with_config(Some(IsolationLevel::Serializable), Some(AccessMode::ReadWrite))
    .await?;

// Pass &txn wherever `&impl ConnectionTrait` is accepted.
// Dropping `txn` without `.commit().await?` automatically rolls back.
txn.commit().await?;
```

### Closure Transaction

```rust
db.transaction::<_, (), DbErr>(|txn| {
    Box::pin(async move {
        // queries using `txn`
        Ok(())
    })
})
.await?;
```

Both `&DatabaseConnection` and `&DatabaseTransaction` implement `ConnectionTrait`, so helper functions should accept `db: &impl ConnectionTrait` (or `db: &C where C: ConnectionTrait`) to work seamlessly inside or outside transactions.

## Streaming

```rust
use futures::TryStreamExt;

let mut stream = audit_events::Entity::find().stream(db).await?;
while let Some(ev) = stream.try_next().await? {
    // Connection stays exclusively borrowed until stream drops.
}
```

## Error Handling (`DbErr`, `SqlErr`, `RuntimeErr`)

```rust
use sea_orm::{DbErr, RuntimeErr, SqlErr};

pub fn pg_sqlstate(err: &DbErr) -> Option<&str> {
    match err {
        DbErr::Query(RuntimeErr::SqlxError(e)) | DbErr::Exec(RuntimeErr::SqlxError(e)) => {
            if let sea_orm::sqlx::Error::Database(db_err) = e.as_ref() {
                // Returns e.g. Some("23503"), Some("23505"), Some("23514")
                // Note: db_err.code() returns Option<Cow<'_, str>>
                return None; // inspect owned/borrowed code directly
            }
            None
        }
        _ => None,
    }
}

pub fn map_db_error(err: DbErr) -> (u16, &'static str) {
    // 1. Portable SqlErr check
    match err.sql_err() {
        Some(SqlErr::ForeignKeyConstraintViolation(_)) => return (404, "referenced resource not found"),
        Some(SqlErr::UniqueConstraintViolation(_)) => return (409, "duplicate resource"),
        _ => {}
    }

    // 2. PostgreSQL SQLSTATE fallback (e.g. CHECK / trigger 23514) via re-exported sea_orm::sqlx
    if let DbErr::Query(RuntimeErr::SqlxError(ref e))
        | DbErr::Exec(RuntimeErr::SqlxError(ref e)) = err
        && let sea_orm::sqlx::Error::Database(db_err) = e.as_ref()
    {
        return match db_err.code().as_deref() {
            Some("23503") => (404, "referenced resource not found"),
            Some("23505") => (409, "duplicate resource"),
            Some("23514") => (400, "invalid resource relationship"),
            _ => (500, "database error"),
        };
    }

    (500, "database error")
}
```

Never leak raw `DbErr` text, SQL statements, or connection strings to external HTTP callers.
