# 4. Basic CRUD, ActiveModel, Upserts & Raw SQL (SeaORM 2.0)

Source: https://www.sea-ql.org/SeaORM/docs/index/ (Chapter 5)

## SELECT

```rust
use sea_orm::{ColumnTrait, EntityTrait, PaginatorTrait, QueryFilter, QueryOrder, QuerySelect};

// By primary key (tuple for composite PK)
let user: Option<users::Model> = users::Entity::find_by_id(user_id).one(db).await?;
let member = memberships::Entity::find_by_id((tenant_id, org_id, user_id)).one(db).await?;

// Filter, sort, limit
let rows = users::Entity::find()
    .filter(users::COLUMN.tenant_id.eq(tenant_id))
    .filter(users::COLUMN.enabled.eq(true))
    .order_by_asc(users::Column::Username)
    .limit(50)
    .all(db)
    .await?;

// Count / exists
let count: u64 = users::Entity::find()
    .filter(users::COLUMN.tenant_id.eq(tenant_id))
    .count(db)
    .await?;

// Pagination
let paginator = users::Entity::find().paginate(db, 25);
let page_0 = paginator.fetch_page(0).await?;
```

## ActiveModel & ActiveValue

- `ActiveValue::Set(v)` (or `Set(v)`): send value in `INSERT` / `UPDATE`.
- `ActiveValue::Unchanged(v)` (or `Unchanged(v)`): original DB value, skipped during `UPDATE`.
- `ActiveValue::NotSet` (or `NotSet`): omitted from SQL so DB `DEFAULT` applies on `INSERT` and column stays untouched on `UPDATE`.
- Use `am.set_if_not_equals(val)` to avoid redundant updates.

## INSERT & ON CONFLICT (Upsert)

```rust
use sea_orm::{ActiveModelTrait, EntityTrait, Set};
use sea_orm::sea_query::OnConflict;

// Single insert returning Model
let model: tenants::Model = tenants::ActiveModel {
    id: Set(id),
    slug: Set(slug),
}
.insert(db)
.await?;

// Insert ignoring conflict (ON CONFLICT DO NOTHING)
let res = oauth_exchange_permissions::Entity::insert(am)
    .on_conflict(OnConflict::new().do_nothing().to_owned())
    .do_nothing()
    .exec(db)
    .await?;

// Upsert (ON CONFLICT (...) DO UPDATE)
oauth_consents::Entity::insert(am)
    .on_conflict(
        OnConflict::columns([
            oauth_consents::Column::RealmId,
            oauth_consents::Column::ClientPk,
            oauth_consents::Column::TenantId,
            oauth_consents::Column::UserId,
        ])
        .update_columns([oauth_consents::Column::Scope, oauth_consents::Column::UpdatedAt])
        .to_owned(),
    )
    .exec(db)
    .await?;

// Bulk insert with RETURNING * (SeaORM 2.0 returns Vec<Model> cleanly)
let inserted: Vec<roles::Model> = roles::Entity::insert_many(models)
    .exec_with_returning(db)
    .await?;
```

## UPDATE & SAVE

```rust
// Update single record by ActiveModel
let mut am: users::ActiveModel = user.into();
am.enabled = Set(false);
let updated: users::Model = am.update(db).await?;

// Bulk / conditional update (does not require fetching first)
let res = users::Entity::update_many()
    .col_expr(users::Column::Enabled, Expr::value(false))
    .filter(users::COLUMN.tenant_id.eq(tenant_id))
    .filter(users::COLUMN.id.eq(user_id))
    .exec(db)
    .await?;
let affected: u64 = res.rows_affected;

// Save (INSERT if PK is NotSet, UPDATE if PK is Set/Unchanged)
let saved: users::ActiveModel = am.save(db).await?;
```

## DELETE

```rust
// Delete by primary key
let res = users::Entity::delete_by_id(user_id).exec(db).await?;

// Delete by filter (always include tenant/realm predicates in multi-tenant code)
let res = oauth_exchange_permissions::Entity::delete_many()
    .filter(oauth_exchange_permissions::COLUMN.realm_id.eq(realm_id))
    .filter(oauth_exchange_permissions::COLUMN.source_client.eq(source))
    .filter(oauth_exchange_permissions::COLUMN.target_client.eq(target))
    .exec(db)
    .await?;
```

## JSON Queries & Custom ActiveModel

- Use `into_json()` on `Select` to fetch `serde_json::Value` rows directly.
- Derive `DeriveIntoActiveModel` on API DTO structs to map validated input structs cleanly to `ActiveModel`.

## Raw SQL Queries in SeaORM 2.0

Use raw SQL through SeaORM's `ConnectionTrait` for PostgreSQL-specific queries (`WITH RECURSIVE`, `FOR UPDATE OF t`, `pg_advisory_xact_lock`, complex `ON CONFLICT ... WHERE`, `make_interval`, `RETURNING` on custom expressions).

### 1. `Statement::from_sql_and_values` + `_raw` Methods

```rust
use sea_orm::{ConnectionTrait, DbBackend, QueryResult, Statement};

let stmt = Statement::from_sql_and_values(
    DbBackend::Postgres,
    "SELECT count(*) AS cnt FROM oauth_clients WHERE realm_id = $1 AND id = ANY($2)",
    vec![realm_id.into(), client_ids.into()],
);

// Single row -> Option<QueryResult>
let row: Option<QueryResult> = db.query_one_raw(stmt).await?;
let cnt: i64 = row.ok_or(DbErr::RecordNotFound("missing".into()))?.try_get("", "cnt")?;

// Multiple rows -> Vec<QueryResult>
let rows: Vec<QueryResult> = db.query_all_raw(stmt).await?;

// Mutation (INSERT / UPDATE / DELETE) -> ExecResult
let exec = db.execute_raw(stmt).await?;
let affected: u64 = exec.rows_affected();
```

Reading positional columns without alias: `row.try_get_by_index::<T>(0)?`.
Reading named columns: `row.try_get::<T>("", "column_name")?`.

### 2. `raw_sql!` Macro (SeaORM 2.0)

Supports inline Rust variable interpolation and array expansion `{..ids}`:

```rust
use sea_orm::{EntityTrait, raw_sql};

let user: Option<users::Model> = users::Entity::find()
    .from_raw_sql(raw_sql!(
        Postgres,
        r#"SELECT * FROM users WHERE tenant_id = {tenant_id} AND id IN ({..ids})"#
    ))
    .one(db)
    .await?;
```

### 3. `FromQueryResult` for Custom Projections

```rust
use sea_orm::{DbBackend, FromQueryResult, Statement};

#[derive(Debug, FromQueryResult)]
struct TokenRow {
    user_id: Uuid,
    scope: String,
    acr: Option<String>,
}

let row: Option<TokenRow> = TokenRow::find_by_statement(Statement::from_sql_and_values(
    DbBackend::Postgres,
    "SELECT t.user_id, t.scope, ss.acr FROM oauth_tokens t JOIN user_sessions ss ON ... WHERE t.token_hash = $1 FOR UPDATE OF t",
    vec![token_hash.to_vec().into()],
))
.one(txn)
.await?;
```
