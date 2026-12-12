# 5. Relations, Entity Loader & Nested ActiveModels (SeaORM 2.0)

Source: https://www.sea-ql.org/SeaORM/docs/index/ (Chapters 6 & 8.8)

## Inline Relation Attributes (`#[sea_orm::model]`)

```rust
mod user {
    use sea_orm::entity::prelude::*;

    #[sea_orm::model]
    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "user")]
    pub struct Model {
        #[sea_orm(primary_key)]
        pub id: i32,
        pub name: String,
        #[sea_orm(has_one)]
        pub profile: HasOne<super::profile::Entity>,
        #[sea_orm(has_many)]
        pub posts: HasMany<super::post::Entity>,
    }

    impl ActiveModelBehavior for ActiveModel {}
}

mod post {
    use sea_orm::entity::prelude::*;

    #[sea_orm::model]
    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "post")]
    pub struct Model {
        #[sea_orm(primary_key)]
        pub id: i32,
        pub user_id: i32,
        pub title: String,
        #[sea_orm(belongs_to, from = "user_id", to = "id")]
        pub author: BelongsTo<super::user::Entity>,
        #[sea_orm(has_many, via = "post_tag")]
        pub tags: HasMany<super::tag::Entity>,
    }

    impl ActiveModelBehavior for ActiveModel {}
}
```

For self-referential or multiple relations between the same two entities, disambiguate with `relation_enum = "..."` and `via_rel = "..."` (or define explicit `Relation` enum variants).

## Entity Loader (Smart Eager Loading — Eliminates N+1)

`Entity::load()` uses `JOIN` for 1-to-1 relations and batched `WHERE IN` queries for 1-to-N and M-to-N relations, returning `ModelEx` structs with populated relation fields:

```rust
let user: Option<user::ModelEx> = user::Entity::load()
    .filter_by_id(42)
    .with(profile::Entity)
    .with((post::Entity, tag::Entity))
    .one(db)
    .await?;
```

## Model Loader (`LoaderTrait`)

Batch-load relations for an already-fetched `Vec<Model>`:

```rust
use sea_orm::LoaderTrait;

let users: Vec<user::Model> = user::Entity::find().all(db).await?;
let posts: Vec<Vec<post::Model>> = users.load_many(post::Entity, db).await?;
```

## Nested Selects (`#[sea_orm(nested)]`)

Map joined columns into nested structs via `FromQueryResult`:

```rust
#[derive(FromQueryResult)]
struct ClientWithRealm {
    id: Uuid,
    client_id: String,
    #[sea_orm(nested)]
    realm: RealmSummary,
}

#[derive(FromQueryResult)]
struct RealmSummary {
    #[sea_orm(alias = "realm_tenant_id")]
    tenant_id: Uuid,
    #[sea_orm(alias = "realm_enabled")]
    enabled: bool,
}
```

## Multi Selects & Relational Existence (`has_related`)

```rust
// Multi-entity select
let rows: Vec<(order::Model, Option<lineitem::Model>, Option<cake::Model>)> =
    order::Entity::find()
        .find_also_related(lineitem::Entity)
        .and_also_related(cake::Entity)
        .all(db)
        .await?;

// EXISTS filter via relation
let active = user::Entity::find()
    .has_related(post::Entity, post::COLUMN.published.eq(true))
    .all(db)
    .await?;
```

## Nested ActiveModel (Transactional Graph Writes)

SeaORM 2.0 supports inserting/updating an entity graph in topological FK order:

```rust
let user = user::ActiveModel::builder()
    .set_name("Alice")
    .set_profile(profile::ActiveModel::builder().set_bio("Admin"))
    .add_post(post::ActiveModel::builder().set_title("Hello"))
    .save(db)
    .await?;
```
