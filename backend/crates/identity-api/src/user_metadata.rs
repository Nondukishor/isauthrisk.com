//! GAP-USER-META: custom profile attributes.
//!
//! * `user_metadata` belongs to the user. The account console may read and replace it, and so may
//!   administrators. Relying parties must not make authorization decisions on it.
//! * `app_metadata` belongs to administrators: the operator API and delegated organization
//!   administrators (`admin:users:manage` over the user, never their own account). It is never
//!   returned to, or accepted from, the account console or any other self-service path.
//!
//! Both are JSON objects bounded in size, depth, key count, key shape and array length. A write
//! replaces the whole object. Values reach protocol mappers (`user_metadata` / `app_metadata`
//! mapper types), hooks and actions (`event.user`). SCIM does not map them; see
//! `docs/USER-METADATA.md`.
use crate::db::{self, DbPool};
use crate::*;
use serde::Deserialize;
use serde_json::{Map, Value, json};

/// Compact serialized size of one metadata object.
pub(crate) const MAX_BYTES: usize = 16 * 1024;
/// The root object is depth 1; `{"a":{"b":{"c":1}}}` is depth 3.
pub(crate) const MAX_DEPTH: usize = 4;
pub(crate) const MAX_KEYS_PER_OBJECT: usize = 64;
pub(crate) const MAX_TOTAL_KEYS: usize = 256;
pub(crate) const MAX_KEY_LEN: usize = 64;
pub(crate) const MAX_ARRAY_LEN: usize = 100;

/// Keys a careless JavaScript consumer could turn into prototype pollution.
const FORBIDDEN_KEYS: &[&str] = &["__proto__", "constructor", "prototype"];

/// `[A-Za-z_][A-Za-z0-9_.-]{0,63}`, minus the prototype keys.
pub(crate) fn key_ok(key: &str) -> bool {
    let b = key.as_bytes();
    (1..=MAX_KEY_LEN).contains(&b.len())
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
        && !FORBIDDEN_KEYS.contains(&key)
}

fn walk(value: &Value, depth: usize, keys: &mut usize) -> Result<(), &'static str> {
    match value {
        Value::Object(map) => {
            if depth > MAX_DEPTH {
                return Err("metadata is nested too deeply (maximum depth 4)");
            }
            if map.len() > MAX_KEYS_PER_OBJECT {
                return Err("a metadata object may have at most 64 keys");
            }
            *keys += map.len();
            if *keys > MAX_TOTAL_KEYS {
                return Err("metadata may have at most 256 keys in total");
            }
            for (key, item) in map {
                if !key_ok(key) {
                    return Err(
                        "metadata keys must be 1-64 characters of letters, digits, '_', '.' or '-', starting with a letter or '_'",
                    );
                }
                walk(item, depth + 1, keys)?;
            }
            Ok(())
        }
        Value::Array(items) => {
            if depth > MAX_DEPTH {
                return Err("metadata is nested too deeply (maximum depth 4)");
            }
            if items.len() > MAX_ARRAY_LEN {
                return Err("a metadata array may have at most 100 items");
            }
            items
                .iter()
                .try_for_each(|item| walk(item, depth + 1, keys))
        }
        // PostgreSQL jsonb cannot store NUL, and no attribute needs control characters.
        Value::String(text) if text.chars().any(|c| c == '\0') => {
            Err("metadata strings must not contain NUL")
        }
        _ => Ok(()),
    }
}

/// Accepts only a bounded JSON object.
pub(crate) fn validate(value: &Value) -> Result<(), &'static str> {
    if !value.is_object() {
        return Err("metadata must be a JSON object");
    }
    let size = serde_json::to_vec(value)
        .map_err(|_| "metadata must be a JSON object")?
        .len();
    if size > MAX_BYTES {
        return Err("metadata may be at most 16384 bytes");
    }
    walk(value, 1, &mut 0)
}

#[derive(Serialize)]
pub(crate) struct Metadata {
    pub user_metadata: Value,
    pub app_metadata: Value,
}

pub(crate) async fn read(pool: &DbPool, tenant: Uuid, user: Uuid) -> Result<Metadata, ApiError> {
    let row = users::Entity::find()
        .filter(users::COLUMN.tenant_id.eq(tenant))
        .filter(users::COLUMN.id.eq(user))
        .one(pool)
        .await
        .map_err(db_error)?
        .ok_or((StatusCode::NOT_FOUND, "user not found".into()))?;
    Ok(Metadata {
        user_metadata: row.user_metadata,
        app_metadata: row.app_metadata,
    })
}

/// Replaces whichever objects are given. Validation runs first; the caller decides who may
/// write `app_metadata`.
async fn store<C: sea_orm::ConnectionTrait>(
    db: &C,
    tenant: Uuid,
    user: Uuid,
    user_metadata: Option<&Value>,
    app_metadata: Option<&Value>,
) -> Result<(), ApiError> {
    for value in [user_metadata, app_metadata].into_iter().flatten() {
        validate(value).map_err(invalid)?;
    }
    let done = db::raw("UPDATE users SET user_metadata=COALESCE($3,user_metadata),app_metadata=COALESCE($4,app_metadata) WHERE tenant_id=$1 AND id=$2 AND scim_deleted_at IS NULL")
        .bind(tenant)
        .bind(user)
        .bind(user_metadata)
        .bind(app_metadata)
        .execute(db)
        .await
        .map_err(db_error)?;
    if done == 0 {
        return Err((StatusCode::NOT_FOUND, "user not found".into()));
    }
    Ok(())
}

/// Names of the objects a write changed, for audit details. Values are never audited.
fn fields(user_metadata: bool, app_metadata: bool) -> Vec<&'static str> {
    let mut out = Vec::new();
    if user_metadata {
        out.push("user_metadata");
    }
    if app_metadata {
        out.push("app_metadata");
    }
    out
}

/// An administrative update. Unknown members are refused.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AdminUpdate {
    #[serde(default)]
    user_metadata: Option<Value>,
    #[serde(default)]
    app_metadata: Option<Value>,
}

impl AdminUpdate {
    fn check(&self) -> Result<(), ApiError> {
        if self.user_metadata.is_none() && self.app_metadata.is_none() {
            return Err(invalid("send user_metadata, app_metadata or both"));
        }
        Ok(())
    }
}

/// Refuses `app_metadata` on a self-service request, whatever its value (including `null`).
pub(crate) fn refuse_app_metadata(extra: &Map<String, Value>) -> Result<(), ApiError> {
    if extra.contains_key("app_metadata") {
        return Err((
            StatusCode::FORBIDDEN,
            "app_metadata can only be changed by an administrator".into(),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------- operator API

pub(crate) async fn operator_get(
    Path((tenant, user)): Path<(Uuid, Uuid)>,
    State(s): State<Shared>,
) -> Result<Json<Metadata>, ApiError> {
    read(&s.pool, tenant, user).await.map(Json)
}

pub(crate) async fn operator_put(
    Path((tenant, user)): Path<(Uuid, Uuid)>,
    State(s): State<Shared>,
    Json(req): Json<AdminUpdate>,
) -> Result<Json<Metadata>, ApiError> {
    req.check()?;
    store(
        &s.pool,
        tenant,
        user,
        req.user_metadata.as_ref(),
        req.app_metadata.as_ref(),
    )
    .await?;
    audit_events::Entity::insert(audit_events::ActiveModel {
        tenant_id: Set(tenant),
        actor_kind: Set("operator".into()),
        action: Set("user.metadata_updated".into()),
        resource_id: Set(Some(user)),
        details: Set(
            json!({ "fields": fields(req.user_metadata.is_some(), req.app_metadata.is_some()) }),
        ),
        ..Default::default()
    })
    .exec_without_returning(&s.pool)
    .await
    .map_err(db_error)?;
    read(&s.pool, tenant, user).await.map(Json)
}

// ---------------------------------------------------------------- delegated administrators

/// Called by the admin console inside a locked transaction after `manageable` proved the
/// caller may manage `target`.
pub(crate) async fn admin_store<C: sea_orm::ConnectionTrait>(
    db: &C,
    c: &console::Caller,
    target: Uuid,
    req: &AdminUpdate,
) -> Result<(), ApiError> {
    req.check()?;
    store(
        db,
        c.tenant,
        target,
        req.user_metadata.as_ref(),
        req.app_metadata.as_ref(),
    )
    .await?;
    console::audit_by(
        db,
        c,
        "user.metadata_updated",
        target,
        json!({ "fields": fields(req.user_metadata.is_some(), req.app_metadata.is_some()) }),
    )
    .await
}

// ---------------------------------------------------------------- account console

#[derive(Deserialize)]
pub(crate) struct SelfUpdate {
    user_metadata: Value,
    /// Every other member. `app_metadata` here is a privilege-escalation attempt.
    #[serde(flatten)]
    extra: Map<String, Value>,
}

/// The signed-in user replaces their own `user_metadata`.
pub(crate) async fn account_put(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: axum::http::Method,
    Path(realm): Path<Uuid>,
    Json(req): Json<SelfUpdate>,
) -> Result<Json<Value>, ApiError> {
    let c = console::caller(&s, &headers, &method, realm).await?;
    refuse_app_metadata(&req.extra)?;
    if !req.extra.is_empty() {
        return Err(invalid("only user_metadata can be changed here"));
    }
    store_own(&s, &c, &req.user_metadata).await?;
    Ok(Json(
        json!({ "user_metadata": read(&s.pool, c.tenant, c.user).await?.user_metadata }),
    ))
}

/// Self-service write of `user_metadata` only, audited as the user.
pub(crate) async fn store_own(
    s: &AppState,
    c: &console::Caller,
    user_metadata: &Value,
) -> Result<(), ApiError> {
    store(&s.pool, c.tenant, c.user, Some(user_metadata), None).await?;
    console::audit_by(
        &s.pool,
        c,
        "account.metadata_updated",
        c.user,
        json!({ "fields": ["user_metadata"] }),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nest(depth: usize) -> Value {
        let mut v = json!(1);
        for _ in 0..depth {
            v = json!({ "k": v });
        }
        v
    }

    #[test]
    fn accepts_bounded_objects() {
        assert!(validate(&json!({})).is_ok());
        assert!(validate(&json!({"theme":"dark","plan":{"tier":"pro","seats":[1,2,3]}})).is_ok());
        assert!(validate(&nest(4)).is_ok());
        assert!(validate(&json!({"a.b-c_d": true, "_x": null})).is_ok());
    }

    #[test]
    fn rejects_non_objects_and_limits() {
        for bad in [json!([]), json!("x"), json!(1), Value::Null] {
            assert!(validate(&bad).is_err(), "{bad}");
        }
        assert!(validate(&nest(5)).is_err(), "depth 5");
        assert!(validate(&json!({"a":[[[[1]]]]})).is_err(), "array depth");
        let big = json!({ "blob": "x".repeat(MAX_BYTES) });
        assert!(validate(&big).is_err(), "size");
        let wide: Map<String, Value> = (0..65).map(|i| (format!("k{i}"), json!(i))).collect();
        assert!(validate(&Value::Object(wide)).is_err(), "keys per object");
        let total: Map<String, Value> = (0..5)
            .map(|i| {
                let inner: Map<String, Value> =
                    (0..60).map(|j| (format!("k{j}"), json!(j))).collect();
                (format!("o{i}"), Value::Object(inner))
            })
            .collect();
        assert!(validate(&Value::Object(total)).is_err(), "total keys");
        assert!(
            validate(&json!({ "list": vec![0; 101] })).is_err(),
            "array length"
        );
        assert!(validate(&json!({ "s": "a\u{0}b" })).is_err(), "NUL");
    }

    #[test]
    fn rejects_unsafe_keys() {
        for key in [
            "",
            "1abc",
            "has space",
            "$where",
            "a/b",
            "__proto__",
            "constructor",
            "prototype",
        ] {
            let mut map = Map::new();
            map.insert(key.to_string(), json!(1));
            assert!(validate(&Value::Object(map)).is_err(), "{key:?}");
        }
        assert!(!key_ok(&"k".repeat(65)));
    }

    #[test]
    fn self_service_cannot_carry_app_metadata() {
        let req: SelfUpdate =
            serde_json::from_value(json!({"user_metadata":{},"app_metadata":null})).unwrap();
        assert_eq!(
            refuse_app_metadata(&req.extra).unwrap_err().0,
            StatusCode::FORBIDDEN
        );
        let req: SelfUpdate = serde_json::from_value(json!({"user_metadata":{"a":1}})).unwrap();
        assert!(refuse_app_metadata(&req.extra).is_ok() && req.extra.is_empty());
    }

    #[test]
    fn admin_update_refuses_unknown_members() {
        assert!(serde_json::from_value::<AdminUpdate>(json!({"roles":["admin"]})).is_err());
        let empty: AdminUpdate = serde_json::from_value(json!({})).unwrap();
        assert!(empty.check().is_err());
    }
}
