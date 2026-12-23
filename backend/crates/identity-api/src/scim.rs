//! SCIM 2.0 user provisioning for one realm. The operator bearer is required.
//! Filters are parsed and bound; they are never concatenated into SQL.
//! Creating a user never attaches an existing account by email. Deprovisioning
//! disables the account, revokes sessions and pending MFA, and frees the userName.
use crate::db::{self, DbPool, DbRow, DbTx, RowExt};
use crate::*;
use axum::extract::Query;
use axum::response::{IntoResponse, Response};
use serde_json::{Map, Value, json};

const USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const GROUP: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
const PATCH: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
const BULK: &str = "urn:ietf:params:scim:api:messages:2.0:BulkRequest";
const LIST: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
const ERROR: &str = "urn:ietf:params:scim:api:messages:2.0:Error";
const COLS: &str = "id, username, external_id, enabled, email, email_verified, first_name, last_name, scim_created_at, scim_updated_at";
const MAX_OPS: usize = 10;

#[derive(Debug)]
pub(crate) struct ScimError {
    status: StatusCode,
    body: Value,
}
impl IntoResponse for ScimError {
    fn into_response(self) -> Response {
        scim_response(self.status, self.body)
    }
}
fn fail(status: StatusCode, scim_type: Option<&str>, detail: &'static str) -> ScimError {
    let mut body = json!({"schemas": [ERROR], "status": status.as_str(), "detail": detail});
    if let Some(kind) = scim_type {
        body["scimType"] = json!(kind);
    }
    ScimError { status, body }
}
fn scim_response(status: StatusCode, body: Value) -> Response {
    let mut response = (status, Json(body)).into_response();
    response.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/scim+json"),
    );
    response
}
fn db(error: DbErr) -> ScimError {
    match db_error(error) {
        (StatusCode::CONFLICT, _) => fail(
            StatusCode::CONFLICT,
            Some("uniqueness"),
            "duplicate resource",
        ),
        (StatusCode::NOT_FOUND, _) => fail(StatusCode::NOT_FOUND, None, "not found"),
        (StatusCode::BAD_REQUEST, _) => fail(
            StatusCode::BAD_REQUEST,
            Some("invalidValue"),
            "invalid resource",
        ),
        _ => fail(StatusCode::INTERNAL_SERVER_ERROR, None, "database error"),
    }
}

#[derive(Debug, PartialEq)]
enum Filter {
    UserNameEq(String),
    UserNameSw(String),
    UserNameCo(String),
    ExternalEq(String),
    EmailEq(String),
    GivenEq(String),
    FamilyEq(String),
    ActiveEq(bool),
}
fn parse_filter(input: &str) -> Result<Filter, ()> {
    if input.is_empty() || input.len() > 300 || input.chars().any(char::is_control) {
        return Err(());
    }
    let mut parts = input.split_whitespace();
    let attr = parts.next().ok_or(())?.to_ascii_lowercase();
    let op = parts.next().ok_or(())?.to_ascii_lowercase();
    let rest = parts.collect::<Vec<_>>().join(" ");
    if matches!(
        op.as_str(),
        "and" | "or" | "not" | "gt" | "ge" | "lt" | "le" | "ne"
    ) {
        return Err(());
    }
    if op == "pr" {
        return Err(());
    }
    if !matches!(op.as_str(), "eq" | "sw" | "co") {
        return Err(());
    }
    if attr == "active" {
        if op != "eq" {
            return Err(());
        }
        let flag = match rest.as_str() {
            "true" => true,
            "false" => false,
            _ => return Err(()),
        };
        return Ok(Filter::ActiveEq(flag));
    }
    let value = quoted(&rest)?;
    if value.is_empty() || value.chars().any(char::is_control) {
        return Err(());
    }
    match (attr.as_str(), op.as_str()) {
        ("username", "eq") => Ok(Filter::UserNameEq(value)),
        ("username", "sw") => Ok(Filter::UserNameSw(value)),
        ("username", "co") => Ok(Filter::UserNameCo(value)),
        ("externalid", "eq") => Ok(Filter::ExternalEq(value)),
        ("emails.value", "eq") => Ok(Filter::EmailEq(value)),
        ("name.givenname", "eq") => Ok(Filter::GivenEq(value)),
        ("name.familyname", "eq") => Ok(Filter::FamilyEq(value)),
        _ => Err(()),
    }
}
fn quoted(input: &str) -> Result<String, ()> {
    let input = input.trim();
    if !input.starts_with('"') || !input.ends_with('"') || input.len() < 2 {
        return Err(());
    }
    let inner = &input[1..input.len() - 1];
    if inner.contains('"') || inner.contains('\\') {
        return Err(());
    }
    Ok(inner.to_string())
}
pub(crate) fn like_pattern(value: &str, contains: bool) -> String {
    let escaped = value
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_");
    if contains {
        format!("%{escaped}%")
    } else {
        format!("{escaped}%")
    }
}

struct Draft {
    username: String,
    external_id: Option<String>,
    active: bool,
    given: Option<String>,
    family: Option<String>,
    email: Option<String>,
}
fn user_name_ok(value: &str) -> bool {
    (1..=200).contains(&value.len())
        && !value.to_ascii_lowercase().starts_with("scim-deleted-")
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '@' | '+' | '-'))
}
fn external_ok(value: &str) -> bool {
    (1..=256).contains(&value.len()) && !value.chars().any(char::is_control)
}
fn object(value: &Value) -> Result<&Map<String, Value>, ScimError> {
    value.as_object().ok_or_else(|| {
        fail(
            StatusCode::BAD_REQUEST,
            Some("invalidValue"),
            "invalid resource",
        )
    })
}
fn schemas_are(body: &Map<String, Value>, expected: &str) -> Result<(), ScimError> {
    let schemas = body
        .get("schemas")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            fail(
                StatusCode::BAD_REQUEST,
                Some("invalidValue"),
                "invalid resource",
            )
        })?;
    if schemas.len() != 1 || schemas[0].as_str() != Some(expected) {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            Some("invalidValue"),
            "unsupported schema",
        ));
    }
    Ok(())
}
fn read_user(body: &Value, replacing: bool) -> Result<Draft, ScimError> {
    let body = object(body)?;
    schemas_are(body, USER)?;
    let allowed = [
        "schemas",
        "userName",
        "externalId",
        "active",
        "name",
        "emails",
        "id",
    ];
    if body.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            Some("invalidValue"),
            "unsupported attribute",
        ));
    }
    if !replacing && body.contains_key("id") {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            Some("mutability"),
            "id is immutable",
        ));
    }
    let username = body
        .get("userName")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if !user_name_ok(username) {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            Some("invalidValue"),
            "invalid userName",
        ));
    }
    let external_id = match body.get("externalId") {
        None => None,
        Some(Value::String(value)) if external_ok(value.trim()) => Some(value.trim().to_string()),
        Some(_) => {
            return Err(fail(
                StatusCode::BAD_REQUEST,
                Some("invalidValue"),
                "invalid externalId",
            ));
        }
    };
    let active = match body.get("active") {
        None => true,
        Some(Value::Bool(value)) => *value,
        Some(_) => {
            return Err(fail(
                StatusCode::BAD_REQUEST,
                Some("invalidValue"),
                "invalid active",
            ));
        }
    };
    let (given, family) = read_name(body.get("name"))?;
    let email = read_emails(body.get("emails"))?;
    Ok(Draft {
        username: username.to_string(),
        external_id,
        active,
        given,
        family,
        email,
    })
}
fn read_name(value: Option<&Value>) -> Result<(Option<String>, Option<String>), ScimError> {
    let Some(value) = value else {
        return Ok((None, None));
    };
    let name = object(value)?;
    if name
        .keys()
        .any(|key| key != "givenName" && key != "familyName")
    {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            Some("invalidValue"),
            "unsupported attribute",
        ));
    }
    Ok((
        clean(name.get("givenName"))?,
        clean(name.get("familyName"))?,
    ))
}
fn clean(value: Option<&Value>) -> Result<Option<String>, ScimError> {
    let Some(value) = value else {
        return Ok(None);
    };
    let Value::String(text) = value else {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            Some("invalidValue"),
            "invalid name",
        ));
    };
    flows::clean_name(Some(text)).map_err(|_| {
        fail(
            StatusCode::BAD_REQUEST,
            Some("invalidValue"),
            "invalid name",
        )
    })
}
fn read_emails(value: Option<&Value>) -> Result<Option<String>, ScimError> {
    let Some(value) = value else {
        return Ok(None);
    };
    let items = value.as_array().ok_or_else(|| {
        fail(
            StatusCode::BAD_REQUEST,
            Some("invalidValue"),
            "invalid emails",
        )
    })?;
    if items.is_empty() {
        return Ok(None);
    }
    if items.len() > 1 {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            Some("invalidValue"),
            "one email is supported",
        ));
    }
    let item = object(&items[0])?;
    if item.keys().any(|key| key != "value" && key != "primary") {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            Some("invalidValue"),
            "unsupported attribute",
        ));
    }
    let email = item
        .get("value")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if !flows::valid_email(email) {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            Some("invalidValue"),
            "invalid email",
        ));
    }
    Ok(Some(email.to_string()))
}

async fn tenant_of(pool: &DbPool, realm: Uuid) -> Result<Uuid, ScimError> {
    realms::Entity::find_by_id(realm)
        .filter(realms::COLUMN.enabled.eq(true))
        .one(pool)
        .await
        .map_err(db)?
        .map(|r| r.tenant_id)
        .ok_or_else(|| fail(StatusCode::NOT_FOUND, None, "realm not found"))
}
fn location(base: &str, realm: Uuid, user: Uuid) -> String {
    format!("{base}/realms/{realm}/scim/v2/Users/{user}")
}
fn stamp(value: chrono::DateTime<chrono::Utc>) -> String {
    value.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}
fn resource(row: &DbRow, loc: &str) -> Result<Value, ScimError> {
    let id: Uuid = row.col("id").map_err(db)?;
    let username: String = row.col("username").map_err(db)?;
    let external_id: Option<String> = row.col("external_id").map_err(db)?;
    let active: bool = row.col("enabled").map_err(db)?;
    let email: Option<String> = row.col("email").map_err(db)?;
    let verified: bool = row.col("email_verified").map_err(db)?;
    let given: Option<String> = row.col("first_name").map_err(db)?;
    let family: Option<String> = row.col("last_name").map_err(db)?;
    let created = stamp(row.col("scim_created_at").map_err(db)?);
    let modified = stamp(row.col("scim_updated_at").map_err(db)?);
    let mut body = json!({
        "schemas": [USER],
        "id": id,
        "userName": username,
        "active": active,
        "meta": {"resourceType": "User", "created": created, "lastModified": modified, "location": loc}
    });
    if let Some(value) = external_id {
        body["externalId"] = json!(value);
    }
    if given.is_some() || family.is_some() {
        body["name"] = json!({"givenName": given, "familyName": family});
    }
    if let Some(value) = email {
        body["emails"] = json!([{"value": value, "primary": true, "verified": verified}]);
    }
    Ok(body)
}

const NOT_DELETED: &str = "tenant_id=$1 AND realm_id=$2 AND scim_deleted_at IS NULL";
fn list_sql(predicate: &str, with_value: bool) -> String {
    let (limit, offset) = if with_value {
        ("$4", "$5")
    } else {
        ("$3", "$4")
    };
    format!(
        "SELECT {COLS} FROM users WHERE {NOT_DELETED} AND {predicate} ORDER BY lower(username), id LIMIT {limit} OFFSET {offset}"
    )
}
fn count_sql(predicate: &str) -> String {
    format!("SELECT count(*) FROM users WHERE {NOT_DELETED} AND {predicate}")
}

async fn search(
    pool: &DbPool,
    tenant: Uuid,
    realm: Uuid,
    filter: Option<Filter>,
    limit: i64,
    offset: i64,
) -> Result<(i64, Vec<DbRow>), ScimError> {
    match filter {
        None => {
            fetch(
                pool,
                "TRUE",
                (tenant, realm),
                None::<String>,
                None,
                limit,
                offset,
            )
            .await
        }
        Some(Filter::ActiveEq(value)) => {
            fetch(
                pool,
                "enabled=$3",
                (tenant, realm),
                None,
                Some(value),
                limit,
                offset,
            )
            .await
        }
        Some(Filter::UserNameEq(value)) => {
            text(
                pool,
                "lower(username)=lower($3)",
                tenant,
                realm,
                value,
                limit,
                offset,
            )
            .await
        }
        Some(Filter::UserNameSw(value)) => {
            text(
                pool,
                "lower(username) LIKE lower($3) ESCAPE '\\'",
                tenant,
                realm,
                like_pattern(&value, false),
                limit,
                offset,
            )
            .await
        }
        Some(Filter::UserNameCo(value)) => {
            text(
                pool,
                "lower(username) LIKE lower($3) ESCAPE '\\'",
                tenant,
                realm,
                like_pattern(&value, true),
                limit,
                offset,
            )
            .await
        }
        Some(Filter::ExternalEq(value)) => {
            text(pool, "external_id=$3", tenant, realm, value, limit, offset).await
        }
        Some(Filter::EmailEq(value)) => {
            text(
                pool,
                "lower(email)=lower($3)",
                tenant,
                realm,
                value,
                limit,
                offset,
            )
            .await
        }
        Some(Filter::GivenEq(value)) => {
            text(
                pool,
                "lower(first_name)=lower($3)",
                tenant,
                realm,
                value,
                limit,
                offset,
            )
            .await
        }
        Some(Filter::FamilyEq(value)) => {
            text(
                pool,
                "lower(last_name)=lower($3)",
                tenant,
                realm,
                value,
                limit,
                offset,
            )
            .await
        }
    }
}
async fn text(
    pool: &DbPool,
    predicate: &str,
    tenant: Uuid,
    realm: Uuid,
    value: String,
    limit: i64,
    offset: i64,
) -> Result<(i64, Vec<DbRow>), ScimError> {
    fetch(
        pool,
        predicate,
        (tenant, realm),
        Some(value),
        None,
        limit,
        offset,
    )
    .await
}
async fn fetch(
    pool: &DbPool,
    predicate: &str,
    (tenant, realm): (Uuid, Uuid),
    text: Option<String>,
    flag: Option<bool>,
    limit: i64,
    offset: i64,
) -> Result<(i64, Vec<DbRow>), ScimError> {
    let total: i64 = match (&text, flag) {
        (None, None) => {
            db::raw(&count_sql(predicate))
                .bind(tenant)
                .bind(realm)
                .fetch_scalar_one(pool)
                .await
        }
        (Some(value), None) => {
            db::raw(&count_sql(predicate))
                .bind(tenant)
                .bind(realm)
                .bind(value)
                .fetch_scalar_one(pool)
                .await
        }
        (None, Some(value)) => {
            db::raw(&count_sql(predicate))
                .bind(tenant)
                .bind(realm)
                .bind(value)
                .fetch_scalar_one(pool)
                .await
        }
        (Some(_), Some(_)) => unreachable!("a filter is either text or boolean"),
    }
    .map_err(db)?;
    let with_value = text.is_some() || flag.is_some();
    let rows = match (&text, flag) {
        (None, None) => {
            db::raw(&list_sql(predicate, with_value))
                .bind(tenant)
                .bind(realm)
                .bind(limit)
                .bind(offset)
                .fetch_all(pool)
                .await
        }
        (Some(value), None) => {
            db::raw(&list_sql(predicate, with_value))
                .bind(tenant)
                .bind(realm)
                .bind(value)
                .bind(limit)
                .bind(offset)
                .fetch_all(pool)
                .await
        }
        (None, Some(value)) => {
            db::raw(&list_sql(predicate, with_value))
                .bind(tenant)
                .bind(realm)
                .bind(value)
                .bind(limit)
                .bind(offset)
                .fetch_all(pool)
                .await
        }
        (Some(_), Some(_)) => unreachable!("a filter is either text or boolean"),
    }
    .map_err(db)?;
    Ok((total, rows))
}

#[derive(serde::Deserialize)]
pub(crate) struct ListQuery {
    filter: Option<String>,
    #[serde(rename = "startIndex")]
    start_index: Option<i64>,
    count: Option<i64>,
    #[serde(rename = "sortBy")]
    sort_by: Option<String>,
    attributes: Option<String>,
    #[serde(rename = "excludedAttributes")]
    excluded_attributes: Option<String>,
}
pub(crate) async fn list_users(
    Path(realm): Path<Uuid>,
    State(s): State<Shared>,
    Query(q): Query<ListQuery>,
) -> Result<Response, ScimError> {
    if q.sort_by.is_some() || q.attributes.is_some() || q.excluded_attributes.is_some() {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            Some("invalidValue"),
            "sorting and attribute selection are not supported",
        ));
    }
    let start = q.start_index.unwrap_or(1);
    let count = q.count.unwrap_or(100);
    if !(1..=10_000).contains(&start) || !(0..=100).contains(&count) {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            Some("invalidValue"),
            "invalid pagination",
        ));
    }
    let filter = match q.filter.as_deref() {
        None => None,
        Some(value) => Some(parse_filter(value).map_err(|()| {
            fail(
                StatusCode::BAD_REQUEST,
                Some("invalidFilter"),
                "unsupported filter",
            )
        })?),
    };
    let tenant = tenant_of(&s.pool, realm).await?;
    let (total, rows) = search(&s.pool, tenant, realm, filter, count, start - 1).await?;
    let mut resources = Vec::new();
    for row in rows {
        let id: Uuid = row.col("id").map_err(db)?;
        resources.push(resource(&row, &location(&s.oidc.issuer_base, realm, id))?);
    }
    Ok(scim_response(
        StatusCode::OK,
        json!({
            "schemas": [LIST],
            "totalResults": total,
            "startIndex": start,
            "itemsPerPage": resources.len(),
            "Resources": resources
        }),
    ))
}

pub(crate) async fn get_user(
    Path((realm, raw)): Path<(Uuid, String)>,
    State(s): State<Shared>,
) -> Result<Response, ScimError> {
    let tenant = tenant_of(&s.pool, realm).await?;
    let id =
        Uuid::parse_str(&raw).map_err(|_| fail(StatusCode::NOT_FOUND, None, "user not found"))?;
    let row = load(&s.pool, tenant, realm, id).await?;
    Ok(scim_response(
        StatusCode::OK,
        resource(&row, &location(&s.oidc.issuer_base, realm, id))?,
    ))
}
async fn load(pool: &DbPool, tenant: Uuid, realm: Uuid, id: Uuid) -> Result<DbRow, ScimError> {
    db::raw(&format!(
        "SELECT {COLS} FROM users WHERE {NOT_DELETED} AND id=$3"
    ))
    .bind(tenant)
    .bind(realm)
    .bind(id)
    .fetch_optional(pool)
    .await
    .map_err(db)?
    .ok_or_else(|| fail(StatusCode::NOT_FOUND, None, "user not found"))
}

pub(crate) async fn create_user(
    Path(realm): Path<Uuid>,
    State(s): State<Shared>,
    Json(body): Json<Value>,
) -> Result<Response, ScimError> {
    let draft = read_user(&body, false)?;
    let tenant = tenant_of(&s.pool, realm).await?;
    let id = Uuid::new_v4();
    let tx = s.pool.begin().await.map_err(db)?;
    users::Entity::insert(users::ActiveModel {
        id: Set(id),
        tenant_id: Set(tenant),
        realm_id: Set(realm),
        username: Set(draft.username.clone()),
        external_id: Set(draft.external_id.clone()),
        enabled: Set(draft.active),
        email: Set(draft.email.clone()),
        email_verified: Set(false),
        first_name: Set(draft.given.clone()),
        last_name: Set(draft.family.clone()),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db)?;
    let row = load_tx(&tx, tenant, realm, id).await?;
    tx.commit().await.map_err(db)?;
    audit(&s.pool, tenant, "scim.user.created", id)
        .await
        .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, None, "database error"))?;
    let loc = location(&s.oidc.issuer_base, realm, id);
    let mut response = scim_response(StatusCode::CREATED, resource(&row, &loc)?);
    if let Ok(header) = axum::http::HeaderValue::from_str(&loc) {
        response
            .headers_mut()
            .insert(axum::http::header::LOCATION, header);
    }
    Ok(response)
}
async fn load_tx(tx: &DbTx, tenant: Uuid, realm: Uuid, id: Uuid) -> Result<DbRow, ScimError> {
    db::raw(&format!(
        "SELECT {COLS} FROM users WHERE {NOT_DELETED} AND id=$3"
    ))
    .bind(tenant)
    .bind(realm)
    .bind(id)
    .fetch_optional(tx)
    .await
    .map_err(db)?
    .ok_or_else(|| fail(StatusCode::NOT_FOUND, None, "user not found"))
}

pub(crate) async fn replace_user(
    Path((realm, raw)): Path<(Uuid, String)>,
    State(s): State<Shared>,
    Json(body): Json<Value>,
) -> Result<Response, ScimError> {
    let id =
        Uuid::parse_str(&raw).map_err(|_| fail(StatusCode::NOT_FOUND, None, "user not found"))?;
    if let Some(sent) = body.get("id").and_then(Value::as_str)
        && sent != id.to_string()
    {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            Some("mutability"),
            "id is immutable",
        ));
    }
    let draft = read_user(&body, true)?;
    let tenant = tenant_of(&s.pool, realm).await?;
    let tx = s.pool.begin().await.map_err(db)?;
    let existing = lock_user(&tx, tenant, realm, id).await?;
    let verified = keep_verified(&existing, draft.email.as_deref());
    write_user(&tx, tenant, realm, id, &draft, verified).await?;
    if !draft.active {
        end_access(&tx, tenant, realm, id).await?;
    }
    let row = load_tx(&tx, tenant, realm, id).await?;
    tx.commit().await.map_err(db)?;
    Ok(scim_response(
        StatusCode::OK,
        resource(&row, &location(&s.oidc.issuer_base, realm, id))?,
    ))
}

pub(crate) async fn patch_user(
    Path((realm, raw)): Path<(Uuid, String)>,
    State(s): State<Shared>,
    Json(body): Json<Value>,
) -> Result<Response, ScimError> {
    let id =
        Uuid::parse_str(&raw).map_err(|_| fail(StatusCode::NOT_FOUND, None, "user not found"))?;
    let tenant = tenant_of(&s.pool, realm).await?;
    let tx = s.pool.begin().await.map_err(db)?;
    let row = lock_user(&tx, tenant, realm, id).await?;
    let mut draft = draft_from(&row)?;
    let verified_before: bool = row.col("email_verified").map_err(db)?;
    let email_before: Option<String> = row.col("email").map_err(db)?;
    apply_patch(&body, &mut draft)?;
    let verified = verified_before && same_email(email_before.as_deref(), draft.email.as_deref());
    write_user(&tx, tenant, realm, id, &draft, verified).await?;
    if !draft.active {
        end_access(&tx, tenant, realm, id).await?;
    }
    let row = load_tx(&tx, tenant, realm, id).await?;
    tx.commit().await.map_err(db)?;
    audit(&s.pool, tenant, "scim.user.patched", id)
        .await
        .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, None, "database error"))?;
    Ok(scim_response(
        StatusCode::OK,
        resource(&row, &location(&s.oidc.issuer_base, realm, id))?,
    ))
}

pub(crate) async fn delete_user(
    Path((realm, raw)): Path<(Uuid, String)>,
    State(s): State<Shared>,
) -> Result<StatusCode, ScimError> {
    let id =
        Uuid::parse_str(&raw).map_err(|_| fail(StatusCode::NOT_FOUND, None, "user not found"))?;
    let tenant = tenant_of(&s.pool, realm).await?;
    let tx = s.pool.begin().await.map_err(db)?;
    let done = tombstone(&tx, tenant, realm, id).await?;
    if !done {
        return Err(fail(StatusCode::NOT_FOUND, None, "user not found"));
    }
    end_access(&tx, tenant, realm, id).await?;
    tx.commit().await.map_err(db)?;
    audit(&s.pool, tenant, "scim.user.deprovisioned", id)
        .await
        .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, None, "database error"))?;
    Ok(StatusCode::NO_CONTENT)
}

fn draft_from(row: &DbRow) -> Result<Draft, ScimError> {
    Ok(Draft {
        username: row.col("username").map_err(db)?,
        external_id: row.col("external_id").map_err(db)?,
        active: row.col("enabled").map_err(db)?,
        given: row.col("first_name").map_err(db)?,
        family: row.col("last_name").map_err(db)?,
        email: row.col("email").map_err(db)?,
    })
}
fn keep_verified(row: &DbRow, email: Option<&str>) -> bool {
    let old: Option<String> = row.col("email").unwrap_or(None);
    let verified: bool = row.col("email_verified").unwrap_or(false);
    verified && same_email(old.as_deref(), email)
}
fn same_email(left: Option<&str>, right: Option<&str>) -> bool {
    match (left, right) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        _ => false,
    }
}
async fn lock_user(tx: &DbTx, tenant: Uuid, realm: Uuid, id: Uuid) -> Result<DbRow, ScimError> {
    db::raw(&format!(
        "SELECT {COLS} FROM users WHERE {NOT_DELETED} AND id=$3 FOR UPDATE"
    ))
    .bind(tenant)
    .bind(realm)
    .bind(id)
    .fetch_optional(tx)
    .await
    .map_err(db)?
    .ok_or_else(|| fail(StatusCode::NOT_FOUND, None, "user not found"))
}
async fn write_user(
    tx: &DbTx,
    tenant: Uuid,
    realm: Uuid,
    id: Uuid,
    draft: &Draft,
    verified: bool,
) -> Result<(), ScimError> {
    db::raw("UPDATE users SET username=$4, external_id=$5, enabled=$6, email=$7, email_verified=$8, first_name=$9, last_name=$10, scim_updated_at=now() WHERE tenant_id=$1 AND realm_id=$2 AND id=$3 AND scim_deleted_at IS NULL")
        .bind(tenant).bind(realm).bind(id).bind(&draft.username).bind(&draft.external_id).bind(draft.active)
        .bind(&draft.email).bind(verified).bind(&draft.given).bind(&draft.family)
        .execute(tx).await.map_err(db)?;
    Ok(())
}
async fn end_access(tx: &DbTx, tenant: Uuid, realm: Uuid, id: Uuid) -> Result<(), ScimError> {
    user_sessions::Entity::delete_many()
        .filter(user_sessions::COLUMN.tenant_id.eq(tenant))
        .filter(user_sessions::COLUMN.realm_id.eq(realm))
        .filter(user_sessions::COLUMN.user_id.eq(id))
        .exec(tx)
        .await
        .map_err(db)?;
    mfa_pending::Entity::delete_many()
        .filter(mfa_pending::COLUMN.tenant_id.eq(tenant))
        .filter(mfa_pending::COLUMN.user_id.eq(id))
        .exec(tx)
        .await
        .map_err(db)?;
    Ok(())
}
async fn tombstone(tx: &DbTx, tenant: Uuid, realm: Uuid, id: Uuid) -> Result<bool, ScimError> {
    let username = format!("scim-deleted-{id}");
    let done = db::raw("UPDATE users SET enabled=false, username=$4, email=NULL, email_verified=false, external_id=NULL, first_name=NULL, last_name=NULL, user_metadata='{}'::jsonb, app_metadata='{}'::jsonb, scim_deleted_at=now(), scim_updated_at=now() WHERE tenant_id=$1 AND realm_id=$2 AND id=$3 AND scim_deleted_at IS NULL")
        .bind(tenant).bind(realm).bind(id).bind(&username).execute(tx).await.map_err(db)?;
    Ok(done == 1)
}

fn apply_patch(body: &Value, draft: &mut Draft) -> Result<(), ScimError> {
    let body = object(body)?;
    schemas_are(body, PATCH)?;
    if body
        .keys()
        .any(|key| key != "schemas" && key != "Operations")
    {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            Some("invalidValue"),
            "unsupported attribute",
        ));
    }
    let ops = body
        .get("Operations")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            fail(
                StatusCode::BAD_REQUEST,
                Some("invalidValue"),
                "invalid patch",
            )
        })?;
    if ops.is_empty() || ops.len() > MAX_OPS {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            Some("invalidValue"),
            "invalid patch",
        ));
    }
    for op in ops {
        let op = object(op)?;
        if op
            .keys()
            .any(|key| key != "op" && key != "path" && key != "value")
        {
            return Err(fail(
                StatusCode::BAD_REQUEST,
                Some("invalidValue"),
                "invalid patch",
            ));
        }
        let kind = op
            .get("op")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let path = op
            .get("path")
            .and_then(Value::as_str)
            .map(|v| v.to_ascii_lowercase());
        match kind.as_str() {
            "add" | "replace" => apply_value(draft, path.as_deref(), op.get("value"))?,
            "remove" => apply_remove(draft, path.as_deref())?,
            _ => {
                return Err(fail(
                    StatusCode::BAD_REQUEST,
                    Some("invalidValue"),
                    "unsupported patch op",
                ));
            }
        }
    }
    if !user_name_ok(&draft.username) {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            Some("invalidValue"),
            "invalid userName",
        ));
    }
    Ok(())
}
fn apply_remove(draft: &mut Draft, path: Option<&str>) -> Result<(), ScimError> {
    match path {
        Some("name.givenname") => draft.given = None,
        Some("name.familyname") => draft.family = None,
        Some("emails") => draft.email = None,
        Some("externalid") => draft.external_id = None,
        _ => {
            return Err(fail(
                StatusCode::BAD_REQUEST,
                Some("invalidPath"),
                "attribute cannot be removed",
            ));
        }
    }
    Ok(())
}
fn apply_value(
    draft: &mut Draft,
    path: Option<&str>,
    value: Option<&Value>,
) -> Result<(), ScimError> {
    let value = value.ok_or_else(|| {
        fail(
            StatusCode::BAD_REQUEST,
            Some("invalidValue"),
            "missing patch value",
        )
    })?;
    match path {
        None => {
            let fields = object(value)?;
            if fields.keys().any(|key| {
                !matches!(
                    key.as_str(),
                    "userName" | "externalId" | "active" | "name" | "emails"
                )
            }) {
                return Err(fail(
                    StatusCode::BAD_REQUEST,
                    Some("invalidValue"),
                    "unsupported attribute",
                ));
            }
            if let Some(name) = fields.get("userName") {
                draft.username = required_name(name)?;
            }
            if let Some(external) = fields.get("externalId") {
                draft.external_id = required_external(external)?;
            }
            if let Some(active) = fields.get("active") {
                draft.active = required_bool(active)?;
            }
            if let Some(name) = fields.get("name") {
                let (given, family) = read_name(Some(name))?;
                draft.given = given;
                draft.family = family;
            }
            if let Some(emails) = fields.get("emails") {
                draft.email = read_emails(Some(emails))?;
            }
            Ok(())
        }
        Some("username") => {
            draft.username = required_name(value)?;
            Ok(())
        }
        Some("externalid") => {
            draft.external_id = required_external(value)?;
            Ok(())
        }
        Some("active") => {
            draft.active = required_bool(value)?;
            Ok(())
        }
        Some("name.givenname") => {
            draft.given = clean(Some(value))?;
            Ok(())
        }
        Some("name.familyname") => {
            draft.family = clean(Some(value))?;
            Ok(())
        }
        Some("emails") => {
            draft.email = read_emails(Some(value))?;
            Ok(())
        }
        _ => Err(fail(
            StatusCode::BAD_REQUEST,
            Some("invalidPath"),
            "unsupported path",
        )),
    }
}
fn required_name(value: &Value) -> Result<String, ScimError> {
    let text = value.as_str().unwrap_or("").trim();
    if !user_name_ok(text) {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            Some("invalidValue"),
            "invalid userName",
        ));
    }
    Ok(text.to_string())
}
fn required_external(value: &Value) -> Result<Option<String>, ScimError> {
    let text = value.as_str().unwrap_or("").trim();
    if !external_ok(text) {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            Some("invalidValue"),
            "invalid externalId",
        ));
    }
    Ok(Some(text.to_string()))
}
fn required_bool(value: &Value) -> Result<bool, ScimError> {
    value.as_bool().ok_or_else(|| {
        fail(
            StatusCode::BAD_REQUEST,
            Some("invalidValue"),
            "invalid active",
        )
    })
}

pub(crate) async fn bulk(
    Path(realm): Path<Uuid>,
    State(s): State<Shared>,
    Json(body): Json<Value>,
) -> Result<Response, ScimError> {
    let body = object(&body)?;
    schemas_are(body, BULK)?;
    if body
        .keys()
        .any(|key| key != "schemas" && key != "Operations" && key != "failOnErrors")
    {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            Some("invalidValue"),
            "unsupported attribute",
        ));
    }
    let ops = body
        .get("Operations")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            fail(
                StatusCode::BAD_REQUEST,
                Some("invalidValue"),
                "invalid bulk request",
            )
        })?;
    if ops.is_empty() || ops.len() > MAX_OPS {
        return Err(fail(
            StatusCode::PAYLOAD_TOO_LARGE,
            Some("invalidValue"),
            "too many operations",
        ));
    }
    let stop_after = match body.get("failOnErrors") {
        None => None,
        Some(Value::Number(value)) => {
            let count = value
                .as_u64()
                .filter(|n| (1..=MAX_OPS as u64).contains(n))
                .ok_or_else(|| {
                    fail(
                        StatusCode::BAD_REQUEST,
                        Some("invalidValue"),
                        "invalid failOnErrors",
                    )
                })?;
            Some(count)
        }
        Some(_) => {
            return Err(fail(
                StatusCode::BAD_REQUEST,
                Some("invalidValue"),
                "invalid failOnErrors",
            ));
        }
    };
    let tenant = tenant_of(&s.pool, realm).await?;
    let mut responses = Vec::new();
    let mut errors = 0u64;
    for op in ops {
        let op = object(op)?;
        if op
            .keys()
            .any(|key| !matches!(key.as_str(), "method" | "path" | "bulkId" | "data"))
        {
            return Err(fail(
                StatusCode::BAD_REQUEST,
                Some("invalidValue"),
                "invalid bulk operation",
            ));
        }
        let bulk_id = op.get("bulkId").and_then(Value::as_str).map(str::to_string);
        if let Some(id) = bulk_id.as_deref()
            && (id.is_empty() || id.len() > 64 || id.chars().any(char::is_control))
        {
            return Err(fail(
                StatusCode::BAD_REQUEST,
                Some("invalidValue"),
                "invalid bulkId",
            ));
        }
        let method = op.get("method").and_then(Value::as_str).unwrap_or("");
        let path = op.get("path").and_then(Value::as_str).unwrap_or("");
        let result = bulk_one(&s, realm, tenant, method, path, op.get("data")).await;
        let mut item = match result {
            Ok((status, loc, resource)) => {
                let mut item = json!({"method": method, "status": status.as_str()});
                if let Some(loc) = loc {
                    item["location"] = json!(loc);
                }
                if let Some(resource) = resource {
                    item["response"] = resource;
                }
                item
            }
            Err(error) => {
                errors += 1;
                json!({"method": method, "status": error.status.as_str(), "response": error.body})
            }
        };
        if let Some(id) = bulk_id {
            item["bulkId"] = json!(id);
        }
        responses.push(item);
        if stop_after.is_some_and(|limit| errors >= limit) {
            break;
        }
    }
    Ok(scim_response(
        StatusCode::OK,
        json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:BulkResponse"],
            "Operations": responses
        }),
    ))
}
async fn bulk_one(
    s: &AppState,
    realm: Uuid,
    tenant: Uuid,
    method: &str,
    path: &str,
    data: Option<&Value>,
) -> Result<(StatusCode, Option<String>, Option<Value>), ScimError> {
    let id = user_path(path)?;
    match (method, id) {
        ("POST", None) => {
            let draft = read_user(data.unwrap_or(&Value::Null), false)?;
            let user = Uuid::new_v4();
            let tx = s.pool.begin().await.map_err(db)?;
            db::raw("INSERT INTO users(id,tenant_id,realm_id,username,external_id,enabled,email,email_verified,first_name,last_name) VALUES($1,$2,$3,$4,$5,$6,$7,false,$8,$9)")
                .bind(user).bind(tenant).bind(realm).bind(&draft.username).bind(&draft.external_id).bind(draft.active)
                .bind(&draft.email).bind(&draft.given).bind(&draft.family)
                .execute(&tx).await.map_err(db)?;
            let row = load_tx(&tx, tenant, realm, user).await?;
            tx.commit().await.map_err(db)?;
            let loc = location(&s.oidc.issuer_base, realm, user);
            Ok((
                StatusCode::CREATED,
                Some(loc.clone()),
                Some(resource(&row, &loc)?),
            ))
        }
        ("PATCH", Some(user)) => {
            let tx = s.pool.begin().await.map_err(db)?;
            let row = lock_user(&tx, tenant, realm, user).await?;
            let mut draft = draft_from(&row)?;
            let verified_before: bool = row.col("email_verified").map_err(db)?;
            let email_before: Option<String> = row.col("email").map_err(db)?;
            apply_patch(data.unwrap_or(&Value::Null), &mut draft)?;
            let verified =
                verified_before && same_email(email_before.as_deref(), draft.email.as_deref());
            write_user(&tx, tenant, realm, user, &draft, verified).await?;
            if !draft.active {
                end_access(&tx, tenant, realm, user).await?;
            }
            let row = load_tx(&tx, tenant, realm, user).await?;
            tx.commit().await.map_err(db)?;
            let loc = location(&s.oidc.issuer_base, realm, user);
            Ok((
                StatusCode::OK,
                Some(loc.clone()),
                Some(resource(&row, &loc)?),
            ))
        }
        ("DELETE", Some(user)) => {
            let tx = s.pool.begin().await.map_err(db)?;
            if !tombstone(&tx, tenant, realm, user).await? {
                return Err(fail(StatusCode::NOT_FOUND, None, "user not found"));
            }
            end_access(&tx, tenant, realm, user).await?;
            tx.commit().await.map_err(db)?;
            Ok((StatusCode::NO_CONTENT, None, None))
        }
        _ => Err(fail(
            StatusCode::BAD_REQUEST,
            Some("invalidValue"),
            "unsupported bulk operation",
        )),
    }
}
fn user_path(path: &str) -> Result<Option<Uuid>, ScimError> {
    if path == "/Users" {
        return Ok(None);
    }
    let Some(raw) = path.strip_prefix("/Users/") else {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            Some("invalidPath"),
            "unsupported bulk path",
        ));
    };
    if raw.contains('/') || raw.contains('.') || raw.contains('\\') {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            Some("invalidPath"),
            "unsupported bulk path",
        ));
    }
    Uuid::parse_str(raw)
        .map(Some)
        .map_err(|_| fail(StatusCode::NOT_FOUND, None, "user not found"))
}

pub(crate) async fn service_provider_config(
    Path(realm): Path<Uuid>,
    State(s): State<Shared>,
) -> Result<Response, ScimError> {
    tenant_of(&s.pool, realm).await?;
    Ok(scim_response(
        StatusCode::OK,
        json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
            "patch": {"supported": true},
            "bulk": {"supported": true, "maxOperations": MAX_OPS, "maxPayloadSize": 1_048_576},
            "filter": {"supported": true, "maxResults": 100},
            "changePassword": {"supported": false},
            "sort": {"supported": false},
            "etag": {"supported": false},
            "authenticationSchemes": [{
                "type": "oauthbearertoken",
                "name": "Tenant provisioning or operator bearer",
                "description": "Provisioning accepts a realm-scoped tenant provisioning token (scim:write) or operator bearer."
            }]
        }),
    ))
}
pub(crate) async fn resource_types(
    Path(realm): Path<Uuid>,
    State(s): State<Shared>,
) -> Result<Response, ScimError> {
    tenant_of(&s.pool, realm).await?;
    Ok(scim_response(
        StatusCode::OK,
        json!({"schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"], "totalResults": 2, "Resources": [
            {
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
                "id": "User",
                "name": "User",
                "endpoint": "/Users",
                "schema": USER
            },
            {
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
                "id": "Group",
                "name": "Group",
                "endpoint": "/Groups",
                "schema": GROUP
            }
        ]}),
    ))
}
pub(crate) async fn schemas(
    Path(realm): Path<Uuid>,
    State(s): State<Shared>,
) -> Result<Response, ScimError> {
    tenant_of(&s.pool, realm).await?;
    Ok(scim_response(
        StatusCode::OK,
        json!({"schemas": [LIST], "totalResults": 2, "Resources": [
            {
                "id": USER,
                "name": "User",
                "attributes": [
                    {"name": "userName", "type": "string", "required": true, "mutability": "readWrite"},
                    {"name": "externalId", "type": "string", "required": false, "mutability": "readWrite"},
                    {"name": "active", "type": "boolean", "required": false, "mutability": "readWrite"},
                    {"name": "name", "type": "complex", "required": false, "mutability": "readWrite"},
                    {"name": "emails", "type": "complex", "multiValued": true, "required": false, "mutability": "readWrite"}
                ]
            },
            {
                "id": GROUP,
                "name": "Group",
                "attributes": [
                    {"name": "displayName", "type": "string", "required": true, "mutability": "readWrite"},
                    {"name": "members", "type": "complex", "multiValued": true, "required": false, "mutability": "readWrite"}
                ]
            }
        ]}),
    ))
}

#[derive(Debug, PartialEq)]
enum GroupFilter {
    Eq(String),
    Sw(String),
    Co(String),
}

fn parse_group_filter(input: &str) -> Result<GroupFilter, ()> {
    if input.is_empty() || input.len() > 300 || input.chars().any(char::is_control) {
        return Err(());
    }
    let mut parts = input.split_whitespace();
    let attr = parts.next().ok_or(())?.to_ascii_lowercase();
    let op = parts.next().ok_or(())?.to_ascii_lowercase();
    let rest = parts.collect::<Vec<_>>().join(" ");
    if attr != "displayname" {
        return Err(());
    }
    let value = quoted(&rest)?;
    if value.is_empty() || value.chars().any(char::is_control) {
        return Err(());
    }
    match op.as_str() {
        "eq" => Ok(GroupFilter::Eq(value)),
        "sw" => Ok(GroupFilter::Sw(value)),
        "co" => Ok(GroupFilter::Co(value)),
        _ => Err(()),
    }
}

struct GroupDraft {
    display_name: String,
    member_ids: Vec<Uuid>,
}

fn read_group_members(value: Option<&Value>) -> Result<Vec<Uuid>, ScimError> {
    let Some(raw) = value else {
        return Ok(Vec::new());
    };
    let arr = raw.as_array().ok_or_else(|| {
        fail(
            StatusCode::BAD_REQUEST,
            Some("invalidValue"),
            "members must be an array",
        )
    })?;
    if arr.len() > 500 {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            Some("tooMany"),
            "too many group members",
        ));
    }
    let mut ids = Vec::with_capacity(arr.len());
    let mut seen = HashSet::with_capacity(arr.len());
    for entry in arr {
        let obj = object(entry)?;
        let val = obj.get("value").and_then(Value::as_str).ok_or_else(|| {
            fail(
                StatusCode::BAD_REQUEST,
                Some("invalidValue"),
                "member missing value",
            )
        })?;
        let uid = Uuid::parse_str(val).map_err(|_| {
            fail(
                StatusCode::BAD_REQUEST,
                Some("invalidValue"),
                "invalid member id",
            )
        })?;
        if seen.insert(uid) {
            ids.push(uid);
        }
    }
    Ok(ids)
}

fn read_group(body: &Value, replacing: bool) -> Result<GroupDraft, ScimError> {
    let body = object(body)?;
    schemas_are(body, GROUP)?;
    let allowed = ["schemas", "displayName", "members", "id"];
    if body.keys().any(|k| !allowed.contains(&k.as_str())) {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            Some("invalidValue"),
            "unsupported attribute",
        ));
    }
    if !replacing && body.contains_key("id") {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            Some("mutability"),
            "id is immutable",
        ));
    }
    let display_name = body
        .get("displayName")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if display_name.is_empty()
        || display_name.len() > 200
        || display_name.chars().any(char::is_control)
    {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            Some("invalidValue"),
            "invalid displayName",
        ));
    }
    let member_ids = read_group_members(body.get("members"))?;
    Ok(GroupDraft {
        display_name: display_name.to_owned(),
        member_ids,
    })
}

async fn render_group(
    pool: &DbPool,
    tenant: Uuid,
    realm: Uuid,
    group_id: Uuid,
    name: &str,
) -> Result<Value, ScimError> {
    let member_rows = db::raw(
        "SELECT gm.user_id, u.username
         FROM group_members gm
         JOIN users u ON u.id = gm.user_id AND u.tenant_id = gm.tenant_id AND u.realm_id = gm.realm_id
         WHERE gm.tenant_id = $1 AND gm.realm_id = $2 AND gm.group_id = $3
         ORDER BY u.username",
    )
    .bind(tenant)
    .bind(realm)
    .bind(group_id)
    .fetch_all(pool)
    .await
    .map_err(db)?;

    let members: Vec<Value> = member_rows
        .into_iter()
        .map(|row| {
            let uid: Uuid = row.col("user_id").map_err(db)?;
            let uname: String = row.col("username").map_err(db)?;
            Ok(json!({
                "value": uid.to_string(),
                "display": uname,
                "$ref": format!("/realms/{realm}/scim/v2/Users/{uid}")
            }))
        })
        .collect::<Result<Vec<_>, ScimError>>()?;

    Ok(json!({
        "schemas": [GROUP],
        "id": group_id.to_string(),
        "displayName": name,
        "members": members,
        "meta": {
            "resourceType": "Group",
            "location": format!("/realms/{realm}/scim/v2/Groups/{group_id}")
        }
    }))
}

pub(crate) async fn list_groups(
    Path(realm): Path<Uuid>,
    State(s): State<Shared>,
    Query(query): Query<ListQuery>,
) -> Result<Response, ScimError> {
    let tenant = tenant_of(&s.pool, realm).await?;
    let start = query.start_index.unwrap_or(1).max(1);
    let count = query.count.unwrap_or(50).clamp(0, 100);
    let offset = start - 1;
    let limit = count;

    let (rows, total): (Vec<DbRow>, i64) = match query.filter.as_deref() {
        None => {
            let total: i64 =
                db::raw("SELECT COUNT(*) FROM groups WHERE tenant_id = $1 AND realm_id = $2")
                    .bind(tenant)
                    .bind(realm)
                    .fetch_scalar_one(&s.pool)
                    .await
                    .map_err(db)?;
            let rows = db::raw(
                "SELECT id, name FROM groups WHERE tenant_id = $1 AND realm_id = $2 ORDER BY name, id LIMIT $3 OFFSET $4",
            )
            .bind(tenant)
            .bind(realm)
            .bind(limit)
            .bind(offset)
            .fetch_all(&s.pool)
            .await
            .map_err(db)?;
            (rows, total)
        }
        Some(raw_filter) => {
            let filter = parse_group_filter(raw_filter).map_err(|()| {
                fail(
                    StatusCode::BAD_REQUEST,
                    Some("invalidFilter"),
                    "unsupported filter",
                )
            })?;
            match filter {
                GroupFilter::Eq(val) => {
                    let total: i64 = db::raw(
                        "SELECT COUNT(*) FROM groups WHERE tenant_id = $1 AND realm_id = $2 AND LOWER(name) = LOWER($3)",
                    )
                    .bind(tenant)
                    .bind(realm)
                    .bind(&val)
                    .fetch_scalar_one(&s.pool)
                    .await
                    .map_err(db)?;
                    let rows = db::raw(
                        "SELECT id, name FROM groups WHERE tenant_id = $1 AND realm_id = $2 AND LOWER(name) = LOWER($3) ORDER BY name, id LIMIT $4 OFFSET $5",
                    )
                    .bind(tenant)
                    .bind(realm)
                    .bind(&val)
                    .bind(limit)
                    .bind(offset)
                    .fetch_all(&s.pool)
                    .await
                    .map_err(db)?;
                    (rows, total)
                }
                GroupFilter::Sw(val) => {
                    let pat = like_pattern(&val, false);
                    let total: i64 = db::raw(
                        "SELECT COUNT(*) FROM groups WHERE tenant_id = $1 AND realm_id = $2 AND name ILIKE $3 ESCAPE '\\'",
                    )
                    .bind(tenant)
                    .bind(realm)
                    .bind(&pat)
                    .fetch_scalar_one(&s.pool)
                    .await
                    .map_err(db)?;
                    let rows = db::raw(
                        "SELECT id, name FROM groups WHERE tenant_id = $1 AND realm_id = $2 AND name ILIKE $3 ESCAPE '\\' ORDER BY name, id LIMIT $4 OFFSET $5",
                    )
                    .bind(tenant)
                    .bind(realm)
                    .bind(&pat)
                    .bind(limit)
                    .bind(offset)
                    .fetch_all(&s.pool)
                    .await
                    .map_err(db)?;
                    (rows, total)
                }
                GroupFilter::Co(val) => {
                    let pat = like_pattern(&val, true);
                    let total: i64 = db::raw(
                        "SELECT COUNT(*) FROM groups WHERE tenant_id = $1 AND realm_id = $2 AND name ILIKE $3 ESCAPE '\\'",
                    )
                    .bind(tenant)
                    .bind(realm)
                    .bind(&pat)
                    .fetch_scalar_one(&s.pool)
                    .await
                    .map_err(db)?;
                    let rows = db::raw(
                        "SELECT id, name FROM groups WHERE tenant_id = $1 AND realm_id = $2 AND name ILIKE $3 ESCAPE '\\' ORDER BY name, id LIMIT $4 OFFSET $5",
                    )
                    .bind(tenant)
                    .bind(realm)
                    .bind(&pat)
                    .bind(limit)
                    .bind(offset)
                    .fetch_all(&s.pool)
                    .await
                    .map_err(db)?;
                    (rows, total)
                }
            }
        }
    };

    let mut resources = Vec::with_capacity(rows.len());
    for row in rows {
        let gid: Uuid = row.col("id").map_err(db)?;
        let name: String = row.col("name").map_err(db)?;
        resources.push(render_group(&s.pool, tenant, realm, gid, &name).await?);
    }
    Ok(scim_response(
        StatusCode::OK,
        json!({
            "schemas": [LIST],
            "totalResults": total,
            "startIndex": start,
            "itemsPerPage": resources.len(),
            "Resources": resources
        }),
    ))
}

pub(crate) async fn create_group(
    Path(realm): Path<Uuid>,
    State(s): State<Shared>,
    Json(body): Json<Value>,
) -> Result<Response, ScimError> {
    let tenant = tenant_of(&s.pool, realm).await?;
    let draft = read_group(&body, false)?;
    let gid = Uuid::new_v4();
    let tx = s.pool.begin().await.map_err(db)?;
    db::raw(
        "INSERT INTO groups(id, tenant_id, realm_id, parent_id, name) VALUES($1, $2, $3, NULL, $4)",
    )
    .bind(gid)
    .bind(tenant)
    .bind(realm)
    .bind(&draft.display_name)
    .execute(&tx)
    .await
    .map_err(db)?;
    for uid in &draft.member_ids {
        db::raw("INSERT INTO group_members(tenant_id, realm_id, group_id, user_id) VALUES($1, $2, $3, $4) ON CONFLICT DO NOTHING")
            .bind(tenant)
            .bind(realm)
            .bind(gid)
            .bind(*uid)
            .execute(&tx)
            .await
            .map_err(db)?;
    }
    db::raw("INSERT INTO audit_events(tenant_id, actor_kind, action, resource_id, details) VALUES($1, 'operator', 'scim.group.created', $2, $3)")
        .bind(tenant)
        .bind(gid)
        .bind(json!({"realm_id": realm, "member_count": draft.member_ids.len()}))
        .execute(&tx)
        .await
        .map_err(db)?;
    tx.commit().await.map_err(db)?;
    let rendered = render_group(&s.pool, tenant, realm, gid, &draft.display_name).await?;
    Ok(scim_response(StatusCode::CREATED, rendered))
}

pub(crate) async fn get_group(
    Path((realm, group_id)): Path<(Uuid, Uuid)>,
    State(s): State<Shared>,
) -> Result<Response, ScimError> {
    let tenant = tenant_of(&s.pool, realm).await?;
    let row = db::raw("SELECT name FROM groups WHERE tenant_id = $1 AND realm_id = $2 AND id = $3")
        .bind(tenant)
        .bind(realm)
        .bind(group_id)
        .fetch_optional(&s.pool)
        .await
        .map_err(db)?
        .ok_or_else(|| fail(StatusCode::NOT_FOUND, None, "group not found"))?;
    let name: String = row.col("name").map_err(db)?;
    let rendered = render_group(&s.pool, tenant, realm, group_id, &name).await?;
    Ok(scim_response(StatusCode::OK, rendered))
}

pub(crate) async fn replace_group(
    Path((realm, group_id)): Path<(Uuid, Uuid)>,
    State(s): State<Shared>,
    Json(body): Json<Value>,
) -> Result<Response, ScimError> {
    let tenant = tenant_of(&s.pool, realm).await?;
    let draft = read_group(&body, true)?;
    let tx = s.pool.begin().await.map_err(db)?;
    let updated =
        db::raw("UPDATE groups SET name = $4 WHERE tenant_id = $1 AND realm_id = $2 AND id = $3")
            .bind(tenant)
            .bind(realm)
            .bind(group_id)
            .bind(&draft.display_name)
            .execute(&tx)
            .await
            .map_err(db)?;
    if updated == 0 {
        return Err(fail(StatusCode::NOT_FOUND, None, "group not found"));
    }
    db::raw("DELETE FROM group_members WHERE tenant_id = $1 AND realm_id = $2 AND group_id = $3")
        .bind(tenant)
        .bind(realm)
        .bind(group_id)
        .execute(&tx)
        .await
        .map_err(db)?;
    for uid in &draft.member_ids {
        db::raw("INSERT INTO group_members(tenant_id, realm_id, group_id, user_id) VALUES($1, $2, $3, $4) ON CONFLICT DO NOTHING")
            .bind(tenant)
            .bind(realm)
            .bind(group_id)
            .bind(*uid)
            .execute(&tx)
            .await
            .map_err(db)?;
    }
    db::raw("INSERT INTO audit_events(tenant_id, actor_kind, action, resource_id, details) VALUES($1, 'operator', 'scim.group.replaced', $2, $3)")
        .bind(tenant)
        .bind(group_id)
        .bind(json!({"realm_id": realm, "member_count": draft.member_ids.len()}))
        .execute(&tx)
        .await
        .map_err(db)?;
    tx.commit().await.map_err(db)?;
    let rendered = render_group(&s.pool, tenant, realm, group_id, &draft.display_name).await?;
    Ok(scim_response(StatusCode::OK, rendered))
}

pub(crate) async fn patch_group(
    Path((realm, group_id)): Path<(Uuid, Uuid)>,
    State(s): State<Shared>,
    Json(body): Json<Value>,
) -> Result<Response, ScimError> {
    let tenant = tenant_of(&s.pool, realm).await?;
    let obj = object(&body)?;
    schemas_are(obj, PATCH)?;
    let ops = obj
        .get("Operations")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty() && a.len() <= MAX_OPS)
        .ok_or_else(|| {
            fail(
                StatusCode::BAD_REQUEST,
                Some("invalidValue"),
                "invalid patch operations",
            )
        })?;
    let tx = s.pool.begin().await.map_err(db)?;
    let row = db::raw(
        "SELECT name FROM groups WHERE tenant_id = $1 AND realm_id = $2 AND id = $3 FOR UPDATE",
    )
    .bind(tenant)
    .bind(realm)
    .bind(group_id)
    .fetch_optional(&tx)
    .await
    .map_err(db)?
    .ok_or_else(|| fail(StatusCode::NOT_FOUND, None, "group not found"))?;
    let mut name: String = row.col("name").map_err(db)?;

    for op_val in ops {
        let op_obj = object(op_val)?;
        let op = op_obj
            .get("op")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let path = op_obj
            .get("path")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        match (op.as_str(), path.as_str()) {
            ("replace", "displayname") => {
                let new_name = op_obj
                    .get("value")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                if new_name.is_empty()
                    || new_name.len() > 200
                    || new_name.chars().any(char::is_control)
                {
                    return Err(fail(
                        StatusCode::BAD_REQUEST,
                        Some("invalidValue"),
                        "invalid displayName",
                    ));
                }
                db::raw("UPDATE groups SET name = $4 WHERE tenant_id = $1 AND realm_id = $2 AND id = $3")
                    .bind(tenant)
                    .bind(realm)
                    .bind(group_id)
                    .bind(new_name)
                    .execute(&tx)
                    .await
                    .map_err(db)?;
                name = new_name.to_owned();
            }
            ("add", "members") => {
                let members = read_group_members(op_obj.get("value"))?;
                for uid in members {
                    db::raw("INSERT INTO group_members(tenant_id, realm_id, group_id, user_id) VALUES($1, $2, $3, $4) ON CONFLICT DO NOTHING")
                        .bind(tenant)
                        .bind(realm)
                        .bind(group_id)
                        .bind(uid)
                        .execute(&tx)
                        .await
                        .map_err(db)?;
                }
            }
            ("replace", "members") => {
                let members = read_group_members(op_obj.get("value"))?;
                db::raw("DELETE FROM group_members WHERE tenant_id = $1 AND realm_id = $2 AND group_id = $3")
                    .bind(tenant)
                    .bind(realm)
                    .bind(group_id)
                    .execute(&tx)
                    .await
                    .map_err(db)?;
                for uid in members {
                    db::raw("INSERT INTO group_members(tenant_id, realm_id, group_id, user_id) VALUES($1, $2, $3, $4) ON CONFLICT DO NOTHING")
                        .bind(tenant)
                        .bind(realm)
                        .bind(group_id)
                        .bind(uid)
                        .execute(&tx)
                        .await
                        .map_err(db)?;
                }
            }
            ("remove", "members") => {
                let members = read_group_members(op_obj.get("value"))?;
                if members.is_empty() {
                    db::raw("DELETE FROM group_members WHERE tenant_id = $1 AND realm_id = $2 AND group_id = $3")
                        .bind(tenant)
                        .bind(realm)
                        .bind(group_id)
                        .execute(&tx)
                        .await
                        .map_err(db)?;
                } else {
                    for uid in members {
                        db::raw("DELETE FROM group_members WHERE tenant_id = $1 AND realm_id = $2 AND group_id = $3 AND user_id = $4")
                            .bind(tenant)
                            .bind(realm)
                            .bind(group_id)
                            .bind(uid)
                            .execute(&tx)
                            .await
                            .map_err(db)?;
                    }
                }
            }
            _ => {
                return Err(fail(
                    StatusCode::BAD_REQUEST,
                    Some("invalidPath"),
                    "unsupported group patch operation",
                ));
            }
        }
    }

    db::raw("INSERT INTO audit_events(tenant_id, actor_kind, action, resource_id, details) VALUES($1, 'operator', 'scim.group.patched', $2, $3)")
        .bind(tenant)
        .bind(group_id)
        .bind(json!({"realm_id": realm}))
        .execute(&tx)
        .await
        .map_err(db)?;
    tx.commit().await.map_err(db)?;
    let rendered = render_group(&s.pool, tenant, realm, group_id, &name).await?;
    Ok(scim_response(StatusCode::OK, rendered))
}

pub(crate) async fn delete_group(
    Path((realm, group_id)): Path<(Uuid, Uuid)>,
    State(s): State<Shared>,
) -> Result<StatusCode, ScimError> {
    let tenant = tenant_of(&s.pool, realm).await?;
    let deleted = db::raw("DELETE FROM groups WHERE tenant_id = $1 AND realm_id = $2 AND id = $3")
        .bind(tenant)
        .bind(realm)
        .bind(group_id)
        .execute(&s.pool)
        .await
        .map_err(db)?;
    if deleted == 0 {
        return Err(fail(StatusCode::NOT_FOUND, None, "group not found"));
    }
    db::raw("INSERT INTO audit_events(tenant_id, actor_kind, action, resource_id, details) VALUES($1, 'operator', 'scim.group.deleted', $2, $3)")
        .bind(tenant)
        .bind(group_id)
        .bind(json!({"realm_id": realm}))
        .execute(&s.pool)
        .await
        .map_err(db)?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_are_bound_values_not_sql() {
        assert_eq!(
            parse_filter(r#"userName eq "ada""#).unwrap(),
            Filter::UserNameEq("ada".into())
        );
        assert_eq!(
            parse_filter(r#"userName eq "a' OR '1'='1""#).unwrap(),
            Filter::UserNameEq("a' OR '1'='1".into())
        );
        assert_eq!(
            parse_filter(r#"emails.value eq "A@B.c""#).unwrap(),
            Filter::EmailEq("A@B.c".into())
        );
        assert_eq!(
            parse_filter("active eq false").unwrap(),
            Filter::ActiveEq(false)
        );
        assert!(matches!(
            parse_filter(r#"userName sw "ad""#).unwrap(),
            Filter::UserNameSw(_)
        ));
        assert!(parse_filter(r#"userName eq "a" or userName eq "b""#).is_err());
        assert!(parse_filter(r#"name.formatted eq "x""#).is_err());
        assert!(parse_filter(r#"userName eq ada"#).is_err());
        assert_eq!(like_pattern("a%b_c", false), "a\\%b\\_c%");
        assert_eq!(like_pattern("a%b", true), "%a\\%b%");
    }

    #[test]
    fn metadata_is_not_provisioned_through_scim() {
        // GAP-USER-META: SCIM carries only the core User schema. Metadata attributes and
        // extension schemas are refused instead of silently dropped.
        for body in [
            json!({"schemas":[USER],"userName":"ada","app_metadata":{"plan":"pro"}}),
            json!({"schemas":[USER],"userName":"ada","userMetadata":{}}),
            json!({"schemas":[USER,"urn:identity:scim:schemas:extension:metadata:2.0:User"],"userName":"ada"}),
        ] {
            assert!(read_user(&body, false).is_err(), "{body}");
        }
        let mut draft = Draft {
            username: "ada".into(),
            external_id: None,
            active: true,
            given: None,
            family: None,
            email: None,
        };
        let patch = json!({"schemas":[PATCH],"Operations":[{"op":"replace","path":"app_metadata","value":{"plan":"pro"}}]});
        assert!(apply_patch(&patch, &mut draft).is_err());
    }

    #[test]
    fn password_and_unknown_attributes_are_rejected() {
        let password = json!({"schemas":[USER],"userName":"ada","password":"secret"});
        assert!(read_user(&password, false).is_err());
        let ok = json!({"schemas":[USER],"userName":"ada","active":true,"emails":[{"value":"ada@example.test","primary":true}]});
        let draft = read_user(&ok, false).unwrap();
        assert_eq!(draft.username, "ada");
        assert_eq!(draft.email.as_deref(), Some("ada@example.test"));
        assert!(
            read_user(
                &json!({"schemas":[USER],"userName":"scim-deleted-1"}),
                false
            )
            .is_err()
        );
    }

    #[test]
    fn group_filters_and_payloads_are_strictly_validated() {
        assert_eq!(
            parse_group_filter(r#"displayName eq "Engineering""#).unwrap(),
            GroupFilter::Eq("Engineering".into())
        );
        assert_eq!(
            parse_group_filter(r#"displayName sw "Eng""#).unwrap(),
            GroupFilter::Sw("Eng".into())
        );
        assert_eq!(
            parse_group_filter(r#"displayName co "ops""#).unwrap(),
            GroupFilter::Co("ops".into())
        );
        // Reject SQL injection / unsupported attributes / boolean operators.
        assert!(parse_group_filter(r#"userName eq "ada""#).is_err());
        assert!(parse_group_filter(r#"displayName eq "a" or displayName eq "b""#).is_err());

        let uid = Uuid::new_v4();
        let valid = json!({
            "schemas": [GROUP],
            "displayName": "Security Team",
            "members": [{"value": uid.to_string()}, {"value": uid.to_string()}]
        });
        let draft = read_group(&valid, false).unwrap();
        assert_eq!(draft.display_name, "Security Team");
        assert_eq!(draft.member_ids, vec![uid]);

        // Reject immutable id on create and invalid member UUID.
        assert!(
            read_group(
                &json!({"schemas": [GROUP], "id": uid.to_string(), "displayName": "X"}),
                false
            )
            .is_err()
        );
        assert!(
            read_group(
                &json!({"schemas": [GROUP], "displayName": "X", "members": [{"value": "not-a-uuid"}]}),
                false
            )
            .is_err()
        );
    }
}
