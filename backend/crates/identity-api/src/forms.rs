//! Hosted, declarative sign-in forms.
//!
//! An environment (realm) owner declares fields; the service renders and validates them, and no
//! customer code runs. While an enabled form has no answer from the user at its current version,
//! `flows::gate` reports [`ACTION`] and the session cannot obtain codes or tokens. The hosted
//! page and its session/CSRF checks live in `flows.rs`; this module owns the field schema, the
//! server-side answer validation and the owner management API.
//!
//! Changing a form's fields increases its version, which asks every user again at their next
//! sign-in. Answers are stored under the declared field keys only.
use crate::db::{self, DbPool, DbTx, RowExt};
use crate::*;
use axum::http::Method;
use identity_entity::realm_forms;
use serde_json::{Map, Value, json};
use std::collections::HashMap;

pub(crate) const ACTION: &str = "COMPLETE_FORM";
const MANAGE: &str = "admin:authentication:manage";
const MAX_FORMS: i64 = 20;
const MAX_FIELDS: usize = 20;
const MAX_OPTIONS: usize = 50;
const MAX_TEXT: usize = 500;

/// SQL predicate: form `f` still needs an answer from user `u`. Workspace operators are never
/// asked: forms collect details from an environment's end users, and an operator has to stay
/// able to edit or disable a form from the dashboard.
pub(crate) const UNANSWERED: &str = "f.enabled AND NOT EXISTS(SELECT 1 FROM user_form_responses a WHERE a.form_id=f.id AND a.user_id=u.id AND a.form_version=f.version) AND NOT EXISTS(SELECT 1 FROM realms w, workspace_operator_permissions(u.tenant_id,u.id,w.workspace_id) WHERE w.id=f.realm_id)";

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Debug)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Kind {
    Text,
    Email,
    Phone,
    Number,
    Date,
    Select,
    /// A yes/no answer. When required it must be ticked, which makes it a consent box.
    Checkbox,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
pub(crate) struct Field {
    key: String,
    label: String,
    #[serde(rename = "type")]
    kind: Kind,
    #[serde(default)]
    required: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    options: Vec<String>,
}

/// Non-empty, trimmed, bounded text without control characters.
fn plain(text: &str, max: usize) -> bool {
    !text.is_empty()
        && text.trim() == text
        && text.chars().count() <= max
        && !text.chars().any(char::is_control)
}

fn valid_key(key: &str) -> bool {
    key.len() <= 40
        && key.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && key
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn validate_fields(fields: &[Field]) -> Result<(), ApiError> {
    if fields.is_empty() || fields.len() > MAX_FIELDS {
        return Err(invalid("a form needs 1 to 20 fields"));
    }
    let mut keys = HashSet::new();
    for field in fields {
        if !valid_key(&field.key) || !keys.insert(field.key.as_str()) {
            return Err(invalid(
                "field keys must be unique, start with a lowercase letter and use only lowercase letters, digits and underscores (up to 40)",
            ));
        }
        if !plain(&field.label, 120) {
            return Err(invalid("field labels must be 1 to 120 characters"));
        }
        let options_ok = if field.kind == Kind::Select {
            let unique: HashSet<&str> = field.options.iter().map(String::as_str).collect();
            (1..=MAX_OPTIONS).contains(&field.options.len())
                && unique.len() == field.options.len()
                && field.options.iter().all(|option| plain(option, 80))
        } else {
            field.options.is_empty()
        };
        if !options_ok {
            return Err(invalid(
                "select fields need 1 to 50 unique options of up to 80 characters; other field types take none",
            ));
        }
    }
    Ok(())
}

fn valid_phone(raw: &str) -> bool {
    let digits = raw.bytes().filter(u8::is_ascii_digit).count();
    raw.len() <= 24
        && (6..=15).contains(&digits)
        && raw.bytes().enumerate().all(|(i, b)| {
            b.is_ascii_digit()
                || matches!(b, b' ' | b'-' | b'(' | b')' | b'.')
                || (b == b'+' && i == 0)
        })
}

fn parse(field: &Field, raw: &str) -> Option<Value> {
    let text = || Value::from(raw);
    match field.kind {
        Kind::Text => plain(raw, MAX_TEXT).then(text),
        Kind::Email => flows::valid_email(raw).then(text),
        Kind::Phone => valid_phone(raw).then(text),
        Kind::Number if raw.len() > 32 => None,
        Kind::Number => raw.parse::<i64>().map(Value::from).ok().or_else(|| {
            let number = raw.parse::<f64>().ok().filter(|n| n.is_finite())?;
            serde_json::Number::from_f64(number).map(Value::Number)
        }),
        Kind::Date => (raw.len() == 10
            && chrono::NaiveDate::parse_from_str(raw, "%Y-%m-%d").is_ok())
        .then(text),
        Kind::Select => field.options.iter().any(|option| option == raw).then(text),
        Kind::Checkbox => Some(Value::Bool(raw == "on")),
    }
}

fn input_name(key: &str) -> String {
    format!("f_{key}")
}

/// Checks one submission against the declared fields. Only declared keys are read, so anything
/// else the browser sends is ignored. `Err` is the label of the first rejected field.
pub(crate) fn answers<'a>(
    fields: &'a [Field],
    posted: &HashMap<String, String>,
) -> Result<Map<String, Value>, &'a str> {
    let mut out = Map::new();
    for field in fields {
        let raw = posted
            .get(&input_name(&field.key))
            .map(|value| value.trim())
            .unwrap_or_default();
        let checkbox = field.kind == Kind::Checkbox;
        if raw.is_empty() && !checkbox {
            if field.required {
                return Err(&field.label);
            }
            continue;
        }
        let value = parse(field, raw).ok_or(field.label.as_str())?;
        if checkbox && field.required && value != Value::Bool(true) {
            return Err(&field.label);
        }
        out.insert(field.key.clone(), value);
    }
    Ok(out)
}

/// The form a user has to complete next.
pub(crate) struct Pending {
    pub(crate) id: Uuid,
    pub(crate) version: i32,
    pub(crate) name: String,
    pub(crate) description: String,
    pub(crate) fields: Vec<Field>,
}

pub(crate) async fn pending(
    pool: &DbPool,
    tenant: Uuid,
    realm: Uuid,
    user: Uuid,
) -> Result<Option<Pending>, ApiError> {
    let Some(row) = db::raw(&format!(
        "SELECT f.id,f.version,f.name,f.description,f.fields FROM realm_forms f JOIN users u ON u.tenant_id=f.tenant_id AND u.id=$3 WHERE f.tenant_id=$1 AND f.realm_id=$2 AND {UNANSWERED} ORDER BY f.created_at,f.id LIMIT 1"
    ))
    .bind(tenant)
    .bind(realm)
    .bind(user)
    .fetch_optional(pool)
    .await
    .map_err(db_error)?
    else {
        return Ok(None);
    };
    Ok(Some(Pending {
        id: row.col("id").map_err(db_error)?,
        version: row.col("version").map_err(db_error)?,
        name: row.col("name").map_err(db_error)?,
        description: row.col("description").map_err(db_error)?,
        fields: row.json_col::<Vec<Field>>("fields").map_err(db_error)?,
    }))
}

/// Adds the hosted form's inputs. Owner-supplied text is escaped by every screen renderer.
pub(crate) fn fill(form: screen::Form, pending: &Pending) -> screen::Form {
    form.hidden("form_id", pending.id.to_string())
        .hidden("form_version", pending.version.to_string())
        .fields(pending.fields.iter().map(|field| {
            let base = |kind| {
                screen::Field::new(input_name(&field.key), field.label.clone(), kind)
                    .required_if(field.required)
            };
            match field.kind {
                Kind::Text => base("text").length(None, MAX_TEXT),
                Kind::Email => base("email").length(None, 254).autocomplete("email"),
                Kind::Phone => base("tel").length(None, 24).autocomplete("tel"),
                Kind::Number => base("number"),
                Kind::Date => base("date"),
                Kind::Checkbox => base("checkbox"),
                Kind::Select => base("select").options(field.options.clone()),
            }
        }))
}

/// Stores a validated answer. Fails if the form was changed or disabled since it was rendered.
pub(crate) async fn submit(
    tx: &DbTx,
    tenant: Uuid,
    user: Uuid,
    form: &Pending,
    answers: Map<String, Value>,
) -> Result<(), ApiError> {
    let keys: Vec<&String> = answers.keys().collect();
    let details = json!({ "version": form.version, "fields": keys });
    let stored = db::raw("INSERT INTO user_form_responses(tenant_id,form_id,user_id,form_version,answers) SELECT f.tenant_id,f.id,$3,f.version,$5 FROM realm_forms f WHERE f.tenant_id=$1 AND f.id=$2 AND f.version=$4 AND f.enabled FOR SHARE ON CONFLICT(form_id,user_id) DO UPDATE SET form_version=EXCLUDED.form_version,answers=EXCLUDED.answers,submitted_at=now()")
        .bind(tenant).bind(form.id).bind(user).bind(form.version).bind(Value::Object(answers))
        .execute(tx).await.map_err(db_error)?;
    if stored == 0 {
        return Err((
            StatusCode::CONFLICT,
            "this form has changed; reload the page".into(),
        ));
    }
    // Field keys only: answers are personal data and stay out of the audit trail.
    audit_user(tx, tenant, user, "form.submitted", form.id, details).await
}

// ---------------------------------------------------------------- management API

#[derive(Serialize, sea_orm::FromQueryResult)]
pub(crate) struct FormView {
    id: Uuid,
    name: String,
    description: String,
    fields: Value,
    version: i32,
    enabled: bool,
    /// Users who answered the current version.
    responses: i64,
    created_at: String,
    updated_at: String,
}

const COLUMNS: &str = "id,name,description,fields,version,enabled,(SELECT count(*) FROM user_form_responses a WHERE a.form_id=realm_forms.id AND a.form_version=realm_forms.version) AS responses,to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS created_at,to_char(updated_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS updated_at";

fn not_found() -> ApiError {
    (StatusCode::NOT_FOUND, "form not found".into())
}

fn write_error(e: DbErr) -> ApiError {
    match db::db_constraint(&e) {
        Some("realm_forms_realm_id_name_key") => (
            StatusCode::CONFLICT,
            "this environment already has a form with that name".into(),
        ),
        _ => db_error(e),
    }
}

fn form_name(name: &str) -> Result<&str, ApiError> {
    let name = name.trim();
    if plain(name, 80) {
        Ok(name)
    } else {
        Err(invalid("form name must be 1 to 80 characters"))
    }
}

fn form_description(description: &str) -> Result<&str, ApiError> {
    let description = description.trim();
    if description.is_empty() || plain(description, 500) {
        Ok(description)
    } else {
        Err(invalid("form description must be at most 500 characters"))
    }
}

fn fields_json(fields: &[Field]) -> Result<Value, ApiError> {
    validate_fields(fields)?;
    serde_json::to_value(fields).map_err(|_| invalid("invalid fields"))
}

pub(crate) async fn list(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Json<Vec<FormView>>, ApiError> {
    let c = buyer::owner(&s, &headers, &method, realm, MANAGE).await?;
    let forms = db::raw(&format!(
        "SELECT {COLUMNS} FROM realm_forms WHERE realm_id=$1 AND tenant_id=$2 ORDER BY created_at,id"
    ))
    .bind(realm)
    .bind(c.tenant)
    .fetch_model_all(&s.pool)
    .await
    .map_err(db_error)?;
    Ok(Json(forms))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateForm {
    name: String,
    #[serde(default)]
    description: String,
    fields: Vec<Field>,
    #[serde(default)]
    enabled: bool,
}

pub(crate) async fn create(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
    Json(req): Json<CreateForm>,
) -> Result<(StatusCode, Json<FormView>), ApiError> {
    let c = buyer::owner(&s, &headers, &method, realm, MANAGE).await?;
    let name = form_name(&req.name)?;
    let description = form_description(&req.description)?;
    let fields = fields_json(&req.fields)?;
    let id = Uuid::new_v4();
    let tx = s.pool.begin().await.map_err(db_error)?;
    let form: FormView = db::raw(&format!(
        "INSERT INTO realm_forms(id,tenant_id,realm_id,name,description,fields,enabled) SELECT $1,$2,$3,$4,$5,$6,$7 WHERE (SELECT count(*) FROM realm_forms WHERE realm_id=$3)<{MAX_FORMS} RETURNING {COLUMNS}"
    ))
    .bind(id)
    .bind(c.tenant)
    .bind(realm)
    .bind(name)
    .bind(description)
    .bind(fields)
    .bind(req.enabled)
    .fetch_model_optional(&tx)
    .await
    .map_err(write_error)?
    .ok_or((
        StatusCode::CONFLICT,
        "an environment can have at most 20 forms".into(),
    ))?;
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "form.created",
        id,
        json!({ "realm_id": realm, "name": form.name, "fields": req.fields.len(), "enabled": form.enabled }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok((StatusCode::CREATED, Json(form)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UpdateForm {
    name: Option<String>,
    description: Option<String>,
    fields: Option<Vec<Field>>,
    enabled: Option<bool>,
}

pub(crate) async fn update(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, id)): Path<(Uuid, Uuid)>,
    Json(req): Json<UpdateForm>,
) -> Result<Json<FormView>, ApiError> {
    let c = buyer::owner(&s, &headers, &method, realm, MANAGE).await?;
    let name = req.name.as_deref().map(form_name).transpose()?;
    let description = req
        .description
        .as_deref()
        .map(form_description)
        .transpose()?;
    let fields = req.fields.as_deref().map(fields_json).transpose()?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let form: FormView = db::raw(&format!(
        "UPDATE realm_forms SET name=COALESCE($4,name),description=COALESCE($5,description),version=version+CASE WHEN $6::jsonb IS NOT NULL AND $6::jsonb<>fields THEN 1 ELSE 0 END,fields=COALESCE($6,fields),enabled=COALESCE($7,enabled),updated_at=now() WHERE id=$1 AND realm_id=$2 AND tenant_id=$3 RETURNING {COLUMNS}"
    ))
    .bind(id)
    .bind(realm)
    .bind(c.tenant)
    .bind(name)
    .bind(description)
    .bind(fields)
    .bind(req.enabled)
    .fetch_model_optional(&tx)
    .await
    .map_err(write_error)?
    .ok_or_else(not_found)?;
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "form.updated",
        id,
        json!({ "realm_id": realm, "name": form.name, "version": form.version, "enabled": form.enabled }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(Json(form))
}

pub(crate) async fn delete(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let c = buyer::owner(&s, &headers, &method, realm, MANAGE).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let name: String = db::raw(
        "DELETE FROM realm_forms WHERE id=$1 AND realm_id=$2 AND tenant_id=$3 RETURNING name",
    )
    .bind(id)
    .bind(realm)
    .bind(c.tenant)
    .fetch_scalar_optional(&tx)
    .await
    .map_err(db_error)?
    .ok_or_else(not_found)?;
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "form.deleted",
        id,
        json!({ "realm_id": realm, "name": name }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, sea_orm::FromQueryResult)]
pub(crate) struct ResponseView {
    user_id: Uuid,
    username: String,
    form_version: i32,
    answers: Value,
    submitted_at: String,
}

/// The 200 most recent answers to one form, for the environment's owner.
pub(crate) async fn responses(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, id)): Path<(Uuid, Uuid)>,
) -> Result<Json<Vec<ResponseView>>, ApiError> {
    let c = buyer::owner(&s, &headers, &method, realm, MANAGE).await?;
    realm_forms::Entity::find()
        .filter(realm_forms::COLUMN.id.eq(id))
        .filter(realm_forms::COLUMN.realm_id.eq(realm))
        .filter(realm_forms::COLUMN.tenant_id.eq(c.tenant))
        .one(&s.pool)
        .await
        .map_err(db_error)?
        .ok_or_else(not_found)?;
    let rows = db::raw("SELECT a.user_id,u.username,a.form_version,a.answers,to_char(a.submitted_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS submitted_at FROM user_form_responses a JOIN users u ON u.tenant_id=a.tenant_id AND u.id=a.user_id WHERE a.form_id=$1 AND a.tenant_id=$2 ORDER BY a.submitted_at DESC,a.user_id LIMIT 200")
        .bind(id)
        .bind(c.tenant)
        .fetch_model_all(&s.pool)
        .await
        .map_err(db_error)?;
    Ok(Json(rows))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(key: &str, kind: Kind, required: bool) -> Field {
        Field {
            key: key.into(),
            label: format!("Label {key}"),
            kind,
            required,
            options: if kind == Kind::Select {
                vec!["Sales".into(), "Engineering".into()]
            } else {
                Vec::new()
            },
        }
    }

    fn posted(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(key, value)| (input_name(key), value.to_string()))
            .collect()
    }

    #[test]
    fn forms_schema_validation() {
        assert!(validate_fields(&[field("job_title", Kind::Text, true)]).is_ok());
        assert!(validate_fields(&[field("team", Kind::Select, false)]).is_ok());
        assert!(validate_fields(&[]).is_err());
        let many: Vec<Field> = (0..=MAX_FIELDS)
            .map(|i| field(&format!("f{i}"), Kind::Text, false))
            .collect();
        assert!(validate_fields(&many).is_err());
        for key in ["", "Job", "1st", "job-title", "job title", &"a".repeat(41)] {
            assert!(
                validate_fields(&[field(key, Kind::Text, false)]).is_err(),
                "{key}"
            );
        }
        let duplicate = [
            field("team", Kind::Text, false),
            field("team", Kind::Email, false),
        ];
        assert!(validate_fields(&duplicate).is_err());
        let mut bad_label = field("a", Kind::Text, false);
        bad_label.label = "line\nbreak".into();
        assert!(validate_fields(&[bad_label]).is_err());
        let mut no_options = field("team", Kind::Select, false);
        no_options.options.clear();
        assert!(validate_fields(&[no_options]).is_err());
        let mut repeated = field("team", Kind::Select, false);
        repeated.options = vec!["A".into(), "A".into()];
        assert!(validate_fields(&[repeated]).is_err());
        let mut stray = field("name", Kind::Text, false);
        stray.options = vec!["A".into()];
        assert!(validate_fields(&[stray]).is_err());
        assert!(
            serde_json::from_str::<Field>(r#"{"key":"a","label":"A","type":"script"}"#).is_err()
        );
        assert!(
            serde_json::from_str::<Field>(r#"{"key":"a","label":"A","type":"text","html":"x"}"#)
                .is_err()
        );
    }

    #[test]
    fn forms_answers_are_validated_and_schema_bound() {
        let fields = [
            field("job_title", Kind::Text, true),
            field("work_email", Kind::Email, false),
            field("phone", Kind::Phone, false),
            field("seats", Kind::Number, false),
            field("start", Kind::Date, false),
            field("team", Kind::Select, true),
            field("terms", Kind::Checkbox, true),
            field("news", Kind::Checkbox, false),
        ];
        let good = posted(&[
            ("job_title", "  Engineer "),
            ("work_email", "a@example.test"),
            ("phone", "+1 (555) 010-9999"),
            ("seats", "12"),
            ("start", "2026-02-28"),
            ("team", "Sales"),
            ("terms", "on"),
            ("undeclared", "ignored"),
        ]);
        let out = answers(&fields, &good).unwrap();
        assert_eq!(
            Value::Object(out),
            json!({
                "job_title": "Engineer", "work_email": "a@example.test", "phone": "+1 (555) 010-9999",
                "seats": 12, "start": "2026-02-28", "team": "Sales", "terms": true, "news": false
            })
        );
        let with = |key: &str, value: &str| {
            let mut map = good.clone();
            map.insert(input_name(key), value.into());
            answers(&fields, &map).map(|_| ()).map_err(str::to_owned)
        };
        assert_eq!(with("job_title", "   "), Err("Label job_title".into()));
        assert_eq!(
            with("job_title", &"x".repeat(501)),
            Err("Label job_title".into())
        );
        assert_eq!(with("job_title", "a\u{0}b"), Err("Label job_title".into()));
        assert_eq!(
            with("work_email", "not-an-address"),
            Err("Label work_email".into())
        );
        assert_eq!(with("phone", "call me"), Err("Label phone".into()));
        assert_eq!(with("phone", "12+345678"), Err("Label phone".into()));
        assert_eq!(with("seats", "NaN"), Err("Label seats".into()));
        assert_eq!(with("seats", "inf"), Err("Label seats".into()));
        assert_eq!(with("start", "2026-02-30"), Err("Label start".into()));
        assert_eq!(with("start", "28/02/2026"), Err("Label start".into()));
        assert_eq!(with("team", "Marketing"), Err("Label team".into()));
        assert_eq!(with("team", ""), Err("Label team".into()));
        assert_eq!(with("terms", "off"), Err("Label terms".into()));
        assert_eq!(with("seats", "1.5"), Ok(()));
        assert_eq!(with("work_email", ""), Ok(()));
        let mut unticked = good.clone();
        unticked.remove(&input_name("terms"));
        assert_eq!(answers(&fields, &unticked).unwrap_err(), "Label terms");
    }

    #[test]
    fn forms_render_escapes_owner_text() {
        let mut select = field("team", Kind::Select, true);
        select.label = "<b>Team</b>".into();
        select.options = vec!["R&D 'core'".into()];
        let form = Pending {
            id: Uuid::nil(),
            version: 3,
            name: "Profile".into(),
            description: "<script>alert(1)</script>".into(),
            fields: vec![select, field("terms", Kind::Checkbox, true)],
        };
        let html = screen::Screen::new(form.name.clone())
            .text(form.description.clone())
            .form(fill(screen::Form::post("/browser/required-actions"), &form).submit("Continue"))
            .html();
        assert!(!html.contains("<script>") && !html.contains("<b>"));
        assert!(html.contains("&lt;b&gt;Team&lt;/b&gt;"));
        assert!(html.contains("<option value='R&amp;D &#39;core&#39;'>"));
        assert!(html.contains("name='form_version' value='3'"));
        assert!(html.contains("<input type='checkbox' value='on' name='f_terms' required>"));
    }
}
