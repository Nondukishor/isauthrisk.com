//! Installable login themes (Keycloak themes, restricted to content that cannot run code).
//!
//! A theme is a versioned package that a workspace owner installs into the tenant's library and
//! selects per realm. It carries CSS, two colors, a PNG logo, a PNG or ICO favicon and per-locale
//! overrides for login-page text. Keycloak's FreeMarker templates and JavaScript are deliberately
//! not supported: login pages hold passwords, so a theme may restyle and reword them but never
//! change their markup or behavior. CSS passes the same checks as realm branding, and the login
//! page CSP blocks external images, fonts and connections.
use crate::buyer::{
    LoginBranding, check_login_css, owner, validate_branding_favicon, validate_branding_png,
};
use crate::console::audit_by;
use crate::db::RowExt;
use crate::*;
use axum::body::Body;
use axum::http::{Method, header};
use axum::response::{IntoResponse, Response};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::collections::BTreeMap;

const MANAGE: &str = "admin:branding:manage";
const MAX_CSS: usize = 65_536;
const MAX_LOCALES: usize = 20;
const MAX_MESSAGES_PER_LOCALE: usize = 500;

type Messages = BTreeMap<String, BTreeMap<String, String>>;

#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(crate) struct Properties {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    primary_color: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    background_color: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    layout: Option<String>,
}

/// The installable package. `type` is `login`, the only theme type this server renders.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Package {
    name: String,
    version: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    properties: Properties,
    #[serde(default)]
    css: String,
    #[serde(default)]
    messages: Messages,
    /// Base64 PNG.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    logo: Option<String>,
    /// Base64 PNG or ICO.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    favicon: Option<String>,
}

struct Valid {
    css: String,
    messages: Messages,
    logo: Option<Vec<u8>>,
    favicon: Option<(Vec<u8>, &'static str)>,
}

fn color(value: &Option<String>) -> Result<(), ApiError> {
    match value {
        Some(v)
            if v.len() != 7
                || !v.starts_with('#')
                || !v[1..].bytes().all(|b| b.is_ascii_hexdigit()) =>
        {
            Err(invalid("theme colors must be #RRGGBB"))
        }
        _ => Ok(()),
    }
}

fn locale_ok(locale: &str) -> bool {
    let (lang, region) = locale.split_once('-').unwrap_or((locale, ""));
    lang.len() == 2
        && lang.bytes().all(|b| b.is_ascii_lowercase())
        && (region.is_empty()
            || (region.len() == 2 && region.bytes().all(|b| b.is_ascii_uppercase())))
}

fn text_ok(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.chars().count() <= max
        && !value.chars().any(|c| c.is_control() && c != '\n')
}

fn validate(p: &Package) -> Result<Valid, ApiError> {
    if p.kind != "login" {
        return Err(invalid("only login themes are supported"));
    }
    let name_ok = p.name.len() <= 63
        && p.name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && p.name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    let parts: Vec<_> = p.version.split('.').collect();
    let version_ok = parts.len() == 3
        && parts.iter().zip([4usize, 4, 6]).all(|(v, max)| {
            !v.is_empty() && v.len() <= max && v.bytes().all(|b| b.is_ascii_digit())
        });
    if !name_ok || !version_ok {
        return Err(invalid(
            "theme name must be lowercase letters, digits and dashes; version must be MAJOR.MINOR.PATCH",
        ));
    }
    color(&p.properties.primary_color)?;
    color(&p.properties.background_color)?;
    if let Some(layout) = &p.properties.layout
        && !matches!(layout.as_str(), "keycloak.v1" | "keycloak.v2" | "split")
    {
        return Err(invalid(
            "theme layout must be keycloak.v1, keycloak.v2 or split",
        ));
    }
    let css = p.css.trim().to_owned();
    if css.len() > MAX_CSS {
        return Err(invalid("theme CSS exceeds 65536 characters"));
    }
    check_login_css(&css)?;
    if p.messages.len() > MAX_LOCALES {
        return Err(invalid("a theme may override at most 20 locales"));
    }
    for (locale, entries) in &p.messages {
        if !locale_ok(locale) || entries.len() > MAX_MESSAGES_PER_LOCALE {
            return Err(invalid(
                "theme messages need ll or ll-RR locales with at most 500 entries",
            ));
        }
        if entries
            .iter()
            .any(|(k, v)| !text_ok(k, 200) || !text_ok(v, 1000))
        {
            return Err(invalid(
                "theme messages must be plain text (keys up to 200, values up to 1000 characters)",
            ));
        }
    }
    let decode = |v: &str| {
        STANDARD
            .decode(v.trim())
            .map_err(|_| invalid("theme images must be base64"))
    };
    let logo = match &p.logo {
        Some(v) => {
            let bytes = decode(v)?;
            validate_branding_png(&bytes)?;
            Some(bytes)
        }
        None => None,
    };
    let favicon = match &p.favicon {
        Some(v) => {
            let bytes = decode(v)?;
            let (_, _, content_type) = validate_branding_favicon(&bytes)?;
            Some((bytes, content_type))
        }
        None => None,
    };
    Ok(Valid {
        css,
        messages: p.messages.clone(),
        logo,
        favicon,
    })
}

#[derive(Serialize)]
pub(crate) struct ThemeSummary {
    id: Uuid,
    name: String,
    version: String,
    locales: Vec<String>,
    has_logo: bool,
    has_favicon: bool,
    /// Realms of this tenant that currently use the theme.
    selected_by: Vec<Uuid>,
}

async fn summary(s: &AppState, tenant: Uuid, id: Uuid) -> Result<ThemeSummary, ApiError> {
    let r = crate::db::raw(
        "SELECT t.id,t.name,t.version,ARRAY(SELECT jsonb_object_keys(t.messages) ORDER BY 1) AS locales,
            t.logo IS NOT NULL AS has_logo, t.favicon IS NOT NULL AS has_favicon,
            ARRAY(SELECT r.id FROM realms r WHERE r.tenant_id=t.tenant_id AND r.login_theme_id=t.id ORDER BY r.id) AS selected_by
         FROM login_themes t WHERE t.tenant_id=$1 AND t.id=$2",
    )
    .bind(tenant)
    .bind(id)
    .fetch_optional(&s.pool)
    .await
    .map_err(db_error)?
    .ok_or((StatusCode::NOT_FOUND, "theme not found".into()))?;
    Ok(ThemeSummary {
        id: r.col("id").map_err(db_error)?,
        name: r.col("name").map_err(db_error)?,
        version: r.col("version").map_err(db_error)?,
        locales: r.col("locales").map_err(db_error)?,
        has_logo: r.col("has_logo").map_err(db_error)?,
        has_favicon: r.col("has_favicon").map_err(db_error)?,
        selected_by: r.col("selected_by").map_err(db_error)?,
    })
}

pub(crate) async fn list(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Json<Vec<ThemeSummary>>, ApiError> {
    let c = owner(&s, &headers, &method, realm, MANAGE).await?;
    let ids: Vec<Uuid> = crate::db::raw(
        "SELECT id FROM login_themes WHERE tenant_id=$1 ORDER BY name, string_to_array(version,'.')::int[]",
    )
    .bind(c.tenant)
    .fetch_scalar_all(&s.pool)
    .await
    .map_err(db_error)?;
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        out.push(summary(&s, c.tenant, id).await?);
    }
    Ok(Json(out))
}

pub(crate) async fn install(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
    Json(package): Json<Package>,
) -> Result<(StatusCode, Json<ThemeSummary>), ApiError> {
    let c = owner(&s, &headers, &method, realm, MANAGE).await?;
    let v = validate(&package)?;
    let id = Uuid::new_v4();
    let inserted = crate::db::raw(
        "INSERT INTO login_themes(id,tenant_id,name,version,css,primary_color,background_color,layout,messages,logo,favicon,favicon_content_type)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) ON CONFLICT (tenant_id,name,version) DO NOTHING",
    )
    .bind(id)
    .bind(c.tenant)
    .bind(&package.name)
    .bind(&package.version)
    .bind(&v.css)
    .bind(&package.properties.primary_color)
    .bind(&package.properties.background_color)
    .bind(&package.properties.layout)
    .bind(serde_json::to_value(&v.messages).map_err(|_| invalid("invalid messages"))?)
    .bind(&v.logo)
    .bind(v.favicon.as_ref().map(|f| &f.0))
    .bind(v.favicon.as_ref().map(|f| f.1))
    .execute(&s.pool)
    .await
    .map_err(db_error)?
    ;
    if inserted != 1 {
        return Err((
            StatusCode::CONFLICT,
            "this theme version is already installed".into(),
        ));
    }
    audit_by(
        &s.pool,
        &c,
        "theme.installed",
        id,
        serde_json::json!({"name": package.name, "version": package.version}),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(summary(&s, c.tenant, id).await?)))
}

/// The installed package, in the same format as installation, so a theme can be moved between
/// tenants or kept under version control.
pub(crate) async fn export(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, id)): Path<(Uuid, Uuid)>,
) -> Result<Json<Package>, ApiError> {
    let c = owner(&s, &headers, &method, realm, MANAGE).await?;
    let r = crate::db::raw(
        "SELECT name,version,css,primary_color,background_color,layout,messages,logo,favicon FROM login_themes WHERE tenant_id=$1 AND id=$2",
    )
    .bind(c.tenant)
    .bind(id)
    .fetch_optional(&s.pool)
    .await
    .map_err(db_error)?
    .ok_or((StatusCode::NOT_FOUND, "theme not found".into()))?;
    let logo: Option<Vec<u8>> = r.col("logo").map_err(db_error)?;
    let favicon: Option<Vec<u8>> = r.col("favicon").map_err(db_error)?;
    Ok(Json(Package {
        name: r.col("name").map_err(db_error)?,
        version: r.col("version").map_err(db_error)?,
        kind: "login".into(),
        properties: Properties {
            primary_color: r.col("primary_color").map_err(db_error)?,
            background_color: r.col("background_color").map_err(db_error)?,
            layout: r.col("layout").map_err(db_error)?,
        },
        css: r.col("css").map_err(db_error)?,
        messages: serde_json::from_value(r.col("messages").map_err(db_error)?)
            .map_err(|_| invalid("stored messages invalid"))?,
        logo: logo.map(|b| STANDARD.encode(b)),
        favicon: favicon.map(|b| STANDARD.encode(b)),
    }))
}

pub(crate) async fn remove(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let c = owner(&s, &headers, &method, realm, MANAGE).await?;
    let in_use: bool = crate::db::raw(
        "SELECT EXISTS(SELECT 1 FROM realms WHERE tenant_id=$1 AND login_theme_id=$2)",
    )
    .bind(c.tenant)
    .bind(id)
    .fetch_scalar_one(&s.pool)
    .await
    .map_err(db_error)?;
    if in_use {
        return Err((StatusCode::CONFLICT, "theme is selected by a realm".into()));
    }
    let deleted = crate::db::raw("DELETE FROM login_themes WHERE tenant_id=$1 AND id=$2")
        .bind(c.tenant)
        .bind(id)
        .execute(&s.pool)
        .await
        .map_err(db_error)?;
    if deleted != 1 {
        return Err((StatusCode::NOT_FOUND, "theme not found".into()));
    }
    audit_by(&s.pool, &c, "theme.removed", id, serde_json::json!({})).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Selection {
    theme_id: Option<Uuid>,
}

/// Selects the login theme of the realm in the path (or clears it with `null`).
pub(crate) async fn select(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
    Json(req): Json<Selection>,
) -> Result<StatusCode, ApiError> {
    let c = owner(&s, &headers, &method, realm, MANAGE).await?;
    if let Some(id) = req.theme_id {
        let owned: bool = crate::db::raw(
            "SELECT EXISTS(SELECT 1 FROM login_themes WHERE tenant_id=$1 AND id=$2)",
        )
        .bind(c.tenant)
        .bind(id)
        .fetch_scalar_one(&s.pool)
        .await
        .map_err(db_error)?;
        if !owned {
            return Err((StatusCode::NOT_FOUND, "theme not found".into()));
        }
    }
    crate::db::raw("UPDATE realms SET login_theme_id=$3 WHERE tenant_id=$1 AND id=$2")
        .bind(c.tenant)
        .bind(realm)
        .bind(req.theme_id)
        .execute(&s.pool)
        .await
        .map_err(db_error)?;
    audit_by(
        &s.pool,
        &c,
        "realm.login_theme_selected",
        realm,
        serde_json::json!({"theme_id": req.theme_id}),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Serves a theme image only while an enabled realm uses the theme.
pub(crate) async fn asset(
    State(s): State<Shared>,
    Path((id, kind)): Path<(Uuid, String)>,
) -> Result<Response, ApiError> {
    let column = match kind.as_str() {
        "logo" => "logo, 'image/png'",
        "favicon" => "favicon, favicon_content_type",
        _ => return Err((StatusCode::NOT_FOUND, "asset not found".into())),
    };
    let row = crate::db::raw(&format!(
        "SELECT {column} FROM login_themes t WHERE t.id=$1
           AND EXISTS (SELECT 1 FROM realms r WHERE r.tenant_id=t.tenant_id AND r.login_theme_id=t.id AND r.enabled)"
    ))
    .bind(id)
    .fetch_tuple_optional::<(Option<Vec<u8>>, Option<String>), _>(&s.pool)
    .await
    .map_err(db_error)?;
    let Some((Some(bytes), Some(content_type))) = row else {
        return Err((StatusCode::NOT_FOUND, "asset not found".into()));
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_LENGTH, bytes.len())
        .header(header::CACHE_CONTROL, "public, max-age=300")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; sandbox",
        )
        .body(Body::from(bytes))
        .map_err(|_| invalid("asset response unavailable"))
        .map(IntoResponse::into_response)
}

/// Applies the realm's selected theme under its explicit branding. The theme supplies colors,
/// and supplies the logo and favicon only where the realm has none; theme CSS comes first so the
/// realm's own CSS can refine it. Returns the theme's message overrides.
pub(crate) async fn apply(
    s: &AppState,
    tenant: Uuid,
    realm: Uuid,
    mut base: LoginBranding,
) -> Result<(LoginBranding, serde_json::Value), ApiError> {
    let row = crate::db::raw(
        "SELECT t.id,t.css,t.primary_color,t.background_color,t.messages,t.logo IS NOT NULL AS has_logo,
            t.favicon IS NOT NULL AS has_favicon
         FROM realms r JOIN login_themes t ON t.tenant_id=r.tenant_id AND t.id=r.login_theme_id
         WHERE r.tenant_id=$1 AND r.id=$2",
    )
    .bind(tenant)
    .bind(realm)
    .fetch_optional(&s.pool)
    .await
    .map_err(db_error)?;
    let Some(r) = row else {
        return Ok((base, serde_json::json!({})));
    };
    let id: Uuid = r.col("id").map_err(db_error)?;
    if let Some(primary) = r.col::<Option<String>>("primary_color").map_err(db_error)? {
        base.primary_color = primary;
    }
    let background: Option<String> = r.col("background_color").map_err(db_error)?;
    base.background_color = base.background_color.or(background);
    if base.logo_url.is_none() && r.col::<bool>("has_logo").map_err(db_error)? {
        base.logo_url = Some(format!("/browser/theme-assets/{id}/logo"));
    }
    if base.favicon_url.is_none() && r.col::<bool>("has_favicon").map_err(db_error)? {
        base.favicon_url = Some(format!("/browser/theme-assets/{id}/favicon"));
    }
    let css: String = r.col("css").map_err(db_error)?;
    base.custom_css = match (css.is_empty(), base.custom_css.take()) {
        (true, own) => own,
        (false, Some(own)) => Some(format!("{css}\n{own}")),
        (false, None) => Some(css),
    };
    Ok((base, r.col("messages").map_err(db_error)?))
}

/// Active login theme layout for the realm (`keycloak.v2` PatternFly 5 look by default).
pub(crate) async fn layout_of(
    s: &AppState,
    tenant: Uuid,
    realm: Uuid,
) -> Result<&'static str, ApiError> {
    let layout: Option<String> = crate::db::raw(
        "SELECT t.layout FROM realms r JOIN login_themes t ON t.tenant_id=r.tenant_id AND t.id=r.login_theme_id WHERE r.tenant_id=$1 AND r.id=$2",
    )
    .bind(tenant)
    .bind(realm)
    .fetch_scalar_optional(&s.pool)
    .await
    .map_err(db_error)?
    .flatten();
    Ok(match layout.as_deref() {
        Some("keycloak.v1") => "keycloak.v1",
        Some("split") => "split",
        _ => "keycloak.v2",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn package() -> Package {
        serde_json::from_value(serde_json::json!({
            "name": "acme", "version": "1.0.0", "type": "login",
            "properties": {"primary_color": "#112233"},
            "css": ".login-main { border-radius: 4px }",
            "messages": {"en": {"Sign in": "Log in to Acme"}, "pt-BR": {"Sign in": "Entrar"}}
        }))
        .unwrap()
    }

    #[test]
    fn accepts_a_safe_package_and_rejects_unsafe_ones() {
        assert!(validate(&package()).is_ok());
        let bad = |f: &dyn Fn(&mut Package)| {
            let mut p = package();
            f(&mut p);
            validate(&p).is_err()
        };
        assert!(bad(&|p| p.kind = "account".into()));
        assert!(bad(&|p| p.name = "Acme Theme".into()));
        assert!(bad(&|p| p.version = "1.0".into()));
        assert!(bad(
            &|p| p.css = "body{background:url(javascript:alert(1))}".into()
        ));
        assert!(bad(
            &|p| p.css = "@import url(https://evil.example/x.css);".into()
        ));
        assert!(bad(&|p| p.css = "</style><script>alert(1)</script>".into()));
        assert!(bad(&|p| p.css = "a".repeat(MAX_CSS + 1)));
        assert!(bad(&|p| p.properties.primary_color = Some("red".into())));
        assert!(bad(&|p| p.properties.layout = Some("freemarker".into())));
        let mut pf = package();
        pf.properties.layout = Some("keycloak.v2".into());
        assert!(validate(&pf).is_ok());
        pf.properties.layout = Some("split".into());
        assert!(validate(&pf).is_ok());
        assert!(bad(&|p| {
            p.messages.insert("english".into(), BTreeMap::new());
        }));
        assert!(bad(&|p| {
            p.messages
                .get_mut("en")
                .unwrap()
                .insert("x".into(), "a\u{0}b".into());
        }));
        assert!(bad(&|p| p.logo = Some("not base64!".into())));
        assert!(bad(&|p| p.logo = Some(STANDARD.encode(
            b"GIF89a not a png at all, but long enough to pass length"
        ))));
        assert!(
            serde_json::from_value::<Package>(serde_json::json!({
                "name": "x", "version": "1.0.0", "type": "login", "template": "<#import>"
            }))
            .is_err()
        );
    }
}
