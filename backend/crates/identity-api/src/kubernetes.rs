//! Projected Kubernetes service-account JWT client authentication (`KC-KUBERNETES-SERVICE-ACCOUNTS`).
//!
//! Operators register trusted Kubernetes clusters per realm with their exact `issuer` URL and
//! either an inline JWKS (`kubectl get --raw /openid/v1/jwks`) or an SSRF-guarded HTTPS
//! `jwks_uri`. Confidential `kubernetes_jwt` clients bind to `(cluster, namespace, service_account)`
//! and authenticate with short-lived projected tokens (`system:serviceaccount:<ns>:<sa>`).
use crate::db::RowExt;
use crate::*;
use serde_json::Value;

const JWKS_REFRESH_SECONDS: i64 = 300;
const JWKS_RETRY_SECONDS: i64 = 30;
const JWKS_STALE_SECONDS: i64 = 86_400;

pub(crate) fn validate_alias(raw: &str) -> Result<String, ApiError> {
    let a = raw.trim();
    let ok = (2..=63).contains(&a.len())
        && a.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && a.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'));
    if !ok {
        return Err(invalid(
            "kubernetes cluster alias must be 2-63 lowercase letters, digits, dashes or underscores",
        ));
    }
    Ok(a.to_owned())
}

pub(crate) fn validate_issuer(raw: &str) -> Result<String, ApiError> {
    let iss = raw.trim();
    let parsed =
        url::Url::parse(iss).map_err(|_| invalid("kubernetes issuer must be a valid HTTPS URL"))?;
    if parsed.scheme() != "https"
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || iss.len() > 2048
        || iss.ends_with('/')
    {
        return Err(invalid(
            "kubernetes issuer must be a canonical HTTPS URL without credentials, query, fragment or trailing slash",
        ));
    }
    Ok(iss.to_owned())
}

/// Validates a Kubernetes namespace (RFC 1123 DNS label) and service account (RFC 1123 DNS subdomain).
pub(crate) fn validate_namespace_and_sa(
    ns_raw: &str,
    sa_raw: &str,
) -> Result<(String, String), ApiError> {
    let ns = ns_raw.trim();
    let ns_bytes = ns.as_bytes();
    let ns_ok = (1..=63).contains(&ns_bytes.len())
        && ns_bytes
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && ns_bytes
            .last()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && ns_bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-');
    if !ns_ok {
        return Err(invalid(
            "kubernetes_namespace must be a valid DNS-1123 label (1-63 lowercase alphanumeric or '-')",
        ));
    }

    let sa = sa_raw.trim();
    let sa_bytes = sa.as_bytes();
    let sa_ok = (1..=253).contains(&sa_bytes.len())
        && sa_bytes
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && sa_bytes
            .last()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && sa_bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.'))
        && !sa.contains("..")
        && sa.split('.').all(|seg| {
            let b = seg.as_bytes();
            !b.is_empty()
                && b.len() <= 63
                && b.first()
                    .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
                && b.last()
                    .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        });
    if !sa_ok {
        return Err(invalid(
            "kubernetes_service_account must be a valid DNS-1123 subdomain (1-253 chars)",
        ));
    }
    Ok((ns.to_owned(), sa.to_owned()))
}

pub(crate) fn expected_subject(namespace: &str, service_account: &str) -> String {
    format!("system:serviceaccount:{namespace}:{service_account}")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateCluster {
    alias: String,
    issuer: String,
    #[serde(default)]
    jwks: Option<Value>,
    #[serde(default)]
    jwks_uri: Option<String>,
    #[serde(default = "default_enabled")]
    enabled: bool,
}

fn default_enabled() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UpdateCluster {
    #[serde(default)]
    jwks: Option<Value>,
    #[serde(default)]
    jwks_uri: Option<String>,
    #[serde(default)]
    enabled: Option<bool>,
}

#[derive(Serialize)]
pub(crate) struct ClusterView {
    id: Uuid,
    realm_id: Uuid,
    alias: String,
    issuer: String,
    jwks_uri: Option<String>,
    enabled: bool,
}

pub(crate) async fn create(
    State(s): State<Shared>,
    Path(realm_id): Path<Uuid>,
    Json(req): Json<CreateCluster>,
) -> Result<(StatusCode, Json<ClusterView>), ApiError> {
    let alias = validate_alias(&req.alias)?;
    let issuer = validate_issuer(&req.issuer)?;
    if req.jwks.is_some() == req.jwks_uri.is_some() {
        return Err(invalid(
            "provide exactly one of inline jwks or HTTPS jwks_uri",
        ));
    }
    let jwks = match (&req.jwks, &req.jwks_uri) {
        (Some(j), None) => {
            client_assertion::validate_jwks(j)?;
            j.clone()
        }
        (None, Some(uri)) => client_assertion::fetch_jwks(uri).await?,
        _ => unreachable!(),
    };
    let tenant_id: Uuid = crate::db::raw("SELECT tenant_id FROM realms WHERE id = $1 AND enabled")
        .bind(realm_id)
        .fetch_scalar_optional(&s.pool)
        .await
        .map_err(db_error)?
        .ok_or((StatusCode::NOT_FOUND, "realm not found".into()))?;
    let id = Uuid::new_v4();
    crate::db::raw(
        "INSERT INTO kubernetes_clusters(id, realm_id, tenant_id, alias, issuer, jwks, jwks_uri, jwks_fetched_at, enabled)
         VALUES ($1, $2, $3, $4, $5, $6, $7, CASE WHEN $7::text IS NULL THEN NULL ELSE now() END, $8)",
    )
    .bind(id)
    .bind(realm_id)
    .bind(tenant_id)
    .bind(&alias)
    .bind(&issuer)
    .bind(&jwks)
    .bind(&req.jwks_uri)
    .bind(req.enabled)
    .execute(&s.pool)
    .await
    .map_err(|e| match &e {
        _
            if matches!(
                crate::db::db_constraint(&e),
                Some("kubernetes_clusters_realm_alias_unique" | "kubernetes_clusters_realm_issuer_unique")
            ) =>
        {
            (
                StatusCode::CONFLICT,
                "kubernetes cluster alias or issuer already exists in realm".into(),
            )
        }
        _ => db_error(e),
    })?;
    audit(&s.pool, tenant_id, "kubernetes_cluster.created", id).await?;
    Ok((
        StatusCode::CREATED,
        Json(ClusterView {
            id,
            realm_id,
            alias,
            issuer,
            jwks_uri: req.jwks_uri,
            enabled: req.enabled,
        }),
    ))
}

pub(crate) async fn list(
    State(s): State<Shared>,
    Path(realm_id): Path<Uuid>,
) -> Result<Json<Vec<ClusterView>>, ApiError> {
    let exists: bool = crate::db::raw("SELECT EXISTS(SELECT 1 FROM realms WHERE id = $1)")
        .bind(realm_id)
        .fetch_scalar_one(&s.pool)
        .await
        .map_err(db_error)?;
    if !exists {
        return Err((StatusCode::NOT_FOUND, "realm not found".into()));
    }
    let rows = crate::db::raw(
        "SELECT id, realm_id, alias, issuer, jwks_uri, enabled
         FROM kubernetes_clusters WHERE realm_id = $1 ORDER BY alias",
    )
    .bind(realm_id)
    .fetch_all(&s.pool)
    .await
    .map_err(db_error)?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(ClusterView {
            id: r.col("id").map_err(db_error)?,
            realm_id: r.col("realm_id").map_err(db_error)?,
            alias: r.col("alias").map_err(db_error)?,
            issuer: r.col("issuer").map_err(db_error)?,
            jwks_uri: r.col("jwks_uri").map_err(db_error)?,
            enabled: r.col("enabled").map_err(db_error)?,
        });
    }
    Ok(Json(out))
}

pub(crate) async fn update(
    State(s): State<Shared>,
    Path((realm_id, alias)): Path<(Uuid, String)>,
    Json(req): Json<UpdateCluster>,
) -> Result<Json<ClusterView>, ApiError> {
    if req.jwks.is_some() && req.jwks_uri.is_some() {
        return Err(invalid(
            "provide at most one of inline jwks or HTTPS jwks_uri",
        ));
    }
    let row = crate::db::raw(
        "SELECT id, tenant_id, issuer, jwks, jwks_uri, enabled
         FROM kubernetes_clusters WHERE realm_id = $1 AND alias = $2",
    )
    .bind(realm_id)
    .bind(&alias)
    .fetch_optional(&s.pool)
    .await
    .map_err(db_error)?
    .ok_or((StatusCode::NOT_FOUND, "kubernetes cluster not found".into()))?;
    let id: Uuid = row.col("id").map_err(db_error)?;
    let tenant_id: Uuid = row.col("tenant_id").map_err(db_error)?;
    let issuer: String = row.col("issuer").map_err(db_error)?;
    let mut jwks: Value = row.col("jwks").map_err(db_error)?;
    let mut jwks_uri: Option<String> = row.col("jwks_uri").map_err(db_error)?;
    let enabled = req.enabled.unwrap_or(row.col("enabled").map_err(db_error)?);
    let mut fetched_now = false;
    if let Some(j) = req.jwks {
        client_assertion::validate_jwks(&j)?;
        jwks = j;
        jwks_uri = None;
    } else if let Some(uri) = req.jwks_uri {
        jwks = client_assertion::fetch_jwks(&uri).await?;
        jwks_uri = Some(uri);
        fetched_now = true;
    }
    crate::db::raw(
        "UPDATE kubernetes_clusters
         SET jwks = $3,
             jwks_uri = $4,
             jwks_fetched_at = CASE
               WHEN $4::text IS NULL THEN NULL
               WHEN $5 THEN now()
               ELSE jwks_fetched_at
             END,
             enabled = $6,
             updated_at = now()
         WHERE id = $1 AND realm_id = $2",
    )
    .bind(id)
    .bind(realm_id)
    .bind(&jwks)
    .bind(&jwks_uri)
    .bind(fetched_now)
    .bind(enabled)
    .execute(&s.pool)
    .await
    .map_err(db_error)?;
    audit(&s.pool, tenant_id, "kubernetes_cluster.updated", id).await?;
    Ok(Json(ClusterView {
        id,
        realm_id,
        alias,
        issuer,
        jwks_uri,
        enabled,
    }))
}

pub(crate) async fn delete(
    State(s): State<Shared>,
    Path((realm_id, alias)): Path<(Uuid, String)>,
) -> Result<StatusCode, ApiError> {
    let row = crate::db::raw(
        "DELETE FROM kubernetes_clusters WHERE realm_id = $1 AND alias = $2 RETURNING id, tenant_id",
    )
    .bind(realm_id)
    .bind(&alias)
    .fetch_optional(&s.pool)
    .await
    .map_err(|e| match &e {
        _ if crate::db::db_constraint(&e) == Some("oauth_clients_k8s_cluster_fk") => (
            StatusCode::CONFLICT,
            "kubernetes cluster is still referenced by registered clients".into(),
        ),
        _ => db_error(e),
    })?
    .ok_or((StatusCode::NOT_FOUND, "kubernetes cluster not found".into()))?;
    audit(
        &s.pool,
        row.col("tenant_id").map_err(db_error)?,
        "kubernetes_cluster.deleted",
        row.col("id").map_err(db_error)?,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn resolve_cluster_for_client(
    s: &AppState,
    realm: Uuid,
    alias_raw: &str,
    ns_raw: &str,
    sa_raw: &str,
) -> Result<(Uuid, String, String), ApiError> {
    let alias = validate_alias(alias_raw)?;
    let (ns, sa) = validate_namespace_and_sa(ns_raw, sa_raw)?;
    let cluster_id: Uuid = crate::db::raw(
        "SELECT c.id FROM kubernetes_clusters c
         JOIN realms r ON r.id = c.realm_id
         WHERE c.realm_id = $1 AND c.alias = $2 AND c.enabled AND r.enabled",
    )
    .bind(realm)
    .bind(&alias)
    .fetch_scalar_optional(&s.pool)
    .await
    .map_err(db_error)?
    .ok_or_else(|| invalid("kubernetes cluster not found or disabled in realm"))?;
    Ok((cluster_id, ns, sa))
}

async fn refresh_cluster_jwks(s: &AppState, cluster_id: Uuid, uri: &str) -> Option<Value> {
    let jwks = client_assertion::fetch_jwks(uri).await.ok()?;
    crate::db::raw(
        "UPDATE kubernetes_clusters SET jwks = $2, jwks_fetched_at = now(), updated_at = now()
         WHERE id = $1 AND jwks_uri = $3",
    )
    .bind(cluster_id)
    .bind(&jwks)
    .bind(uri)
    .execute(&s.pool)
    .await
    .ok()?;
    Some(jwks)
}

pub(crate) struct LoadedCluster {
    pub issuer: String,
    pub jwks: Value,
    pub jwks_uri: Option<String>,
    pub age: i64,
}

pub(crate) async fn load_cluster_for_auth(
    s: &AppState,
    realm: Uuid,
    cluster_id: Uuid,
) -> Result<LoadedCluster, ApiError> {
    let invalid_client = || (StatusCode::UNAUTHORIZED, "invalid_client".into());
    let row = crate::db::raw(
        "SELECT c.issuer, c.jwks, c.jwks_uri,
                COALESCE(floor(extract(epoch FROM now() - c.jwks_fetched_at))::bigint, 0) AS age
         FROM kubernetes_clusters c
         JOIN realms r ON r.id = c.realm_id
         WHERE c.id = $1 AND c.realm_id = $2 AND c.enabled AND r.enabled",
    )
    .bind(cluster_id)
    .bind(realm)
    .fetch_optional(&s.pool)
    .await
    .map_err(db_error)?
    .ok_or_else(invalid_client)?;
    let issuer: String = row.col("issuer").map_err(db_error)?;
    let mut jwks: Value = row.col("jwks").map_err(db_error)?;
    let jwks_uri: Option<String> = row.col("jwks_uri").map_err(db_error)?;
    let mut age: i64 = row.col("age").map_err(db_error)?;
    if let Some(uri) = &jwks_uri
        && age >= JWKS_REFRESH_SECONDS
        && let Some(fresh) = refresh_cluster_jwks(s, cluster_id, uri).await
    {
        jwks = fresh;
        age = 0;
    }
    if jwks_uri.is_some() && age >= JWKS_STALE_SECONDS {
        return Err(invalid_client());
    }
    Ok(LoadedCluster {
        issuer,
        jwks,
        jwks_uri,
        age,
    })
}

pub(crate) async fn retry_cluster_refresh(
    s: &AppState,
    cluster_id: Uuid,
    loaded: &LoadedCluster,
) -> Option<Value> {
    if loaded.age < JWKS_RETRY_SECONDS {
        return None;
    }
    let uri = loaded.jwks_uri.as_deref()?;
    refresh_cluster_jwks(s, cluster_id, uri).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_k8s_issuer_namespace_and_service_account() {
        assert_eq!(
            validate_issuer("https://kubernetes.default.svc.cluster.local").unwrap(),
            "https://kubernetes.default.svc.cluster.local"
        );
        for bad_iss in [
            "http://kubernetes.default.svc.cluster.local",
            "https://kubernetes.default.svc.cluster.local/",
            "https://user@kubernetes.default.svc.cluster.local",
            "https://kubernetes.default.svc.cluster.local?a=1",
        ] {
            assert!(validate_issuer(bad_iss).is_err(), "accepted {bad_iss}");
        }

        let (ns, sa) = validate_namespace_and_sa("payments-prod", "billing.worker-1").unwrap();
        assert_eq!(
            expected_subject(&ns, &sa),
            "system:serviceaccount:payments-prod:billing.worker-1"
        );

        for (bad_ns, bad_sa) in [
            ("Payments", "worker"),
            ("-payments", "worker"),
            ("payments.ns", "worker"),
            ("payments", "Worker"),
            ("payments", "worker..1"),
            ("payments", ".worker"),
            ("payments", "worker:admin"),
        ] {
            assert!(
                validate_namespace_and_sa(bad_ns, bad_sa).is_err(),
                "accepted ({bad_ns}, {bad_sa})"
            );
        }
    }
}
