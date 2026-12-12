//! Realm client policies: a fixed subset of Keycloak client-policy executors applied to every
//! client of a realm (the "any client" condition).
//!
//! - `require_confidential`: public clients cannot be registered or authenticate.
//! - `client_auth_methods`: which of `none`, `client_secret`, `private_key_jwt` may be used.
//! - `require_par`: authorization requests must come through a pushed request.
//! - `require_dpop`: token requests must carry a DPoP proof.
//! - `require_jar`: authorization requests (direct or pushed via PAR) must carry a client-signed
//!   RFC 9101 Request Object (`request` parameter).
//!
//! Policies are checked when a client is registered and again on every request, so a client
//! registered before a policy change stops working rather than bypassing it.
use super::*;
use crate::db::RowExt;

pub(crate) const AUTH_METHODS: [&str; 7] = [
    "none",
    "client_secret",
    "client_secret_jwt",
    "private_key_jwt",
    "federated_jwt",
    "spiffe_jwt",
    "kubernetes_jwt",
];

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Policy {
    pub require_confidential: bool,
    pub client_auth_methods: Vec<String>,
    pub require_par: bool,
    pub require_dpop: bool,
    #[serde(default)]
    pub require_jar: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            require_confidential: false,
            client_auth_methods: AUTH_METHODS.iter().map(|m| m.to_string()).collect(),
            require_par: false,
            require_dpop: false,
            require_jar: false,
        }
    }
}

impl Policy {
    fn validate(&self) -> Result<(), ApiError> {
        let methods = &self.client_auth_methods;
        let unique: std::collections::HashSet<_> = methods.iter().collect();
        if methods.is_empty()
            || unique.len() != methods.len()
            || methods.iter().any(|m| !AUTH_METHODS.contains(&m.as_str()))
        {
            return Err(invalid(
                "client_auth_methods must be distinct values of none, client_secret, client_secret_jwt, private_key_jwt, federated_jwt, spiffe_jwt, kubernetes_jwt",
            ));
        }
        if self.require_confidential && methods.iter().all(|m| m == "none") {
            return Err(invalid(
                "require_confidential needs client_secret or private_key_jwt",
            ));
        }
        Ok(())
    }
    fn allows(&self, method: &str) -> bool {
        self.client_auth_methods.iter().any(|m| m == method)
    }
    /// Whether a client using `method` could ever authenticate under the policy.
    pub(crate) fn admits(&self, method: &str) -> Result<(), ApiError> {
        if (method == "none" && self.require_confidential) || !self.allows(method) {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("realm client policy does not allow {method} clients"),
            ));
        }
        Ok(())
    }
}

pub(crate) async fn load(pool: &crate::db::DbPool, realm: Uuid) -> Result<Policy, ApiError> {
    let row = crate::db::raw(
        "SELECT require_confidential,client_auth_methods,require_par,require_dpop,require_jar
         FROM realm_client_policies WHERE realm_id=$1",
    )
    .bind(realm)
    .fetch_optional(pool)
    .await
    .map_err(db_error)?;
    let Some(row) = row else {
        return Ok(Policy::default());
    };
    Ok(Policy {
        require_confidential: row.col("require_confidential").map_err(db_error)?,
        client_auth_methods: row.col("client_auth_methods").map_err(db_error)?,
        require_par: row.col("require_par").map_err(db_error)?,
        require_dpop: row.col("require_dpop").map_err(db_error)?,
        require_jar: row.col("require_jar").map_err(db_error)?,
    })
}

/// Runtime check of the method a client just authenticated with.
pub(crate) async fn check_auth_method(
    s: &AppState,
    realm: Uuid,
    method: &str,
) -> Result<(), ApiError> {
    let policy = load(&s.pool, realm).await?;
    if (method == "none" && policy.require_confidential) || !policy.allows(method) {
        telemetry::record_oauth_error("client_auth", "client_policy");
        return Err((StatusCode::UNAUTHORIZED, "invalid_client".into()));
    }
    Ok(())
}

#[derive(Serialize)]
pub(crate) struct PolicyView {
    #[serde(flatten)]
    policy: Policy,
    /// Enabled clients that cannot authenticate under this policy.
    noncompliant_clients: Vec<String>,
}

async fn view(
    pool: &crate::db::DbPool,
    realm: Uuid,
    policy: Policy,
) -> Result<PolicyView, ApiError> {
    let rows = crate::db::raw(
        "SELECT client_id, (jwks IS NOT NULL) AS has_jwks,
                CASE WHEN client_type='public' THEN 'none'
                WHEN k8s_cluster_id IS NOT NULL THEN 'kubernetes_jwt'
                WHEN spiffe_trust_domain_id IS NOT NULL THEN 'spiffe_jwt'
                WHEN federated_idp_id IS NOT NULL THEN 'federated_jwt'
                WHEN jwks IS NOT NULL THEN 'private_key_jwt'
                WHEN secret_jwt_encrypted IS NOT NULL THEN 'client_secret_jwt'
                ELSE 'client_secret' END AS method
         FROM oauth_clients WHERE realm_id=$1 AND enabled ORDER BY client_id",
    )
    .bind(realm)
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    let mut noncompliant = Vec::new();
    for r in rows {
        let method: String = r.col("method").map_err(db_error)?;
        let has_jwks: bool = r.col("has_jwks").map_err(db_error)?;
        if policy.admits(&method).is_err() || (policy.require_jar && !has_jwks) {
            noncompliant.push(r.col("client_id").map_err(db_error)?);
        }
    }
    Ok(PolicyView {
        policy,
        noncompliant_clients: noncompliant,
    })
}

pub(crate) async fn get(
    State(s): State<Shared>,
    Path(realm): Path<Uuid>,
) -> Result<Json<PolicyView>, ApiError> {
    let exists: bool = crate::db::raw("SELECT EXISTS(SELECT 1 FROM realms WHERE id=$1)")
        .bind(realm)
        .fetch_scalar_one(&s.pool)
        .await
        .map_err(db_error)?;
    if !exists {
        return Err((StatusCode::NOT_FOUND, "realm not found".into()));
    }
    let policy = load(&s.pool, realm).await?;
    Ok(Json(view(&s.pool, realm, policy).await?))
}

pub(crate) async fn put(
    State(s): State<Shared>,
    Path(realm): Path<Uuid>,
    Json(policy): Json<Policy>,
) -> Result<Json<PolicyView>, ApiError> {
    policy.validate()?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let tenant: Uuid = crate::db::raw(
        "INSERT INTO realm_client_policies(realm_id,tenant_id,require_confidential,client_auth_methods,require_par,require_dpop,require_jar)
         SELECT r.id,r.tenant_id,$2,$3,$4,$5,$6 FROM realms r WHERE r.id=$1
         ON CONFLICT (realm_id) DO UPDATE SET require_confidential=EXCLUDED.require_confidential,
           client_auth_methods=EXCLUDED.client_auth_methods, require_par=EXCLUDED.require_par,
           require_dpop=EXCLUDED.require_dpop, require_jar=EXCLUDED.require_jar, updated_at=now()
         RETURNING tenant_id",
    )
    .bind(realm)
    .bind(policy.require_confidential)
    .bind(&policy.client_auth_methods)
    .bind(policy.require_par)
    .bind(policy.require_dpop)
    .bind(policy.require_jar)
    .fetch_scalar_optional(&tx)
    .await
    .map_err(db_error)?
    .ok_or((StatusCode::NOT_FOUND, "realm not found".into()))?;
    crate::db::raw("INSERT INTO audit_events(tenant_id,actor_kind,action,resource_id,details) VALUES($1,'operator','realm.client_policy_updated',$2,$3)")
        .bind(tenant)
        .bind(realm)
        .bind(serde_json::to_value(&policy).map_err(|_| invalid("invalid policy"))?)
        .execute(&tx)
        .await
        .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    Ok(Json(view(&s.pool, realm, policy).await?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation_and_admission() {
        let mut p = Policy::default();
        assert!(p.validate().is_ok());
        assert!(p.admits("none").is_ok());
        p.client_auth_methods = vec!["private_key_jwt".into()];
        p.require_confidential = true;
        assert!(p.validate().is_ok());
        assert!(p.admits("private_key_jwt").is_ok());
        assert!(p.admits("client_secret").is_err());
        assert!(p.admits("client_secret_jwt").is_err());
        assert!(p.admits("federated_jwt").is_err());
        assert!(p.admits("spiffe_jwt").is_err());
        assert!(p.admits("kubernetes_jwt").is_err());
        assert!(p.admits("none").is_err());
        p.client_auth_methods = vec!["none".into()];
        assert!(p.validate().is_err());
        p.client_auth_methods = vec!["client_secret".into(), "client_secret".into()];
        assert!(p.validate().is_err());
        p.client_auth_methods = vec!["mtls".into()];
        assert!(p.validate().is_err());
        p.client_auth_methods = vec![];
        assert!(p.validate().is_err());
    }
}
