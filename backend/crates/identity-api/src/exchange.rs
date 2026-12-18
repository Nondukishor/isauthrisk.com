//! Owner-approved, one-hop, same-realm exchange, and external-to-internal exchange of a token
//! signed by an explicitly permitted OIDC provider for an explicitly linked user. No impersonation.
use crate::db::{self, RowExt};
use crate::*;
use identity_entity::oauth_exchange_permissions;
#[derive(Deserialize)]
pub(super) struct Permission {
    source_client: Uuid,
    target_client: Uuid,
    #[serde(default)]
    allow_impersonation: bool,
}
pub(super) async fn allow(
    Path(realm): Path<Uuid>,
    State(s): State<Shared>,
    Json(q): Json<Permission>,
) -> Result<StatusCode, ApiError> {
    let found:i64=db::raw("SELECT count(*) FROM oauth_clients WHERE realm_id=$1 AND id=ANY($2) AND client_type='confidential' AND enabled")
        .bind(realm).bind(vec![q.source_client,q.target_client]).fetch_scalar_one(&s.pool).await.map_err(db_error)?;
    if found != 2 {
        return Err(invalid(
            "exchange requires two distinct confidential clients in this realm",
        ));
    }
    db::raw(
        "INSERT INTO oauth_exchange_permissions(realm_id,source_client,target_client,allow_impersonation)
         VALUES($1,$2,$3,$4)
         ON CONFLICT (realm_id,source_client,target_client)
         DO UPDATE SET allow_impersonation=EXCLUDED.allow_impersonation",
    )
    .bind(realm)
    .bind(q.source_client)
    .bind(q.target_client)
    .bind(q.allow_impersonation)
    .execute(&s.pool)
    .await
    .map_err(db_error)?;
    Ok(StatusCode::CREATED)
}
pub(super) async fn disallow(
    Path((realm, source, target)): Path<(Uuid, Uuid, Uuid)>,
    State(s): State<Shared>,
) -> Result<StatusCode, ApiError> {
    oauth_exchange_permissions::Entity::delete_many()
        .filter(oauth_exchange_permissions::COLUMN.realm_id.eq(realm))
        .filter(oauth_exchange_permissions::COLUMN.source_client.eq(source))
        .filter(oauth_exchange_permissions::COLUMN.target_client.eq(target))
        .exec(&s.pool)
        .await
        .map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}
fn error(v: &'static str) -> ApiError {
    (StatusCode::BAD_REQUEST, v.into())
}
const ACCESS_TOKEN: &str = "urn:ietf:params:oauth:token-type:access_token";
/// Subject token types accepted from an external provider: a JWT (RFC 8693) or an ID token.
const EXTERNAL_TYPES: [&str; 2] = [
    "urn:ietf:params:oauth:token-type:jwt",
    "urn:ietf:params:oauth:token-type:id_token",
];

#[derive(Deserialize)]
pub(super) struct ExternalPermission {
    client: Uuid,
    alias: String,
}
/// Lets a confidential client exchange tokens from one OIDC provider of the same realm.
pub(super) async fn allow_external(
    Path(realm): Path<Uuid>,
    State(s): State<Shared>,
    Json(q): Json<ExternalPermission>,
) -> Result<StatusCode, ApiError> {
    let done = db::raw("INSERT INTO oauth_external_exchange_permissions(realm_id,client_pk,provider_id) SELECT c.realm_id,c.id,p.id FROM oauth_clients c JOIN external_identity_providers p ON p.realm_id=c.realm_id AND p.alias=$3 AND p.protocol='oidc' WHERE c.realm_id=$1 AND c.id=$2 AND c.client_type='confidential' AND c.enabled ON CONFLICT DO NOTHING")
        .bind(realm).bind(q.client).bind(&q.alias).execute(&s.pool).await.map_err(db_error)?;
    if done == 0 {
        let exists: bool = db::raw("SELECT EXISTS(SELECT 1 FROM oauth_external_exchange_permissions x JOIN external_identity_providers p ON p.id=x.provider_id WHERE x.realm_id=$1 AND x.client_pk=$2 AND p.alias=$3)")
            .bind(realm).bind(q.client).bind(&q.alias).fetch_scalar_one(&s.pool).await.map_err(db_error)?;
        return if exists {
            Ok(StatusCode::NO_CONTENT)
        } else {
            Err((
                StatusCode::NOT_FOUND,
                "confidential client or OIDC provider not found".into(),
            ))
        };
    }
    Ok(StatusCode::CREATED)
}
/// Removes the permission; tokens already issued through it are revoked by a trigger.
pub(super) async fn disallow_external(
    Path((realm, client, alias)): Path<(Uuid, Uuid, String)>,
    State(s): State<Shared>,
) -> Result<StatusCode, ApiError> {
    db::raw("DELETE FROM oauth_external_exchange_permissions x USING external_identity_providers p WHERE p.id=x.provider_id AND x.realm_id=$1 AND x.client_pk=$2 AND p.alias=$3")
        .bind(realm).bind(client).bind(&alias).execute(&s.pool).await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

/// The authenticated confidential client: `(id, tenant, third_party)`.
async fn confidential_client(
    s: &AppState,
    realm: Uuid,
    headers: &HeaderMap,
    q: &oauth::TokenRequest,
) -> Result<(Uuid, Uuid, bool), ApiError> {
    let client=db::raw("SELECT c.id,c.client_type,c.secret_hash,c.jwks,c.third_party,r.tenant_id FROM oauth_clients c JOIN realms r ON r.id=c.realm_id WHERE r.id=$1 AND c.client_id=$2 AND c.enabled AND r.enabled AND c.client_type='confidential'")
        .bind(realm).bind(&q.client_id).fetch_optional(&s.pool).await.map_err(db_error)?.ok_or(error("invalid_client"))?;
    oauth::authenticate_client(
        s,
        realm,
        &client,
        headers,
        &q.client_id,
        oauth::ClientAuth {
            secret: q.client_secret.as_deref(),
            assertion_type: q.client_assertion_type.as_deref(),
            assertion: q.client_assertion.as_deref(),
        },
    )
    .await?;
    Ok((
        client.col("id").map_err(db_error)?,
        client.col("tenant_id").map_err(db_error)?,
        client.col("third_party").map_err(db_error)?,
    ))
}

pub(super) async fn token(
    s: &AppState,
    realm: Uuid,
    headers: &HeaderMap,
    q: &oauth::TokenRequest,
) -> Result<Json<oauth::TokenResponse>, ApiError> {
    if q.subject_token_type
        .as_deref()
        .is_some_and(|t| EXTERNAL_TYPES.contains(&t))
    {
        return external(s, realm, headers, q).await;
    }
    if q.subject_issuer.is_some() {
        return Err(error("invalid_request"));
    }
    if q.subject_token_type.as_deref() != Some(ACCESS_TOKEN)
        || q.requested_token_type
            .as_deref()
            .is_some_and(|v| v != "urn:ietf:params:oauth:token-type:access_token")
        || q.actor_token.is_some()
        || q.actor_token_type.is_some()
        || q.resource.is_some()
    {
        return Err(error("invalid_request"));
    }
    let client=db::raw("SELECT c.id,c.client_type,c.secret_hash,c.jwks,r.tenant_id FROM oauth_clients c JOIN realms r ON r.id=c.realm_id WHERE r.id=$1 AND c.client_id=$2 AND c.enabled AND r.enabled AND c.client_type='confidential'")
        .bind(realm).bind(&q.client_id).fetch_optional(&s.pool).await.map_err(db_error)?.ok_or(error("invalid_client"))?;
    oauth::authenticate_client(
        s,
        realm,
        &client,
        headers,
        &q.client_id,
        oauth::ClientAuth {
            secret: q.client_secret.as_deref(),
            assertion_type: q.client_assertion_type.as_deref(),
            assertion: q.client_assertion.as_deref(),
        },
    )
    .await?;
    let proof = dpop::check(s, realm, headers, "POST", "token", None).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let source: Uuid = client.col("id").map_err(db_error)?;
    let tenant: Uuid = client.col("tenant_id").map_err(db_error)?;
    let audience = q.audience.as_deref().ok_or(error("invalid_target"))?;
    let (target,target_third_party,allow_impersonation):(Uuid,bool,bool)=db::raw("SELECT c.id,c.third_party,p.allow_impersonation FROM oauth_clients c JOIN oauth_exchange_permissions p ON p.realm_id=c.realm_id AND p.target_client=c.id WHERE c.realm_id=$1 AND c.client_id=$2 AND p.source_client=$3 AND c.enabled AND c.client_type='confidential'")
        .bind(realm).bind(audience).bind(source).fetch_tuple_optional(&tx).await.map_err(db_error)?.ok_or(error("invalid_target"))?;
    let subject = q
        .subject_token
        .as_deref()
        .filter(|v| v.len() == 96)
        .ok_or(error("invalid_grant"))?;
    let parent = oauth::digest(subject);
    let row=db::raw("SELECT t.user_id,t.scope,t.session_hash,t.dpop_jkt,t.expires_at,ss.acr FROM oauth_tokens t JOIN users u ON u.id=t.user_id AND u.tenant_id=t.tenant_id AND u.realm_id=t.realm_id AND u.enabled JOIN user_sessions ss ON ss.token_hash=t.session_hash AND ss.tenant_id=t.tenant_id AND ss.user_id=t.user_id AND ss.realm_id=t.realm_id AND ss.expires_at>now() WHERE t.token_hash=$1 AND t.realm_id=$2 AND t.client_pk=$3 AND t.tenant_id=$4 AND t.kind='access' AND t.revoked_at IS NULL AND t.consumed_at IS NULL AND t.expires_at>now() AND t.parent_token_hash IS NULL FOR UPDATE OF t")
        .bind(&parent).bind(realm).bind(source).bind(tenant).fetch_optional(&tx).await.map_err(db_error)?.ok_or(error("invalid_grant"))?;
    dpop::require(
        row.col::<Option<String>>("dpop_jkt")
            .map_err(db_error)?
            .as_deref(),
        proof.as_deref(),
    )?;
    let used: bool = db::raw(
        "SELECT EXISTS (SELECT 1 FROM oauth_tokens WHERE parent_token_hash=$1 AND client_pk=$2)",
    )
    .bind(&parent)
    .bind(target)
    .fetch_scalar_one(&tx)
    .await
    .map_err(db_error)?;
    if used {
        return Err(error("invalid_grant"));
    }
    let actor_user: Uuid = row.col("user_id").map_err(db_error)?;
    let acr: String = row.col("acr").map_err(db_error)?;
    if flows::gate(&s.pool, realm, tenant, actor_user, &acr).await? != flows::Gate::Open {
        return Err(error("invalid_grant"));
    }
    let (user, impersonated_by): (Uuid, Option<Uuid>) = if let Some(req_sub) =
        q.requested_subject.as_deref().map(str::trim)
    {
        if req_sub.is_empty() || !allow_impersonation {
            return Err(error("access_denied"));
        }
        let can_imp: bool = db::raw(
            "SELECT EXISTS(
                   SELECT 1
                   FROM role_assignments ra
                   JOIN roles r ON r.id=ra.role_id AND r.tenant_id=ra.tenant_id AND r.realm_id=$2
                   JOIN role_permissions rp ON rp.role_id=r.id AND rp.tenant_id=r.tenant_id
                   WHERE ra.tenant_id=$1 AND ra.user_id=$3
                     AND rp.permission='admin:users:impersonate'
                 )",
        )
        .bind(tenant)
        .bind(realm)
        .bind(actor_user)
        .fetch_scalar_one(&tx)
        .await
        .map_err(db_error)?;
        if !can_imp {
            return Err(error("access_denied"));
        }
        let target_uid: Option<Uuid> = if let Ok(parsed) = Uuid::parse_str(req_sub) {
            users::Entity::find()
                .filter(users::COLUMN.tenant_id.eq(tenant))
                .filter(users::COLUMN.realm_id.eq(realm))
                .filter(users::COLUMN.id.eq(parsed))
                .filter(users::COLUMN.enabled.eq(true))
                .one(&tx)
                .await
                .map_err(db_error)?
                .map(|u| u.id)
        } else {
            db::raw(
                    "SELECT id FROM users WHERE tenant_id=$1 AND realm_id=$2 AND lower(username)=lower($3) AND enabled",
                )
                .bind(tenant)
                .bind(realm)
                .bind(req_sub)
                .fetch_scalar_optional(&tx)
                .await
                .map_err(db_error)?
        };
        let target_uid = target_uid.ok_or(error("invalid_target"))?;
        let target_is_op: bool = db::raw(
            "SELECT EXISTS(
                   SELECT 1 FROM role_assignments ra
                   JOIN roles r ON r.id=ra.role_id AND r.tenant_id=ra.tenant_id
                   WHERE ra.tenant_id=$1 AND ra.user_id=$2 AND r.workspace_operator
                 )",
        )
        .bind(tenant)
        .bind(target_uid)
        .fetch_scalar_one(&tx)
        .await
        .map_err(db_error)?;
        if target_is_op {
            return Err(error("access_denied"));
        }
        (target_uid, Some(actor_user))
    } else {
        (actor_user, None)
    };
    let original: String = row.col("scope").map_err(db_error)?;
    let requested = q.scope.as_deref().unwrap_or(&original);
    if !oauth::scope_ok(requested)
        || requested
            .split_ascii_whitespace()
            .any(|v| !original.split_ascii_whitespace().any(|s| s == v))
    {
        return Err(error("invalid_scope"));
    }
    let names:Vec<String>=db::raw("SELECT s.name FROM client_scope_assignments a JOIN client_scopes s ON s.id=a.scope_id AND s.tenant_id=a.tenant_id WHERE a.client_pk=$1 AND a.realm_id=$2").bind(target).bind(realm).fetch_scalar_all(&tx).await.map_err(db_error)?;
    let wanted: Vec<_> = requested
        .split_ascii_whitespace()
        .filter(|v| {
            if names.is_empty() {
                *v == "openid"
            } else {
                names.iter().any(|n| n == v)
            }
        })
        .collect();
    if !wanted.contains(&"openid") {
        return Err(error("invalid_scope"));
    }
    let current =
        client_scopes::prepare(&s.pool, realm, target, tenant, user, &wanted.join(" ")).await?;
    let scope = current
        .scope
        .split_ascii_whitespace()
        .filter(|v| wanted.contains(v))
        .collect::<Vec<_>>()
        .join(" ");
    let expires: chrono::DateTime<chrono::Utc> = row.col("expires_at").map_err(db_error)?;
    let lifetime = (expires - chrono::Utc::now())
        .num_seconds()
        .min(oauth::token_lifetimes(target_third_party).0);
    if lifetime < 1 {
        return Err(error("invalid_grant"));
    }
    let event = serde_json::json!({
        "user": hooks::user_summary(&s.pool, tenant, user).await?,
        "client": { "client_id": q.client_id },
        "audience": audience,
        "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
        "scope": scope,
    });
    let mut hook_claims = hooks::decide(
        s,
        tenant,
        realm,
        hooks::Trigger::CredentialsExchange,
        Some(user),
        event,
    )
    .await?
    .ok_or(error("invalid_grant"))?;
    if let Some(actor) = impersonated_by {
        hook_claims.insert(
            "act".into(),
            serde_json::json!({ "sub": actor.to_string() }),
        );
    }
    let access = oauth::opaque();
    let session: Vec<u8> = if impersonated_by.is_some() {
        let imp_sess = oauth::digest(&oauth::opaque());
        db::raw(
            "INSERT INTO user_sessions(token_hash,tenant_id,realm_id,user_id,expires_at,amr,acr)
             VALUES($1,$2,$3,$4,LEAST($5,now()+make_interval(secs=>$6)),'[\"impersonation\"]'::jsonb,'urn:identity:loa:1')",
        )
        .bind(&imp_sess)
        .bind(tenant)
        .bind(realm)
        .bind(user)
        .bind(expires)
        .bind(lifetime as f64)
        .execute(&tx)
        .await
        .map_err(db_error)?;
        imp_sess
    } else {
        row.col("session_hash").map_err(db_error)?
    };
    db::raw("INSERT INTO oauth_tokens(token_hash,family_id,realm_id,client_pk,tenant_id,user_id,kind,scope,expires_at,session_hash,dpop_jkt,parent_token_hash,hook_claims) VALUES($1,$2,$3,$4,$5,$6,'access',$7,LEAST($8,now()+make_interval(secs=>$12)),$9,$10,$11,$13)")
        .bind(oauth::digest(&access)).bind(Uuid::new_v4()).bind(realm).bind(target).bind(tenant).bind(user).bind(&scope).bind(expires).bind(session).bind(proof.as_deref()).bind(parent).bind(lifetime as f64).bind(serde_json::Value::Object(hook_claims)).execute(&tx).await.map_err(db_error)?;
    crate::audit_user(
        &tx,
        tenant,
        impersonated_by.unwrap_or(user),
        if impersonated_by.is_some() {
            "token.exchange_impersonated"
        } else {
            "token.issued"
        },
        user,
        serde_json::json!({ "realm_id": realm, "client_pk": target, "scope": scope.clone(), "impersonated_by": impersonated_by }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(Json(oauth::TokenResponse {
        access_token: access,
        token_type: if proof.is_some() { "DPoP" } else { "Bearer" },
        expires_in: lifetime as u64,
        refresh_token: None,
        scope,
        id_token: None,
        issued_token_type: Some("urn:ietf:params:oauth:token-type:access_token"),
        c_nonce: None,
        c_nonce_expires_in: None,
        authorization_details: None,
    }))
}

/// External-to-internal exchange: a JWT signed by the OIDC provider named in `subject_issuer`
/// becomes an access token for the requesting confidential client. Every check denies by default:
/// the client needs an explicit permission for that provider, the token is verified against the
/// provider's JWKS (signature, issuer, audience, expiry), each subject token is accepted once, and
/// only an explicitly linked, enabled user qualifies. Email is never used to find or link a user.
async fn external(
    s: &AppState,
    realm: Uuid,
    headers: &HeaderMap,
    q: &oauth::TokenRequest,
) -> Result<Json<oauth::TokenResponse>, ApiError> {
    let alias = q
        .subject_issuer
        .as_deref()
        .filter(|a| (2..=100).contains(&a.len()))
        .ok_or(error("invalid_request"))?;
    if q
        .requested_token_type
        .as_deref()
        .is_some_and(|v| v != ACCESS_TOKEN)
        || q.actor_token.is_some()
        || q.actor_token_type.is_some()
        || q.requested_subject.is_some()
        || q.resource.is_some()
        // The token is issued to the requesting client only.
        || q.audience.as_deref().is_some_and(|a| a != q.client_id)
    {
        return Err(error("invalid_request"));
    }
    let (client, tenant, third_party) = confidential_client(s, realm, headers, q).await?;
    let proof = dpop::check(s, realm, headers, "POST", "token", None).await?;
    let permitted: bool = db::raw("SELECT EXISTS(SELECT 1 FROM oauth_external_exchange_permissions x JOIN external_identity_providers p ON p.id=x.provider_id AND p.enabled WHERE x.realm_id=$1 AND x.client_pk=$2 AND p.alias=$3)")
        .bind(realm).bind(client).bind(alias).fetch_scalar_one(&s.pool).await.map_err(db_error)?;
    if !permitted {
        return Err(error("invalid_target"));
    }
    let jwt = q
        .subject_token
        .as_deref()
        .filter(|t| !t.is_empty() && t.len() <= 16384)
        .ok_or(error("invalid_grant"))?;
    // Verification failures are not distinguished to the caller; server faults stay visible.
    let found = match crate::federation_oidc::exchanged_subject(s, realm, alias, jwt).await {
        Ok(found) => found,
        Err(e) if e.0.is_server_error() && e.0 != StatusCode::BAD_GATEWAY => return Err(e),
        Err(_) => return Err(error("invalid_grant")),
    };
    let subject = found.ok_or(error("invalid_grant"))?;
    if subject.tenant != tenant {
        return Err(error("invalid_grant"));
    }
    let user = subject.user;
    let lifetime = (subject.expires_at - chrono::Utc::now().timestamp())
        .min(oauth::token_lifetimes(third_party).0);
    if lifetime < 1 {
        return Err(error("invalid_grant"));
    }
    let acr = "urn:identity:loa:1";
    if flows::gate(&s.pool, realm, tenant, user, acr).await? != flows::Gate::Open {
        return Err(error("invalid_grant"));
    }
    let requested = q.scope.as_deref().unwrap_or("openid");
    if !oauth::scope_ok(requested) {
        return Err(error("invalid_scope"));
    }
    let wanted: Vec<&str> = requested.split_ascii_whitespace().collect();
    if !wanted.contains(&"openid") {
        return Err(error("invalid_scope"));
    }
    // Role policies apply. No user consent is recorded, so only requested scopes are granted.
    let current = client_scopes::prepare(&s.pool, realm, client, tenant, user, requested).await?;
    let scope = current
        .scope
        .split_ascii_whitespace()
        .filter(|v| wanted.contains(v))
        .collect::<Vec<_>>()
        .join(" ");
    let tx = s.pool.begin().await.map_err(db_error)?;
    db::raw("DELETE FROM oauth_external_exchange_replay WHERE realm_id=$1 AND expires_at<now()")
        .bind(realm)
        .execute(&tx)
        .await
        .map_err(db_error)?;
    let fresh = db::raw("INSERT INTO oauth_external_exchange_replay(token_hash,realm_id,expires_at) VALUES($1,$2,to_timestamp($3)+interval '60 seconds') ON CONFLICT DO NOTHING")
        .bind(oauth::digest(jwt)).bind(realm).bind(subject.expires_at as f64)
        .execute(&tx).await.map_err(db_error)?;
    if fresh == 0 {
        return Err(error("invalid_grant"));
    }
    let event = serde_json::json!({
        "user": hooks::user_summary(&s.pool, tenant, user).await?,
        "client": { "client_id": q.client_id },
        "audience": q.client_id,
        "subject_issuer": alias,
        "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
        "scope": scope,
    });
    let hook_claims = hooks::decide(
        s,
        tenant,
        realm,
        hooks::Trigger::CredentialsExchange,
        Some(user),
        event,
    )
    .await?
    .ok_or(error("invalid_grant"))?;
    // Tokens are bound to a server session so sign-out, logout-all and session expiry end them.
    // The session token itself is never returned.
    let auth_version = crate::current_auth_version(&s.pool, tenant, user).await?;
    let session = crate::issue_session_with_source_and_details(
        s,
        tenant,
        user,
        &assurance::Assurance {
            amr: vec!["federated".into()],
            acr: acr.into(),
        },
        auth_version,
        None,
        serde_json::json!({ "realm_id": realm, "source": "external_token_exchange", "subject_issuer": alias }),
    )
    .await
    .map_err(|_| error("invalid_grant"))?;
    let access = oauth::opaque();
    db::raw("INSERT INTO oauth_tokens(token_hash,family_id,realm_id,client_pk,tenant_id,user_id,kind,scope,expires_at,session_hash,dpop_jkt,hook_claims,external_provider_id) VALUES($1,$2,$3,$4,$5,$6,'access',$7,now()+make_interval(secs=>$8),$9,$10,$11,$12)")
        .bind(oauth::digest(&access)).bind(Uuid::new_v4()).bind(realm).bind(client).bind(tenant).bind(user).bind(&scope).bind(lifetime as f64)
        .bind(Sha256::digest(session.as_bytes()).to_vec()).bind(proof.as_deref()).bind(serde_json::Value::Object(hook_claims)).bind(subject.provider)
        .execute(&tx).await.map_err(db_error)?;
    crate::audit_user(
        &tx,
        tenant,
        user,
        "token.issued",
        user,
        serde_json::json!({ "realm_id": realm, "client_pk": client, "scope": scope.clone(), "subject_issuer": alias }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(Json(oauth::TokenResponse {
        access_token: access,
        token_type: if proof.is_some() { "DPoP" } else { "Bearer" },
        expires_in: lifetime as u64,
        refresh_token: None,
        scope,
        id_token: None,
        issued_token_type: Some(ACCESS_TOKEN),
        c_nonce: None,
        c_nonce_expires_in: None,
        authorization_details: None,
    }))
}
