//! Public tenant onboarding. Owner access stays gated on verification of the supplied email.
use crate::db::{self, DbTx, RowExt};
use crate::*;
use axum::{extract::Json, response::IntoResponse};
use hmac::{Hmac, Mac};
use identity_entity::{
    action_tokens, audit_events, buyer_workspaces, memberships, organizations,
    pending_owner_signups, realm_authentication_policies, realms, role_assignments,
    role_permissions, roles, tenant_plan_requests, tenants, user_credentials, users,
};
use sea_orm::{EntityTrait, QueryFilter, Set};

type HmacSha256 = Hmac<Sha256>;
const SIGNUP_LIMIT: i32 = 5;

#[derive(Deserialize)]
pub(crate) struct Signup {
    plan: String,
    workspace_name: String,
    owner_name: String,
    email: String,
    password: String,
    password_confirm: String,
}

#[derive(Serialize)]
struct Started {
    realm_id: Uuid,
}

#[derive(Deserialize)]
pub(crate) struct Resend {
    email: String,
}

#[derive(Serialize)]
struct ResendStarted {
    accepted: bool,
}

fn email_fingerprint(key: &[u8; 32], email: &str) -> Result<Vec<u8>, ApiError> {
    let mut mac = HmacSha256::new_from_slice(key).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "onboarding is unavailable".into(),
        )
    })?;
    mac.update(b"identity-self-service-signup-v1\0");
    mac.update(email.as_bytes());
    Ok(mac.finalize().into_bytes().to_vec())
}

fn validate(q: &Signup) -> Result<(String, String, String), ApiError> {
    if !matches!(
        q.plan.as_str(),
        "free" | "essentials" | "professional" | "enterprise"
    ) {
        return Err(invalid("invalid plan"));
    }
    let workspace = q.workspace_name.trim();
    let owner = q.owner_name.trim();
    let email = q.email.trim().to_ascii_lowercase();
    if workspace.is_empty()
        || workspace.chars().count() > 100
        || workspace.chars().any(char::is_control)
        || owner.is_empty()
        || owner.chars().count() > 100
        || owner.chars().any(char::is_control)
        || !flows::valid_email(&email)
    {
        return Err(invalid("invalid workspace or owner details"));
    }
    if q.password != q.password_confirm {
        return Err(invalid("passwords do not match"));
    }
    if q.password.len() < 12 || q.password.len() > 1024 {
        return Err(invalid("password must be 12-1024 bytes"));
    }
    Ok((workspace.to_owned(), owner.to_owned(), email))
}

async fn take_signup_attempt(tx: &DbTx, fingerprint: &[u8]) -> Result<i32, ApiError> {
    db::raw("DELETE FROM self_service_signup_limits WHERE window_started_at < now() - interval '24 hours'")
        .execute(tx)
        .await
        .map_err(db_error)?;
    db::raw("INSERT INTO self_service_signup_limits(email_fingerprint,window_started_at,attempts) VALUES($1,now(),1) ON CONFLICT(email_fingerprint) DO UPDATE SET attempts=CASE WHEN self_service_signup_limits.window_started_at <= now()-interval '1 hour' THEN 1 ELSE self_service_signup_limits.attempts+1 END,window_started_at=CASE WHEN self_service_signup_limits.window_started_at <= now()-interval '1 hour' THEN now() ELSE self_service_signup_limits.window_started_at END RETURNING attempts")
        .bind(fingerprint)
        .fetch_scalar_one(tx)
        .await
        .map_err(db_error)
}

async fn provision(
    tx: &DbTx,
    q: &Signup,
    workspace: &str,
    owner: &str,
    email: &str,
) -> Result<(Uuid, Uuid, Uuid), ApiError> {
    let tenant = Uuid::new_v4();
    let workspace_id = Uuid::new_v4();
    let realm = Uuid::new_v4();
    let user = Uuid::new_v4();
    let organization = Uuid::new_v4();
    let role = Uuid::new_v4();
    let slug = format!("workspace-{}", tenant.simple());
    let password_hash = flows::hash_password(&q.password)?;

    tenants::Entity::insert(tenants::ActiveModel {
        id: Set(tenant),
        slug: Set(slug),
    })
    .exec_without_returning(tx)
    .await
    .map_err(db_error)?;
    buyer_workspaces::Entity::insert(buyer_workspaces::ActiveModel {
        id: Set(workspace_id),
        tenant_id: Set(tenant),
        name: Set(workspace.to_owned()),
        ..Default::default()
    })
    .exec_without_returning(tx)
    .await
    .map_err(db_error)?;
    realms::Entity::insert(realms::ActiveModel {
        id: Set(realm),
        tenant_id: Set(tenant),
        workspace_id: Set(workspace_id),
        name: Set("primary-development".into()),
        environment: Set("development".into()),
        ..Default::default()
    })
    .exec_without_returning(tx)
    .await
    .map_err(db_error)?;
    organizations::Entity::insert(organizations::ActiveModel {
        id: Set(organization),
        tenant_id: Set(tenant),
        realm_id: Set(realm),
        parent_id: Set(None),
        name: Set(workspace.to_owned()),
    })
    .exec_without_returning(tx)
    .await
    .map_err(db_error)?;
    users::Entity::insert(users::ActiveModel {
        id: Set(user),
        tenant_id: Set(tenant),
        realm_id: Set(realm),
        username: Set(email.to_owned()),
        email: Set(Some(email.to_owned())),
        email_verified: Set(false),
        first_name: Set(Some(owner.to_owned())),
        ..Default::default()
    })
    .exec_without_returning(tx)
    .await
    .map_err(db_error)?;
    user_credentials::Entity::insert(user_credentials::ActiveModel {
        tenant_id: Set(tenant),
        user_id: Set(user),
        password_hash: Set(password_hash),
        ..Default::default()
    })
    .exec_without_returning(tx)
    .await
    .map_err(db_error)?;
    memberships::Entity::insert(memberships::ActiveModel {
        tenant_id: Set(tenant),
        organization_id: Set(organization),
        user_id: Set(user),
        ..Default::default()
    })
    .exec_without_returning(tx)
    .await
    .map_err(db_error)?;
    roles::Entity::insert(roles::ActiveModel {
        id: Set(role),
        tenant_id: Set(tenant),
        realm_id: Set(realm),
        name: Set("Workspace owner".into()),
        workspace_operator: Set(true),
    })
    .exec_without_returning(tx)
    .await
    .map_err(db_error)?;
    for permission in [
        "admin:users:read",
        "admin:users:manage",
        "admin:sessions:manage",
        "admin:realms:manage",
        "admin:organizations:manage",
        "admin:authentication:manage",
        "admin:roles:assign",
        "admin:applications:manage",
        "admin:branding:manage",
        "admin:environments:promote",
        "admin:audit:read",
        "admin:subscription:read",
        "admin:subscription:request",
    ] {
        role_permissions::Entity::insert(role_permissions::ActiveModel {
            tenant_id: Set(tenant),
            role_id: Set(role),
            permission: Set(permission.into()),
            ..Default::default()
        })
        .exec_without_returning(tx)
        .await
        .map_err(db_error)?;
    }
    db::raw("SELECT provision_workspace_team_roles($1)")
        .bind(tenant)
        .execute(tx)
        .await
        .map_err(db_error)?;
    role_assignments::Entity::insert(role_assignments::ActiveModel {
        tenant_id: Set(tenant),
        role_id: Set(role),
        user_id: Set(user),
        organization_id: Set(organization),
        scope: Set("subtree".into()),
        ..Default::default()
    })
    .exec_without_returning(tx)
    .await
    .map_err(db_error)?;
    realm_authentication_policies::Entity::insert(realm_authentication_policies::ActiveModel {
        realm_id: Set(realm),
        verify_email: Set(true),
        reset_password_allowed: Set(true),
        ..Default::default()
    })
    .exec_without_returning(tx)
    .await
    .map_err(db_error)?;
    tenant_plan_requests::Entity::insert(tenant_plan_requests::ActiveModel {
        tenant_id: Set(tenant),
        plan: Set(q.plan.clone()),
        ..Default::default()
    })
    .exec_without_returning(tx)
    .await
    .map_err(db_error)?;
    pending_owner_signups::Entity::insert(pending_owner_signups::ActiveModel {
        email: Set(email.to_owned()),
        tenant_id: Set(tenant),
        user_id: Set(user),
        realm_id: Set(realm),
        ..Default::default()
    })
    .exec_without_returning(tx)
    .await
    .map_err(db_error)?;
    audit_events::Entity::insert(audit_events::ActiveModel {
        tenant_id: Set(tenant),
        actor_kind: Set("user".into()),
        actor_id: Set(Some(user)),
        action: Set("tenant.self_registered".into()),
        resource_id: Set(Some(tenant)),
        details: Set(serde_json::json!({"realm_id": realm})),
        ..Default::default()
    })
    .exec_without_returning(tx)
    .await
    .map_err(db_error)?;
    Ok((tenant, realm, user))
}

pub(crate) async fn signup(
    State(s): State<Shared>,
    headers: HeaderMap,
    Json(q): Json<Signup>,
) -> Result<impl IntoResponse, ApiError> {
    if !browser::origin_ok(&headers) {
        return Err((StatusCode::FORBIDDEN, "invalid request origin".into()));
    }
    let (workspace, owner, email) = validate(&q)?;
    recovery::require_email_delivery()?;
    let fingerprint = email_fingerprint(&s.admin_token_hash, &email)?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    if take_signup_attempt(&tx, &fingerprint).await? > SIGNUP_LIMIT {
        tx.commit().await.map_err(db_error)?;
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "too many signup attempts; try again later".into(),
        ));
    }
    let pending = db::raw(
        "SELECT tenant_id,realm_id,user_id FROM pending_owner_signups WHERE email=$1 FOR UPDATE",
    )
    .bind(&email)
    .fetch_optional(&tx)
    .await
    .map_err(db_error)?;
    let (tenant, realm, user) = if let Some(row) = pending {
        (
            row.col("tenant_id").map_err(db_error)?,
            row.col("realm_id").map_err(db_error)?,
            row.col("user_id").map_err(db_error)?,
        )
    } else {
        provision(&tx, &q, &workspace, &owner, &email).await?
    };
    tx.commit().await.map_err(db_error)?;

    oidc::ensure_key(&s.pool, &s.oidc, realm).await?;
    let return_to = format!("/dashboard?realm={realm}");
    recovery::send_onboarding_verification(&s, (tenant, user, realm), &email, &return_to).await?;
    Ok((
        StatusCode::ACCEPTED,
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(Started { realm_id: realm }),
    ))
}

/// Reissue an owner-verification link without revealing whether an address has a pending signup.
/// The shared per-address rate limit prevents this public endpoint becoming a mail relay.
pub(crate) async fn resend(
    State(s): State<Shared>,
    headers: HeaderMap,
    Json(q): Json<Resend>,
) -> Result<impl IntoResponse, ApiError> {
    if !browser::origin_ok(&headers) {
        return Err((StatusCode::FORBIDDEN, "invalid request origin".into()));
    }
    let email = q.email.trim().to_ascii_lowercase();
    if !flows::valid_email(&email) {
        return Err(invalid("invalid email address"));
    }
    recovery::require_email_delivery()?;
    let fingerprint = email_fingerprint(&s.admin_token_hash, &email)?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    if take_signup_attempt(&tx, &fingerprint).await? > SIGNUP_LIMIT {
        tx.commit().await.map_err(db_error)?;
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "too many signup attempts; try again later".into(),
        ));
    }
    let pending = db::raw(
        "SELECT tenant_id,realm_id,user_id FROM pending_owner_signups WHERE email=$1 FOR UPDATE",
    )
    .bind(&email)
    .fetch_optional(&tx)
    .await
    .map_err(db_error)?;
    let owner = pending
        .map(|row| {
            Ok((
                row.col("tenant_id").map_err(db_error)?,
                row.col("user_id").map_err(db_error)?,
                row.col("realm_id").map_err(db_error)?,
            ))
        })
        .transpose()?;
    if let Some((tenant, user, _)) = owner {
        // A resend supersedes older links. This limits each email address to one live token.
        action_tokens::Entity::delete_many()
            .filter(action_tokens::COLUMN.tenant_id.eq(tenant))
            .filter(action_tokens::COLUMN.user_id.eq(user))
            .filter(action_tokens::COLUMN.kind.eq("verify_email"))
            .exec(&tx)
            .await
            .map_err(db_error)?;
    }
    tx.commit().await.map_err(db_error)?;
    if let Some((tenant, user, realm)) = owner {
        let return_to = format!("/dashboard?realm={realm}");
        recovery::send_onboarding_verification(&s, (tenant, user, realm), &email, &return_to)
            .await?;
    }
    Ok((
        StatusCode::ACCEPTED,
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(ResendStarted { accepted: true }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_signup() -> Signup {
        Signup {
            plan: "essentials".into(),
            workspace_name: "Example Workspace".into(),
            owner_name: "Example Owner".into(),
            email: " Owner@Example.Test ".into(),
            password: "A-long-example-password".into(),
            password_confirm: "A-long-example-password".into(),
        }
    }

    #[test]
    fn onboarding_validates_and_normalizes_owner_details() {
        let (workspace, owner, email) = validate(&valid_signup()).expect("valid signup");
        assert_eq!(workspace, "Example Workspace");
        assert_eq!(owner, "Example Owner");
        assert_eq!(email, "owner@example.test");
    }

    #[test]
    fn onboarding_rejects_mismatched_passwords_and_unknown_plans() {
        let mut signup = valid_signup();
        signup.password_confirm.push('x');
        assert!(validate(&signup).is_err());

        let mut signup = valid_signup();
        signup.plan = "unlimited".into();
        assert!(validate(&signup).is_err());
    }

    #[test]
    fn email_rate_limit_fingerprint_is_keyed_and_domain_separated() {
        let key = [7; 32];
        let first = email_fingerprint(&key, "owner@example.test").expect("fingerprint");
        assert_eq!(
            first,
            email_fingerprint(&key, "owner@example.test").expect("same fingerprint")
        );
        assert_ne!(
            first,
            email_fingerprint(&[8; 32], "owner@example.test").expect("different key")
        );
        assert_ne!(
            first,
            email_fingerprint(&key, "owner2@example.test").expect("different address")
        );
    }
}
