use super::*;
use crate::db::{self, RowExt};
use identity_entity::login_throttle;
// Account-level throttling; complements per-IP and global HTTP rate limits in `rate_limit.rs`.
fn account_hash(username: &str) -> Vec<u8> {
    Sha256::digest(username.trim().to_lowercase().as_bytes()).to_vec()
}
pub(super) async fn check_throttle(
    s: &AppState,
    tenant: Uuid,
    username: &str,
) -> Result<(), ApiError> {
    let record=db::raw("SELECT 1 FROM login_throttle WHERE tenant_id=$1 AND account_hash=$2 AND blocked_until>now()")
 .bind(tenant).bind(account_hash(username)).fetch_optional(&s.pool).await.map_err(db_error)?;
    if record.is_some() {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "login temporarily restricted".into(),
        ));
    }
    Ok(())
}
pub(super) async fn failed(
    s: &AppState,
    tenant: Uuid,
    realm: Option<Uuid>,
    username: &str,
) -> Result<(), ApiError> {
    let policy = security_policy::load(&s.pool, tenant).await?;
    let digest = account_hash(username);
    let fingerprint = hex::encode(&digest[..8]);
    let tx = s.pool.begin().await.map_err(db_error)?;
    let row = db::raw("INSERT INTO login_throttle(tenant_id,account_hash,failures,blocked_until) VALUES($1,$2,1,NULL) ON CONFLICT(tenant_id,account_hash) DO UPDATE SET failures=CASE WHEN login_throttle.updated_at<now()-make_interval(mins=>$3) OR (login_throttle.blocked_until IS NOT NULL AND login_throttle.blocked_until<=now()) THEN 1 ELSE login_throttle.failures+1 END,blocked_until=CASE WHEN login_throttle.updated_at>=now()-make_interval(mins=>$3) AND (login_throttle.blocked_until IS NULL OR login_throttle.blocked_until>now()) AND login_throttle.failures+1 >= $4 THEN now()+make_interval(mins=>$5) ELSE NULL END,updated_at=now() RETURNING failures, (blocked_until IS NOT NULL AND blocked_until>now()) AS locked")
        .bind(tenant)
        .bind(digest)
        .bind(i32::from(policy.login_window_minutes))
        .bind(i32::from(policy.login_max_attempts))
        .bind(i32::from(policy.login_lockout_minutes))
        .fetch_one(&tx)
        .await
        .map_err(db_error)?;
    let failures: i32 = row.col("failures").map_err(db_error)?;
    let locked: bool = row.col("locked").map_err(db_error)?;
    db::raw(
        "INSERT INTO tenant_daily_login_failures(tenant_id, activity_date, failures)
         VALUES ($1, (now() AT TIME ZONE 'UTC')::date, 1)
         ON CONFLICT (tenant_id, activity_date) DO UPDATE
         SET failures = tenant_daily_login_failures.failures + 1",
    )
    .bind(tenant)
    .execute(&tx)
    .await
    .map_err(db_error)?;
    if let Some(realm_id) = realm {
        db::raw(
            "INSERT INTO realm_daily_login_failures(tenant_id, realm_id, activity_date, failures)
             VALUES ($1, $2, (now() AT TIME ZONE 'UTC')::date, 1)
             ON CONFLICT (tenant_id, realm_id, activity_date) DO UPDATE
             SET failures = realm_daily_login_failures.failures + 1",
        )
        .bind(tenant)
        .bind(realm_id)
        .execute(&tx)
        .await
        .map_err(db_error)?;
    }
    audit_events::Entity::insert(audit_events::ActiveModel {
        tenant_id: Set(tenant),
        realm_id: Set(realm),
        actor_kind: Set("system".into()),
        action: Set("login.failed".into()),
        resource_id: Set(None),
        details: Set(serde_json::json!({
            "account_fingerprint": fingerprint,
            "failures": failures,
            "locked": locked,
        })),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;
    if locked {
        audit_events::Entity::insert(audit_events::ActiveModel {
            tenant_id: Set(tenant),
            realm_id: Set(realm),
            actor_kind: Set("system".into()),
            action: Set("lockout.triggered".into()),
            resource_id: Set(None),
            details: Set(serde_json::json!({
                "account_fingerprint": fingerprint,
                "failures": failures,
                "lockout_minutes": policy.login_lockout_minutes,
            })),
            ..Default::default()
        })
        .exec_without_returning(&tx)
        .await
        .map_err(db_error)?;
    }
    tx.commit().await.map_err(db_error)?;
    Ok(())
}
pub(super) async fn successful(s: &AppState, tenant: Uuid, username: &str) -> Result<(), ApiError> {
    login_throttle::Entity::delete_many()
        .filter(login_throttle::COLUMN.tenant_id.eq(tenant))
        .filter(
            login_throttle::COLUMN
                .account_hash
                .eq(account_hash(username)),
        )
        .exec(&s.pool)
        .await
        .map_err(db_error)?;
    Ok(())
}
