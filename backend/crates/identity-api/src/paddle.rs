//! Paddle checkout and webhook processing for workspace subscriptions.
//!
//! Paid access is only changed by an authenticated Paddle event. Browser return
//! URLs and caller supplied plan/price metadata are never treated as proof of payment.
use crate::db::{self, DbTx, RowExt};
use crate::{ApiError, Shared, audit_user, buyer, db_error};
use axum::{
    Json,
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, Method, StatusCode},
};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use identity_entity::{audit_events, paddle_checkouts};
use sea_orm::{EntityTrait, QueryFilter, Set, TransactionTrait, sea_query::Expr};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Sha256;
use std::{collections::HashSet, env, time::Duration};
use subtle::ConstantTimeEq;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;
const MAX_WEBHOOK_BYTES: usize = 1024 * 1024;

fn prices_config() -> Result<String, ApiError> {
    let essentials = env::var("PADDLE_PRICE_ID_ESSENTIALS").unwrap_or_default();
    let professional = env::var("PADDLE_PRICE_ID_PROFESSIONAL").unwrap_or_default();
    if essentials.is_empty() || professional.is_empty() {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "Paddle prices are not configured".into(),
        ));
    }
    Ok(format!("{essentials}\n{professional}"))
}

fn checkout_config() -> Result<(String, String, String), ApiError> {
    if env::var("PADDLE_CHECKOUT_ENABLED").as_deref() != Ok("true") {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "Paddle checkout is disabled until paid entitlements are configured".into(),
        ));
    }
    let api_key = env::var("PADDLE_API_KEY").unwrap_or_default();
    let environment = env::var("PADDLE_ENVIRONMENT").unwrap_or_else(|_| "sandbox".into());
    if api_key.is_empty() {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "Paddle checkout is not configured".into(),
        ));
    }
    if !matches!(environment.as_str(), "sandbox" | "production") {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "Paddle environment is invalid".into(),
        ));
    }
    Ok((api_key, environment, prices_config()?))
}

fn price_for<'a>(plan: &str, prices: &'a str) -> Option<&'a str> {
    let mut ids = prices.split('\n');
    match plan {
        "essentials" => ids.next(),
        "professional" => ids.nth(1),
        _ => None,
    }
}

fn valid_price_id(price_id: &str) -> bool {
    price_id.strip_prefix("pri_").is_some_and(|suffix| {
        suffix.len() == 26
            && suffix
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
    })
}

fn price_matches_plan(plan: &str, entity: &Value) -> bool {
    let (amount, frequency) = match plan {
        "essentials" => ("3500", 1),
        "professional" => ("24000", 1),
        _ => return false,
    };
    entity.pointer("/data/status").and_then(Value::as_str) == Some("active")
        && entity
            .pointer("/data/unit_price/amount")
            .and_then(Value::as_str)
            == Some(amount)
        && entity
            .pointer("/data/unit_price/currency_code")
            .and_then(Value::as_str)
            == Some("USD")
        && entity
            .pointer("/data/billing_cycle/interval")
            .and_then(Value::as_str)
            == Some("month")
        && entity
            .pointer("/data/billing_cycle/frequency")
            .and_then(Value::as_i64)
            == Some(frequency)
}

#[derive(Deserialize)]
pub(crate) struct CheckoutRequest {
    plan: String,
}
#[derive(Serialize)]
pub(crate) struct CheckoutResponse {
    checkout_url: String,
    plan: String,
}

pub(crate) async fn create_checkout(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
    Json(req): Json<CheckoutRequest>,
) -> Result<Json<CheckoutResponse>, ApiError> {
    let c = buyer::owner(&s, &headers, &method, realm, "admin:subscription:request").await?;
    if !matches!(req.plan.as_str(), "essentials" | "professional") {
        return Err((
            StatusCode::BAD_REQUEST,
            "checkout is available for paid self-service plans only".into(),
        ));
    }
    let (api_key, environment, prices) = checkout_config()?;
    let price_id = price_for(&req.plan, &prices).ok_or((
        StatusCode::SERVICE_UNAVAILABLE,
        "Paddle price is not configured".into(),
    ))?;
    if !valid_price_id(price_id) {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "Paddle price configuration is invalid".into(),
        ));
    }

    let api_base = if environment == "production" {
        "https://api.paddle.com"
    } else {
        "https://sandbox-api.paddle.com"
    };
    // Do not follow redirects on requests carrying a secret API key.
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|_| provider_error())?;
    let price_response = client
        .get(format!("{api_base}/prices/{price_id}"))
        .bearer_auth(&api_key)
        .send()
        .await
        .map_err(|_| provider_error())?;
    if !price_response.status().is_success() {
        return Err(provider_error());
    }
    let price_entity: Value = price_response.json().await.map_err(|_| provider_error())?;
    if !price_matches_plan(&req.plan, &price_entity) {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "configured Paddle price does not match the published USD monthly offer".into(),
        ));
    }

    let checkout_id = Uuid::new_v4();
    let tx = s.pool.begin().await.map_err(db_error)?;
    paddle_checkouts::Entity::insert(paddle_checkouts::ActiveModel {
        id: Set(checkout_id),
        tenant_id: Set(c.tenant),
        plan: Set(req.plan.clone()),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "tenant.checkout_started",
        c.tenant,
        json!({"plan": req.plan, "provider": "paddle", "checkout_id": checkout_id}),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;

    let response = client
        .post(format!("{api_base}/transactions"))
        .bearer_auth(api_key)
        .json(&json!({
            "items": [{"price_id": price_id, "quantity": 1}],
            "custom_data": {"identity_checkout_id": checkout_id.to_string()}
        }))
        .send()
        .await;
    let response = match response {
        Ok(response) => response,
        Err(_) => {
            mark_checkout_failed(&s, checkout_id).await;
            return Err(provider_error());
        }
    };
    if !response.status().is_success() {
        mark_checkout_failed(&s, checkout_id).await;
        return Err(provider_error());
    }
    let body: Value = match response.json().await {
        Ok(body) => body,
        Err(_) => {
            mark_checkout_failed(&s, checkout_id).await;
            return Err(provider_error());
        }
    };
    let transaction_id = body
        .pointer("/data/id")
        .and_then(Value::as_str)
        .filter(|v| v.starts_with("txn_") && v.len() <= 80)
        .ok_or_else(provider_error)?;
    let checkout_url = body
        .pointer("/data/checkout/url")
        .and_then(Value::as_str)
        .filter(|u| valid_checkout_url(u))
        .ok_or_else(provider_error)?
        .to_owned();
    paddle_checkouts::Entity::update_many()
        .col_expr(
            paddle_checkouts::Column::PaddleTransactionId,
            Expr::value(Some(transaction_id.to_owned())),
        )
        .col_expr(paddle_checkouts::Column::Status, Expr::value("created"))
        .filter(paddle_checkouts::COLUMN.id.eq(checkout_id))
        .filter(paddle_checkouts::COLUMN.status.eq("pending"))
        .exec(&s.pool)
        .await
        .map_err(db_error)?;
    Ok(Json(CheckoutResponse {
        checkout_url,
        plan: req.plan,
    }))
}

fn provider_error() -> ApiError {
    (
        StatusCode::BAD_GATEWAY,
        "Paddle checkout could not be created".into(),
    )
}
async fn mark_checkout_failed(s: &crate::AppState, id: Uuid) {
    let _ = paddle_checkouts::Entity::update_many()
        .col_expr(paddle_checkouts::Column::Status, Expr::value("failed"))
        .filter(paddle_checkouts::COLUMN.id.eq(id))
        .filter(paddle_checkouts::COLUMN.status.eq("pending"))
        .exec(&s.pool)
        .await;
}
fn valid_checkout_url(value: &str) -> bool {
    let Ok(url) = url::Url::parse(value) else {
        return false;
    };
    if url.scheme() != "https" || url.username() != "" || url.password().is_some() {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    let configured = env::var("PADDLE_CHECKOUT_HOST").ok();
    host == "paddle.com" || host.ends_with(".paddle.com") || configured.as_deref() == Some(host)
}

fn verify_signature(raw: &[u8], header: &str, secret: &[u8], now: i64) -> bool {
    let mut timestamp = None;
    let mut signatures = Vec::new();
    for part in header.split(';') {
        if let Some((key, value)) = part.trim().split_once('=') {
            match key {
                "ts" => timestamp = value.parse::<i64>().ok(),
                "h1" => signatures.push(value),
                _ => {}
            }
        }
    }
    let Some(ts) = timestamp else {
        return false;
    };
    if now.abs_diff(ts) > 5 || signatures.is_empty() {
        return false;
    }
    let mut mac = match HmacSha256::new_from_slice(secret) {
        Ok(m) => m,
        Err(_) => return false,
    };
    mac.update(ts.to_string().as_bytes());
    mac.update(b":");
    mac.update(raw);
    let expected = hex::encode(mac.finalize().into_bytes());
    signatures.iter().any(|sig| {
        sig.len() == expected.len() && bool::from(sig.as_bytes().ct_eq(expected.as_bytes()))
    })
}

#[derive(Deserialize)]
struct PaddleEvent {
    event_id: String,
    event_type: String,
    occurred_at: String,
    data: Value,
}
pub(crate) async fn webhook(
    State(s): State<Shared>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    if body.len() > MAX_WEBHOOK_BYTES {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            "webhook payload too large".into(),
        ));
    }
    let secret = env::var("PADDLE_WEBHOOK_SECRET").unwrap_or_default();
    if secret.is_empty() {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "Paddle webhooks are not configured".into(),
        ));
    }
    let prices = prices_config()?;
    let sig = headers
        .get("paddle-signature")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !verify_signature(&body, sig, secret.as_bytes(), Utc::now().timestamp()) {
        return Err((StatusCode::UNAUTHORIZED, "invalid Paddle signature".into()));
    }
    let event: PaddleEvent = serde_json::from_slice(&body)
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid webhook event".into()))?;
    if !event.event_id.starts_with("evt_")
        || event.event_id.len() > 80
        || event.event_type.len() > 100
    {
        return Err((StatusCode::BAD_REQUEST, "invalid webhook event".into()));
    }
    let occurred_at = DateTime::parse_from_rfc3339(&event.occurred_at)
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid webhook event time".into()))?
        .with_timezone(&Utc);
    let tx = s.pool.begin().await.map_err(db_error)?;
    let inserted = db::raw("INSERT INTO paddle_events(event_id,event_type,occurred_at) VALUES($1,$2,$3) ON CONFLICT(event_id) DO NOTHING RETURNING event_id")
        .bind(&event.event_id).bind(&event.event_type).bind(occurred_at).fetch_optional(&tx).await.map_err(db_error)?;
    if inserted.is_none() {
        tx.commit().await.map_err(db_error)?;
        return Ok(StatusCode::NO_CONTENT);
    }
    match event.event_type.as_str() {
        "transaction.completed" => apply_completed(&tx, &event, &prices).await?,
        "subscription.updated" | "subscription.canceled" => apply_subscription(&tx, &event).await?,
        _ => {}
    }
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn apply_completed(tx: &DbTx, event: &PaddleEvent, prices: &str) -> Result<(), ApiError> {
    let data = &event.data;
    let transaction_id = data
        .get("id")
        .and_then(Value::as_str)
        .ok_or((StatusCode::BAD_REQUEST, "missing transaction id".into()))?;
    let checkout_id = data
        .pointer("/custom_data/identity_checkout_id")
        .and_then(Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or((StatusCode::BAD_REQUEST, "unknown checkout".into()))?;
    let subscription_id = data
        .get("subscription_id")
        .and_then(Value::as_str)
        .filter(|v| v.starts_with("sub_"))
        .unwrap_or("");
    let line_prices: HashSet<&str> = data
        .get("items")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|item| {
            item.pointer("/price/id")
                .or_else(|| item.get("price_id"))
                .and_then(Value::as_str)
        })
        .collect();
    let row = db::raw("SELECT tenant_id,plan,status,paddle_transaction_id FROM paddle_checkouts WHERE id=$1 FOR UPDATE")
        .bind(checkout_id).fetch_optional(tx).await.map_err(db_error)?.ok_or((StatusCode::BAD_REQUEST,"unknown checkout".into()))?;
    let tenant: Uuid = row.col("tenant_id").map_err(db_error)?;
    let plan: String = row.col("plan").map_err(db_error)?;
    let status: String = row.col("status").map_err(db_error)?;
    let expected_tx: Option<String> = row.col("paddle_transaction_id").map_err(db_error)?;
    let expected_price = price_for(&plan, prices)
        .ok_or((StatusCode::BAD_REQUEST, "invalid checkout plan".into()))?;
    if status != "created"
        || expected_tx.as_deref() != Some(transaction_id)
        || line_prices.len() != 1
        || !line_prices.contains(expected_price)
        || subscription_id.is_empty()
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "Paddle transaction does not match checkout".into(),
        ));
    }
    let occurred_at = DateTime::parse_from_rfc3339(&event.occurred_at)
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid webhook event time".into()))?
        .with_timezone(&Utc);
    paddle_checkouts::Entity::update_many()
        .col_expr(paddle_checkouts::Column::Status, Expr::value("completed"))
        .col_expr(
            paddle_checkouts::Column::CompletedAt,
            Expr::value(Some(occurred_at.fixed_offset())),
        )
        .col_expr(
            paddle_checkouts::Column::PaddleSubscriptionId,
            Expr::value(Some(subscription_id.to_owned())),
        )
        .filter(paddle_checkouts::COLUMN.id.eq(checkout_id))
        .exec(tx)
        .await
        .map_err(db_error)?;
    db::raw("UPDATE tenant_subscriptions SET effective_plan=$2,state='active',paddle_subscription_id=$3,paddle_event_at=$4,updated_at=now() WHERE tenant_id=$1 AND ($4 >= COALESCE(paddle_event_at,'-infinity'))")
        .bind(tenant).bind(&plan).bind(subscription_id).bind(occurred_at).execute(tx).await.map_err(db_error)?;
    db::raw("INSERT INTO tenant_plan_requests(tenant_id,plan) VALUES($1,$2) ON CONFLICT(tenant_id) DO UPDATE SET plan=EXCLUDED.plan,created_at=now()")
        .bind(tenant).bind(&plan).execute(tx).await.map_err(db_error)?;
    audit_events::Entity::insert(audit_events::ActiveModel {
        tenant_id: Set(tenant),
        actor_kind: Set("system".to_owned()),
        action: Set("tenant.subscription_activated".to_owned()),
        resource_id: Set(Some(tenant)),
        details: Set(json!({"provider":"paddle","plan":plan,"checkout_id":checkout_id})),
        ..Default::default()
    })
    .exec_without_returning(tx)
    .await
    .map_err(db_error)?;
    Ok(())
}

async fn apply_subscription(tx: &DbTx, event: &PaddleEvent) -> Result<(), ApiError> {
    let id = event
        .data
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| id.starts_with("sub_"))
        .ok_or((StatusCode::BAD_REQUEST, "missing subscription id".into()))?;
    let status = event
        .data
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("canceled");
    let state = if matches!(status, "active" | "trialing") {
        "active"
    } else {
        "suspended"
    };
    // While trialing, the current billing period is the trial; it ends when the trial does.
    let trial_ends_at = (status == "trialing")
        .then(|| {
            event
                .data
                .pointer("/current_billing_period/ends_at")
                .and_then(Value::as_str)
                .and_then(|at| DateTime::parse_from_rfc3339(at).ok())
                .map(|at| at.with_timezone(&Utc))
        })
        .flatten();
    db::raw("UPDATE tenant_subscriptions SET state=$2,paddle_event_at=$3,trial_ends_at=$4,updated_at=now() WHERE paddle_subscription_id=$1 AND $3 >= COALESCE(paddle_event_at,'-infinity')")
        .bind(id).bind(state).bind(DateTime::parse_from_rfc3339(&event.occurred_at)
            .map_err(|_| (StatusCode::BAD_REQUEST, "invalid webhook event time".into()))?
            .with_timezone(&Utc)).bind(trial_ends_at).execute(tx).await.map_err(db_error)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn signature_accepts_valid_and_rejects_tampered_or_stale() {
        let body = br#"{"event_id":"evt_test"}"#;
        let ts = 1_700_000_000_i64;
        let mut mac = HmacSha256::new_from_slice(b"test_secret").unwrap();
        mac.update(ts.to_string().as_bytes());
        mac.update(b":");
        mac.update(body);
        let header = format!("ts={ts};h1={}", hex::encode(mac.finalize().into_bytes()));
        assert!(verify_signature(body, &header, b"test_secret", ts));
        assert!(!verify_signature(
            br#"{"event_id":"evt_other"}"#,
            &header,
            b"test_secret",
            ts
        ));
        assert!(!verify_signature(body, &header, b"test_secret", ts + 6));
        assert!(!verify_signature(body, "ts=bad;h1=00", b"test_secret", ts));
    }
    #[test]
    fn checkout_url_is_restricted_to_https_paddle_or_explicit_host() {
        assert!(valid_checkout_url(
            "https://checkout.paddle.com/checkout/abc"
        ));
        assert!(!valid_checkout_url(
            "http://checkout.paddle.com/checkout/abc"
        ));
        assert!(!valid_checkout_url("https://evil.test/checkout/abc"));
        assert!(!valid_checkout_url(
            "https://checkout.paddle.com.evil.test/abc"
        ));
        assert!(!valid_checkout_url("https://user@checkout.paddle.com/abc"));
    }

    #[test]
    fn price_id_and_catalog_offer_must_match_the_proposed_monthly_usd_plan() {
        let active_essentials = json!({
            "data": {
                "status": "active",
                "unit_price": {"amount": "3500", "currency_code": "USD"},
                "billing_cycle": {"interval": "month", "frequency": 1}
            }
        });
        assert!(valid_price_id("pri_abcdefghijklmnopqrstuvwxyz"));
        assert!(!valid_price_id("pri_bad"));
        assert!(price_matches_plan("essentials", &active_essentials));
        assert!(!price_matches_plan("professional", &active_essentials));
        let wrong_amount = json!({"data": {
            "status": "active",
            "unit_price": {"amount": "3499", "currency_code": "USD"},
            "billing_cycle": {"interval": "month", "frequency": 1}
        }});
        assert!(!price_matches_plan("essentials", &wrong_amount));
        let wrong_interval = json!({"data": {
            "status": "active",
            "unit_price": {"amount": "3500", "currency_code": "USD"},
            "billing_cycle": {"interval": "year", "frequency": 1}
        }});
        assert!(!price_matches_plan("essentials", &wrong_interval));
    }
}
