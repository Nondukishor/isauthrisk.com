//! Bounded-cardinality local telemetry and OpenTelemetry correlation.
//! No headers, query values, bodies or tokens logged. Opaque identifiers (realm, client, user,
//! session ids) are added only when Mapped Diagnostic Context is enabled.
use crate::*;
use axum::{
    RequestExt,
    extract::{MatchedPath, RawPathParams, Request},
    http::HeaderValue,
    response::IntoResponse,
};
use std::{
    sync::{
        OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};

static START: OnceLock<Instant> = OnceLock::new();
static SUCCESS: AtomicU64 = AtomicU64::new(0);
static DENIED: AtomicU64 = AtomicU64::new(0);
static FAILED: AtomicU64 = AtomicU64::new(0);
static OTHER: AtomicU64 = AtomicU64::new(0);
static MICROS: AtomicU64 = AtomicU64::new(0);

pub(super) async fn observe(mut request: Request, next: Next) -> Response {
    START.get_or_init(Instant::now);
    let start_instant = Instant::now();
    let start_nano = telemetry::now_unix_nano();
    let id = Uuid::new_v4().to_string();

    let trace_ctx =
        telemetry::TraceContext::from_headers(request.headers(), telemetry::sampling_ratio());
    let trace_id = trace_ctx.trace_id.clone();
    let span_id = trace_ctx.span_id.clone();
    let sampled = trace_ctx.sampled;
    let traceparent = trace_ctx.as_traceparent();

    request.extensions_mut().insert(trace_ctx.clone());

    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map(|v| v.as_str().to_string())
        .unwrap_or_else(|| "unmatched".into());
    let method = match request.method().as_str() {
        "GET" => "GET",
        "POST" => "POST",
        "PUT" => "PUT",
        "PATCH" => "PATCH",
        "DELETE" => "DELETE",
        "OPTIONS" => "OPTIONS",
        "HEAD" => "HEAD",
        _ => "OTHER",
    };

    // The realm comes from the matched route, and only when it parses as an id; everything else
    // is recorded by the code that resolves it (session, client, user).
    let realm = match request.extract_parts::<RawPathParams>().await {
        Ok(params) => params
            .iter()
            .find(|(k, _)| *k == "realm_id")
            .and_then(|(_, v)| v.parse::<Uuid>().ok()),
        Err(_) => None,
    };
    let (mut response, mdc) = telemetry::with_mdc(async move {
        if let Some(realm) = realm {
            telemetry::mdc_put(telemetry::MdcKey::Realm, realm);
        }
        next.run(request).await
    })
    .await;
    let elapsed = start_instant.elapsed().as_micros().min(u64::MAX as u128) as u64;
    let duration_sec = elapsed as f64 / 1_000_000.0;
    let end_nano = telemetry::now_unix_nano();
    MICROS.fetch_add(elapsed, Ordering::Relaxed);

    let status = response.status();
    let counter = if status.is_server_error() {
        &FAILED
    } else if status.is_client_error() {
        &DENIED
    } else if status.is_success() || status.is_redirection() {
        &SUCCESS
    } else {
        &OTHER
    };
    counter.fetch_add(1, Ordering::Relaxed);

    if let Ok(value) = HeaderValue::from_str(&id) {
        response.headers_mut().insert("x-request-id", value);
    }
    if let Ok(value) = HeaderValue::from_str(&traceparent) {
        response.headers_mut().insert("traceparent", value);
    }

    telemetry::record_http(method, &route, status.as_u16(), duration_sec);

    if sampled {
        telemetry::record_span(telemetry::SpanRecord {
            trace_id: trace_id.clone(),
            span_id: span_id.clone(),
            parent_span_id: trace_ctx.parent_span_id,
            name: format!("HTTP {} {}", method, route),
            start_time_unix_nano: start_nano,
            end_time_unix_nano: end_nano,
            attributes: vec![
                ("http.method".into(), method.into()),
                ("http.route".into(), route.clone()),
                ("http.status_code".into(), status.as_u16().to_string()),
                ("http.target".into(), route.clone()),
                ("service.name".into(), "identity-api".into()),
            ],
            status_code: if status.is_server_error() { 2 } else { 1 },
            status_message: if status.is_server_error() {
                "server_error".into()
            } else {
                "ok".into()
            },
        });
    }

    let level = if status.is_server_error() {
        "ERROR"
    } else if status.is_client_error() {
        "WARN"
    } else {
        "INFO"
    };

    telemetry::log_event(
        level,
        "http.request",
        &id,
        &trace_id,
        &span_id,
        &route,
        method,
        status.as_u16(),
        elapsed,
        telemetry::mdc_json(&mdc).map(|m| serde_json::json!({ "mdc": m })),
    );

    response
}

const RETENTION_MARGIN: &str = "60 seconds";
fn retention_sql(table: &str) -> String {
    match table {
        "oauth_device_forms"
        | "oauth_device_requests"
        | "oauth_pushed_requests"
        | "oauth_logout_forms"
        | "oauth_dpop_replays"
        | "oauth_client_assertion_replays"
        | "oauth_jar_replays"
        | "oauth_dcr_initial_tokens"
        | "saml_idp_pending_requests"
        | "saml_idp_logout_replays"
        | "passwordless_logins"
        | "http_rate_limits" => {
            format!("DELETE FROM {table} WHERE expires_at < now() - interval '{RETENTION_MARGIN}'")
        }
        // Counters older than their 15-minute window carry no information.
        "passwordless_throttle" => {
            "DELETE FROM passwordless_throttle WHERE window_started_at < now() - interval '1 hour'"
                .into()
        }
        _ => unreachable!("retention covers only fixed protocol tables"),
    }
}

pub(super) async fn purge(pool: &PgPool) -> Result<u64, ApiError> {
    let start = Instant::now();
    let mut removed = 0u64;
    for table in [
        "oauth_device_forms",
        "oauth_device_requests",
        "oauth_pushed_requests",
        "oauth_logout_forms",
        "oauth_dpop_replays",
        "oauth_client_assertion_replays",
        "oauth_jar_replays",
        "oauth_dcr_initial_tokens",
        "saml_idp_pending_requests",
        "saml_idp_logout_replays",
        "passwordless_logins",
        "passwordless_throttle",
        "http_rate_limits",
    ] {
        removed += sqlx::query(&retention_sql(table))
            .execute(pool)
            .await
            .map_err(db_error)?
            .rows_affected();
    }
    removed += sqlx::query(
        "DELETE FROM user_sessions WHERE transient_subject IS NOT NULL AND refresh_expires_at < now() - interval '60 seconds'",
    )
    .execute(pool)
    .await
    .map_err(db_error)?
    .rows_affected();
    telemetry::record_db_query("retention_purge", start.elapsed().as_secs_f64(), true);
    telemetry::record_background_job("retention", true);
    if let Ok(active) =
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM user_sessions WHERE expires_at > now()")
            .fetch_one(pool)
            .await
    {
        telemetry::set_active_sessions(active.max(0) as u64);
    }
    Ok(removed)
}

pub(super) async fn retain(State(s): State<Shared>) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(serde_json::json!({"removed": purge(&s.pool).await?})))
}

pub(super) async fn metrics() -> impl IntoResponse {
    let uptime = START.get_or_init(Instant::now).elapsed().as_secs_f64();
    let body = telemetry::render_prometheus_metrics(
        uptime,
        SUCCESS.load(Ordering::Relaxed),
        DENIED.load(Ordering::Relaxed),
        FAILED.load(Ordering::Relaxed),
        OTHER.load(Ordering::Relaxed),
        MICROS.load(Ordering::Relaxed),
    );
    (
        [
            (
                axum::http::header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            ),
            (axum::http::header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
}
