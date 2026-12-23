//! OpenTelemetry-compatible tracing, metrics, and structured logging.
//! Low-cardinality labels only. Never logs or labels secrets, tokens, or PII.

use axum::http::HeaderMap;
use chrono::Utc;
use serde::Serialize;
use std::{
    collections::HashMap,
    env,
    sync::{
        LazyLock, OnceLock, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::mpsc;

/// W3C Trace Context representation.
#[derive(Clone, Debug)]
pub struct TraceContext {
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub sampled: bool,
}

impl TraceContext {
    /// Extract from incoming W3C `traceparent` header or generate a new trace context.
    pub fn from_headers(headers: &HeaderMap, sample_rate: f64) -> Self {
        if let Some(ctx) = headers
            .get("traceparent")
            .and_then(|v| v.to_str().ok())
            .and_then(Self::parse_traceparent)
        {
            return ctx;
        }
        Self::generate(sample_rate)
    }

    /// Parse `00-{trace_id}-{span_id}-{flags}`
    fn parse_traceparent(header: &str) -> Option<Self> {
        let parts: Vec<&str> = header.trim().split('-').collect();
        if parts.len() != 4 || parts[0] != "00" {
            return None;
        }
        let trace_id = parts[1];
        let parent_span_id = parts[2];
        let flags = parts[3];

        let lower_hex = |v: &str, len: usize| {
            v.len() == len
                && v.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        };
        // W3C: lowercase hex only; anything else starts a new trace instead of being echoed.
        if !lower_hex(trace_id, 32) || !lower_hex(parent_span_id, 16) || !lower_hex(flags, 2) {
            return None;
        }
        // Disallow all-zero IDs per W3C specification
        if trace_id.chars().all(|c| c == '0') || parent_span_id.chars().all(|c| c == '0') {
            return None;
        }

        let sampled = u8::from_str_radix(flags, 16).unwrap_or(0) & 1 == 1;
        let new_span_bytes = rand::random::<[u8; 8]>();
        let span_id = hex::encode(new_span_bytes);

        Some(Self {
            trace_id: trace_id.to_string(),
            span_id,
            parent_span_id: Some(parent_span_id.to_string()),
            sampled,
        })
    }

    /// Generate new root trace context with given sampling probability.
    pub fn generate(sample_rate: f64) -> Self {
        let trace_bytes = rand::random::<[u8; 16]>();
        let span_bytes = rand::random::<[u8; 8]>();
        let trace_id = hex::encode(trace_bytes);
        let span_id = hex::encode(span_bytes);
        let sampled = if sample_rate >= 1.0 {
            true
        } else if sample_rate <= 0.0 {
            false
        } else {
            rand::random::<f64>() < sample_rate
        };

        Self {
            trace_id,
            span_id,
            parent_span_id: None,
            sampled,
        }
    }

    /// Format as W3C `traceparent` header string.
    pub fn as_traceparent(&self) -> String {
        format!(
            "00-{}-{}-{:02x}",
            self.trace_id,
            self.span_id,
            if self.sampled { 1 } else { 0 }
        )
    }
}

/// Internal completed span representation.
#[derive(Clone, Debug, Serialize)]
pub struct SpanRecord {
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub name: String,
    pub start_time_unix_nano: u64,
    pub end_time_unix_nano: u64,
    pub attributes: Vec<(String, String)>,
    pub status_code: i32, // 1 = OK, 2 = ERROR
    pub status_message: String,
}

static SPAN_SENDER: OnceLock<mpsc::Sender<SpanRecord>> = OnceLock::new();
static SAMPLING_RATIO: OnceLock<f64> = OnceLock::new();

pub fn sampling_ratio() -> f64 {
    *SAMPLING_RATIO.get_or_init(|| {
        env::var("OTEL_SAMPLING_RATIO")
            .ok()
            .and_then(|s| s.parse::<f64>().ok())
            .unwrap_or(1.0)
            .clamp(0.0, 1.0)
    })
}

/// Initialize the OpenTelemetry background trace exporter (OTLP/HTTP JSON). Spans are exported
/// only when `OTEL_EXPORTER_OTLP_ENDPOINT` is set; otherwise nothing leaves the process.
pub fn init() {
    let _ = sampling_ratio();
    let Some(otlp_endpoint) = env::var("OTEL_EXPORTER_OTLP_ENDPOINT")
        .ok()
        .filter(|v| !v.trim().is_empty())
    else {
        return;
    };
    let (tx, mut rx) = mpsc::channel::<SpanRecord>(4096);
    let _ = SPAN_SENDER.set(tx);
    let service_name = env::var("OTEL_SERVICE_NAME").unwrap_or_else(|_| "identity-api".into());

    tokio::spawn(async move {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap_or_default();
        let traces_url = format!("{}/v1/traces", otlp_endpoint.trim_end_matches('/'));

        let mut buffer: Vec<SpanRecord> = Vec::with_capacity(128);
        let mut interval = tokio::time::interval(Duration::from_millis(500));

        loop {
            tokio::select! {
                _ = interval.tick() => {
                    if !buffer.is_empty() {
                        let batch = std::mem::take(&mut buffer);
                        send_traces(&client, &traces_url, &service_name, batch).await;
                    }
                }
                item = rx.recv() => {
                    match item {
                        Some(span) => {
                            buffer.push(span);
                            if buffer.len() >= 64 {
                                let batch = std::mem::take(&mut buffer);
                                send_traces(&client, &traces_url, &service_name, batch).await;
                            }
                        }
                        None => break,
                    }
                }
            }
        }
    });
}

/// Submit completed span to the asynchronous exporter.
pub fn record_span(span: SpanRecord) {
    if let Some(tx) = SPAN_SENDER.get() {
        let _ = tx.try_send(span);
    }
}

async fn send_traces(
    client: &reqwest::Client,
    url: &str,
    service_name: &str,
    spans: Vec<SpanRecord>,
) {
    if spans.is_empty() {
        return;
    }

    let otlp_spans: Vec<serde_json::Value> = spans
        .into_iter()
        .map(|s| {
            let attrs: Vec<serde_json::Value> = s
                .attributes
                .into_iter()
                .map(|(k, v)| {
                    serde_json::json!({
                        "key": k,
                        "value": { "stringValue": v }
                    })
                })
                .collect();

            let mut span_obj = serde_json::json!({
                "traceId": s.trace_id,
                "spanId": s.span_id,
                "name": s.name,
                "kind": 2, // SPAN_KIND_SERVER
                "startTimeUnixNano": s.start_time_unix_nano.to_string(),
                "endTimeUnixNano": s.end_time_unix_nano.to_string(),
                "attributes": attrs,
                "status": {
                    "code": s.status_code,
                    "message": s.status_message,
                }
            });

            if let Some(parent) = s.parent_span_id {
                span_obj["parentSpanId"] = serde_json::Value::String(parent);
            }
            span_obj
        })
        .collect();

    let payload = serde_json::json!({
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        { "key": "service.name", "value": { "stringValue": service_name } },
                        { "key": "telemetry.sdk.language", "value": { "stringValue": "rust" } },
                        { "key": "telemetry.sdk.name", "value": { "stringValue": "opentelemetry" } }
                    ]
                },
                "scopeSpans": [
                    {
                        "scope": { "name": "identity-api", "version": "0.2.0" },
                        "spans": otlp_spans
                    }
                ]
            }
        ]
    });

    let _ = client.post(url).json(&payload).send().await;
}

// ---------------------------------------------------------------------------
// Low-cardinality Prometheus Metrics Storage
// ---------------------------------------------------------------------------

pub const HISTOGRAM_BUCKETS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

pub struct MetricsRegistry {
    // HTTP duration histogram buckets
    pub http_buckets: [AtomicU64; 12], // 11 le buckets + Inf
    pub http_duration_sum: AtomicU64,  // in microseconds
    pub http_duration_count: AtomicU64,

    // Labeled counters
    pub http_by_route: RwLock<HashMap<(String, String, u16), u64>>,
    pub auth_requests: RwLock<HashMap<(String, String), u64>>,
    pub auth_duration_sum: RwLock<HashMap<String, u64>>,
    pub auth_duration_count: RwLock<HashMap<String, u64>>,
    pub mfa_attempts: RwLock<HashMap<(String, String), u64>>,
    pub oauth_requests: RwLock<HashMap<(String, String), u64>>,
    pub oauth_errors: RwLock<HashMap<(String, String), u64>>,
    pub pkce_failures: AtomicU64,
    pub tokens_issued: RwLock<HashMap<String, u64>>,
    pub tokens_refreshed: RwLock<HashMap<String, u64>>,
    pub tokens_validated: RwLock<HashMap<String, u64>>,
    pub active_sessions: AtomicU64,
    pub session_events: RwLock<HashMap<String, u64>>,
    pub rate_limit_violations: RwLock<HashMap<String, u64>>,
    pub db_queries: RwLock<HashMap<(String, String), u64>>,
    pub db_duration_sum: AtomicU64,
    pub db_duration_count: AtomicU64,
    pub db_errors: RwLock<HashMap<String, u64>>,
    pub background_jobs: RwLock<HashMap<(String, String), u64>>,
}

impl MetricsRegistry {
    fn new() -> Self {
        Self {
            http_buckets: [
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
            ],
            http_duration_sum: AtomicU64::new(0),
            http_duration_count: AtomicU64::new(0),
            http_by_route: RwLock::new(HashMap::new()),
            auth_requests: RwLock::new(HashMap::new()),
            auth_duration_sum: RwLock::new(HashMap::new()),
            auth_duration_count: RwLock::new(HashMap::new()),
            mfa_attempts: RwLock::new(HashMap::new()),
            oauth_requests: RwLock::new(HashMap::new()),
            oauth_errors: RwLock::new(HashMap::new()),
            pkce_failures: AtomicU64::new(0),
            tokens_issued: RwLock::new(HashMap::new()),
            tokens_refreshed: RwLock::new(HashMap::new()),
            tokens_validated: RwLock::new(HashMap::new()),
            active_sessions: AtomicU64::new(0),
            session_events: RwLock::new(HashMap::new()),
            rate_limit_violations: RwLock::new(HashMap::new()),
            db_queries: RwLock::new(HashMap::new()),
            db_duration_sum: AtomicU64::new(0),
            db_duration_count: AtomicU64::new(0),
            db_errors: RwLock::new(HashMap::new()),
            background_jobs: RwLock::new(HashMap::new()),
        }
    }
}

pub static REGISTRY: LazyLock<MetricsRegistry> = LazyLock::new(MetricsRegistry::new);

pub fn record_http(method: &str, route: &str, status: u16, duration_secs: f64) {
    let micros = (duration_secs * 1_000_000.0).min(u64::MAX as f64) as u64;
    REGISTRY
        .http_duration_sum
        .fetch_add(micros, Ordering::Relaxed);
    REGISTRY.http_duration_count.fetch_add(1, Ordering::Relaxed);

    for (i, &le) in HISTOGRAM_BUCKETS.iter().enumerate() {
        if duration_secs <= le {
            REGISTRY.http_buckets[i].fetch_add(1, Ordering::Relaxed);
        }
    }
    REGISTRY.http_buckets[11].fetch_add(1, Ordering::Relaxed);

    if let Ok(mut map) = REGISTRY.http_by_route.write() {
        let key = (method.to_string(), route.to_string(), status);
        *map.entry(key).or_insert(0) += 1;
    }
}

pub fn record_auth(flow: &str, status: &str, duration_secs: Option<f64>) {
    if let Ok(mut map) = REGISTRY.auth_requests.write() {
        let key = (flow.to_string(), status.to_string());
        *map.entry(key).or_insert(0) += 1;
    }
    if let Some(dur) = duration_secs {
        let micros = (dur * 1_000_000.0).min(u64::MAX as f64) as u64;
        if let Ok(mut map) = REGISTRY.auth_duration_sum.write() {
            *map.entry(flow.to_string()).or_insert(0) += micros;
        }
        if let Ok(mut map) = REGISTRY.auth_duration_count.write() {
            *map.entry(flow.to_string()).or_insert(0) += 1;
        }
    }
}

pub fn record_mfa(method: &str, status: &str) {
    if let Ok(mut map) = REGISTRY.mfa_attempts.write() {
        let key = (method.to_string(), status.to_string());
        *map.entry(key).or_insert(0) += 1;
    }
}

pub fn record_oauth_request(endpoint: &str, status: &str) {
    if let Ok(mut map) = REGISTRY.oauth_requests.write() {
        let key = (endpoint.to_string(), status.to_string());
        *map.entry(key).or_insert(0) += 1;
    }
}

pub fn record_oauth_error(endpoint: &str, error_code: &str) {
    if let Ok(mut map) = REGISTRY.oauth_errors.write() {
        let key = (endpoint.to_string(), error_code.to_string());
        *map.entry(key).or_insert(0) += 1;
    }
}

pub fn record_pkce_failure() {
    REGISTRY.pkce_failures.fetch_add(1, Ordering::Relaxed);
}

pub fn record_token_issued(token_type: &str) {
    if let Ok(mut map) = REGISTRY.tokens_issued.write() {
        *map.entry(token_type.to_string()).or_insert(0) += 1;
    }
}

pub fn record_token_refreshed(status: &str) {
    if let Ok(mut map) = REGISTRY.tokens_refreshed.write() {
        *map.entry(status.to_string()).or_insert(0) += 1;
    }
}

pub fn record_token_validated(status: &str) {
    if let Ok(mut map) = REGISTRY.tokens_validated.write() {
        *map.entry(status.to_string()).or_insert(0) += 1;
    }
}

pub fn record_session_event(event: &str) {
    if let Ok(mut map) = REGISTRY.session_events.write() {
        *map.entry(event.to_string()).or_insert(0) += 1;
    }
}

pub fn set_active_sessions(count: u64) {
    REGISTRY.active_sessions.store(count, Ordering::Relaxed);
}

pub fn record_rate_limit(endpoint: &str) {
    if let Ok(mut map) = REGISTRY.rate_limit_violations.write() {
        *map.entry(endpoint.to_string()).or_insert(0) += 1;
    }
}

pub fn record_db_query(operation: &str, duration_secs: f64, success: bool) {
    let micros = (duration_secs * 1_000_000.0).min(u64::MAX as f64) as u64;
    REGISTRY
        .db_duration_sum
        .fetch_add(micros, Ordering::Relaxed);
    REGISTRY.db_duration_count.fetch_add(1, Ordering::Relaxed);

    if let Ok(mut map) = REGISTRY.db_queries.write() {
        let status = if success { "success" } else { "error" };
        let key = (operation.to_string(), status.to_string());
        *map.entry(key).or_insert(0) += 1;
    }
}

pub fn record_db_error(operation: &str) {
    if let Ok(mut map) = REGISTRY.db_errors.write() {
        *map.entry(operation.to_string()).or_insert(0) += 1;
    }
}

pub fn record_background_job(job: &str, success: bool) {
    if let Ok(mut map) = REGISTRY.background_jobs.write() {
        let status = if success { "success" } else { "failure" };
        let key = (job.to_string(), status.to_string());
        *map.entry(key).or_insert(0) += 1;
    }
}

// ---------------------------------------------------------------------------
// Prometheus Format Rendering
// ---------------------------------------------------------------------------

pub fn render_prometheus_metrics(
    uptime: f64,
    success: u64,
    denied: u64,
    failed: u64,
    other: u64,
    micros: u64,
) -> String {
    let mut out = String::with_capacity(8192);

    // 1. Original process-local counters (preserves existing regression checks)
    out.push_str("# HELP identity_http_requests_total Completed HTTP requests by status class.\n");
    out.push_str("# TYPE identity_http_requests_total counter\n");
    out.push_str(&format!(
        "identity_http_requests_total{{class=\"success\"}} {}\n",
        success
    ));
    out.push_str(&format!(
        "identity_http_requests_total{{class=\"denied\"}} {}\n",
        denied
    ));
    out.push_str(&format!(
        "identity_http_requests_total{{class=\"failed\"}} {}\n",
        failed
    ));
    out.push_str(&format!(
        "identity_http_requests_total{{class=\"other\"}} {}\n",
        other
    ));

    out.push_str("# HELP identity_http_duration_seconds_sum Total completed request duration.\n");
    out.push_str("# TYPE identity_http_duration_seconds_sum counter\n");
    out.push_str(&format!(
        "identity_http_duration_seconds_sum {:.6}\n",
        micros as f64 / 1_000_000.0
    ));

    out.push_str("# HELP identity_process_uptime_seconds Process observation uptime.\n");
    out.push_str("# TYPE identity_process_uptime_seconds gauge\n");
    out.push_str(&format!("identity_process_uptime_seconds {:.3}\n", uptime));

    // 2. HTTP Requests by Route & Status
    out.push_str("# HELP identity_http_requests_by_route_total Requests by method, route template, and status code.\n");
    out.push_str("# TYPE identity_http_requests_by_route_total counter\n");
    if let Ok(map) = REGISTRY.http_by_route.read() {
        for ((method, route, status), count) in map.iter() {
            out.push_str(&format!(
                "identity_http_requests_by_route_total{{method=\"{}\",route=\"{}\",status_code=\"{}\"}} {}\n",
                method, route, status, count
            ));
        }
    }

    // 3. HTTP Request Duration Histogram
    out.push_str("# HELP identity_http_duration_seconds HTTP request duration histogram.\n");
    out.push_str("# TYPE identity_http_duration_seconds histogram\n");
    let mut cum: u64 = 0;
    for (i, &le) in HISTOGRAM_BUCKETS.iter().enumerate() {
        cum += REGISTRY.http_buckets[i].load(Ordering::Relaxed);
        out.push_str(&format!(
            "identity_http_duration_seconds_bucket{{le=\"{:.3}\"}} {}\n",
            le, cum
        ));
    }
    cum += REGISTRY.http_buckets[11].load(Ordering::Relaxed);
    out.push_str(&format!(
        "identity_http_duration_seconds_bucket{{le=\"+Inf\"}} {}\n",
        cum
    ));
    out.push_str(&format!(
        "identity_http_duration_seconds_sum {:.6}\n",
        REGISTRY.http_duration_sum.load(Ordering::Relaxed) as f64 / 1_000_000.0
    ));
    out.push_str(&format!(
        "identity_http_duration_seconds_count {}\n",
        REGISTRY.http_duration_count.load(Ordering::Relaxed)
    ));

    // 4. Authentication Metrics
    out.push_str(
        "# HELP identity_auth_requests_total Authentication requests by flow and status.\n",
    );
    out.push_str("# TYPE identity_auth_requests_total counter\n");
    if let Ok(map) = REGISTRY.auth_requests.read() {
        for ((flow, status), count) in map.iter() {
            out.push_str(&format!(
                "identity_auth_requests_total{{flow=\"{}\",status=\"{}\"}} {}\n",
                flow, status, count
            ));
        }
    }

    out.push_str("# HELP identity_auth_duration_seconds_sum Authentication flow duration sum.\n");
    out.push_str("# TYPE identity_auth_duration_seconds_sum counter\n");
    if let Ok(map) = REGISTRY.auth_duration_sum.read() {
        for (flow, sum_micros) in map.iter() {
            out.push_str(&format!(
                "identity_auth_duration_seconds_sum{{flow=\"{}\"}} {:.6}\n",
                flow,
                *sum_micros as f64 / 1_000_000.0
            ));
        }
    }

    out.push_str(
        "# HELP identity_mfa_attempts_total MFA verification attempts by method and status.\n",
    );
    out.push_str("# TYPE identity_mfa_attempts_total counter\n");
    if let Ok(map) = REGISTRY.mfa_attempts.read() {
        for ((method, status), count) in map.iter() {
            out.push_str(&format!(
                "identity_mfa_attempts_total{{method=\"{}\",status=\"{}\"}} {}\n",
                method, status, count
            ));
        }
    }

    // 5. OAuth & OIDC Metrics
    out.push_str("# HELP identity_oauth_requests_total OAuth requests by endpoint and status.\n");
    out.push_str("# TYPE identity_oauth_requests_total counter\n");
    if let Ok(map) = REGISTRY.oauth_requests.read() {
        for ((endpoint, status), count) in map.iter() {
            out.push_str(&format!(
                "identity_oauth_requests_total{{endpoint=\"{}\",status=\"{}\"}} {}\n",
                endpoint, status, count
            ));
        }
    }

    out.push_str("# HELP identity_oauth_errors_total OAuth errors by endpoint and error code.\n");
    out.push_str("# TYPE identity_oauth_errors_total counter\n");
    if let Ok(map) = REGISTRY.oauth_errors.read() {
        for ((endpoint, err), count) in map.iter() {
            out.push_str(&format!(
                "identity_oauth_errors_total{{endpoint=\"{}\",error_code=\"{}\"}} {}\n",
                endpoint, err, count
            ));
        }
    }

    out.push_str(
        "# HELP identity_pkce_failures_total Total PKCE code challenge verification failures.\n",
    );
    out.push_str("# TYPE identity_pkce_failures_total counter\n");
    out.push_str(&format!(
        "identity_pkce_failures_total {}\n",
        REGISTRY.pkce_failures.load(Ordering::Relaxed)
    ));

    // 6. Token Metrics
    out.push_str("# HELP identity_tokens_issued_total Issued tokens by token type.\n");
    out.push_str("# TYPE identity_tokens_issued_total counter\n");
    if let Ok(map) = REGISTRY.tokens_issued.read() {
        for (tt, count) in map.iter() {
            out.push_str(&format!(
                "identity_tokens_issued_total{{token_type=\"{}\"}} {}\n",
                tt, count
            ));
        }
    }

    out.push_str("# HELP identity_tokens_refreshed_total Refreshed tokens by status.\n");
    out.push_str("# TYPE identity_tokens_refreshed_total counter\n");
    if let Ok(map) = REGISTRY.tokens_refreshed.read() {
        for (status, count) in map.iter() {
            out.push_str(&format!(
                "identity_tokens_refreshed_total{{status=\"{}\"}} {}\n",
                status, count
            ));
        }
    }

    out.push_str("# HELP identity_tokens_validated_total Validated tokens by validation status.\n");
    out.push_str("# TYPE identity_tokens_validated_total counter\n");
    if let Ok(map) = REGISTRY.tokens_validated.read() {
        for (status, count) in map.iter() {
            out.push_str(&format!(
                "identity_tokens_validated_total{{status=\"{}\"}} {}\n",
                status, count
            ));
        }
    }

    // 7. Session Metrics
    out.push_str("# HELP identity_active_sessions Number of currently active user sessions.\n");
    out.push_str("# TYPE identity_active_sessions gauge\n");
    out.push_str(&format!(
        "identity_active_sessions{{status=\"active\"}} {}\n",
        REGISTRY.active_sessions.load(Ordering::Relaxed)
    ));

    out.push_str("# HELP identity_session_events_total Session lifecycle events.\n");
    out.push_str("# TYPE identity_session_events_total counter\n");
    if let Ok(map) = REGISTRY.session_events.read() {
        for (event, count) in map.iter() {
            out.push_str(&format!(
                "identity_session_events_total{{event=\"{}\"}} {}\n",
                event, count
            ));
        }
    }

    // 8. Rate Limiting
    out.push_str("# HELP identity_rate_limit_violations_total Rate limit violation events.\n");
    out.push_str("# TYPE identity_rate_limit_violations_total counter\n");
    if let Ok(map) = REGISTRY.rate_limit_violations.read() {
        for (endpoint, count) in map.iter() {
            out.push_str(&format!(
                "identity_rate_limit_violations_total{{endpoint=\"{}\"}} {}\n",
                endpoint, count
            ));
        }
    }

    // 9. Database Metrics
    out.push_str("# HELP identity_db_queries_total Database queries by operation and status.\n");
    out.push_str("# TYPE identity_db_queries_total counter\n");
    if let Ok(map) = REGISTRY.db_queries.read() {
        for ((op, status), count) in map.iter() {
            out.push_str(&format!(
                "identity_db_queries_total{{operation=\"{}\",status=\"{}\"}} {}\n",
                op, status, count
            ));
        }
    }

    out.push_str("# HELP identity_db_duration_seconds_sum Database query duration sum.\n");
    out.push_str("# TYPE identity_db_duration_seconds_sum counter\n");
    out.push_str(&format!(
        "identity_db_duration_seconds_sum {:.6}\n",
        REGISTRY.db_duration_sum.load(Ordering::Relaxed) as f64 / 1_000_000.0
    ));
    out.push_str("# HELP identity_db_duration_seconds_count Database query count.\n");
    out.push_str("# TYPE identity_db_duration_seconds_count counter\n");
    out.push_str(&format!(
        "identity_db_duration_seconds_count {}\n",
        REGISTRY.db_duration_count.load(Ordering::Relaxed)
    ));

    out.push_str("# HELP identity_db_errors_total Database error count by operation.\n");
    out.push_str("# TYPE identity_db_errors_total counter\n");
    if let Ok(map) = REGISTRY.db_errors.read() {
        for (op, count) in map.iter() {
            out.push_str(&format!(
                "identity_db_errors_total{{operation=\"{}\"}} {}\n",
                op, count
            ));
        }
    }

    // 10. Background Jobs
    out.push_str(
        "# HELP identity_background_jobs_total Background jobs executed by job name and status.\n",
    );
    out.push_str("# TYPE identity_background_jobs_total counter\n");
    if let Ok(map) = REGISTRY.background_jobs.read() {
        for ((job, status), count) in map.iter() {
            out.push_str(&format!(
                "identity_background_jobs_total{{job=\"{}\",status=\"{}\"}} {}\n",
                job, status, count
            ));
        }
    }

    out
}

// ---------------------------------------------------------------------------
// Redacted Structured JSON Logging
// ---------------------------------------------------------------------------

/// Format and write structured log to stderr.
/// Strictly redacts credentials, secrets, tokens, OTPs, and PII.
#[allow(clippy::too_many_arguments)]
pub fn log_event(
    level: &str,
    event: &str,
    request_id: &str,
    trace_id: &str,
    span_id: &str,
    route: &str,
    method: &str,
    status: u16,
    duration_us: u64,
    extra: Option<serde_json::Value>,
) {
    let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
    let mut payload = serde_json::json!({
        "timestamp": now,
        "level": level,
        "service": "identity-api",
        "event": event,
        "request_id": request_id,
        "trace_id": trace_id,
        "span_id": span_id,
        "route": route,
        "method": method,
        "status": status,
        "duration_us": duration_us,
    });

    if let Some(serde_json::Value::Object(map)) = extra {
        for (k, v) in map {
            let sanitized = sanitize_field(&k, v);
            payload[k] = sanitized;
        }
    }

    eprintln!("{}", payload);
}

/// Redact sensitive keys. Never log passwords, tokens, codes, or secrets.
fn sanitize_field(key: &str, value: serde_json::Value) -> serde_json::Value {
    let lower = key.to_ascii_lowercase();
    if lower.contains("password")
        || lower.contains("secret")
        || lower.contains("token")
        || lower.contains("verifier")
        || lower.contains("otp")
        || lower.contains("code")
        || lower.contains("cookie")
        || lower.contains("auth")
        || lower.contains("key")
        || lower.contains("jwt")
        || lower.contains("cert")
    {
        serde_json::Value::String("[REDACTED]".into())
    } else {
        match value {
            serde_json::Value::Object(map) => {
                let mut out = serde_json::Map::new();
                for (k, v) in map {
                    out.insert(k.clone(), sanitize_field(&k, v));
                }
                serde_json::Value::Object(out)
            }
            serde_json::Value::Array(arr) => serde_json::Value::Array(
                arr.into_iter()
                    .map(|item| sanitize_field(key, item))
                    .collect(),
            ),
            other => other,
        }
    }
}

// ---------------------------------------------------------------------------
// Mapped Diagnostic Context (Keycloak `log-mdc-enabled` / `log-mdc-keys`)
// ---------------------------------------------------------------------------

/// Identifiers a request log line may carry. Every value is an opaque identifier that is
/// already visible to the operator (database ids, the public OAuth `client_id`); never a
/// secret, a token, a token hash, an email address or a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum MdcKey {
    Tenant,
    Realm,
    Client,
    User,
    Session,
}

impl MdcKey {
    pub const ALL: [MdcKey; 5] = [
        MdcKey::Tenant,
        MdcKey::Realm,
        MdcKey::Client,
        MdcKey::User,
        MdcKey::Session,
    ];

    pub fn name(self) -> &'static str {
        match self {
            MdcKey::Tenant => "tenantId",
            MdcKey::Realm => "realmId",
            MdcKey::Client => "clientId",
            MdcKey::User => "userId",
            MdcKey::Session => "sessionId",
        }
    }
}

/// Keys written when `LOG_MDC_ENABLED=true` and `LOG_MDC_KEYS` is unset.
pub const DEFAULT_MDC_KEYS: [MdcKey; 4] =
    [MdcKey::Realm, MdcKey::Client, MdcKey::User, MdcKey::Session];

/// Parse the MDC options. `None` means MDC is off (the default, as in Keycloak). An unknown
/// key is a configuration error, so a typo cannot silently drop context.
pub fn parse_mdc_config(
    enabled: Option<&str>,
    keys: Option<&str>,
) -> Result<Option<Vec<MdcKey>>, String> {
    let enabled = match enabled.map(str::trim) {
        None | Some("") | Some("false") => false,
        Some("true") => true,
        _ => return Err("LOG_MDC_ENABLED must be true or false".into()),
    };
    if !enabled {
        return Ok(None);
    }
    let Some(list) = keys.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(Some(DEFAULT_MDC_KEYS.to_vec()));
    };
    let mut out = Vec::new();
    for part in list.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let key = MdcKey::ALL
            .into_iter()
            .find(|k| k.name() == part)
            .ok_or_else(|| {
                let known: Vec<&str> = MdcKey::ALL.iter().map(|k| k.name()).collect();
                format!(
                    "LOG_MDC_KEYS: unknown key {part:?}; allowed: {}",
                    known.join(",")
                )
            })?;
        if !out.contains(&key) {
            out.push(key);
        }
    }
    Ok(Some(out))
}

static MDC_CONFIG: OnceLock<Option<Vec<MdcKey>>> = OnceLock::new();

/// Read and validate the MDC options. Called once at startup; a bad value stops the server.
pub fn init_mdc() -> Result<(), String> {
    let get = |key: &str| env::var(key).ok();
    let config = parse_mdc_config(
        get("LOG_MDC_ENABLED").as_deref(),
        get("LOG_MDC_KEYS").as_deref(),
    )?;
    let _ = MDC_CONFIG.set(config);
    Ok(())
}

fn mdc_keys() -> Option<&'static [MdcKey]> {
    MDC_CONFIG.get().and_then(|c| c.as_deref())
}

/// Context gathered while one request runs.
#[derive(Default, Debug)]
pub struct Mdc(std::collections::BTreeMap<MdcKey, String>);

impl Mdc {
    /// The configured keys that are known for this request, as a JSON object.
    fn to_json(&self, keys: &[MdcKey]) -> Option<serde_json::Value> {
        let map: serde_json::Map<String, serde_json::Value> = keys
            .iter()
            .filter_map(|k| {
                self.0
                    .get(k)
                    .map(|v| (k.name().to_string(), serde_json::Value::String(v.clone())))
            })
            .collect();
        (!map.is_empty()).then_some(serde_json::Value::Object(map))
    }
}

tokio::task_local! {
    static MDC: std::sync::Arc<std::sync::Mutex<Mdc>>;
}

/// Run `fut` with an empty request context; returns its output and the context it collected.
pub async fn with_mdc<F: std::future::Future>(fut: F) -> (F::Output, Mdc) {
    let cell = std::sync::Arc::new(std::sync::Mutex::new(Mdc::default()));
    let out = MDC.scope(cell.clone(), fut).await;
    let mdc = std::mem::take(&mut *cell.lock().unwrap_or_else(|e| e.into_inner()));
    (out, mdc)
}

/// Record an identifier for the current request's log line. Does nothing when MDC is off,
/// when the key is not configured, or outside a request.
pub fn mdc_put(key: MdcKey, value: impl std::fmt::Display) {
    if !mdc_keys().is_some_and(|keys| keys.contains(&key)) {
        return;
    }
    let _ = MDC.try_with(|cell| {
        if let Ok(mut m) = cell.lock() {
            m.0.insert(key, value.to_string());
        }
    });
}

/// The `mdc` object for a log line, if MDC is on and anything was recorded.
pub fn mdc_json(mdc: &Mdc) -> Option<serde_json::Value> {
    mdc_keys().and_then(|keys| mdc.to_json(keys))
}

/// Helper to get current Unix timestamp in nanoseconds.
pub fn now_unix_nano() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_nanos() as u64
}

#[cfg(test)]
mod mdc_tests {
    use super::*;

    #[test]
    fn mdc_config_parses_and_rejects_unknown_keys() {
        assert_eq!(parse_mdc_config(None, Some("userId")).unwrap(), None);
        assert_eq!(parse_mdc_config(Some("false"), None).unwrap(), None);
        assert_eq!(
            parse_mdc_config(Some("true"), None).unwrap(),
            Some(DEFAULT_MDC_KEYS.to_vec())
        );
        assert_eq!(
            parse_mdc_config(Some("true"), Some(" userId, tenantId,userId ")).unwrap(),
            Some(vec![MdcKey::User, MdcKey::Tenant])
        );
        assert!(parse_mdc_config(Some("yes"), None).is_err());
        // Keys that would carry secrets or personal data do not exist, so they cannot be named.
        for bad in ["password", "email", "token", "sessionToken", "username"] {
            assert!(parse_mdc_config(Some("true"), Some(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn mdc_json_writes_only_configured_known_keys() {
        let mut mdc = Mdc::default();
        mdc.0.insert(MdcKey::User, "u-1".into());
        mdc.0.insert(MdcKey::Session, "s-1".into());
        assert_eq!(
            mdc.to_json(&[MdcKey::User, MdcKey::Realm]).unwrap(),
            serde_json::json!({"userId": "u-1"})
        );
        assert!(mdc.to_json(&[MdcKey::Client]).is_none());
    }
}

impl TraceContext {
    /// Creates a child span (for DB queries or outbound federation/webhook calls) preserving
    /// the parent's `trace_id` and `sampled` flag.
    #[allow(dead_code)]
    pub fn child_span(&self) -> Self {
        let span_bytes = rand::random::<[u8; 8]>();
        Self {
            trace_id: self.trace_id.clone(),
            span_id: hex::encode(span_bytes),
            parent_span_id: Some(self.span_id.clone()),
            sampled: self.sampled,
        }
    }
}

/// Cardinality-bounded per-realm/event/outcome Prometheus counter table.
#[allow(dead_code)]
pub struct BoundedRealmCounters {
    max_realms: usize,
    realms: std::collections::HashSet<String>,
    counts: HashMap<(String, String, String), u64>,
}

#[allow(dead_code)]
impl BoundedRealmCounters {
    pub fn new(max_realms: usize) -> Self {
        Self {
            max_realms,
            realms: std::collections::HashSet::new(),
            counts: HashMap::new(),
        }
    }

    pub fn inc(&mut self, realm: &str, event: &str, outcome: &str) {
        let bucket = if self.realms.contains(realm) {
            realm.to_owned()
        } else if self.realms.len() < self.max_realms {
            self.realms.insert(realm.to_owned());
            realm.to_owned()
        } else {
            "_other".to_owned()
        };
        *self
            .counts
            .entry((bucket, event.to_owned(), outcome.to_owned()))
            .or_insert(0) += 1;
    }

    pub fn get(&self, realm: &str, event: &str, outcome: &str) -> u64 {
        self.counts
            .get(&(realm.to_owned(), event.to_owned(), outcome.to_owned()))
            .copied()
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod traceparent_tests {
    use super::*;

    #[test]
    fn traceparent_requires_lowercase_hex() {
        let ok = TraceContext::parse_traceparent(
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        )
        .unwrap();
        assert!(ok.sampled && ok.trace_id == "4bf92f3577b34da6a3ce929d0e0e4736");
        let unsampled = TraceContext::parse_traceparent(
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00",
        )
        .unwrap();
        assert!(!unsampled.sampled);
        for bad in [
            "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
            "00-zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-zz",
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        ] {
            assert!(TraceContext::parse_traceparent(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn child_span_preserves_trace_id_and_links_parent() {
        let parent = TraceContext::generate(1.0);
        let child = parent.child_span();
        assert_eq!(child.trace_id, parent.trace_id);
        assert_eq!(
            child.parent_span_id.as_deref(),
            Some(parent.span_id.as_str())
        );
        assert_ne!(child.span_id, parent.span_id);
        assert_eq!(child.sampled, parent.sampled);
    }

    #[test]
    fn scoped_realm_metric_cardinality_is_bounded() {
        let mut tracker = BoundedRealmCounters::new(2);
        tracker.inc("realm-1", "login", "success");
        tracker.inc("realm-2", "login", "failure");
        // 3rd distinct realm collapses to "_other" to bound Prometheus cardinality.
        tracker.inc("realm-3", "login", "success");
        assert_eq!(tracker.get("realm-1", "login", "success"), 1);
        assert_eq!(tracker.get("realm-2", "login", "failure"), 1);
        assert_eq!(tracker.get("_other", "login", "success"), 1);
    }
}
