//! PostgreSQL-backed per-IP and global HTTP rate limiting shared across stateless API replicas.
//!
//! Security properties:
//! - Deny-by-default on misconfiguration or database failure (503 on store errors; startup fails on
//!   malformed env config).
//! - Client IP keys are HMAC-SHA256 hashed before storage so raw IPs are never persisted in DB or logs.
//! - Proxy client-IP headers (`TRUSTED_CLIENT_IP_HEADER`) are accepted only from trusted peers
//!   (`PROXY_TRUSTED_ADDRESSES`, or loopback when unset), must appear once, must parse as a single
//!   IP address, and never accept multi-hop `X-Forwarded-For` / `Forwarded` headers.
//! - IPv4-mapped IPv6 addresses normalize to IPv4; non-loopback IPv6 addresses bucket by `/64`
//!   prefix to resist lower-64-bit address rotation within one subnet allocation.
//! - Per-IP checks execute before global checks so one abusive IP cannot exhaust global quota.
use crate::db::RowExt;
use crate::*;
use axum::{
    body::Body,
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use hmac::{Hmac, Mac};
use ipnet::IpNet;
use sha2::Sha256;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

type HmacSha256 = Hmac<Sha256>;

const DEFAULT_WINDOW_SECONDS: u32 = 60;
const MAX_WINDOW_SECONDS: u32 = 3600;
const DEFAULT_AUTH_IP_MAX: u32 = 120;
const DEFAULT_GENERAL_IP_MAX: u32 = 600;
const DEFAULT_GLOBAL_AUTH_MAX: u32 = 2_000;
const DEFAULT_GLOBAL_MAX: u32 = 10_000;
const MAX_IP_LIMIT: u32 = 1_000_000;
const MAX_GLOBAL_LIMIT: u32 = 10_000_000;

#[derive(Clone, Debug)]
pub(crate) struct RateLimitConfig {
    pub enabled: bool,
    pub window_seconds: u32,
    pub auth_ip_max: u32,
    pub general_ip_max: u32,
    pub global_auth_max: u32,
    pub global_max: u32,
    pub bypass_cidrs: Vec<IpNet>,
    pub trusted_ip_header: Option<HeaderName>,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            window_seconds: DEFAULT_WINDOW_SECONDS,
            auth_ip_max: DEFAULT_AUTH_IP_MAX,
            general_ip_max: DEFAULT_GENERAL_IP_MAX,
            global_auth_max: DEFAULT_GLOBAL_AUTH_MAX,
            global_max: DEFAULT_GLOBAL_MAX,
            bypass_cidrs: Vec::new(),
            trusted_ip_header: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Tier {
    Exempt,
    Auth,
    General,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct QuotaSnapshot {
    limit: u32,
    remaining: u32,
    reset_seconds: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RateLimitRejection {
    scope: &'static str,
    limit: Option<u32>,
    retry_after: i64,
}

impl RateLimitConfig {
    pub(crate) fn from_env() -> Result<Self, String> {
        let get = |key: &str| env::var(key).ok().filter(|v| !v.trim().is_empty());
        Self::parse(
            get("RATE_LIMIT_ENABLED").as_deref(),
            get("RATE_LIMIT_WINDOW_SECONDS").as_deref(),
            get("RATE_LIMIT_AUTH_IP_MAX").as_deref(),
            get("RATE_LIMIT_GENERAL_IP_MAX").as_deref(),
            get("RATE_LIMIT_GLOBAL_AUTH_MAX").as_deref(),
            get("RATE_LIMIT_GLOBAL_MAX").as_deref(),
            get("RATE_LIMIT_BYPASS_CIDRS").as_deref(),
            get("TRUSTED_CLIENT_IP_HEADER").as_deref(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn parse(
        enabled: Option<&str>,
        window_seconds: Option<&str>,
        auth_ip_max: Option<&str>,
        general_ip_max: Option<&str>,
        global_auth_max: Option<&str>,
        global_max: Option<&str>,
        bypass_cidrs: Option<&str>,
        trusted_ip_header: Option<&str>,
    ) -> Result<Self, String> {
        let enabled = match enabled {
            None | Some("true") => true,
            Some("false") => false,
            _ => return Err("RATE_LIMIT_ENABLED must be true or false".into()),
        };
        let window_seconds = parse_u32(
            "RATE_LIMIT_WINDOW_SECONDS",
            window_seconds,
            DEFAULT_WINDOW_SECONDS,
            1,
            MAX_WINDOW_SECONDS,
        )?;
        let auth_ip_max = parse_u32(
            "RATE_LIMIT_AUTH_IP_MAX",
            auth_ip_max,
            DEFAULT_AUTH_IP_MAX,
            0,
            MAX_IP_LIMIT,
        )?;
        let general_ip_max = parse_u32(
            "RATE_LIMIT_GENERAL_IP_MAX",
            general_ip_max,
            DEFAULT_GENERAL_IP_MAX,
            0,
            MAX_IP_LIMIT,
        )?;
        let global_auth_max = parse_u32(
            "RATE_LIMIT_GLOBAL_AUTH_MAX",
            global_auth_max,
            DEFAULT_GLOBAL_AUTH_MAX,
            0,
            MAX_GLOBAL_LIMIT,
        )?;
        let global_max = parse_u32(
            "RATE_LIMIT_GLOBAL_MAX",
            global_max,
            DEFAULT_GLOBAL_MAX,
            0,
            MAX_GLOBAL_LIMIT,
        )?;
        let bypass_cidrs = bypass_cidrs
            .unwrap_or("")
            .split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .map(|item| {
                item.parse::<IpNet>()
                    .or_else(|_| item.parse::<IpAddr>().map(IpNet::from))
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| "RATE_LIMIT_BYPASS_CIDRS must list IP addresses or CIDR ranges")?;
        let trusted_ip_header = match trusted_ip_header {
            None => None,
            Some(raw) => {
                let trimmed = raw.trim();
                let header_name = HeaderName::from_bytes(trimmed.as_bytes())
                    .map_err(|_| "TRUSTED_CLIENT_IP_HEADER must be a valid HTTP header name")?;
                if matches!(header_name.as_str(), "x-forwarded-for" | "forwarded") {
                    return Err(
                        "TRUSTED_CLIENT_IP_HEADER cannot be X-Forwarded-For or Forwarded; use a single-IP ingress header".into(),
                    );
                }
                Some(header_name)
            }
        };
        Ok(Self {
            enabled,
            window_seconds,
            auth_ip_max,
            general_ip_max,
            global_auth_max,
            global_max,
            bypass_cidrs,
            trusted_ip_header,
        })
    }

    fn is_bypassed(&self, ip: IpAddr) -> bool {
        let normalized = normalize_ip(ip);
        self.bypass_cidrs
            .iter()
            .any(|net| net.contains(&normalized))
    }

    /// Resolve the effective client IP for rate-limit bucketing without trusting spoofable headers.
    fn resolve_client_ip(
        &self,
        peer: Option<IpAddr>,
        headers: &HeaderMap,
        hostname: &hostname::Hostname,
    ) -> Option<IpAddr> {
        let peer_ip = normalize_ip(peer?);
        let peer_trusted = if hostname.has_trusted_proxies() {
            hostname.is_trusted_proxy(peer_ip)
        } else {
            peer_ip.is_loopback()
        };
        if peer_trusted
            && let Some(header_name) = &self.trusted_ip_header
            && let Some(forwarded) = single_ip_header(headers, header_name)
        {
            return Some(normalize_ip(forwarded));
        }
        Some(peer_ip)
    }
}

fn parse_u32(
    name: &str,
    raw: Option<&str>,
    default: u32,
    min: u32,
    max: u32,
) -> Result<u32, String> {
    let Some(raw) = raw else {
        return Ok(default);
    };
    let parsed = raw
        .trim()
        .parse::<u32>()
        .map_err(|_| format!("{name} must be an integer between {min} and {max}"))?;
    if parsed < min || parsed > max {
        return Err(format!("{name} must be between {min} and {max}"));
    }
    Ok(parsed)
}

/// Accept a trusted client IP header only when present exactly once and containing a single IP.
fn single_ip_header(headers: &HeaderMap, name: &HeaderName) -> Option<IpAddr> {
    let mut values = headers.get_all(name).iter();
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    first.to_str().ok()?.trim().parse::<IpAddr>().ok()
}

/// Normalize IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to plain IPv4 so they share buckets and
/// CIDR rules with native IPv4 traffic.
pub(crate) fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// Canonical rate-limit subject bytes for an IP address.
/// Non-loopback IPv6 addresses are masked to their `/64` prefix to block subnet interface rotation.
fn bucket_subject(ip: Option<IpAddr>) -> Vec<u8> {
    let Some(ip) = ip else {
        return b"unknown-peer".to_vec();
    };
    match normalize_ip(ip) {
        IpAddr::V4(v4) => {
            let mut out = Vec::with_capacity(5);
            out.push(4);
            out.extend_from_slice(&v4.octets());
            out
        }
        IpAddr::V6(v6) if v6.is_loopback() => {
            let mut out = Vec::with_capacity(17);
            out.push(6);
            out.extend_from_slice(&v6.octets());
            out
        }
        IpAddr::V6(v6) => {
            let octets = v6.octets();
            let prefix = Ipv6Addr::from([
                octets[0], octets[1], octets[2], octets[3], octets[4], octets[5], octets[6],
                octets[7], 0, 0, 0, 0, 0, 0, 0, 0,
            ]);
            let mut out = Vec::with_capacity(9);
            out.push(64);
            out.extend_from_slice(&prefix.octets()[..8]);
            out
        }
    }
}

fn bucket_hash(secret: &[u8; 32], scope: &str, subject: &[u8]) -> Result<Vec<u8>, ApiError> {
    let mut mac = HmacSha256::new_from_slice(secret).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "rate limit unavailable".into(),
        )
    })?;
    mac.update(b"identity-http-rate-limit-v1\0");
    mac.update(scope.as_bytes());
    mac.update(b"\0");
    mac.update(subject);
    Ok(mac.finalize().into_bytes().to_vec())
}

/// Classify an HTTP request into a rate-limit tier.
pub(crate) fn classify(method: &Method, path: &str) -> Tier {
    if matches!(path, "/health" | "/v1/ops/metrics") {
        return Tier::Exempt;
    }
    let is_auth = match *method {
        Method::POST => {
            matches!(
                path,
                "/v1/login"
                    | "/v1/login/negotiate"
                    | "/v1/public/onboarding"
                    | "/v1/public/onboarding/resend"
                    | "/v1/mfa/totp/setup"
                    | "/v1/mfa/totp/confirm"
                    | "/v1/mfa/totp/verify-login"
                    | "/v1/mfa/email/send"
                    | "/v1/passkeys/login/start"
                    | "/v1/passkeys/login/finish"
                    | "/v1/passkeys/register/start"
                    | "/v1/passkeys/register/finish"
                    | "/browser/login"
                    | "/browser/buyer-login"
                    | "/browser/signup"
                    | "/browser/mfa"
                    | "/browser/mfa/email"
                    | "/browser/passwordless"
                    | "/browser/passwordless/code"
                    | "/browser/passwordless/link"
                    | "/browser/reset-password"
                    | "/browser/reset-password/confirm"
                    | "/browser/verify-email"
                    | "/browser/first-broker-login"
                    | "/browser/passkeys/login/finish"
            ) || is_realm_suffix(
                path,
                &[
                    "/protocol/openid-connect/token",
                    "/protocol/openid-connect/ext/par/request",
                    "/protocol/openid-connect/auth/device",
                    "/protocol/openid-connect/ext/ciba/auth",
                    "/protocol/openid-connect/revoke",
                    "/protocol/openid-connect/token/introspect",
                    "/protocol/openid-connect/register",
                    "/protocol/oid4vc/nonce",
                    "/protocol/oid4vc/credential",
                    "/protocol/saml/sso",
                    "/protocol/saml/slo",
                ],
            ) || is_broker_suffix(path, &["/saml/acs", "/saml/slo"])
        }
        Method::GET => {
            is_realm_suffix(
                path,
                &[
                    "/protocol/docker-v2/auth",
                    "/protocol/saml/sso",
                    "/protocol/saml/slo",
                    "/protocol/saml/idp-init",
                ],
            ) || is_broker_suffix(path, &["/saml/slo", "/endpoint", "/kerberos"])
        }
        Method::PUT | Method::DELETE => path.contains("/protocol/openid-connect/register/"),
        _ => false,
    };
    if is_auth { Tier::Auth } else { Tier::General }
}

fn is_realm_suffix(path: &str, suffixes: &[&str]) -> bool {
    let Some(rest) = path.strip_prefix("/realms/") else {
        return false;
    };
    let Some((realm_seg, tail)) = rest.split_once('/') else {
        return false;
    };
    if realm_seg.is_empty() {
        return false;
    }
    let tail_with_slash = format!("/{tail}");
    suffixes.iter().any(|s| tail_with_slash == *s)
}

fn is_broker_suffix(path: &str, suffixes: &[&str]) -> bool {
    let Some(rest) = path.strip_prefix("/realms/") else {
        return false;
    };
    let Some((realm_seg, after_realm)) = rest.split_once("/broker/") else {
        return false;
    };
    if realm_seg.is_empty() || realm_seg.contains('/') {
        return false;
    }
    let Some((alias_seg, tail)) = after_realm.split_once('/') else {
        return false;
    };
    if alias_seg.is_empty() {
        return false;
    }
    let tail_with_slash = format!("/{tail}");
    suffixes.iter().any(|s| tail_with_slash == *s)
}

async fn increment_bucket(
    pool: &crate::db::DbPool,
    key: &[u8],
    window_seconds: u32,
) -> Result<(i32, i64), sea_orm::DbErr> {
    let row = crate::db::raw(
        "INSERT INTO http_rate_limits (bucket_hash, hits, window_started_at, expires_at) \
         VALUES ($1, 1, now(), now() + make_interval(secs => $2)) \
         ON CONFLICT (bucket_hash) DO UPDATE \
         SET hits = CASE \
                 WHEN http_rate_limits.expires_at <= now() THEN 1 \
                 ELSE http_rate_limits.hits + 1 \
             END, \
             window_started_at = CASE \
                 WHEN http_rate_limits.expires_at <= now() THEN now() \
                 ELSE http_rate_limits.window_started_at \
             END, \
             expires_at = CASE \
                 WHEN http_rate_limits.expires_at <= now() THEN now() + make_interval(secs => $2) \
                 ELSE http_rate_limits.expires_at \
             END \
         RETURNING hits, GREATEST(1, CEIL(EXTRACT(EPOCH FROM (expires_at - now())))::bigint) AS retry_after",
    )
    .bind(key)
    .bind(f64::from(window_seconds))
    .fetch_one(pool)
    .await?;
    let hits: i32 = row.col("hits")?;
    let retry_after: i64 = row.col("retry_after")?;
    Ok((hits, retry_after.max(1)))
}

async fn evaluate(
    s: &AppState,
    tier: Tier,
    client_ip: Option<IpAddr>,
) -> Result<Result<Option<QuotaSnapshot>, RateLimitRejection>, ApiError> {
    let cfg = &s.rate_limit;
    let mut ip_quota = None;

    // 1. Per-IP check runs before global checks so one abusive caller cannot burn global budget.
    let per_ip_limit = match tier {
        Tier::Exempt => 0,
        Tier::Auth => cfg.auth_ip_max,
        Tier::General => cfg.general_ip_max,
    };
    let ip_bypassed = client_ip.is_some_and(|ip| cfg.is_bypassed(ip));
    if per_ip_limit > 0 && !ip_bypassed {
        let scope = match tier {
            Tier::Auth => "ip_auth",
            Tier::General | Tier::Exempt => "ip_general",
        };
        let subject = bucket_subject(client_ip);
        let key = bucket_hash(&s.admin_token_hash, scope, &subject)?;
        let (hits, retry_after) = increment_bucket(&s.pool, &key, cfg.window_seconds)
            .await
            .map_err(|_| {
                telemetry::record_db_error("rate_limit");
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "rate limit store unavailable".into(),
                )
            })?;
        let hits_u32 = u32::try_from(hits).unwrap_or(u32::MAX);
        if hits_u32 > per_ip_limit {
            return Ok(Err(RateLimitRejection {
                scope,
                limit: Some(per_ip_limit),
                retry_after,
            }));
        }
        ip_quota = Some(QuotaSnapshot {
            limit: per_ip_limit,
            remaining: per_ip_limit.saturating_sub(hits_u32),
            reset_seconds: retry_after,
        });
    }

    // 2. Global auth-tier cap across all clients (including per-IP bypass CIDRs).
    if tier == Tier::Auth && cfg.global_auth_max > 0 {
        let key = bucket_hash(&s.admin_token_hash, "global_auth", b"all")?;
        let (hits, retry_after) = increment_bucket(&s.pool, &key, cfg.window_seconds)
            .await
            .map_err(|_| {
                telemetry::record_db_error("rate_limit");
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "rate limit store unavailable".into(),
                )
            })?;
        let hits_u32 = u32::try_from(hits).unwrap_or(u32::MAX);
        if hits_u32 > cfg.global_auth_max {
            return Ok(Err(RateLimitRejection {
                scope: "global_auth",
                limit: None,
                retry_after,
            }));
        }
    }

    // 3. Global total server cap across all non-exempt traffic.
    if cfg.global_max > 0 {
        let key = bucket_hash(&s.admin_token_hash, "global_general", b"all")?;
        let (hits, retry_after) = increment_bucket(&s.pool, &key, cfg.window_seconds)
            .await
            .map_err(|_| {
                telemetry::record_db_error("rate_limit");
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "rate limit store unavailable".into(),
                )
            })?;
        let hits_u32 = u32::try_from(hits).unwrap_or(u32::MAX);
        if hits_u32 > cfg.global_max {
            return Ok(Err(RateLimitRejection {
                scope: "global_general",
                limit: None,
                retry_after,
            }));
        }
    }

    Ok(Ok(ip_quota))
}

fn rejection_response(path: &str, rejection: &RateLimitRejection) -> Response {
    telemetry::record_rate_limit(rejection.scope);
    let payload = if path.contains("/protocol/openid-connect/") {
        serde_json::json!({
            "error": "temporarily_unavailable",
            "error_description": "rate limit exceeded"
        })
        .to_string()
    } else {
        serde_json::json!({
            "error": "rate_limit_exceeded",
            "message": "too many requests"
        })
        .to_string()
    };
    let mut builder = Response::builder()
        .status(StatusCode::TOO_MANY_REQUESTS)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::PRAGMA, "no-cache")
        .header(header::RETRY_AFTER, rejection.retry_after.to_string())
        .header("x-ratelimit-remaining", "0")
        .header("x-ratelimit-reset", rejection.retry_after.to_string());
    if let Some(limit) = rejection.limit {
        builder = builder.header("x-ratelimit-limit", limit.to_string());
    }
    builder
        .body(Body::from(payload))
        .unwrap_or_else(|_| StatusCode::TOO_MANY_REQUESTS.into_response())
}

fn apply_quota_headers(response: &mut Response, quota: QuotaSnapshot) {
    let headers = response.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&quota.limit.to_string()) {
        headers.insert("x-ratelimit-limit", v);
    }
    if let Ok(v) = HeaderValue::from_str(&quota.remaining.to_string()) {
        headers.insert("x-ratelimit-remaining", v);
    }
    if let Ok(v) = HeaderValue::from_str(&quota.reset_seconds.to_string()) {
        headers.insert("x-ratelimit-reset", v);
    }
}

pub(crate) async fn layer(State(s): State<Shared>, request: Request, next: Next) -> Response {
    if !s.rate_limit.enabled {
        return next.run(request).await;
    }
    let path = request.uri().path().to_owned();
    let tier = classify(request.method(), &path);
    if tier == Tier::Exempt {
        return next.run(request).await;
    }
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip());
    let client_ip = s
        .rate_limit
        .resolve_client_ip(peer, request.headers(), &s.oidc.hostname);

    match evaluate(&s, tier, client_ip).await {
        Ok(Ok(quota)) => {
            let mut response = next.run(request).await;
            if let Some(q) = quota {
                apply_quota_headers(&mut response, q);
            }
            response
        }
        Ok(Err(rejection)) => rejection_response(&path, &rejection),
        Err((status, msg)) => {
            let payload = serde_json::json!({
                "error": "temporarily_unavailable",
                "message": msg
            })
            .to_string();
            Response::builder()
                .status(status)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CACHE_CONTROL, "no-store")
                .body(Body::from(payload))
                .unwrap_or_else(|_| status.into_response())
        }
    }
}

pub(crate) fn log_config(cfg: &RateLimitConfig) {
    eprintln!(
        "rate_limit: enabled={} window={}s auth_ip_max={} general_ip_max={} global_auth_max={} global_max={} bypass_cidrs={} trusted_ip_header={}",
        cfg.enabled,
        cfg.window_seconds,
        cfg.auth_ip_max,
        cfg.general_ip_max,
        cfg.global_auth_max,
        cfg.global_max,
        cfg.bypass_cidrs.len(),
        cfg.trusted_ip_header
            .as_ref()
            .map(HeaderName::as_str)
            .unwrap_or("none")
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn hdrs(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(*k, HeaderValue::from_str(v).unwrap());
        }
        h
    }

    #[test]
    fn config_validates_bounds_and_rejects_spoofable_headers() {
        let d = RateLimitConfig::parse(None, None, None, None, None, None, None, None).unwrap();
        assert!(d.enabled);
        assert_eq!(d.window_seconds, 60);
        assert_eq!(d.auth_ip_max, 120);
        assert_eq!(d.general_ip_max, 600);
        assert_eq!(d.global_auth_max, 2_000);
        assert_eq!(d.global_max, 10_000);

        assert!(
            RateLimitConfig::parse(Some("maybe"), None, None, None, None, None, None, None)
                .is_err()
        );
        assert!(
            RateLimitConfig::parse(None, Some("0"), None, None, None, None, None, None).is_err()
        );
        assert!(
            RateLimitConfig::parse(None, Some("3601"), None, None, None, None, None, None).is_err()
        );
        assert!(
            RateLimitConfig::parse(None, None, Some("-5"), None, None, None, None, None).is_err()
        );
        assert!(
            RateLimitConfig::parse(None, None, None, None, None, None, Some("not-a-cidr"), None)
                .is_err()
        );
        // Multi-hop chain headers must never be trusted as single-IP ingress headers.
        assert!(
            RateLimitConfig::parse(
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                Some("X-Forwarded-For")
            )
            .is_err()
        );
        assert!(
            RateLimitConfig::parse(None, None, None, None, None, None, None, Some("Forwarded"))
                .is_err()
        );
        assert!(
            RateLimitConfig::parse(None, None, None, None, None, None, None, Some("X-Real-IP"))
                .is_ok()
        );
    }

    #[test]
    fn client_ip_ignores_untrusted_peers_and_duplicate_headers() {
        let cfg = RateLimitConfig::parse(
            None,
            None,
            None,
            None,
            None,
            None,
            Some("10.20.0.0/16, 203.0.113.9"),
            Some("X-Real-IP"),
        )
        .unwrap();
        let trusted_proxy_host = hostname::Hostname::for_test_proxies("10.0.0.0/8");

        // Trusted proxy sending a single valid IP header is accepted.
        let proxy_peer = Some(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)));
        let valid = hdrs(&[("x-real-ip", "198.51.100.42")]);
        assert_eq!(
            cfg.resolve_client_ip(proxy_peer, &valid, &trusted_proxy_host),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)))
        );

        // Untrusted peer spoofing X-Real-IP is ignored; peer IP is used instead.
        let attacker_peer = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77)));
        assert_eq!(
            cfg.resolve_client_ip(attacker_peer, &valid, &trusted_proxy_host),
            attacker_peer
        );

        // Duplicate X-Real-IP headers are rejected; fall back to peer IP.
        let dup = hdrs(&[("x-real-ip", "198.51.100.1"), ("x-real-ip", "198.51.100.2")]);
        assert_eq!(
            cfg.resolve_client_ip(proxy_peer, &dup, &trusted_proxy_host),
            proxy_peer
        );

        // Comma-separated chain in X-Real-IP is rejected; fall back to peer IP.
        let chain = hdrs(&[("x-real-ip", "198.51.100.1, 10.1.2.3")]);
        assert_eq!(
            cfg.resolve_client_ip(proxy_peer, &chain, &trusted_proxy_host),
            proxy_peer
        );

        // Without PROXY_TRUSTED_ADDRESSES, loopback peer is trusted for local reverse proxy.
        let no_proxies = hostname::Hostname::default();
        let loopback = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(
            cfg.resolve_client_ip(loopback, &valid, &no_proxies),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)))
        );
        assert_eq!(
            cfg.resolve_client_ip(attacker_peer, &valid, &no_proxies),
            attacker_peer
        );

        // Bypass CIDR check works for IPv4 and IPv4-mapped IPv6.
        assert!(cfg.is_bypassed(IpAddr::V4(Ipv4Addr::new(10, 20, 5, 6))));
        assert!(cfg.is_bypassed(IpAddr::V6(Ipv4Addr::new(203, 0, 113, 9).to_ipv6_mapped())));
        assert!(!cfg.is_bypassed(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))));
    }

    #[test]
    fn ipv6_buckets_by_slash_64_and_unwraps_ipv4_mapped() {
        let a = IpAddr::V6("2001:db8:abcd:12::1".parse::<Ipv6Addr>().unwrap());
        let b = IpAddr::V6(
            "2001:db8:abcd:12:ffff:eeee:dddd:cccc"
                .parse::<Ipv6Addr>()
                .unwrap(),
        );
        let c = IpAddr::V6("2001:db8:abcd:13::1".parse::<Ipv6Addr>().unwrap());
        assert_eq!(bucket_subject(Some(a)), bucket_subject(Some(b)));
        assert_ne!(bucket_subject(Some(a)), bucket_subject(Some(c)));

        let v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
        let mapped = IpAddr::V6(Ipv4Addr::new(198, 51, 100, 7).to_ipv6_mapped());
        assert_eq!(bucket_subject(Some(v4)), bucket_subject(Some(mapped)));

        // Loopback ::1 stays distinct from non-loopback ::/64.
        let lo = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let other = IpAddr::V6("::2".parse::<Ipv6Addr>().unwrap());
        assert_ne!(bucket_subject(Some(lo)), bucket_subject(Some(other)));
    }

    #[test]
    fn classifies_exempt_auth_and_general_routes() {
        let rid = Uuid::new_v4();
        assert_eq!(classify(&Method::GET, "/health"), Tier::Exempt);
        assert_eq!(classify(&Method::GET, "/v1/ops/metrics"), Tier::Exempt);

        assert_eq!(classify(&Method::POST, "/v1/login"), Tier::Auth);
        assert_eq!(classify(&Method::POST, "/browser/login"), Tier::Auth);
        assert_eq!(classify(&Method::POST, "/v1/public/onboarding"), Tier::Auth);
        assert_eq!(
            classify(
                &Method::POST,
                &format!("/realms/{rid}/protocol/openid-connect/token")
            ),
            Tier::Auth
        );
        assert_eq!(
            classify(
                &Method::POST,
                &format!("/realms/{rid}/protocol/openid-connect/ext/par/request")
            ),
            Tier::Auth
        );
        assert_eq!(
            classify(
                &Method::POST,
                &format!("/realms/{rid}/broker/corp/saml/acs")
            ),
            Tier::Auth
        );
        assert_eq!(
            classify(&Method::GET, &format!("/realms/{rid}/protocol/saml/sso")),
            Tier::Auth
        );
        assert_eq!(
            classify(
                &Method::GET,
                &format!("/realms/{rid}/protocol/docker-v2/auth")
            ),
            Tier::Auth
        );

        // Read-only discovery/JWKS/login form GET and unknown paths stay in General (still capped).
        assert_eq!(classify(&Method::GET, "/browser/login"), Tier::General);
        assert_eq!(
            classify(
                &Method::GET,
                &format!("/realms/{rid}/.well-known/openid-configuration")
            ),
            Tier::General
        );
        assert_eq!(classify(&Method::GET, "/nonexistent-probe"), Tier::General);
    }

    #[test]
    fn bucket_hash_is_domain_separated_and_32_bytes() {
        let secret = [0x42u8; 32];
        let h1 = bucket_hash(&secret, "ip_auth", b"client-a").unwrap();
        let h2 = bucket_hash(&secret, "ip_general", b"client-a").unwrap();
        let h3 = bucket_hash(&secret, "ip_auth", b"client-b").unwrap();
        assert_eq!(h1.len(), 32);
        assert_ne!(h1, h2);
        assert_ne!(h1, h3);
    }
}
