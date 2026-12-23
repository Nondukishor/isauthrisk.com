//! Pluggable Bot Protection & Adaptive Risk Gate for login, signup, and password recovery.
//!
//! Supports:
//! - Cloudflare Turnstile (`RISK_GATE_PROVIDER=turnstile`)
//! - hCaptcha (`RISK_GATE_PROVIDER=hcaptcha`)
//! - Custom HTTPS risk-scoring webhook (`RISK_GATE_PROVIDER=webhook`, SSRF-guarded)
//!
//! Fail-closed by default when enabled (`RISK_GATE_FAIL_OPEN=false`).

use crate::*;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum RiskProvider {
    Disabled,
    Turnstile {
        secret: String,
    },
    HCaptcha {
        secret: String,
    },
    Webhook {
        url: String,
        secret: Option<String>,
        max_risk_score: u8,
    },
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
pub(crate) struct RiskGateConfig {
    pub provider: RiskProvider,
    pub fail_open: bool,
    pub timeout_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(dead_code)]
pub(crate) enum RiskDecision {
    Allow,
    Challenge,
    Deny,
}

impl RiskGateConfig {
    #[allow(dead_code)]
    pub(crate) fn from_env() -> Self {
        let provider_name = env::var("RISK_GATE_PROVIDER")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        let fail_open = env::var("RISK_GATE_FAIL_OPEN")
            .ok()
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);
        let timeout_ms = env::var("RISK_GATE_TIMEOUT_MS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(2000)
            .clamp(200, 10_000);

        let provider = match provider_name.as_str() {
            "turnstile" => match env::var("RISK_GATE_SECRET")
                .ok()
                .filter(|s| !s.trim().is_empty())
            {
                Some(secret) => RiskProvider::Turnstile { secret },
                None => RiskProvider::Disabled,
            },
            "hcaptcha" => match env::var("RISK_GATE_SECRET")
                .ok()
                .filter(|s| !s.trim().is_empty())
            {
                Some(secret) => RiskProvider::HCaptcha { secret },
                None => RiskProvider::Disabled,
            },
            "webhook" => {
                let url = env::var("RISK_GATE_WEBHOOK_URL").unwrap_or_default();
                if validate_webhook_url(&url).is_ok() {
                    let max_risk_score = env::var("RISK_GATE_MAX_SCORE")
                        .ok()
                        .and_then(|v| v.trim().parse::<u8>().ok())
                        .unwrap_or(70)
                        .min(100);
                    RiskProvider::Webhook {
                        url,
                        secret: env::var("RISK_GATE_SECRET")
                            .ok()
                            .filter(|s| !s.trim().is_empty()),
                        max_risk_score,
                    }
                } else {
                    RiskProvider::Disabled
                }
            }
            _ => RiskProvider::Disabled,
        };

        Self {
            provider,
            fail_open,
            timeout_ms,
        }
    }
}

/// Validates that a custom risk webhook URL is strictly HTTPS and not targeting loopback/private hosts.
#[allow(dead_code)]
pub(crate) fn validate_webhook_url(raw: &str) -> Result<(), &'static str> {
    let trimmed = raw.trim();
    if !trimmed.starts_with("https://") || trimmed.len() > 512 {
        return Err("risk webhook must be a valid https:// URL");
    }
    let after_scheme = &trimmed["https://".len()..];
    let host = after_scheme
        .split(['/', ':', '?'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if host.is_empty()
        || host == "localhost"
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host == "127.0.0.1"
        || host == "::1"
        || host == "169.254.169.254"
        || host.starts_with("10.")
        || host.starts_with("192.168.")
    {
        return Err("risk webhook host is not permitted");
    }
    Ok(())
}

/// Evaluates a risk score against the configured threshold (`0..=100`).
#[allow(dead_code)]
pub(crate) fn evaluate_risk_score(score: u8, max_allowed: u8) -> RiskDecision {
    if score <= max_allowed {
        RiskDecision::Allow
    } else if score < 90 {
        RiskDecision::Challenge
    } else {
        RiskDecision::Deny
    }
}

/// Validates a bot-challenge token format before making any outbound verification request.
#[allow(dead_code)]
pub(crate) fn validate_challenge_token(token: Option<&str>) -> Result<&str, ApiError> {
    let Some(t) = token.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err((StatusCode::FORBIDDEN, "bot_challenge_required".into()));
    };
    if t.len() > 4096 || t.chars().any(char::is_control) {
        return Err((
            StatusCode::BAD_REQUEST,
            "invalid_bot_challenge_token".into(),
        ));
    }
    Ok(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webhook_url_enforces_https_and_rejects_private_targets() {
        assert!(validate_webhook_url("https://risk.example.com/v1/evaluate").is_ok());
        assert!(validate_webhook_url("http://risk.example.com/v1/evaluate").is_err());
        assert!(validate_webhook_url("https://169.254.169.254/latest/meta-data").is_err());
        assert!(validate_webhook_url("https://localhost/risk").is_err());
        assert!(validate_webhook_url("https://10.0.0.5/risk").is_err());
    }

    #[test]
    fn risk_score_thresholds_and_token_checks_fail_closed() {
        assert_eq!(evaluate_risk_score(20, 70), RiskDecision::Allow);
        assert_eq!(evaluate_risk_score(70, 70), RiskDecision::Allow);
        assert_eq!(evaluate_risk_score(75, 70), RiskDecision::Challenge);
        assert_eq!(evaluate_risk_score(95, 70), RiskDecision::Deny);

        assert_eq!(
            validate_challenge_token(None).unwrap_err().0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            validate_challenge_token(Some("   ")).unwrap_err().0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            validate_challenge_token(Some("bad\ntoken")).unwrap_err().0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            validate_challenge_token(Some("valid_token_123")).unwrap(),
            "valid_token_123"
        );
    }
}
