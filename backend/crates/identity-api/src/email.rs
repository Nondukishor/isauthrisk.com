//! Per-tenant email templates and email provider (GAP-EMAIL-TPL).
//!
//! Tenants can customize the five transactional templates (`verify_email`, `reset_password`,
//! `welcome`, `invite`, `mfa`) using an allowlisted variable set (`{{variable}}`) and configure
//! a per-tenant email provider (`smtp` with mandatory TLS or `api` over SSRF-guarded HTTPS) with
//! AES-256-GCM encrypted credentials bound to the tenant ID.
//!
//! Security boundaries:
//! - No arbitrary template code (`{{{`, `{%`, `<%`, `${` are rejected) and no raw HTML tags in
//!   template fields.
//! - Only variables allowlisted for the specific template kind are accepted.
//! - Every interpolated variable value and literal segment is HTML-escaped when rendering HTML,
//!   and stripped of CR/LF/NUL when rendering subjects.
//! - Per-tenant SMTP providers must use TLS (`smtps://` or `smtp://...?tls=required`), must not
//!   embed passwords in the URL, and are checked against private/loopback/link-local SSRF rules.
//! - Per-tenant API providers must pass `federation_net::remote_url` (`https://` only, SSRF-safe).
//! - Provider credentials are encrypted at rest with tenant-bound AAD and are never returned in
//!   API responses or recorded in audit events.

use crate::db::RowExt;
use crate::*;
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, Method, StatusCode},
};
use lettre::{
    Address, AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
    message::{Mailbox, MultiPart, SinglePart, header::ContentType},
    transport::smtp::{
        authentication::Credentials,
        client::{Certificate, Tls, TlsParameters},
    },
};
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Duration,
};

const MANAGE: &str = "admin:branding:manage";
const SMTP_TIMEOUT: Duration = Duration::from_secs(10);

fn invalid_msg(message: impl Into<String>) -> ApiError {
    (StatusCode::BAD_REQUEST, message.into())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum TemplateKind {
    VerifyEmail,
    ResetPassword,
    Welcome,
    Invite,
    Mfa,
}

pub(crate) const ALL_TEMPLATE_KINDS: [TemplateKind; 5] = [
    TemplateKind::VerifyEmail,
    TemplateKind::ResetPassword,
    TemplateKind::Welcome,
    TemplateKind::Invite,
    TemplateKind::Mfa,
];

impl TemplateKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::VerifyEmail => "verify_email",
            Self::ResetPassword => "reset_password",
            Self::Welcome => "welcome",
            Self::Invite => "invite",
            Self::Mfa => "mfa",
        }
    }

    pub(crate) fn parse(raw: &str) -> Result<Self, ApiError> {
        match raw.trim() {
            "verify_email" | "verify" => Ok(Self::VerifyEmail),
            "reset_password" | "reset" => Ok(Self::ResetPassword),
            "welcome" => Ok(Self::Welcome),
            "invite" | "invitation" => Ok(Self::Invite),
            "mfa" | "mfa_code" => Ok(Self::Mfa),
            _ => Err(invalid("unknown email template kind")),
        }
    }

    pub(crate) fn allowed_variables(self) -> &'static [&'static str] {
        match self {
            Self::VerifyEmail | Self::ResetPassword => {
                &["brand_name", "user_email", "action_url", "expires_minutes"]
            }
            Self::Welcome => &["brand_name", "user_email", "action_url"],
            Self::Invite => &[
                "brand_name",
                "user_email",
                "organization_name",
                "action_url",
                "expires_days",
            ],
            Self::Mfa => &["brand_name", "user_email", "code", "expires_minutes"],
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct TemplateSpec {
    pub(crate) enabled: bool,
    pub(crate) subject: String,
    pub(crate) intro: String,
    pub(crate) button_label: String,
    pub(crate) closing: String,
}

pub(crate) fn default_template(kind: TemplateKind) -> TemplateSpec {
    match kind {
        TemplateKind::VerifyEmail => TemplateSpec {
            enabled: true,
            subject: "Verify your email address".into(),
            intro: "Confirm your email address within {{expires_minutes}} minutes.".into(),
            button_label: "Verify email address".into(),
            closing: "If you did not request this, ignore this message.".into(),
        },
        TemplateKind::ResetPassword => TemplateSpec {
            enabled: true,
            subject: "Reset your password".into(),
            intro: "Someone asked to reset your password. Choose a new password within {{expires_minutes}} minutes.".into(),
            button_label: "Reset your password".into(),
            closing: "If this was not you, ignore this message; your password has not changed.".into(),
        },
        TemplateKind::Welcome => TemplateSpec {
            enabled: false,
            subject: "Welcome to {{brand_name}}".into(),
            intro: "Your email address ({{user_email}}) is now verified and your account is active.".into(),
            button_label: "Sign in".into(),
            closing: "If you did not create this account, contact your administrator.".into(),
        },
        TemplateKind::Invite => TemplateSpec {
            enabled: true,
            subject: "You have been invited".into(),
            intro: "You have been invited to join {{organization_name}}. Choose a password within {{expires_days}} days to activate your account.".into(),
            button_label: "Accept invitation".into(),
            closing: "If you were not expecting this invitation, ignore this message.".into(),
        },
        TemplateKind::Mfa => TemplateSpec {
            enabled: true,
            subject: "Your sign-in code".into(),
            intro: "Your sign-in code is {{code}}".into(),
            button_label: String::new(),
            closing: "It expires in {{expires_minutes}} minutes and works once. If you did not try to sign in, change your password.".into(),
        },
    }
}

pub(crate) fn html_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn validate_placeholders(field: &str, allowed: &[&str]) -> Result<Vec<String>, ApiError> {
    for forbidden in ["{{{", "}}}", "{%", "%}", "<%", "%>", "${"] {
        if field.contains(forbidden) {
            return Err(invalid(
                "arbitrary template code or unescaped interpolation is not allowed",
            ));
        }
    }
    let mut found = Vec::new();
    let mut rest = field;
    while let Some(open) = rest.find("{{") {
        if rest[..open].contains("}}") {
            return Err(invalid("unmatched closing template delimiter"));
        }
        let after_open = &rest[open + 2..];
        let Some(close) = after_open.find("}}") else {
            return Err(invalid("unclosed template variable placeholder"));
        };
        let raw_name = after_open[..close].trim();
        if raw_name.is_empty()
            || !raw_name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b == b'_')
        {
            return Err(invalid("invalid template variable syntax"));
        }
        if !allowed.contains(&raw_name) {
            return Err(invalid_msg(format!(
                "variable '{{{{{raw_name}}}}}' is not allowed in this template"
            )));
        }
        found.push(raw_name.to_owned());
        rest = &after_open[close + 2..];
    }
    if rest.contains("}}") {
        return Err(invalid("unmatched closing template delimiter"));
    }
    Ok(found)
}

fn check_single_line_text(value: &str, max_len: usize, label: &str) -> Result<String, ApiError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.chars().count() > max_len {
        return Err(invalid_msg(format!(
            "{label} must be between 1 and {max_len} characters"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(invalid_msg(format!(
            "{label} cannot contain control characters or newlines"
        )));
    }
    if trimmed.contains('<') || trimmed.contains('>') {
        return Err(invalid_msg(format!("{label} cannot contain raw HTML tags")));
    }
    Ok(trimmed.to_owned())
}

fn check_multiline_text(value: &str, max_len: usize, label: &str) -> Result<String, ApiError> {
    let normalized = value.replace("\r\n", "\n");
    let trimmed = normalized.trim();
    if trimmed.is_empty() || trimmed.chars().count() > max_len {
        return Err(invalid_msg(format!(
            "{label} must be between 1 and {max_len} characters"
        )));
    }
    if trimmed.chars().any(|c| c != '\n' && c.is_control()) {
        return Err(invalid_msg(format!(
            "{label} cannot contain control characters"
        )));
    }
    if trimmed.contains('<') || trimmed.contains('>') {
        return Err(invalid_msg(format!("{label} cannot contain raw HTML tags")));
    }
    Ok(trimmed.to_owned())
}

pub(crate) fn validate_template_spec(
    kind: TemplateKind,
    spec: &TemplateSpec,
) -> Result<TemplateSpec, ApiError> {
    let allowed = kind.allowed_variables();
    let subject = check_single_line_text(&spec.subject, 200, "subject")?;
    let intro = check_multiline_text(&spec.intro, 2000, "intro")?;
    let closing = check_multiline_text(&spec.closing, 1000, "closing")?;
    let button_label = if kind == TemplateKind::Mfa {
        if !spec.button_label.trim().is_empty() {
            return Err(invalid(
                "MFA code templates do not use a button label or clickable link",
            ));
        }
        String::new()
    } else {
        check_single_line_text(&spec.button_label, 80, "button_label")?
    };

    validate_placeholders(&subject, allowed)?;
    let intro_vars = validate_placeholders(&intro, allowed)?;
    validate_placeholders(&button_label, allowed)?;
    let closing_vars = validate_placeholders(&closing, allowed)?;

    if kind == TemplateKind::Mfa {
        if !intro_vars.iter().any(|v| v == "code") && !closing_vars.iter().any(|v| v == "code") {
            return Err(invalid(
                "MFA template must include {{code}} in the intro or closing text",
            ));
        }
        let combined = format!("{subject} {intro} {closing}").to_ascii_lowercase();
        if combined.contains("http://") || combined.contains("https://") {
            return Err(invalid("MFA code templates cannot contain URLs or links"));
        }
    }

    Ok(TemplateSpec {
        enabled: spec.enabled,
        subject,
        intro,
        button_label,
        closing,
    })
}

fn sanitize_var_value(value: &str, single_line: bool) -> String {
    value
        .chars()
        .map(|c| {
            if c == '\r' || c == '\0' || (single_line && c == '\n') || (c != '\n' && c.is_control())
            {
                ' '
            } else {
                c
            }
        })
        .collect()
}

fn interpolate_plain(template: &str, vars: &BTreeMap<&str, String>, single_line: bool) -> String {
    let mut out = String::with_capacity(template.len() + 32);
    let mut rest = template;
    while let Some(open) = rest.find("{{") {
        out.push_str(&rest[..open]);
        let after_open = &rest[open + 2..];
        let Some(close) = after_open.find("}}") else {
            out.push_str(&rest[open..]);
            return out;
        };
        let key = after_open[..close].trim();
        if let Some(val) = vars.get(key) {
            out.push_str(&sanitize_var_value(val, single_line));
        }
        rest = &after_open[close + 2..];
    }
    out.push_str(rest);
    if single_line {
        out.replace(['\r', '\n', '\0'], " ")
    } else {
        out
    }
}

fn interpolate_html(template: &str, vars: &BTreeMap<&str, String>, single_line: bool) -> String {
    let mut out = String::with_capacity(template.len() + 64);
    let mut rest = template;
    let push_escaped_literal = |buf: &mut String, segment: &str| {
        let escaped = html_escape(segment);
        if single_line {
            buf.push_str(&escaped);
        } else {
            buf.push_str(&escaped.replace('\n', "<br>"));
        }
    };
    while let Some(open) = rest.find("{{") {
        push_escaped_literal(&mut out, &rest[..open]);
        let after_open = &rest[open + 2..];
        let Some(close) = after_open.find("}}") else {
            push_escaped_literal(&mut out, &rest[open..]);
            return out;
        };
        let key = after_open[..close].trim();
        if let Some(val) = vars.get(key) {
            let clean = sanitize_var_value(val, true);
            out.push_str(&html_escape(&clean));
        }
        rest = &after_open[close + 2..];
    }
    push_escaped_literal(&mut out, rest);
    out
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct RenderedEmail {
    pub(crate) subject: String,
    pub(crate) text: String,
    pub(crate) html: String,
}

fn validate_action_url(url: &str) -> Result<&str, ApiError> {
    let trimmed = url.trim();
    if trimmed.is_empty()
        || trimmed.len() > 2048
        || trimmed.chars().any(char::is_control)
        || !(trimmed.starts_with("https://") || trimmed.starts_with("http://"))
    {
        return Err(invalid("invalid action URL"));
    }
    Ok(trimmed)
}

pub(crate) fn render_template(
    kind: TemplateKind,
    spec: &TemplateSpec,
    vars: &BTreeMap<&str, String>,
) -> Result<RenderedEmail, ApiError> {
    let subject = interpolate_plain(&spec.subject, vars, true);
    if kind == TemplateKind::Mfa {
        let code = sanitize_var_value(vars.get("code").map(String::as_str).unwrap_or(""), true);
        let default_mfa = default_template(TemplateKind::Mfa);
        let text = format!(
            "{}\n\n{}\n",
            interpolate_plain(&spec.intro, vars, false),
            interpolate_plain(&spec.closing, vars, false),
        );
        let html = if *spec == default_mfa {
            format!(
                "<!doctype html><html><body><p>Your sign-in code is</p><p style=\"font-size:24px;font-weight:700;letter-spacing:4px\">{}</p><p>{}</p></body></html>",
                html_escape(&code),
                interpolate_html(&spec.closing, vars, false),
            )
        } else {
            format!(
                "<!doctype html><html><body><p>{}</p><p style=\"font-size:24px;font-weight:700;letter-spacing:4px\">{}</p><p>{}</p></body></html>",
                interpolate_html(&spec.intro, vars, false),
                html_escape(&code),
                interpolate_html(&spec.closing, vars, false),
            )
        };
        return Ok(RenderedEmail {
            subject,
            text,
            html,
        });
    }

    let action_url = validate_action_url(vars.get("action_url").map(String::as_str).unwrap_or(""))?;
    let escaped_link = html_escape(action_url);
    let text = format!(
        "{}\n\n{}\n\n{}\n",
        interpolate_plain(&spec.intro, vars, false),
        action_url,
        interpolate_plain(&spec.closing, vars, false),
    );
    let html = format!(
        "<!doctype html><html><body><p>{}</p><p><a href=\"{}\">{}</a></p><p>If the button or link above does not work, copy and paste this URL into your browser:<br><a href=\"{}\">{}</a></p><p>{}</p></body></html>",
        interpolate_html(&spec.intro, vars, false),
        escaped_link,
        interpolate_html(&spec.button_label, vars, true),
        escaped_link,
        escaped_link,
        interpolate_html(&spec.closing, vars, false),
    );
    Ok(RenderedEmail {
        subject,
        text,
        html,
    })
}

fn provider_aad(tenant: Uuid) -> String {
    format!("identity-tenant-email-provider:v1:{tenant}")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ProviderKind {
    Smtp,
    Api,
}

impl ProviderKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Smtp => "smtp",
            Self::Api => "api",
        }
    }

    fn parse(raw: &str) -> Result<Self, ApiError> {
        match raw.trim() {
            "smtp" => Ok(Self::Smtp),
            "api" => Ok(Self::Api),
            _ => Err(invalid("provider kind must be smtp or api")),
        }
    }
}

fn private_v4(ip: Ipv4Addr) -> bool {
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.octets()[0] == 0
        || (ip.octets()[0] == 100 && (ip.octets()[1] & 0b1100_0000) == 64)
}

fn private_v6(ip: Ipv6Addr) -> bool {
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (ip.segments()[0] & 0xfe00) == 0xfc00
        || (ip.segments()[0] & 0xffc0) == 0xfe80
        || ip.to_ipv4_mapped().is_some_and(private_v4)
}

fn smtp_host_allowed(raw_host: &str) -> bool {
    let host = raw_host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty() {
        return false;
    }
    if federation_net::private_host_allowed(&host) {
        return true;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => !private_v4(v4),
            IpAddr::V6(v6) => !private_v6(v6),
        };
    }
    host.contains('.')
        && host != "localhost"
        && !host.ends_with(".localhost")
        && !host.ends_with(".local")
        && !host.ends_with(".internal")
}

/// Validates a per-tenant SMTP URL. Unlike the process-wide dev `SMTP_URL`, a per-tenant SMTP
/// provider MUST always require TLS (`smtps://` or `smtp://...?tls=required`), must never embed
/// a password in the URL, and must pass the SSRF host check.
pub(crate) fn validate_tenant_smtp_url(raw: &str) -> Result<url::Url, ApiError> {
    let trimmed = raw.trim();
    if !(8..=1024).contains(&trimmed.len()) || trimmed.chars().any(char::is_control) {
        return Err(invalid("invalid SMTP URL"));
    }
    let url = url::Url::parse(trimmed).map_err(|_| invalid("invalid SMTP URL"))?;
    if !matches!(url.scheme(), "smtp" | "smtps") {
        return Err(invalid("SMTP URL must use smtps:// or smtp://"));
    }
    if url.password().is_some() {
        return Err(invalid(
            "do not embed the password in smtp_url; pass it in credential",
        ));
    }
    if url.fragment().is_some() {
        return Err(invalid("SMTP URL cannot contain a fragment"));
    }
    for (key, value) in url.query_pairs() {
        if key != "tls" || value != "required" {
            return Err(invalid(
                "SMTP URL query parameters may only contain tls=required",
            ));
        }
    }
    let tls_required = url.scheme() == "smtps"
        || url
            .query_pairs()
            .any(|(k, v)| k == "tls" && v == "required");
    if !tls_required {
        return Err(invalid(
            "per-tenant SMTP provider must require TLS (use smtps:// or ?tls=required)",
        ));
    }
    let host = url
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| invalid("SMTP URL must include a host"))?;
    if !smtp_host_allowed(host) {
        return Err(invalid("SMTP host must be a public address"));
    }
    Ok(url)
}

pub(crate) fn validate_tenant_api_url(raw: &str) -> Result<reqwest::Url, ApiError> {
    let trimmed = raw.trim();
    if !(8..=1024).contains(&trimmed.len()) || trimmed.chars().any(char::is_control) {
        return Err(invalid("invalid API provider URL"));
    }
    federation_net::remote_url(trimmed)
        .map_err(|_| invalid("API provider URL must be a public HTTPS URL"))
}

fn validate_from_mailbox(
    from_address: &str,
    from_name: Option<&str>,
) -> Result<(String, Option<String>, Mailbox), ApiError> {
    let addr = from_address.trim().to_ascii_lowercase();
    if !flows::valid_email(&addr) || addr.contains(['<', '>', '"', '\r', '\n', '\0']) {
        return Err(invalid("enter a valid sender email address"));
    }
    let parsed_addr: Address = addr
        .parse()
        .map_err(|_| invalid("enter a valid sender email address"))?;
    let clean_name = match from_name.map(str::trim).filter(|s| !s.is_empty()) {
        Some(name) => {
            if name.chars().count() > 80
                || name.chars().any(char::is_control)
                || name.contains(['<', '>', '"'])
            {
                return Err(invalid(
                    "sender name must be at most 80 characters without angle brackets, quotes, or control characters",
                ));
            }
            Some(name.to_owned())
        }
        None => None,
    };
    let mailbox = Mailbox::new(clean_name.clone(), parsed_addr);
    Ok((addr, clean_name, mailbox))
}

fn validate_credential(raw: &str) -> Result<&str, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 || trimmed.chars().any(char::is_control) {
        return Err(invalid(
            "credential must be between 1 and 2048 characters without control characters",
        ));
    }
    Ok(trimmed)
}

fn build_lettre_message(
    from: Mailbox,
    to: &str,
    rendered: &RenderedEmail,
) -> Result<Message, ApiError> {
    if to.chars().any(char::is_control) || to.contains(['<', '>', '"']) {
        return Err(invalid("invalid recipient email address"));
    }
    let to_addr: Address = to
        .trim()
        .parse()
        .map_err(|_| invalid("invalid recipient email address"))?;
    Message::builder()
        .from(from)
        .to(Mailbox::new(None, to_addr))
        .subject(&rendered.subject)
        .multipart(
            MultiPart::alternative()
                .singlepart(
                    SinglePart::builder()
                        .header(ContentType::TEXT_PLAIN)
                        .body(rendered.text.clone()),
                )
                .singlepart(
                    SinglePart::builder()
                        .header(ContentType::TEXT_HTML)
                        .body(rendered.html.clone()),
                ),
        )
        .map_err(|_| invalid("invalid email message"))
}

fn build_tenant_smtp_transport(
    raw_url: &str,
    credential: &str,
) -> Result<(AsyncSmtpTransport<Tokio1Executor>, String), ApiError> {
    let url = validate_tenant_smtp_url(raw_url).map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "tenant email provider URL is invalid".into(),
        )
    })?;
    let host = url
        .host_str()
        .ok_or((
            StatusCode::SERVICE_UNAVAILABLE,
            "tenant email provider host is unavailable".into(),
        ))?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    let (username, password) = if !url.username().is_empty() {
        let decoded = urlencoding::decode(url.username())
            .map(|s| s.into_owned())
            .unwrap_or_else(|_| url.username().to_owned());
        (decoded, credential.to_owned())
    } else if let Some((u, p)) = credential.split_once(':') {
        (u.to_owned(), p.to_owned())
    } else {
        ("api".to_owned(), credential.to_owned())
    };
    let mut clean_url = url.clone();
    let _ = clean_url.set_username("");
    let mut builder = AsyncSmtpTransport::<Tokio1Executor>::from_url(clean_url.as_str())
        .map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "tenant SMTP transport could not be initialized".into(),
            )
        })?
        .credentials(Credentials::new(username, password))
        .timeout(Some(SMTP_TIMEOUT));
    if let Some(path) = env::var("SMTP_CA_CERT_PATH")
        .ok()
        .filter(|value| !value.trim().is_empty())
    {
        let pem = std::fs::read(path).map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "SMTP CA certificate is unavailable".into(),
            )
        })?;
        let root = Certificate::from_pem(&pem).map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "SMTP CA certificate is invalid".into(),
            )
        })?;
        let params = TlsParameters::builder(host.clone())
            .add_root_certificate(root)
            .build()
            .map_err(|_| {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "SMTP TLS parameters are invalid".into(),
                )
            })?;
        let tls = if url.scheme() == "smtps" {
            Tls::Wrapper(params)
        } else {
            Tls::Required(params)
        };
        builder = builder.tls(tls);
    }
    Ok((builder.build(), host))
}

pub(crate) enum PreparedEmail {
    Smtp {
        transport: AsyncSmtpTransport<Tokio1Executor>,
        message: Message,
        tenant_host: Option<String>,
    },
    Api {
        url: reqwest::Url,
        credential: String,
        from_address: String,
        from_name: Option<String>,
        to: String,
        rendered: RenderedEmail,
    },
}

impl PreparedEmail {
    pub(crate) async fn send(self) -> Result<(), ApiError> {
        match self {
            Self::Smtp {
                transport,
                message,
                tenant_host,
            } => {
                if let Some(host) = tenant_host
                    && !federation_net::private_host_allowed(&host)
                {
                    let resolved: Vec<_> = tokio::net::lookup_host((host.as_str(), 0))
                        .await
                        .map_err(|_| {
                            (
                                StatusCode::SERVICE_UNAVAILABLE,
                                "tenant SMTP host could not be resolved".into(),
                            )
                        })?
                        .collect();
                    if resolved.is_empty()
                        || resolved
                            .iter()
                            .any(|addr| !federation_net::is_public(addr.ip()))
                    {
                        return Err((
                            StatusCode::SERVICE_UNAVAILABLE,
                            "tenant SMTP host resolved to a non-public address".into(),
                        ));
                    }
                }
                transport.send(message).await.map(|_| ()).map_err(|error| {
                    eprintln!(
                        "{}",
                        serde_json::json!({
                            "event": "email.smtp_failed",
                            "smtp_status": error.status().map(|s| s.to_string()),
                            "tls": error.is_tls(),
                            "timeout": error.is_timeout(),
                            "permanent": error.is_permanent(),
                        })
                    );
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        "email could not be delivered; try again shortly".into(),
                    )
                })
            }
            Self::Api {
                url,
                credential,
                from_address,
                from_name,
                to,
                rendered,
            } => {
                let checked = federation_net::remote_url(url.as_str()).map_err(|_| {
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        "email API provider URL is not allowed".into(),
                    )
                })?;
                let response = federation_net::client()?
                    .post(checked)
                    .bearer_auth(credential)
                    .timeout(SMTP_TIMEOUT)
                    .json(&serde_json::json!({
                        "from": {
                            "email": from_address,
                            "name": from_name,
                        },
                        "to": [{ "email": to }],
                        "subject": rendered.subject,
                        "text": rendered.text,
                        "html": rendered.html,
                    }))
                    .send()
                    .await
                    .map_err(|_| {
                        (
                            StatusCode::SERVICE_UNAVAILABLE,
                            "email API provider could not be reached".into(),
                        )
                    })?;
                if !response.status().is_success() {
                    return Err((
                        StatusCode::SERVICE_UNAVAILABLE,
                        "email API provider rejected the message".into(),
                    ));
                }
                Ok(())
            }
        }
    }

    pub(crate) fn spawn(self, label: &'static str) {
        tokio::spawn(async move {
            if self.send().await.is_err() {
                eprintln!("email delivery failed: {label}");
            }
        });
    }
}

struct StoredProvider {
    kind: ProviderKind,
    enabled: bool,
    from_address: String,
    from_name: Option<String>,
    smtp_url: Option<String>,
    api_url: Option<String>,
    encrypted_credential: Vec<u8>,
}

async fn load_stored_provider(
    pool: &crate::db::DbPool,
    tenant: Uuid,
) -> Result<Option<StoredProvider>, ApiError> {
    let row = crate::db::raw(
        "SELECT kind, enabled, from_address, from_name, smtp_url, api_url, encrypted_credential \
         FROM tenant_email_providers WHERE tenant_id = $1",
    )
    .bind(tenant)
    .fetch_optional(pool)
    .await
    .map_err(db_error)?;
    let Some(row) = row else {
        return Ok(None);
    };
    Ok(Some(StoredProvider {
        kind: ProviderKind::parse(&row.col::<String>("kind").map_err(db_error)?)?,
        enabled: row.col("enabled").map_err(db_error)?,
        from_address: row.col("from_address").map_err(db_error)?,
        from_name: row.col("from_name").map_err(db_error)?,
        smtp_url: row.col("smtp_url").map_err(db_error)?,
        api_url: row.col("api_url").map_err(db_error)?,
        encrypted_credential: row.col("encrypted_credential").map_err(db_error)?,
    }))
}

fn prepare_from_stored(
    s: &AppState,
    tenant: Uuid,
    provider: &StoredProvider,
    to: &str,
    rendered: RenderedEmail,
) -> Result<PreparedEmail, ApiError> {
    let plaintext = s
        .oidc
        .open_bound(&provider_aad(tenant), &provider.encrypted_credential)
        .map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "tenant email provider credential could not be decrypted".into(),
            )
        })?;
    let credential = String::from_utf8(plaintext).map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "tenant email provider credential is invalid".into(),
        )
    })?;
    let (from_address, from_name, mailbox) =
        validate_from_mailbox(&provider.from_address, provider.from_name.as_deref())?;
    let to_trimmed = to.trim();
    if !flows::valid_email(to_trimmed) || to_trimmed.contains(['<', '>', '"', '\r', '\n', '\0']) {
        return Err(invalid("invalid email address"));
    }
    match provider.kind {
        ProviderKind::Smtp => {
            let raw_url = provider.smtp_url.as_deref().ok_or((
                StatusCode::SERVICE_UNAVAILABLE,
                "tenant SMTP URL is missing".into(),
            ))?;
            let (transport, host) = build_tenant_smtp_transport(raw_url, &credential)?;
            let message = build_lettre_message(mailbox, to_trimmed, &rendered)?;
            Ok(PreparedEmail::Smtp {
                transport,
                message,
                tenant_host: Some(host),
            })
        }
        ProviderKind::Api => {
            let raw_url = provider.api_url.as_deref().ok_or((
                StatusCode::SERVICE_UNAVAILABLE,
                "tenant API URL is missing".into(),
            ))?;
            let url = validate_tenant_api_url(raw_url).map_err(|_| {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "tenant email API URL is not allowed".into(),
                )
            })?;
            Ok(PreparedEmail::Api {
                url,
                credential,
                from_address,
                from_name,
                to: to_trimmed.to_owned(),
                rendered,
            })
        }
    }
}

pub(crate) async fn require_tenant_delivery(s: &AppState, tenant: Uuid) -> Result<(), ApiError> {
    if let Some(provider) = load_stored_provider(&s.pool, tenant).await?
        && provider.enabled
    {
        let dummy = RenderedEmail {
            subject: "check".into(),
            text: "check".into(),
            html: "<p>check</p>".into(),
        };
        prepare_from_stored(s, tenant, &provider, "check@example.test", dummy)?;
        return Ok(());
    }
    recovery::require_email_delivery()
}

pub(crate) async fn prepare_tenant_email(
    s: &AppState,
    tenant: Uuid,
    to: &str,
    rendered: RenderedEmail,
) -> Result<PreparedEmail, ApiError> {
    if let Some(provider) = load_stored_provider(&s.pool, tenant).await?
        && provider.enabled
    {
        return prepare_from_stored(s, tenant, &provider, to, rendered);
    }
    let (transport, from) = recovery::global_smtp()?;
    let message = build_lettre_message(from, to, &rendered)?;
    Ok(PreparedEmail::Smtp {
        transport,
        message,
        tenant_host: None,
    })
}

pub(crate) async fn load_template_spec(
    pool: &crate::db::DbPool,
    tenant: Uuid,
    kind: TemplateKind,
) -> Result<(bool, TemplateSpec), ApiError> {
    let row = crate::db::raw(
        "SELECT enabled, subject, intro, button_label, closing \
         FROM tenant_email_templates WHERE tenant_id = $1 AND template_kind = $2",
    )
    .bind(tenant)
    .bind(kind.as_str())
    .fetch_optional(pool)
    .await
    .map_err(db_error)?;
    let Some(row) = row else {
        return Ok((false, default_template(kind)));
    };
    Ok((
        true,
        TemplateSpec {
            enabled: row.col("enabled").map_err(db_error)?,
            subject: row.col("subject").map_err(db_error)?,
            intro: row.col("intro").map_err(db_error)?,
            button_label: row.col("button_label").map_err(db_error)?,
            closing: row.col("closing").map_err(db_error)?,
        },
    ))
}

pub(crate) async fn effective_template_spec(
    pool: &crate::db::DbPool,
    tenant: Uuid,
    kind: TemplateKind,
) -> Result<TemplateSpec, ApiError> {
    let (customized, spec) = load_template_spec(pool, tenant, kind).await?;
    if customized && spec.enabled {
        Ok(spec)
    } else {
        Ok(default_template(kind))
    }
}

pub(crate) async fn resolve_brand_name(
    pool: &crate::db::DbPool,
    tenant: Uuid,
    realm: Option<Uuid>,
) -> Result<String, ApiError> {
    crate::db::raw(
        "SELECT COALESCE(
            (SELECT b.brand_name FROM realm_login_branding b JOIN realms r ON r.id = b.realm_id
             WHERE r.tenant_id = $1 AND ($2::uuid IS NULL OR r.id = $2)
             ORDER BY (r.id = $2) DESC NULLS LAST, r.created_at ASC LIMIT 1),
            (SELECT w.name FROM buyer_workspaces w WHERE w.tenant_id = $1 ORDER BY w.created_at ASC LIMIT 1),
            'Identity'
        )",
    )
    .bind(tenant)
    .bind(realm)
    .fetch_scalar_one(pool)
    .await
    .map_err(db_error)
}

pub(crate) async fn render_for_tenant(
    pool: &crate::db::DbPool,
    tenant: Uuid,
    realm: Option<Uuid>,
    kind: TemplateKind,
    mut vars: BTreeMap<&'static str, String>,
) -> Result<RenderedEmail, ApiError> {
    if !vars.contains_key("brand_name") {
        let brand = resolve_brand_name(pool, tenant, realm).await?;
        vars.insert("brand_name", brand);
    }
    let spec = effective_template_spec(pool, tenant, kind).await?;
    render_template(kind, &spec, &vars)
}

pub(crate) async fn maybe_send_welcome(
    s: &AppState,
    (tenant, realm): (Uuid, Option<Uuid>),
    email: &str,
    return_location: &str,
) {
    let Ok((customized, spec)) = load_template_spec(&s.pool, tenant, TemplateKind::Welcome).await
    else {
        return;
    };
    if !customized || !spec.enabled {
        return;
    }
    let Ok(base) = federation_oidc::browser_base() else {
        return;
    };
    let action_url =
        if return_location.starts_with("http://") || return_location.starts_with("https://") {
            return_location.to_owned()
        } else {
            format!("{base}{return_location}")
        };
    let Ok(brand) = resolve_brand_name(&s.pool, tenant, realm).await else {
        return;
    };
    let vars = BTreeMap::from([
        ("brand_name", brand),
        ("user_email", email.to_owned()),
        ("action_url", action_url),
    ]);
    let Ok(rendered) = render_template(TemplateKind::Welcome, &spec, &vars) else {
        return;
    };
    if let Ok(prepared) = prepare_tenant_email(s, tenant, email, rendered).await {
        prepared.spawn("welcome email");
    }
}

// ---------------------------------------------------------------------------
// Buyer API handlers
// ---------------------------------------------------------------------------

#[derive(Serialize)]
pub(crate) struct EmailProviderView {
    pub(crate) configured: bool,
    pub(crate) kind: ProviderKind,
    pub(crate) enabled: bool,
    pub(crate) from_address: String,
    pub(crate) from_name: Option<String>,
    pub(crate) smtp_url: Option<String>,
    pub(crate) api_url: Option<String>,
    pub(crate) has_credential: bool,
    pub(crate) fallback_available: bool,
    pub(crate) updated_at: Option<String>,
}

async fn provider_view(
    pool: &crate::db::DbPool,
    tenant: Uuid,
) -> Result<EmailProviderView, ApiError> {
    let fallback_available = recovery::require_email_delivery().is_ok();
    let row = crate::db::raw(
        "SELECT kind, enabled, from_address, from_name, smtp_url, api_url, \
                to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"') AS updated_at \
         FROM tenant_email_providers WHERE tenant_id = $1",
    )
    .bind(tenant)
    .fetch_optional(pool)
    .await
    .map_err(db_error)?;
    let Some(row) = row else {
        return Ok(EmailProviderView {
            configured: false,
            kind: ProviderKind::Smtp,
            enabled: false,
            from_address: String::new(),
            from_name: None,
            smtp_url: None,
            api_url: None,
            has_credential: false,
            fallback_available,
            updated_at: None,
        });
    };
    Ok(EmailProviderView {
        configured: true,
        kind: ProviderKind::parse(&row.col::<String>("kind").map_err(db_error)?)?,
        enabled: row.col("enabled").map_err(db_error)?,
        from_address: row.col("from_address").map_err(db_error)?,
        from_name: row.col("from_name").map_err(db_error)?,
        smtp_url: row.col("smtp_url").map_err(db_error)?,
        api_url: row.col("api_url").map_err(db_error)?,
        has_credential: true,
        fallback_available,
        updated_at: Some(row.col("updated_at").map_err(db_error)?),
    })
}

pub(crate) async fn get_provider(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Json<EmailProviderView>, ApiError> {
    let c = buyer::owner(&s, &headers, &method, realm, MANAGE).await?;
    Ok(Json(provider_view(&s.pool, c.tenant).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UpsertEmailProvider {
    pub(crate) kind: ProviderKind,
    #[serde(default = "default_true")]
    pub(crate) enabled: bool,
    pub(crate) from_address: String,
    #[serde(default)]
    pub(crate) from_name: Option<String>,
    #[serde(default)]
    pub(crate) smtp_url: Option<String>,
    #[serde(default)]
    pub(crate) api_url: Option<String>,
    #[serde(default)]
    pub(crate) credential: Option<String>,
}

fn default_true() -> bool {
    true
}

pub(crate) async fn put_provider(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
    Json(req): Json<UpsertEmailProvider>,
) -> Result<Json<EmailProviderView>, ApiError> {
    let c = buyer::owner(&s, &headers, &method, realm, MANAGE).await?;
    let (from_address, from_name, _) =
        validate_from_mailbox(&req.from_address, req.from_name.as_deref())?;
    let (smtp_url, api_url) = match req.kind {
        ProviderKind::Smtp => {
            if req.api_url.as_deref().is_some_and(|u| !u.trim().is_empty()) {
                return Err(invalid("api_url must be omitted when kind is smtp"));
            }
            let raw = req
                .smtp_url
                .as_deref()
                .ok_or_else(|| invalid("smtp_url is required when kind is smtp"))?;
            let validated = validate_tenant_smtp_url(raw)?;
            (Some(validated.to_string()), None)
        }
        ProviderKind::Api => {
            if req
                .smtp_url
                .as_deref()
                .is_some_and(|u| !u.trim().is_empty())
            {
                return Err(invalid("smtp_url must be omitted when kind is api"));
            }
            let raw = req
                .api_url
                .as_deref()
                .ok_or_else(|| invalid("api_url is required when kind is api"))?;
            let validated = validate_tenant_api_url(raw)?;
            (None, Some(validated.to_string()))
        }
    };

    let tx = s.pool.begin().await.map_err(db_error)?;
    let existing = crate::db::raw(
        "SELECT kind, encrypted_credential FROM tenant_email_providers WHERE tenant_id = $1 FOR UPDATE",
    )
    .bind(c.tenant)
    .fetch_optional(&tx)
    .await
    .map_err(db_error)?;

    let (encrypted_credential, credential_rotated) =
        match req.credential.as_deref().filter(|v| !v.trim().is_empty()) {
            Some(raw) => {
                let clean = validate_credential(raw)?;
                let sealed = s
                    .oidc
                    .seal_bound(&provider_aad(c.tenant), clean.as_bytes())?;
                (sealed, true)
            }
            None => {
                let Some(row) = existing else {
                    return Err(invalid(
                        "credential is required when configuring an email provider",
                    ));
                };
                let prev_kind = ProviderKind::parse(&row.col::<String>("kind").map_err(db_error)?)?;
                if prev_kind != req.kind {
                    return Err(invalid(
                        "credential is required when switching email provider kind",
                    ));
                }
                (
                    row.col::<Vec<u8>>("encrypted_credential")
                        .map_err(db_error)?,
                    false,
                )
            }
        };

    crate::db::raw(
        "INSERT INTO tenant_email_providers(tenant_id, kind, enabled, from_address, from_name, smtp_url, api_url, encrypted_credential) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
         ON CONFLICT (tenant_id) DO UPDATE SET \
             kind = EXCLUDED.kind, \
             enabled = EXCLUDED.enabled, \
             from_address = EXCLUDED.from_address, \
             from_name = EXCLUDED.from_name, \
             smtp_url = EXCLUDED.smtp_url, \
             api_url = EXCLUDED.api_url, \
             encrypted_credential = EXCLUDED.encrypted_credential, \
             updated_at = now()",
    )
    .bind(c.tenant)
    .bind(req.kind.as_str())
    .bind(req.enabled)
    .bind(&from_address)
    .bind(&from_name)
    .bind(&smtp_url)
    .bind(&api_url)
    .bind(&encrypted_credential)
    .execute(&tx)
    .await
    .map_err(db_error)?;

    audit_user(
        &tx,
        c.tenant,
        c.user,
        "tenant.email_provider.updated",
        c.tenant,
        serde_json::json!({
            "realm_id": realm,
            "kind": req.kind.as_str(),
            "enabled": req.enabled,
            "from_address": from_address,
            "from_name": from_name,
            "smtp_url": smtp_url,
            "api_url": api_url,
            "credential_rotated": credential_rotated,
        }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(Json(provider_view(&s.pool, c.tenant).await?))
}

pub(crate) async fn delete_provider(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let c = buyer::owner(&s, &headers, &method, realm, MANAGE).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let deleted = crate::db::raw("DELETE FROM tenant_email_providers WHERE tenant_id = $1")
        .bind(c.tenant)
        .execute(&tx)
        .await
        .map_err(db_error)?;
    if deleted > 0 {
        audit_user(
            &tx,
            c.tenant,
            c.user,
            "tenant.email_provider.deleted",
            c.tenant,
            serde_json::json!({ "realm_id": realm }),
        )
        .await?;
    }
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TestEmailProviderRequest {
    pub(crate) to: String,
}

pub(crate) async fn test_provider(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
    Json(req): Json<TestEmailProviderRequest>,
) -> Result<StatusCode, ApiError> {
    let c = buyer::owner(&s, &headers, &method, realm, MANAGE).await?;
    let to = req.to.trim().to_ascii_lowercase();
    if !flows::valid_email(&to) || to.contains(['<', '>', '"', '\r', '\n', '\0']) {
        return Err(invalid("enter a valid recipient email address"));
    }
    let provider = load_stored_provider(&s.pool, c.tenant)
        .await?
        .ok_or_else(|| invalid("configure a tenant email provider before sending a test"))?;
    let brand = resolve_brand_name(&s.pool, c.tenant, Some(realm)).await?;
    let rendered = RenderedEmail {
        subject: format!("Test email from {brand}"),
        text: format!(
            "This is a test email from {brand} ({}) to verify your tenant email provider configuration.\n",
            provider.kind.as_str()
        ),
        html: format!(
            "<!doctype html><html><body><p>This is a test email from <strong>{}</strong> ({}) to verify your tenant email provider configuration.</p></body></html>",
            html_escape(&brand),
            html_escape(provider.kind.as_str())
        ),
    };
    let prepared = prepare_from_stored(&s, c.tenant, &provider, &to, rendered)?;
    prepared.send().await?;

    let tx = s.pool.begin().await.map_err(db_error)?;
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "tenant.email_provider.tested",
        c.tenant,
        serde_json::json!({
            "realm_id": realm,
            "kind": provider.kind.as_str(),
            "to": to,
        }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
pub(crate) struct EmailTemplateView {
    pub(crate) kind: TemplateKind,
    pub(crate) customized: bool,
    pub(crate) enabled: bool,
    pub(crate) subject: String,
    pub(crate) intro: String,
    pub(crate) button_label: String,
    pub(crate) closing: String,
    pub(crate) allowed_variables: &'static [&'static str],
    pub(crate) updated_at: Option<String>,
}

async fn template_view(
    pool: &crate::db::DbPool,
    tenant: Uuid,
    kind: TemplateKind,
) -> Result<EmailTemplateView, ApiError> {
    let row = crate::db::raw(
        "SELECT enabled, subject, intro, button_label, closing, \
                to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"') AS updated_at \
         FROM tenant_email_templates WHERE tenant_id = $1 AND template_kind = $2",
    )
    .bind(tenant)
    .bind(kind.as_str())
    .fetch_optional(pool)
    .await
    .map_err(db_error)?;
    if let Some(row) = row {
        Ok(EmailTemplateView {
            kind,
            customized: true,
            enabled: row.col("enabled").map_err(db_error)?,
            subject: row.col("subject").map_err(db_error)?,
            intro: row.col("intro").map_err(db_error)?,
            button_label: row.col("button_label").map_err(db_error)?,
            closing: row.col("closing").map_err(db_error)?,
            allowed_variables: kind.allowed_variables(),
            updated_at: Some(row.col("updated_at").map_err(db_error)?),
        })
    } else {
        let def = default_template(kind);
        Ok(EmailTemplateView {
            kind,
            customized: false,
            enabled: def.enabled,
            subject: def.subject,
            intro: def.intro,
            button_label: def.button_label,
            closing: def.closing,
            allowed_variables: kind.allowed_variables(),
            updated_at: None,
        })
    }
}

pub(crate) async fn list_templates(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Json<Vec<EmailTemplateView>>, ApiError> {
    let c = buyer::owner(&s, &headers, &method, realm, MANAGE).await?;
    let mut out = Vec::with_capacity(ALL_TEMPLATE_KINDS.len());
    for kind in ALL_TEMPLATE_KINDS {
        out.push(template_view(&s.pool, c.tenant, kind).await?);
    }
    Ok(Json(out))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UpsertEmailTemplate {
    #[serde(default = "default_true")]
    pub(crate) enabled: bool,
    pub(crate) subject: String,
    pub(crate) intro: String,
    #[serde(default)]
    pub(crate) button_label: String,
    pub(crate) closing: String,
}

pub(crate) async fn put_template(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, raw_kind)): Path<(Uuid, String)>,
    Json(req): Json<UpsertEmailTemplate>,
) -> Result<Json<EmailTemplateView>, ApiError> {
    let c = buyer::owner(&s, &headers, &method, realm, MANAGE).await?;
    let kind = TemplateKind::parse(&raw_kind)?;
    let validated = validate_template_spec(
        kind,
        &TemplateSpec {
            enabled: req.enabled,
            subject: req.subject,
            intro: req.intro,
            button_label: req.button_label,
            closing: req.closing,
        },
    )?;

    let tx = s.pool.begin().await.map_err(db_error)?;
    crate::db::raw(
        "INSERT INTO tenant_email_templates(tenant_id, template_kind, enabled, subject, intro, button_label, closing) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) \
         ON CONFLICT (tenant_id, template_kind) DO UPDATE SET \
             enabled = EXCLUDED.enabled, \
             subject = EXCLUDED.subject, \
             intro = EXCLUDED.intro, \
             button_label = EXCLUDED.button_label, \
             closing = EXCLUDED.closing, \
             updated_at = now()",
    )
    .bind(c.tenant)
    .bind(kind.as_str())
    .bind(validated.enabled)
    .bind(&validated.subject)
    .bind(&validated.intro)
    .bind(&validated.button_label)
    .bind(&validated.closing)
    .execute(&tx)
    .await
    .map_err(db_error)?;

    audit_user(
        &tx,
        c.tenant,
        c.user,
        "tenant.email_template.updated",
        c.tenant,
        serde_json::json!({
            "realm_id": realm,
            "template_kind": kind.as_str(),
            "enabled": validated.enabled,
            "subject": validated.subject,
        }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(Json(template_view(&s.pool, c.tenant, kind).await?))
}

pub(crate) async fn reset_template(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, raw_kind)): Path<(Uuid, String)>,
) -> Result<Json<EmailTemplateView>, ApiError> {
    let c = buyer::owner(&s, &headers, &method, realm, MANAGE).await?;
    let kind = TemplateKind::parse(&raw_kind)?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    crate::db::raw(
        "DELETE FROM tenant_email_templates WHERE tenant_id = $1 AND template_kind = $2",
    )
    .bind(c.tenant)
    .bind(kind.as_str())
    .execute(&tx)
    .await
    .map_err(db_error)?;
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "tenant.email_template.reset",
        c.tenant,
        serde_json::json!({
            "realm_id": realm,
            "template_kind": kind.as_str(),
        }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(Json(template_view(&s.pool, c.tenant, kind).await?))
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PreviewEmailTemplateRequest {
    pub(crate) subject: Option<String>,
    pub(crate) intro: Option<String>,
    pub(crate) button_label: Option<String>,
    pub(crate) closing: Option<String>,
    #[serde(default)]
    pub(crate) variables: BTreeMap<String, String>,
}

#[derive(Serialize)]
pub(crate) struct EmailTemplatePreview {
    pub(crate) kind: TemplateKind,
    pub(crate) subject: String,
    pub(crate) text: String,
    pub(crate) html: String,
}

fn sample_variables(
    kind: TemplateKind,
    brand_name: String,
    base: &str,
    recipient: Option<&str>,
    overrides: &BTreeMap<String, String>,
) -> Result<BTreeMap<&'static str, String>, ApiError> {
    let allowed = kind.allowed_variables();
    for (key, value) in overrides {
        if !allowed.contains(&key.as_str()) {
            return Err(invalid_msg(format!(
                "variable '{key}' is not allowed for this template"
            )));
        }
        if value.len() > 512 {
            return Err(invalid("sample variable value is too long"));
        }
    }
    let email = recipient.unwrap_or("alex@example.com").to_owned();
    let mut vars = BTreeMap::from([
        ("brand_name", brand_name),
        ("user_email", email),
        ("expires_minutes", "30".into()),
        ("expires_days", "7".into()),
        ("organization_name", "Example Organization".into()),
        ("code", "482910".into()),
    ]);
    let action_url = match kind {
        TemplateKind::VerifyEmail => {
            format!(
                "{base}/browser/verify-email?key=0000000000000000000000000000000000000000000000000000000000000000"
            )
        }
        TemplateKind::ResetPassword | TemplateKind::Invite => {
            format!(
                "{base}/browser/reset-password/confirm?key=0000000000000000000000000000000000000000000000000000000000000000"
            )
        }
        TemplateKind::Welcome => format!("{base}/login"),
        TemplateKind::Mfa => {
            vars.insert("expires_minutes", "5".into());
            String::new()
        }
    };
    if !action_url.is_empty() {
        vars.insert("action_url", action_url);
    }
    for &allowed_key in allowed {
        if let Some(override_val) = overrides.get(allowed_key) {
            vars.insert(allowed_key, override_val.clone());
        }
    }
    Ok(vars)
}

async fn resolve_draft_or_stored_spec(
    pool: &crate::db::DbPool,
    tenant: Uuid,
    kind: TemplateKind,
    subject: Option<String>,
    intro: Option<String>,
    button_label: Option<String>,
    closing: Option<String>,
) -> Result<TemplateSpec, ApiError> {
    let (_, stored) = load_template_spec(pool, tenant, kind).await?;
    let merged = TemplateSpec {
        enabled: true,
        subject: subject.unwrap_or(stored.subject),
        intro: intro.unwrap_or(stored.intro),
        button_label: button_label.unwrap_or(stored.button_label),
        closing: closing.unwrap_or(stored.closing),
    };
    validate_template_spec(kind, &merged)
}

pub(crate) async fn preview_template(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, raw_kind)): Path<(Uuid, String)>,
    Json(req): Json<PreviewEmailTemplateRequest>,
) -> Result<Json<EmailTemplatePreview>, ApiError> {
    let c = buyer::owner(&s, &headers, &method, realm, MANAGE).await?;
    let kind = TemplateKind::parse(&raw_kind)?;
    let spec = resolve_draft_or_stored_spec(
        &s.pool,
        c.tenant,
        kind,
        req.subject,
        req.intro,
        req.button_label,
        req.closing,
    )
    .await?;
    let brand = resolve_brand_name(&s.pool, c.tenant, Some(realm)).await?;
    let base = federation_oidc::browser_base().unwrap_or_else(|_| s.oidc.issuer_base.clone());
    let vars = sample_variables(kind, brand, &base, None, &req.variables)?;
    let rendered = render_template(kind, &spec, &vars)?;
    Ok(Json(EmailTemplatePreview {
        kind,
        subject: rendered.subject,
        text: rendered.text,
        html: rendered.html,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TestSendTemplateRequest {
    pub(crate) to: String,
    pub(crate) subject: Option<String>,
    pub(crate) intro: Option<String>,
    pub(crate) button_label: Option<String>,
    pub(crate) closing: Option<String>,
    #[serde(default)]
    pub(crate) variables: BTreeMap<String, String>,
}

pub(crate) async fn test_send_template(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, raw_kind)): Path<(Uuid, String)>,
    Json(req): Json<TestSendTemplateRequest>,
) -> Result<StatusCode, ApiError> {
    let c = buyer::owner(&s, &headers, &method, realm, MANAGE).await?;
    let kind = TemplateKind::parse(&raw_kind)?;
    let to = req.to.trim().to_ascii_lowercase();
    if !flows::valid_email(&to) || to.contains(['<', '>', '"', '\r', '\n', '\0']) {
        return Err(invalid("enter a valid recipient email address"));
    }
    let spec = resolve_draft_or_stored_spec(
        &s.pool,
        c.tenant,
        kind,
        req.subject,
        req.intro,
        req.button_label,
        req.closing,
    )
    .await?;
    let brand = resolve_brand_name(&s.pool, c.tenant, Some(realm)).await?;
    let base = federation_oidc::browser_base().unwrap_or_else(|_| s.oidc.issuer_base.clone());
    let vars = sample_variables(kind, brand, &base, Some(&to), &req.variables)?;
    let rendered = render_template(kind, &spec, &vars)?;
    let prepared = prepare_tenant_email(&s, c.tenant, &to, rendered).await?;
    prepared.send().await?;

    let tx = s.pool.begin().await.map_err(db_error)?;
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "tenant.email_template.test_sent",
        c.tenant,
        serde_json::json!({
            "realm_id": realm,
            "template_kind": kind.as_str(),
            "to": to,
        }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_template_validation_enforces_allowlist_and_rejects_code_or_html() {
        let valid = TemplateSpec {
            enabled: true,
            subject: "[{{brand_name}}] Verify {{user_email}}".into(),
            intro: "Hello {{user_email}}, verify within {{expires_minutes}} minutes.".into(),
            button_label: "Verify for {{brand_name}}".into(),
            closing: "Direct link: {{action_url}}".into(),
        };
        assert!(validate_template_spec(TemplateKind::VerifyEmail, &valid).is_ok());

        for bad_subject in [
            "Hello {{unknown_var}}",
            "Hello {{{brand_name}}}",
            "Hello {% if admin %}yes{% endif %}",
            "Hello <% code %>",
            "Hello ${brand_name}",
            "Hello {{brand_name",
            "Hello brand_name}}",
            "Hello <script>alert(1)</script>",
            "Subject\r\nBcc: attacker@example.com",
        ] {
            let mut spec = valid.clone();
            spec.subject = bad_subject.into();
            assert!(
                validate_template_spec(TemplateKind::VerifyEmail, &spec).is_err(),
                "expected subject rejection for: {bad_subject}"
            );
        }

        // MFA templates must include {{code}} and forbid links or button labels.
        let mfa_missing_code = TemplateSpec {
            enabled: true,
            subject: "Code for {{brand_name}}".into(),
            intro: "Enter your code.".into(),
            button_label: String::new(),
            closing: "Expires in {{expires_minutes}} minutes.".into(),
        };
        assert!(validate_template_spec(TemplateKind::Mfa, &mfa_missing_code).is_err());

        let mfa_with_link = TemplateSpec {
            enabled: true,
            subject: "Code".into(),
            intro: "Code {{code}} at https://phish.example.test".into(),
            button_label: String::new(),
            closing: "Expires soon.".into(),
        };
        assert!(validate_template_spec(TemplateKind::Mfa, &mfa_with_link).is_err());
    }

    #[test]
    fn email_template_rendering_escapes_html_and_strips_header_newlines() {
        let spec = validate_template_spec(
            TemplateKind::Invite,
            &TemplateSpec {
                enabled: true,
                subject: "Invited to {{organization_name}} on {{brand_name}}".into(),
                intro: "Join {{organization_name}} as {{user_email}}.".into(),
                button_label: "Join {{organization_name}}".into(),
                closing: "Expires in {{expires_days}} days.".into(),
            },
        )
        .unwrap();
        let vars = BTreeMap::from([
            ("brand_name", "Acme\r\nBcc: spy@example.test".to_owned()),
            ("user_email", "alice@example.test".to_owned()),
            (
                "organization_name",
                "<script>alert(\"xss\")</script>".to_owned(),
            ),
            (
                "action_url",
                "https://identity.example.test/browser/reset-password/confirm?key=abc&x=1"
                    .to_owned(),
            ),
            ("expires_days", "7".to_owned()),
        ]);
        let rendered = render_template(TemplateKind::Invite, &spec, &vars).unwrap();
        assert!(!rendered.subject.contains('\r') && !rendered.subject.contains('\n'));
        assert!(!rendered.html.contains("<script>"));
        assert!(
            rendered
                .html
                .contains("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;")
        );
        assert!(rendered.html.contains(
            "href=\"https://identity.example.test/browser/reset-password/confirm?key=abc&amp;x=1\""
        ));
    }

    #[test]
    fn email_provider_validation_requires_tls_and_blocks_ssrf_and_url_passwords() {
        assert!(validate_tenant_smtp_url("smtps://smtp.example.com:465").is_ok());
        assert!(validate_tenant_smtp_url("smtp://smtp.example.com:587?tls=required").is_ok());
        assert!(validate_tenant_smtp_url("smtps://user@smtp.example.com:465").is_ok());

        for bad_smtp in [
            "smtp://smtp.example.com:587",
            "smtp://smtp.example.com:25?tls=opportunistic",
            "smtp://127.0.0.1:1025",
            "smtps://127.0.0.1:465",
            "smtps://169.254.169.254:465",
            "smtps://10.0.0.5:465",
            "smtps://user:secret@smtp.example.com:465",
            "https://smtp.example.com:465",
        ] {
            assert!(
                validate_tenant_smtp_url(bad_smtp).is_err(),
                "expected SMTP URL rejection for: {bad_smtp}"
            );
        }

        assert!(validate_tenant_api_url("https://api.mail.example.com/v1/send").is_ok());
        for bad_api in [
            "http://api.mail.example.com/v1/send",
            "https://127.0.0.1/v1/send",
            "https://169.254.169.254/latest/meta-data",
            "https://user:pass@api.mail.example.com/v1/send",
        ] {
            assert!(
                validate_tenant_api_url(bad_api).is_err(),
                "expected API URL rejection for: {bad_api}"
            );
        }
    }
}
