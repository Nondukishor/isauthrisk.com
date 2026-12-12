//! Keycloak hostname v2 options.
//!
//! - `OIDC_ISSUER_BASE` is the frontend URL (Keycloak `hostname`). The issuer and the
//!   browser-facing endpoints always use it; the server is always hostname-strict.
//! - `HOSTNAME_BACKCHANNEL_DYNAMIC=true` (Keycloak `hostname-backchannel-dynamic`) lets the
//!   server-to-server endpoints follow the URL a trusted proxy reports for the request.
//! - `PROXY_HEADERS=forwarded|xforwarded` and `PROXY_TRUSTED_ADDRESSES` (Keycloak `proxy-headers`
//!   and `proxy-trusted-addresses`) name the headers and the peers allowed to send them. Headers
//!   from any other peer are ignored. Unlike Keycloak, the bare `Host` header is never used and a
//!   forwarded URL needs both a host and a protocol.
//! - `HOSTNAME_ADMIN` (Keycloak `hostname-admin`) is the admin console origin. It is accepted for
//!   console API requests only, never for end-user browser flows.
use crate::*;
use axum::extract::{ConnectInfo, Request};
use axum::http::{HeaderName, HeaderValue, header::ORIGIN};
use axum::middleware::Next;
use axum::response::Response;
use ipnet::IpNet;
use std::net::{IpAddr, SocketAddr};

/// Set only by [`layer`], which first removes any copy a client sent.
pub(crate) const BACKCHANNEL_ORIGIN: HeaderName =
    HeaderName::from_static("x-identity-backchannel-origin");

#[derive(Clone, Copy, Debug, PartialEq)]
enum ProxyHeaders {
    Forwarded,
    XForwarded,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Hostname {
    backchannel_dynamic: bool,
    proxy: Option<ProxyHeaders>,
    trusted: Vec<IpNet>,
    admin_origin: Option<String>,
}

impl Hostname {
    pub(crate) fn from_env() -> Result<Self, String> {
        let get = |key: &str| env::var(key).ok().filter(|v| !v.trim().is_empty());
        Self::parse(
            get("HOSTNAME_BACKCHANNEL_DYNAMIC").as_deref(),
            get("PROXY_HEADERS").as_deref(),
            get("PROXY_TRUSTED_ADDRESSES").as_deref(),
            get("HOSTNAME_ADMIN").as_deref(),
        )
    }

    fn parse(
        dynamic: Option<&str>,
        proxy: Option<&str>,
        trusted: Option<&str>,
        admin: Option<&str>,
    ) -> Result<Self, String> {
        let backchannel_dynamic = match dynamic {
            None | Some("false") => false,
            Some("true") => true,
            _ => return Err("HOSTNAME_BACKCHANNEL_DYNAMIC must be true or false".into()),
        };
        let proxy = match proxy {
            None => None,
            Some("forwarded") => Some(ProxyHeaders::Forwarded),
            Some("xforwarded") => Some(ProxyHeaders::XForwarded),
            _ => return Err("PROXY_HEADERS must be forwarded or xforwarded".into()),
        };
        let trusted = trusted
            .unwrap_or("")
            .split(',')
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(|x| {
                x.parse::<IpNet>()
                    .or_else(|_| x.parse::<IpAddr>().map(IpNet::from))
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| "PROXY_TRUSTED_ADDRESSES must list IP addresses or CIDR ranges")?;
        if proxy.is_some() != !trusted.is_empty() {
            return Err("PROXY_HEADERS and PROXY_TRUSTED_ADDRESSES must be set together".into());
        }
        if backchannel_dynamic && proxy.is_none() {
            return Err("HOSTNAME_BACKCHANNEL_DYNAMIC requires PROXY_HEADERS".into());
        }
        let admin_origin = admin
            .map(|value| {
                origin(value)
                    .filter(|o| o.starts_with("https://") || o.starts_with("http://localhost"))
                    .ok_or("HOSTNAME_ADMIN must be an HTTPS origin")
            })
            .transpose()?;
        Ok(Self {
            backchannel_dynamic,
            proxy,
            trusted,
            admin_origin,
        })
    }

    /// True when the request `Origin` is the configured admin console origin.
    pub(crate) fn admin_origin_ok(&self, headers: &HeaderMap) -> bool {
        let sent = headers.get(ORIGIN).and_then(|v| v.to_str().ok());
        matches!((&self.admin_origin, sent), (Some(admin), Some(sent)) if admin == sent)
    }

    /// True when explicit trusted proxy peers are configured via `PROXY_TRUSTED_ADDRESSES`.
    pub(crate) fn has_trusted_proxies(&self) -> bool {
        !self.trusted.is_empty()
    }

    /// True when `peer` matches an entry in `PROXY_TRUSTED_ADDRESSES`.
    pub(crate) fn is_trusted_proxy(&self, peer: IpAddr) -> bool {
        self.trusted.iter().any(|net| net.contains(&peer))
    }

    #[cfg(test)]
    pub(crate) fn for_test_proxies(trusted: &str) -> Self {
        Self::parse(None, Some("xforwarded"), Some(trusted), None).expect("valid test proxies")
    }

    /// The origin a trusted proxy reports for this request, when backchannel URLs are dynamic.
    fn backchannel_origin(&self, peer: Option<IpAddr>, headers: &HeaderMap) -> Option<String> {
        if !self.backchannel_dynamic {
            return None;
        }
        let peer = peer?;
        if !self.trusted.iter().any(|net| net.contains(&peer)) {
            return None;
        }
        let (proto, host, port) = match self.proxy? {
            ProxyHeaders::Forwarded => {
                let element = first(headers, "forwarded")?;
                let mut proto = None;
                let mut host = None;
                for pair in element.split(';') {
                    let (key, value) = pair.split_once('=')?;
                    let value = value.trim().trim_matches('"').to_owned();
                    match key.trim().to_ascii_lowercase().as_str() {
                        "proto" => proto = Some(value),
                        "host" => host = Some(value),
                        _ => {}
                    }
                }
                (proto?, host?, None)
            }
            ProxyHeaders::XForwarded => (
                first(headers, "x-forwarded-proto")?,
                first(headers, "x-forwarded-host")?,
                first(headers, "x-forwarded-port"),
            ),
        };
        if proto != "https" && proto != "http" {
            return None;
        }
        let mut url = url::Url::parse(&format!("{proto}://{host}")).ok()?;
        if let Some(port) = port {
            url.set_port(Some(port.parse().ok()?)).ok()?;
        }
        origin(url.as_str())
    }
}

/// First comma-separated element of a header: the hop nearest the client.
fn first(headers: &HeaderMap, name: &str) -> Option<String> {
    let value = headers.get(name)?.to_str().ok()?;
    let element = value.split(',').next()?.trim();
    (!element.is_empty()).then(|| element.to_owned())
}

/// Canonical `scheme://host[:port]` for a bare HTTP(S) origin; anything with credentials, a
/// path, a query or a fragment is refused.
fn origin(value: &str) -> Option<String> {
    let url = url::Url::parse(value).ok()?;
    let ok = matches!(url.scheme(), "http" | "https")
        && url.host_str().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none();
    ok.then(|| url.origin().ascii_serialization())
}

/// Replaces any client-sent [`BACKCHANNEL_ORIGIN`] with the trusted-proxy origin, if any.
pub(crate) async fn layer(State(s): State<Shared>, mut request: Request, next: Next) -> Response {
    request.headers_mut().remove(&BACKCHANNEL_ORIGIN);
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip());
    if let Some(origin) = s.oidc.hostname.backchannel_origin(peer, request.headers())
        && let Ok(value) = HeaderValue::from_str(&origin)
    {
        request.headers_mut().insert(BACKCHANNEL_ORIGIN, value);
    }
    next.run(request).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(*k, HeaderValue::from_str(v).unwrap());
        }
        h
    }
    fn dynamic(mode: &str) -> Hostname {
        Hostname::parse(
            Some("true"),
            Some(mode),
            Some("10.0.0.0/8, 127.0.0.1"),
            None,
        )
        .unwrap()
    }
    const PROXY: Option<IpAddr> = Some(IpAddr::V4(std::net::Ipv4Addr::new(10, 1, 2, 3)));
    const OTHER: Option<IpAddr> = Some(IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 9)));

    #[test]
    fn config_rejects_incoherent_options() {
        assert!(Hostname::parse(None, None, None, None).is_ok());
        assert!(Hostname::parse(Some("yes"), None, None, None).is_err());
        assert!(Hostname::parse(Some("true"), None, None, None).is_err());
        assert!(Hostname::parse(None, Some("xforwarded"), None, None).is_err());
        assert!(Hostname::parse(None, None, Some("127.0.0.1"), None).is_err());
        assert!(Hostname::parse(None, Some("both"), Some("127.0.0.1"), None).is_err());
        assert!(Hostname::parse(None, Some("forwarded"), Some("not-an-ip"), None).is_err());
        assert!(Hostname::parse(None, None, None, Some("http://admin.example")).is_err());
        assert!(Hostname::parse(None, None, None, Some("https://admin.example/console")).is_err());
        assert!(Hostname::parse(None, None, None, Some("https://u:p@admin.example")).is_err());
        assert!(Hostname::parse(None, None, None, Some("https://admin.example")).is_ok());
    }

    #[test]
    fn xforwarded_from_trusted_peer() {
        let h = dynamic("xforwarded");
        let sent = headers(&[
            ("x-forwarded-proto", "http"),
            ("x-forwarded-host", "Identity-Internal:8080, evil.example"),
        ]);
        assert_eq!(
            h.backchannel_origin(PROXY, &sent).as_deref(),
            Some("http://identity-internal:8080")
        );
        let with_port = headers(&[
            ("x-forwarded-proto", "https"),
            ("x-forwarded-host", "backchannel.example"),
            ("x-forwarded-port", "8443"),
        ]);
        assert_eq!(
            h.backchannel_origin(PROXY, &with_port).as_deref(),
            Some("https://backchannel.example:8443")
        );
    }

    #[test]
    fn forwarded_from_trusted_peer() {
        let h = dynamic("forwarded");
        let sent = headers(&[(
            "forwarded",
            "for=10.0.0.5;Proto=https;host=\"api.internal\", host=evil.example;proto=https",
        )]);
        assert_eq!(
            h.backchannel_origin(PROXY, &sent).as_deref(),
            Some("https://api.internal")
        );
        // The X-Forwarded-* family is ignored in forwarded mode.
        let wrong = headers(&[("x-forwarded-proto", "https"), ("x-forwarded-host", "a.b")]);
        assert_eq!(h.backchannel_origin(PROXY, &wrong), None);
    }

    #[test]
    fn untrusted_or_malformed_headers_are_ignored() {
        let h = dynamic("xforwarded");
        let good = headers(&[
            ("x-forwarded-proto", "https"),
            ("x-forwarded-host", "a.example"),
        ]);
        assert_eq!(h.backchannel_origin(OTHER, &good), None);
        assert_eq!(h.backchannel_origin(None, &good), None);
        for (proto, host) in [
            ("https", "a.example/realms/x"),
            ("https", "user@a.example"),
            ("https", "a.example?q=1"),
            ("https", "a.example#f"),
            ("javascript", "a.example"),
            ("https", ""),
        ] {
            let bad = headers(&[("x-forwarded-proto", proto), ("x-forwarded-host", host)]);
            assert_eq!(h.backchannel_origin(PROXY, &bad), None, "{proto} {host}");
        }
        let missing_proto = headers(&[("x-forwarded-host", "a.example")]);
        assert_eq!(h.backchannel_origin(PROXY, &missing_proto), None);
        let bad_port = headers(&[
            ("x-forwarded-proto", "https"),
            ("x-forwarded-host", "a.example"),
            ("x-forwarded-port", "99999"),
        ]);
        assert_eq!(h.backchannel_origin(PROXY, &bad_port), None);
        let off = Hostname::parse(None, Some("xforwarded"), Some("10.0.0.0/8"), None).unwrap();
        assert_eq!(off.backchannel_origin(PROXY, &good), None);
    }

    #[test]
    fn admin_origin_matches_exactly() {
        let h = Hostname::parse(None, None, None, Some("https://Admin.example/")).unwrap();
        assert!(h.admin_origin_ok(&headers(&[("origin", "https://admin.example")])));
        assert!(!h.admin_origin_ok(&headers(&[("origin", "https://admin.example.evil")])));
        assert!(!h.admin_origin_ok(&HeaderMap::new()));
        assert!(
            !Hostname::default().admin_origin_ok(&headers(&[("origin", "https://admin.example")]))
        );
    }
}
