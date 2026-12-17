//! Open dynamic client registration (RFC 7591) for the Projects MCP connector.
//! See docs/design/open-dcr.md for the rules and the threat analysis.
//!
//! Registrations are stateless: the client_id is the registration itself,
//! sealed with the connector key and bound to this resource, so nothing is
//! stored per client and registrations survive container restarts. Client
//! metadata is never fetched: only `client_name` and `redirect_uris` are kept.
use std::{
    collections::{HashMap, VecDeque},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::{Host, Url};

use super::{Broker, URL_SAFE_NO_PAD, goal_page::escape, no_store, projects_connector};
use crate::{
    backup_job::storage::{encryption_key, seal, unseal},
    hosted::json_response,
};
use base64::Engine as _;

pub(super) const PATH: &str = "/oauth/register";
const PREFIX: &str = "dcr1.";
const MAX_REDIRECTS: usize = 4;
const MAX_REDIRECT_LEN: usize = 256;
const MAX_NAME_CHARS: usize = 64;
const MAX_CLIENT_ID: usize = 1400;
const WINDOW: Duration = Duration::from_secs(60);
const GLOBAL_PER_WINDOW: usize = 30;
const PER_IP_PER_WINDOW: usize = 5;
const MAX_TRACKED_IPS: usize = 1024;
const UNNAMED: &str = "Unnamed app";

#[derive(Default)]
pub(super) struct Limits {
    global: VecDeque<Instant>,
    by_ip: HashMap<String, VecDeque<Instant>>,
}

impl Limits {
    fn admit(&mut self, ip: &str, now: Instant) -> bool {
        let fresh = |times: &mut VecDeque<Instant>| {
            while times
                .front()
                .is_some_and(|time| now.duration_since(*time) >= WINDOW)
            {
                times.pop_front();
            }
        };
        fresh(&mut self.global);
        self.by_ip.retain(|_, times| {
            fresh(times);
            !times.is_empty()
        });
        if self.global.len() >= GLOBAL_PER_WINDOW
            || (!self.by_ip.contains_key(ip) && self.by_ip.len() >= MAX_TRACKED_IPS)
            || self
                .by_ip
                .get(ip)
                .is_some_and(|times| times.len() >= PER_IP_PER_WINDOW)
        {
            return false;
        }
        self.global.push_back(now);
        self.by_ip.entry(ip.to_owned()).or_default().push_back(now);
        true
    }
}

#[derive(Deserialize, Serialize)]
pub(super) struct Registration {
    pub(super) client_name: String,
    pub(super) redirect_uris: Vec<String>,
    issued: u64,
}

/// Open registration needs the connector key that seals client IDs; it is the
/// same condition under which Projects issues renewable connector grants.
pub(super) fn enabled(broker: &Broker) -> bool {
    projects_connector::key_path(broker).is_some()
}

fn aad(broker: &Broker) -> Vec<u8> {
    serde_json::to_vec(&("projects-mcp-dcr-v1", broker.resource.as_str()))
        .expect("string tuple is serializable")
}

impl Registration {
    pub(super) fn decode(broker: &Broker, id: &str) -> Option<Self> {
        let sealed = id.strip_prefix(PREFIX)?;
        if id.len() > MAX_CLIENT_ID {
            return None;
        }
        let key = encryption_key(&projects_connector::key_path(broker)?).ok()?;
        let mut bytes = URL_SAFE_NO_PAD.decode(sealed).ok()?;
        let plain = unseal(&key, &aad(broker), &mut bytes).ok()?;
        let registration: Self = serde_json::from_slice(plain).ok()?;
        registration
            .redirect_uris
            .iter()
            .all(|uri| canonical(uri).is_some())
            .then_some(registration)
    }

    fn encode(&self, broker: &Broker) -> Option<String> {
        let key = encryption_key(&projects_connector::key_path(broker)?).ok()?;
        let sealed = seal(&key, &aad(broker), serde_json::to_vec(self).ok()?).ok()?;
        Some(format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(sealed)))
    }

    /// Exact string equality, except that an HTTP loopback redirect may use
    /// any port at request time (RFC 8252 section 7.3). Scheme, host, path and
    /// query must still match exactly, and the request must be canonical.
    pub(super) fn allows(&self, redirect: &str) -> bool {
        if self.redirect_uris.iter().any(|uri| uri == redirect) {
            return true;
        }
        let Some(requested) = loopback_origin_free(redirect) else {
            return false;
        };
        self.redirect_uris
            .iter()
            .filter_map(|uri| loopback_origin_free(uri))
            .any(|uri| uri == requested)
    }
}

/// A redirect URI in the one form Projects accepts: it must already be the
/// WHATWG serialization of itself (so uppercase hosts, default ports,
/// backslashes, dot segments, raw Unicode and percent-encoded hosts are
/// refused rather than normalized), with no fragment, userinfo or wildcard.
/// HTTPS needs a DNS name; plain HTTP is only for loopback.
pub(super) fn canonical(uri: &str) -> Option<Url> {
    if uri.len() > MAX_REDIRECT_LEN
        || uri
            .bytes()
            .any(|byte| !byte.is_ascii_graphic() || b"#*\\".contains(&byte))
    {
        return None;
    }
    let url = Url::parse(uri).ok()?;
    if url.as_str() != uri
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port() == Some(0)
    {
        return None;
    }
    let allowed = match (url.scheme(), url.host()?) {
        ("https", Host::Domain(name)) => {
            name.contains('.')
                && !name.ends_with('.')
                && !name.split('.').any(str::is_empty)
                && name != "localhost"
                && !name.ends_with(".localhost")
        }
        ("http", Host::Ipv4(ip)) => ip == std::net::Ipv4Addr::LOCALHOST,
        ("http", Host::Ipv6(ip)) => ip == std::net::Ipv6Addr::LOCALHOST,
        ("http", Host::Domain(name)) => name == "localhost",
        _ => false,
    };
    allowed.then_some(url)
}

fn loopback_origin_free(uri: &str) -> Option<String> {
    let mut url = canonical(uri)?;
    if url.scheme() != "http" {
        return None;
    }
    url.set_port(None).ok()?;
    Some(url.into())
}

/// The consent notice for a dynamically registered client: its self-chosen
/// name as plain text, labelled unverified, and where the browser goes next.
pub(super) fn consent_notice(broker: &Broker, client: &str, redirect: &str) -> String {
    let Some(registration) = Registration::decode(broker, client) else {
        return String::new();
    };
    let Some(url) = canonical(redirect) else {
        return String::new();
    };
    let host = url.host_str().unwrap_or_default();
    let destination = if url.scheme() == "http" {
        format!(
            "<strong class=\"redirect-host\">{}</strong> (an app on this device)",
            escape(&match url.port() {
                Some(port) => format!("{host}:{port}"),
                None => host.to_owned(),
            })
        )
    } else {
        format!("<strong class=\"redirect-host\">{}</strong>", escape(host))
    };
    format!(
        r#"<section class="client-notice" aria-label="App requesting access"><p><span class="eyebrow">Unverified app</span> The app calls itself “{}”. Projects has not verified this name.</p><p>After you choose, you return to {destination}. Continue only if you expect to be sent there.</p></section>"#,
        escape(&registration.client_name)
    )
}

fn problem(code: &str, description: &str) -> Response {
    let mut response = json_response(json!({"error":code,"error_description":description}));
    *response.status_mut() = StatusCode::BAD_REQUEST;
    no_store(response)
}

fn listed(body: &Value, field: &str, allowed: &[&str]) -> bool {
    match body.get(field) {
        None | Some(Value::Null) => true,
        Some(Value::Array(values)) => values
            .iter()
            .all(|value| value.as_str().is_some_and(|value| allowed.contains(&value))),
        _ => false,
    }
}

pub(super) async fn register(
    State(broker): State<std::sync::Arc<Broker>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !enabled(&broker) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let json_body = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("application/json"));
    let Some(body) = json_body
        .then(|| serde_json::from_slice::<Value>(&body).ok())
        .flatten()
        .filter(Value::is_object)
    else {
        return problem(
            "invalid_client_metadata",
            "Send a JSON object as application/json.",
        );
    };
    let Some(uris) = body["redirect_uris"]
        .as_array()
        .filter(|uris| (1..=MAX_REDIRECTS).contains(&uris.len()))
    else {
        return problem(
            "invalid_redirect_uri",
            "redirect_uris must list 1 to 4 URIs.",
        );
    };
    let mut redirect_uris = Vec::with_capacity(uris.len());
    for uri in uris {
        match uri.as_str().filter(|uri| canonical(uri).is_some()) {
            Some(uri) if !redirect_uris.iter().any(|seen| seen == uri) => {
                redirect_uris.push(uri.to_owned())
            }
            _ => {
                return problem(
                    "invalid_redirect_uri",
                    "Each redirect URI must be a canonical https URI with a DNS host, or http://127.0.0.1, http://[::1] or http://localhost, with no fragment, userinfo or wildcard, at most 256 characters, and listed once.",
                );
            }
        }
    }
    if !listed(
        &body,
        "grant_types",
        &["authorization_code", "refresh_token"],
    ) || !listed(&body, "response_types", &["code"])
    {
        return problem(
            "invalid_client_metadata",
            "Only the authorization_code and refresh_token grants with response_type code are supported.",
        );
    }
    let client_name = match &body["client_name"] {
        Value::Null => UNNAMED.to_owned(),
        Value::String(name) => {
            let name: String = name
                .chars()
                .filter(|c| !c.is_control())
                .collect::<String>()
                .trim()
                .to_owned();
            if name.chars().count() > MAX_NAME_CHARS {
                return problem(
                    "invalid_client_metadata",
                    "client_name must be at most 64 characters.",
                );
            }
            if name.is_empty() {
                UNNAMED.to_owned()
            } else {
                name
            }
        }
        _ => {
            return problem("invalid_client_metadata", "client_name must be a string.");
        }
    };
    let ip = headers
        .get("cf-connecting-ip")
        .and_then(|value| value.to_str().ok())
        .filter(|value| value.len() <= 64)
        .unwrap_or("unknown")
        .to_owned();
    if !broker
        .store
        .lock()
        .await
        .registrations
        .admit(&ip, Instant::now())
    {
        let mut response = super::error(StatusCode::TOO_MANY_REQUESTS, "temporarily_unavailable");
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, header::HeaderValue::from_static("60"));
        return response;
    }
    let issued = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_secs());
    let registration = Registration {
        client_name,
        redirect_uris,
        issued,
    };
    let Some(client_id) = registration
        .encode(&broker)
        .filter(|id| id.len() <= MAX_CLIENT_ID)
    else {
        return problem(
            "invalid_client_metadata",
            "The registration is too large. Use fewer or shorter redirect URIs.",
        );
    };
    // RFC 7591 section 3.2.1: the server may replace requested values. Every
    // client is public and authenticates with PKCE alone, so no secret is
    // issued whatever token_endpoint_auth_method was asked for.
    let mut response = json_response(json!({
        "client_id": client_id,
        "client_id_issued_at": registration.issued,
        "client_name": registration.client_name,
        "redirect_uris": registration.redirect_uris,
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    }));
    *response.status_mut() = StatusCode::CREATED;
    no_store(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_canonical_https_and_loopback_redirects_are_accepted() {
        for good in [
            "https://agent.meta.ai/api/hatch/oauth/callback",
            "https://claude.ai/api/mcp/auth_callback",
            "https://chatgpt.com/connector_platform_oauth_redirect",
            "https://example.com:8443/cb?x=1",
            "https://xn--80ak6aa92e.com/cb",
            "http://127.0.0.1/callback",
            "http://127.0.0.1:53682/callback",
            "http://[::1]:8080/callback",
            "http://localhost:3334/oauth/callback",
        ] {
            assert!(canonical(good).is_some(), "{good}");
        }
        for bad in [
            "http://evil.example/cb",
            "https://Example.com/cb",
            "https://example.com:443/cb",
            "https://example.com/cb#",
            "https://example.com/cb#x",
            "https://user@example.com/cb",
            "https://user:pw@example.com/cb",
            "https://*.example.com/cb",
            "https://example.com/*",
            "https://example.com\\@evil.com/cb",
            "https://example.com/a/../cb",
            "https://example.com",
            "https://exa%6Dple.com/cb",
            "https://exаmple.com/cb",
            "https://example.com./cb",
            "https://localhost/cb",
            "https://127.0.0.1/cb",
            "https://example/cb",
            "http://127.0.0.2/cb",
            "http://127.0.0.1:0/cb",
            "http://127.0.0.1:80/cb",
            "http://[::1]:x/cb",
            "http://LOCALHOST/cb",
            "https://example.com/c b",
            "javascript:alert(1)",
            "com.example.app:/callback",
        ] {
            assert!(canonical(bad).is_none(), "{bad}");
        }
        assert!(canonical(&format!("https://example.com/{}", "a".repeat(240))).is_none());
    }

    #[test]
    fn loopback_ports_vary_but_nothing_else_does() {
        let registration = Registration {
            client_name: "CLI".into(),
            redirect_uris: vec![
                "http://127.0.0.1:1234/callback".into(),
                "https://app.example.com/cb".into(),
            ],
            issued: 0,
        };
        assert!(registration.allows("http://127.0.0.1:1234/callback"));
        assert!(registration.allows("http://127.0.0.1:61000/callback"));
        assert!(registration.allows("http://127.0.0.1/callback"));
        assert!(!registration.allows("http://localhost:61000/callback"));
        assert!(!registration.allows("http://[::1]:61000/callback"));
        assert!(!registration.allows("http://127.0.0.1:61000/callback/"));
        assert!(!registration.allows("http://127.0.0.1:61000/callback?x=1"));
        assert!(!registration.allows("http://127.0.0.1:61000/%63allback"));
        assert!(!registration.allows("https://app.example.com:8443/cb"));
        assert!(!registration.allows("https://APP.example.com/cb"));
    }

    #[test]
    fn registration_limits_are_per_address_and_global() {
        let mut limits = Limits::default();
        let now = Instant::now();
        for _ in 0..PER_IP_PER_WINDOW {
            assert!(limits.admit("a", now));
        }
        assert!(!limits.admit("a", now));
        assert!(limits.admit("a", now + WINDOW));
        let mut limits = Limits::default();
        for n in 0..GLOBAL_PER_WINDOW {
            assert!(limits.admit(&n.to_string(), now));
        }
        assert!(!limits.admit("fresh", now));
    }
}
