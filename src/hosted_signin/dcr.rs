//! Open dynamic client registration (RFC 7591) for the Projects MCP connector.
//! See docs/design/open-dcr.md for the rules and the threat analysis.
//!
//! Registrations are stateless: the client_id is the registration itself,
//! sealed with the connector key and bound to this resource, so nothing is
//! stored per client and registrations survive container restarts. Client
//! metadata is never fetched: only `client_name` and `redirect_uris` are kept.
use std::{
    collections::HashMap,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use axum::{
    body::Bytes,
    extract::State,
    http::{header, HeaderMap, StatusCode},
    response::Response,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use url::{Host, Url};

use super::{goal_page::escape, no_store, projects_connector, Broker, URL_SAFE_NO_PAD};
use crate::{
    backup_job::storage::{encryption_key, seal, unseal},
    hosted::json_response,
};
use base64::Engine as _;

pub(super) const PATH: &str = "/oauth/register";
const PREFIX: &str = "dcr1.";
const MAX_REDIRECTS: usize = 5;
const MAX_REDIRECT_LEN: usize = 512;
const MAX_NAME_CHARS: usize = 80;
// The sealed client_id travels in the /oauth/authorize query, which is capped
// at 4096 bytes alongside the redirect, challenge, state and resource.
const MAX_CLIENT_ID: usize = 1400;
const WINDOW: Duration = Duration::from_secs(3600);
const GLOBAL_PER_WINDOW: usize = 200;
const PER_IP_PER_WINDOW: usize = 10;

/// Fixed-window registration limits per client address and across the
/// container, as in Collective's issuer. A restart resets the window.
#[derive(Default)]
pub(super) struct Limits {
    start: Option<Instant>,
    all: usize,
    by_ip: HashMap<String, usize>,
}

impl Limits {
    /// Admits one registration, or returns the seconds until the window resets.
    fn admit(&mut self, ip: &str, now: Instant) -> Result<(), u64> {
        let start = *self.start.get_or_insert(now);
        if now.duration_since(start) >= WINDOW {
            *self = Self {
                start: Some(now),
                ..Self::default()
            };
        }
        let start = self.start.unwrap_or(now);
        let used = self.by_ip.get(ip).copied().unwrap_or(0);
        if used >= PER_IP_PER_WINDOW || self.all >= GLOBAL_PER_WINDOW {
            return Err((WINDOW - now.duration_since(start)).as_secs().max(1));
        }
        self.by_ip.insert(ip.to_owned(), used + 1);
        self.all += 1;
        Ok(())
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
        ("https", Host::Domain(name)) => url.port().is_none() && public_host(name),
        ("http", Host::Ipv4(ip)) => ip == std::net::Ipv4Addr::LOCALHOST,
        ("http", Host::Ipv6(ip)) => ip == std::net::Ipv6Addr::LOCALHOST,
        ("http", Host::Domain(name)) => name == "localhost",
        _ => false,
    };
    allowed.then_some(url)
}

/// A public DNS name in lowercase letter-digit-hyphen form with at least two
/// labels: no punycode (`xn--`) label, no numeric top-level label and no
/// `localhost`.
fn public_host(name: &str) -> bool {
    let labels: Vec<&str> = name.split('.').collect();
    labels.len() >= 2
        && labels.iter().all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
                && !label.starts_with("xn--")
        })
        && !labels[labels.len() - 1].bytes().all(|b| b.is_ascii_digit())
        && labels[labels.len() - 1] != "localhost"
}

/// This server's own host and its subdomains can't be registered as
/// redirects, so a code is never sent back into Projects itself.
fn reserved(broker: &Broker, url: &Url) -> bool {
    let Some(own) = Url::parse(&broker.issuer)
        .ok()
        .and_then(|issuer| issuer.host_str().map(str::to_owned))
    else {
        return false;
    };
    url.host_str()
        .is_some_and(|host| host == own || host.ends_with(&format!(".{own}")))
}

/// The exact origin (`scheme://host[:port]`) the browser is sent to after
/// consent, for the consent page's `form-action`. Only DCR clients get one.
pub(super) fn redirect_origin(broker: &Broker, client: &str, redirect: &str) -> Option<String> {
    let registration = Registration::decode(broker, client)?;
    if !registration.allows(redirect) {
        return None;
    }
    Some(canonical(redirect)?.origin().ascii_serialization())
}

/// Removes control and invisible formatting characters (Unicode Cc and Cf,
/// such as bidirectional overrides) from a self-chosen client name.
fn visible(c: char) -> bool {
    !c.is_control()
        && !matches!(c as u32,
            0xAD | 0x600..=0x605 | 0x61C | 0x6DD | 0x70F | 0x890..=0x891 | 0x8E2 | 0x180E
            | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2064 | 0x2066..=0x206F
            | 0xFEFF | 0xFFF9..=0xFFFB | 0x110BD | 0x110CD | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3 | 0x1D173..=0x1D17A | 0xE0001 | 0xE0020..=0xE007F)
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
        r#"<section class="client-notice" aria-label="App requesting access"><h2>Unverified app</h2><p>The app calls itself “{}”. Projects has not verified this name.</p><p>After you choose, you return to {destination}. Continue only if you expect to be sent there.</p></section>"#,
        escape(if registration.client_name.is_empty() {
            host
        } else {
            &registration.client_name
        })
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
        Some(Value::Array(values)) => {
            !values.is_empty()
                && values
                    .iter()
                    .all(|value| value.as_str().is_some_and(|value| allowed.contains(&value)))
        }
        _ => false,
    }
}

pub(super) async fn register(
    State(broker): State<std::sync::Arc<Broker>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !enabled(&broker) {
        // Never register a client that could only get access that silently
        // expires: DCR clients need the durable connector key.
        let mut response = json_response(json!({
            "error": "temporarily_unavailable",
            "error_description": "Dynamic client registration is not enabled on this server.",
        }));
        *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
        return no_store(response);
    }
    let ip = headers
        .get("cf-connecting-ip")
        .and_then(|value| value.to_str().ok())
        .filter(|value| value.len() <= 64)
        .unwrap_or("unknown")
        .to_owned();
    if let Err(retry) = broker
        .store
        .lock()
        .await
        .registrations
        .admit(&ip, Instant::now())
    {
        let mut response = json_response(json!({
            "error": "temporarily_unavailable",
            "error_description": "Too many client registrations, try again later.",
        }));
        *response.status_mut() = StatusCode::TOO_MANY_REQUESTS;
        response.headers_mut().insert(
            header::RETRY_AFTER,
            header::HeaderValue::from_str(&retry.to_string()).expect("digits"),
        );
        return no_store(response);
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
            "redirect_uris must list 1 to 5 URIs.",
        );
    };
    let mut redirect_uris = Vec::with_capacity(uris.len());
    for uri in uris {
        match uri
            .as_str()
            .filter(|uri| canonical(uri).is_some_and(|url| !reserved(&broker, &url)))
        {
            Some(uri) if !redirect_uris.iter().any(|seen| seen == uri) => {
                redirect_uris.push(uri.to_owned())
            }
            _ => {
                return problem(
                    "invalid_redirect_uri",
                    "Each redirect URI must be a canonical https URI on a public DNS host with the default port, or http://127.0.0.1, http://[::1] or http://localhost on any port, with no fragment, userinfo or wildcard, at most 512 characters, and listed once.",
                );
            }
        }
    }
    if !matches!(
        body.get("token_endpoint_auth_method"),
        None | Some(Value::Null)
    ) && body["token_endpoint_auth_method"] != "none"
    {
        return problem(
            "invalid_client_metadata",
            "Only public clients with PKCE can register: token_endpoint_auth_method must be none.",
        );
    }
    let requires_code = body
        .get("grant_types")
        .and_then(Value::as_array)
        .is_none_or(|grants| grants.iter().any(|grant| grant == "authorization_code"));
    if !requires_code
        || !listed(
            &body,
            "grant_types",
            &["authorization_code", "refresh_token"],
        )
        || !listed(&body, "response_types", &["code"])
    {
        return problem(
            "invalid_client_metadata",
            "Only the authorization_code and refresh_token grants with response_type code are supported.",
        );
    }
    // As in Collective: invisible characters are removed, the name is cut to
    // 80 characters, and an empty name falls back to the redirect host.
    let client_name = match &body["client_name"] {
        Value::Null => String::new(),
        Value::String(name) => name
            .chars()
            .filter(|c| visible(*c))
            .collect::<String>()
            .trim()
            .chars()
            .take(MAX_NAME_CHARS)
            .collect::<String>()
            .trim_end()
            .to_owned(),
        _ => {
            return problem("invalid_client_metadata", "client_name must be a string.");
        }
    };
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
    // Every client is public and authenticates with PKCE alone. The grant
    // types always include refresh_token: DCR grants are durable connectors.
    let mut metadata = json!({
        "client_id": client_id,
        "client_id_issued_at": registration.issued,
        "redirect_uris": registration.redirect_uris,
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    });
    if !registration.client_name.is_empty() {
        metadata["client_name"] = json!(registration.client_name);
    }
    let mut response = json_response(metadata);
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
            "https://example.com/cb?x=1",
            "https://a-b.example.co.uk/cb",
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
            "https://example.com:8443/cb",
            "https://xn--80ak6aa92e.com/cb",
            "https://example.123/cb",
            "https://-a.example.com/cb",
            "https://[::1]/cb",
            "https://example.localhost/cb",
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
        assert!(canonical(&format!("https://example.com/{}", "a".repeat(492))).is_some());
        assert!(canonical(&format!("https://example.com/{}", "a".repeat(493))).is_none());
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
        assert!(!registration.allows("https://app.example.com/cb/"));
        assert!(!registration.allows("https://APP.example.com/cb"));
    }

    #[test]
    fn registration_limits_are_per_address_and_global() {
        let mut limits = Limits::default();
        let now = Instant::now();
        for _ in 0..PER_IP_PER_WINDOW {
            assert!(limits.admit("a", now).is_ok());
        }
        assert_eq!(limits.admit("a", now), Err(3600));
        assert!(limits.admit("b", now).is_ok());
        assert_eq!(limits.admit("a", now + Duration::from_secs(600)), Err(3000));
        assert!(limits.admit("a", now + WINDOW).is_ok());
        let mut limits = Limits::default();
        for n in 0..GLOBAL_PER_WINDOW {
            assert!(limits.admit(&(n / 2).to_string(), now).is_ok());
        }
        assert!(limits.admit("fresh", now).is_err());
    }

    #[test]
    fn client_names_drop_invisible_characters_and_are_cut() {
        let name: String = "\u{202E}Cla\u{200B}ude\u{0007}"
            .chars()
            .filter(|c| visible(*c))
            .collect();
        assert_eq!(name, "Claude");
    }
}
