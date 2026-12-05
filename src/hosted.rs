use std::{env, net::SocketAddr, path::Path, sync::Arc, time::Duration};

use axum::{
    Router,
    extract::{Request, State},
    http::{HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use serde::Deserialize;
use serde_json::json;
use url::Url;

use crate::mcp::Catalog;

pub(crate) const SCOPE: &str = "templates:discover";
pub(crate) const MCP_PATH: &str = "/mcp";
pub(crate) const METADATA_PATH: &str = "/.well-known/oauth-protected-resource/mcp";

struct Preview {
    resource: Url,
    issuer: String,
    client_id: String,
    subject: String,
    challenge: HeaderValue,
    jwks: Url,
    http: reqwest::Client,
    cache: tokio::sync::Mutex<KeyCache>,
}

#[derive(Default)]
struct KeyCache {
    fetched: Option<tokio::time::Instant>,
    attempted: Option<tokio::time::Instant>,
    keys: std::collections::BTreeMap<String, jsonwebtoken::DecodingKey>,
}

#[derive(Deserialize)]
struct KeySet {
    keys: Vec<serde_json::Value>,
}

#[derive(Deserialize)]
struct PublicKey {
    kid: Option<String>,
    kty: String,
    alg: Option<String>,
    #[serde(rename = "use")]
    usage: Option<String>,
    key_ops: Option<Vec<String>>,
    n: Option<String>,
    e: Option<String>,
}

impl PublicKey {
    fn into_verification_key(self) -> Option<(String, jsonwebtoken::DecodingKey)> {
        if self.kty != "RSA"
            || self.alg.as_deref().is_some_and(|alg| alg != "RS256")
            || self.usage.as_deref().is_some_and(|usage| usage != "sig")
            || self
                .key_ops
                .is_some_and(|ops| !ops.iter().any(|op| op == "verify"))
        {
            return None;
        }
        let kid = self.kid.filter(|kid| valid_key_id(kid))?;
        let n = self.n.filter(|n| (342..=1366).contains(&n.len()))?;
        let e = self.e.filter(|e| (1..=8).contains(&e.len()))?;
        let n = URL_SAFE_NO_PAD.decode(n).ok()?;
        let e = URL_SAFE_NO_PAD.decode(e).ok()?;
        let modulus = rsa::BoxedUint::from_be_slice_vartime(&n);
        if modulus.bit_width() < 2048 {
            return None;
        }
        let exponent = rsa::BoxedUint::from_be_slice_vartime(&e);
        // Decode alone does not check the RSA components.
        rsa::PublicKey::new(modulus, exponent).ok()?;
        Some((
            kid,
            jsonwebtoken::DecodingKey::from_rsa_raw_components(&n, &e),
        ))
    }
}

#[derive(Clone, Copy)]
enum VerificationError {
    InvalidToken,
    KeysUnavailable,
}

impl Preview {
    fn configured() -> Result<Self, String> {
        let setting = |name| {
            env::var(name)
                .ok()
                .filter(|value| !value.trim().is_empty())
                .ok_or_else(|| format!("set {name}"))
        };
        Self::new(
            &setting("SPACE_MCP_RESOURCE")?,
            &setting("SPACE_MCP_ISSUER")?,
            setting("SPACE_MCP_CLIENT_ID")?,
            setting("SPACE_MCP_SUBJECT")?,
        )
    }

    fn new(
        resource: &str,
        issuer: &str,
        client_id: String,
        subject: String,
    ) -> Result<Self, String> {
        let resource = endpoint(resource)?;
        let issuer_url = endpoint(issuer)?;
        if resource.path() != MCP_PATH
            || issuer_url.path() != "/"
            || issuer != issuer_url.as_str().trim_end_matches('/')
        {
            return Err("resource must end in /mcp and WorkOS issuer must be a bare HTTPS origin without a trailing slash".into());
        }
        let metadata = resource
            .join(METADATA_PATH)
            .map_err(|_| "invalid resource metadata URL")?;
        let challenge = HeaderValue::from_str(&format!(
            "Bearer resource_metadata=\"{metadata}\", scope=\"{SCOPE}\""
        ))
        .map_err(|_| "invalid resource metadata URL")?;
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|_| "could not initialize OAuth JWKS transport")?;
        Ok(Self {
            resource,
            issuer: issuer.to_owned(),
            client_id,
            subject,
            challenge,
            jwks: issuer_url
                .join("/oauth2/jwks")
                .map_err(|_| "invalid WorkOS JWKS URL")?,
            http,
            cache: Default::default(),
        })
    }

    async fn fetch_keys(
        &self,
    ) -> Result<std::collections::BTreeMap<String, jsonwebtoken::DecodingKey>, VerificationError>
    {
        let unavailable = |_| VerificationError::KeysUnavailable;
        let mut response = self
            .http
            .get(self.jwks.clone())
            .send()
            .await
            .map_err(|_| VerificationError::KeysUnavailable)?;
        if !response.status().is_success() {
            return Err(VerificationError::KeysUnavailable);
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(unavailable)? {
            if body.len() + chunk.len() > 64 * 1024 {
                return Err(VerificationError::KeysUnavailable);
            }
            body.extend_from_slice(&chunk);
        }
        let set: KeySet =
            serde_json::from_slice(&body).map_err(|_| VerificationError::KeysUnavailable)?;
        let mut keys = std::collections::BTreeMap::new();
        for entry in set.keys {
            let Ok(key) = serde_json::from_value::<PublicKey>(entry) else {
                continue;
            };
            let Some((kid, key)) = key.into_verification_key() else {
                continue;
            };
            if keys.insert(kid, key).is_some() {
                return Err(VerificationError::KeysUnavailable);
            }
        }
        if keys.is_empty() {
            return Err(VerificationError::KeysUnavailable);
        }
        Ok(keys)
    }

    async fn key(&self, kid: &str) -> Result<jsonwebtoken::DecodingKey, VerificationError> {
        let mut cache = self.cache.lock().await;
        let fresh = cache
            .fetched
            .is_some_and(|time| time.elapsed() < Duration::from_secs(300));
        if fresh && let Some(key) = cache.keys.get(kid) {
            return Ok(key.clone());
        }
        // Share one refresh across clients, including requests with unknown key IDs.
        if cache
            .attempted
            .is_some_and(|time| time.elapsed() < Duration::from_secs(30))
        {
            return Err(if fresh {
                VerificationError::InvalidToken
            } else {
                VerificationError::KeysUnavailable
            });
        }
        cache.attempted = Some(tokio::time::Instant::now());
        cache.keys = self.fetch_keys().await?;
        cache.fetched = Some(tokio::time::Instant::now());
        cache
            .keys
            .get(kid)
            .cloned()
            .ok_or(VerificationError::InvalidToken)
    }

    async fn verify(&self, token: &str) -> Result<AccessClaims, VerificationError> {
        use jsonwebtoken::{Algorithm, Validation, decode, decode_header};
        let header = decode_header(token).map_err(|_| VerificationError::InvalidToken)?;
        if header.alg != Algorithm::RS256 {
            return Err(VerificationError::InvalidToken);
        }
        let kid = header
            .kid
            .as_deref()
            .filter(|kid| valid_key_id(kid))
            .ok_or(VerificationError::InvalidToken)?;
        let key = self.key(kid).await?;
        let mut rules = Validation::new(Algorithm::RS256);
        rules.leeway = 0;
        rules.validate_nbf = true;
        rules.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        rules.set_issuer(&[&self.issuer]);
        rules.set_audience(&[self.resource.as_str()]);
        rules.sub = Some(self.subject.clone());
        let claims = decode::<AccessClaims>(token, &key, &rules)
            .map_err(|_| VerificationError::InvalidToken)?
            .claims;
        if claims.iss != self.issuer
            || claims.client_id != self.client_id
            || claims.sid.is_empty()
            || claims.sub_profile.as_deref() == Some("ai_agent")
            || claims.act.is_some()
            || claims.cnf.is_some()
        {
            return Err(VerificationError::InvalidToken);
        }
        Ok(claims)
    }
}

fn valid_key_id(kid: &str) -> bool {
    !kid.is_empty()
        && kid.len() <= 128
        && kid
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
}

pub(crate) fn endpoint(value: &str) -> Result<Url, String> {
    let url = Url::parse(value).map_err(|_| "invalid OAuth endpoint URL")?;
    if url.scheme() != "https"
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err("OAuth endpoints require HTTPS without userinfo, query or fragment".into());
    }
    Ok(url)
}

#[derive(Deserialize)]
struct AccessClaims {
    iss: String,
    client_id: String,
    sid: String,
    scope: Option<String>,
    sub_profile: Option<String>,
    act: Option<serde_json::Value>,
    cnf: Option<serde_json::Value>,
}

impl AccessClaims {
    fn can_discover(&self) -> bool {
        self.scope
            .as_deref()
            .is_some_and(|scopes| scopes.split_ascii_whitespace().any(|scope| scope == SCOPE))
    }
}

async fn authorize(
    State(preview): State<Arc<Preview>>,
    mut request: Request,
    next: Next,
) -> Response {
    let mut headers = request.headers().get_all(header::AUTHORIZATION).iter();
    let token = headers
        .next()
        .and_then(|h| h.to_str().ok())
        .and_then(|value| {
            let (scheme, token) = value.split_once(' ')?;
            (scheme.eq_ignore_ascii_case("bearer")
                && !token.is_empty()
                && token.len() <= 4096
                && token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._~+/=".contains(&b)))
            .then_some(token)
        });
    let unauthorized = || {
        (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, preview.challenge.clone())],
        )
            .into_response()
    };
    let Some(token) = token.filter(|_| headers.next().is_none()) else {
        return unauthorized();
    };
    let claims = match preview.verify(token).await {
        Ok(claims) => claims,
        Err(VerificationError::InvalidToken) => return unauthorized(),
        Err(VerificationError::KeysUnavailable) => {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    };
    if !claims.can_discover() {
        let mut challenge = preview.challenge.as_bytes().to_vec();
        challenge.extend_from_slice(b", error=\"insufficient_scope\"");
        return (
            StatusCode::FORBIDDEN,
            [(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_bytes(&challenge).expect("Bearer challenge is valid"),
            )],
        )
            .into_response();
    }
    request.headers_mut().remove(header::AUTHORIZATION);
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

pub(crate) fn json_response(value: serde_json::Value) -> Response {
    (
        [(header::CONTENT_TYPE, "application/json")],
        value.to_string(),
    )
        .into_response()
}

pub(crate) fn catalog_router(catalog: Catalog, resource: &Url) -> Router {
    let catalog = Arc::new(catalog);
    let host = resource[url::Position::BeforeHost..url::Position::AfterPort].to_owned();
    let config = StreamableHttpServerConfig::default()
        .with_allowed_hosts([host])
        .enforce_origin_validation()
        .with_legacy_session_mode(false)
        .with_json_response(true);
    let transport = StreamableHttpService::new(
        move || Ok(catalog.clone()),
        Arc::new(LocalSessionManager::default()),
        config,
    );
    Router::new().route_service(MCP_PATH, transport)
}

fn router(catalog: Catalog, preview: Arc<Preview>) -> Router {
    let metadata = json!({
        "resource": preview.resource.as_str(),
        "authorization_servers": [preview.issuer.as_str()],
        "scopes_supported": [SCOPE],
        "bearer_methods_supported": ["header"]
    });
    catalog_router(catalog, &preview.resource)
        .route_layer(middleware::from_fn_with_state(preview, authorize))
        .route(
            METADATA_PATH,
            get(move || async move { json_response(metadata) }),
        )
        .route("/healthz", get(|| async { StatusCode::NO_CONTENT }))
}

pub(crate) async fn run(roots: &[impl AsRef<Path>]) -> Result<(), String> {
    let preview = Arc::new(Preview::configured()?);
    let catalog = Catalog::load(roots)?;
    let bind = env::var("SPACE_MCP_BIND").unwrap_or_else(|_| "127.0.0.1:8080".to_owned());
    let bind: SocketAddr = bind.parse().map_err(|_| "invalid SPACE_MCP_BIND address")?;
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .map_err(|error| error.to_string())?;
    axum::serve(listener, router(catalog, preview))
        .await
        .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
    use rsa::{pkcs1::EncodeRsaPrivateKey, traits::PublicKeyParts};

    const RESOURCE: &str = "https://planner-preview.crate.social/mcp";
    const ISSUER: &str = "https://issuer.example";
    const CLIENT: &str = "synthetic-client";
    const SUBJECT: &str = "synthetic-user";

    fn fixture_key(kid: &str) -> (serde_json::Value, EncodingKey) {
        let private = rsa::PrivateKey::new(&mut rand::rngs::SysRng, 2048).unwrap();
        let encoded = private.to_pkcs1_der().unwrap();
        let public = json!({
            "kid":kid, "kty":"RSA", "use":"sig", "alg":"RS256",
            "n":URL_SAFE_NO_PAD.encode(private.n().as_ref().to_be_bytes()),
            "e":URL_SAFE_NO_PAD.encode(private.e().to_be_bytes_trimmed_vartime())
        });
        (public, EncodingKey::from_rsa_der(encoded.as_bytes()))
    }

    fn claims() -> serde_json::Value {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        json!({"iss":ISSUER, "aud":RESOURCE, "sub":SUBJECT,
            "client_id":CLIENT, "sid":"synthetic-consent", "scope":SCOPE, "exp":now + 600})
    }

    fn token(key: &EncodingKey, kid: &str, changes: &[(&str, serde_json::Value)]) -> String {
        let mut body = claims();
        for (name, value) in changes {
            body[*name] = value.clone();
        }
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(kid.into());
        encode(&header, &body, key).unwrap()
    }

    #[tokio::test]
    async fn remote_client_discovers_resource_and_calls_only_catalog_tools() {
        let (public, key) = fixture_key("first");
        let (rotated, rotated_key) = fixture_key("rotated");
        let mut invalid_exponent = public.clone();
        invalid_exponent["e"] = json!("AA");
        let mut invalid_modulus = public.clone();
        invalid_modulus["n"] = json!("!".repeat(342));
        let malformed = [
            json!(42),
            json!({"kty":"RSA", "kid":17}),
            json!({"kty":"RSA", "kid":"first"}),
            invalid_exponent,
            invalid_modulus,
        ];
        let key_set = Arc::new(std::sync::Mutex::new(Some(json!({
            "keys":malformed.iter().chain([&public]).collect::<Vec<_>>()
        }))));
        let fetch_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let issuer = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let mut preview = Preview::new(RESOURCE, ISSUER, CLIENT.into(), SUBJECT.into()).unwrap();
        assert_eq!(preview.jwks.as_str(), "https://issuer.example/oauth2/jwks");
        preview.jwks = Url::parse(&format!(
            "http://{}/oauth2/jwks",
            issuer.local_addr().unwrap()
        ))
        .unwrap();
        let preview = Arc::new(preview);
        let handler = {
            let key_set = key_set.clone();
            let fetch_count = fetch_count.clone();
            move |headers: axum::http::HeaderMap| async move {
                assert!(!headers.contains_key(header::AUTHORIZATION));
                fetch_count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                match key_set.lock().unwrap().clone() {
                    Some(keys) => json_response(keys),
                    None => StatusCode::BAD_GATEWAY.into_response(),
                }
            }
        };
        let issuer = tokio::spawn(async move {
            axum::serve(issuer, Router::new().route("/oauth2/jwks", get(handler)))
                .await
                .unwrap();
        });
        let catalog =
            Catalog::load(&[Path::new(env!("CARGO_MANIFEST_DIR")).join("templates/planner")])
                .unwrap();
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server_preview = preview.clone();
        let server = tokio::spawn(async move {
            axum::serve(listener, router(catalog, server_preview))
                .await
                .unwrap();
        });

        let client = reqwest::Client::new();
        let send = |token: Option<&str>, message: serde_json::Value| {
            let request = client
                .post(format!("{base}/mcp"))
                .header(header::HOST, "planner-preview.crate.social")
                .header(header::ACCEPT, "application/json, text/event-stream")
                .header(header::CONTENT_TYPE, "application/json")
                .header("MCP-Protocol-Version", "2025-06-18")
                .body(message.to_string());
            match token {
                Some(token) => request.bearer_auth(token),
                None => request,
            }
        };
        let list = json!({"jsonrpc":"2.0","id":2,"method":"tools/list"});
        let result = send(None, list.clone()).send().await.unwrap();
        assert_eq!(result.status(), StatusCode::UNAUTHORIZED);
        assert!(
            result.headers()[header::WWW_AUTHENTICATE]
                .to_str()
                .unwrap()
                .contains(
                    "https://planner-preview.crate.social/.well-known/oauth-protected-resource/mcp"
                )
        );
        let metadata = client
            .get(format!("{base}{METADATA_PATH}"))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        let metadata: serde_json::Value = serde_json::from_slice(&metadata).unwrap();
        assert_eq!(metadata["resource"], RESOURCE);
        assert_eq!(metadata["authorization_servers"], json!([ISSUER]));
        assert_eq!(metadata["scopes_supported"], json!([SCOPE]));

        let valid = token(&key, "first", &[]);
        for invalid in [
            token(
                &key,
                "first",
                &[("aud", json!("https://mcp-preview.crate.social/mcp"))],
            ),
            token(
                &key,
                "first",
                &[(
                    "aud",
                    json!(["https://pds.example", format!("{RESOURCE}/")]),
                )],
            ),
            token(
                &key,
                "first",
                &[("iss", json!("https://different.example"))],
            ),
            token(&key, "first", &[("sub", json!("other-user"))]),
            token(&key, "first", &[("client_id", json!("other-client"))]),
            token(&key, "first", &[("exp", json!(1))]),
            token(&key, "first", &[("sid", serde_json::Value::Null)]),
            token(&key, "first", &[("act", json!({"sub":"other-client"}))]),
            token(&rotated_key, "first", &[]),
            token(&key, "unknown", &[]),
            "opaque-refresh-fixture".into(),
        ] {
            assert_eq!(
                send(Some(&invalid), list.clone())
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::UNAUTHORIZED,
            );
        }
        let wrong_scope = token(
            &key,
            "first",
            &[("scope", json!("templates:discover-more"))],
        );
        assert_eq!(
            send(Some(&wrong_scope), list.clone())
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(fetch_count.load(std::sync::atomic::Ordering::Relaxed), 1);

        let initialize = json!({
            "jsonrpc":"2.0","id":1,"method":"initialize",
            "params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"synthetic","version":"1"}}
        });
        let result = send(Some(&valid), initialize).send().await.unwrap();
        assert_eq!(result.status(), StatusCode::OK);
        assert!(!result.headers().contains_key("mcp-session-id"));

        let valid_array = token(
            &key,
            "first",
            &[("aud", json!(["https://other.example", RESOURCE]))],
        );
        let response = send(Some(&valid_array), list.clone()).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let listed: serde_json::Value =
            serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
        let tools = listed["result"]["tools"].as_array().unwrap();
        assert_eq!(
            tools
                .iter()
                .map(|tool| tool["name"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["list_templates", "describe_template"]
        );

        let describe = json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{
            "name":"describe_template","arguments":{"id":"planner"}
        }});
        let response = send(Some(&valid), describe).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let package: serde_json::Value =
            serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
        assert_eq!(
            package["result"]["structuredContent"]["manifest"]["id"],
            "planner"
        );

        let write = json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{
            "name":"install_template","arguments":{"id":"planner"}
        }});
        let response = send(Some(&valid), write).send().await.unwrap();
        let denied: serde_json::Value =
            serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
        assert!(denied.get("error").is_some());
        *key_set.lock().unwrap() = Some(json!({"keys":[rotated]}));
        preview.cache.lock().await.attempted = None;
        let new_token = token(&rotated_key, "rotated", &[]);
        assert_eq!(
            send(Some(&new_token), list.clone())
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            send(Some(&valid), list.clone())
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );

        for bad_set in [
            Some(json!({"keys":malformed})),
            Some(json!({"keys":[public, public]})),
            None,
        ] {
            *key_set.lock().unwrap() = bad_set;
            {
                let mut cache = preview.cache.lock().await;
                cache.fetched = None;
                cache.attempted = None;
            }
            assert_eq!(
                send(Some(&valid), list.clone())
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::SERVICE_UNAVAILABLE
            );
        }
        issuer.abort();
        server.abort();
    }
}
