//! Open dynamic client registration through the real router: register, then
//! /oauth/authorize, the PDS sign-in, consent, /oauth/token, /mcp, a restart
//! and a refresh through the durable connector path.

use super::connector_http::{
    LOSE_COMMIT_REPLY, NO_COMMIT_ROUTE, REJECT_COMMIT, Slots, failing_policy_store,
};
use super::*;
use projects_connector::TEST_KEY_PATH;
use projects_sessions::TEST_POLICY_STORE;
use tower::ServiceExt;

const MUSE: &str = "https://agent.meta.ai/api/hatch/oauth/callback";
// Claude's published client metadata, https://claude.ai/oauth/mcp-oauth-client-metadata.
const CLAUDE: &str = "https://claude.ai/api/mcp/auth_callback";
// https://developers.openai.com/apps-sdk/build/auth (servers that return iss).
const CHATGPT: &str = "https://chatgpt.com/connector_platform_oauth_redirect";

type Reply = (StatusCode, HeaderMap, String);

struct Dcr {
    fixture: Fixture,
    slots: Slots,
    /// Makes every store write (including `/connector-commit`) fail.
    failing: Arc<std::sync::atomic::AtomicBool>,
    broker: Option<Arc<Broker>>,
    app: Router,
}

impl Dcr {
    async fn new() -> Self {
        Self::with_key(true).await
    }

    async fn with_key(key: bool) -> Self {
        let fixture = Fixture::new();
        let (store, slots, failing) = failing_policy_store().await;
        TEST_POLICY_STORE.with(|proxy| *proxy.borrow_mut() = Some(store));
        TEST_KEY_PATH.with(|path| {
            *path.borrow_mut() = key.then(|| fixture.encryption.path().into());
        });
        let broker = Self::broker_for(&fixture);
        {
            let mut consent = fixture.pds.0.lock().unwrap();
            consent.returning_projects = true;
            consent.refresh_agent = true;
            for metadata in [
                broker.upstream.projects_browser_metadata().unwrap(),
                broker.upstream.projects_policy_metadata().unwrap(),
                broker.upstream.metadata(),
            ] {
                consent.approved_apps.insert(
                    metadata["client_id"].as_str().unwrap().into(),
                    metadata["scope"].as_str().unwrap().into(),
                );
            }
        }
        Self {
            app: router(Catalog::default(), broker.clone()),
            broker: Some(broker),
            fixture,
            slots,
            failing,
        }
    }

    fn broker_for(fixture: &Fixture) -> Arc<Broker> {
        fixture_broker(
            fixture.directory.path(),
            fixture.encryption.path(),
            fixture.signing.path(),
            fixture.pds.clone(),
            &[DID, OTHER_DID],
            true,
        )
    }

    /// A restarted container: a new broker and router over the same key,
    /// PDS and connector storage, with nothing in memory.
    fn restart(&mut self) {
        // The old process lets go of its grant profile first.
        self.app = Router::new();
        self.broker = None;
        let broker = Self::broker_for(&self.fixture);
        self.app = router(Catalog::default(), broker.clone());
        self.broker = Some(broker);
    }

    fn broker(&self) -> &Broker {
        self.broker.as_ref().unwrap()
    }

    async fn send(&self, request: axum::http::request::Builder, body: String) -> Reply {
        let response = self
            .app
            .clone()
            .oneshot(
                request
                    .header(header::HOST, "project.crate.social")
                    .body(axum::body::Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (parts, body) = response.into_parts();
        let body = axum::body::to_bytes(body, 1 << 20).await.unwrap();
        (
            parts.status,
            parts.headers,
            String::from_utf8_lossy(&body).into(),
        )
    }

    fn register_request(ip: &str) -> axum::http::request::Builder {
        axum::extract::Request::post("/oauth/register")
            .header(header::CONTENT_TYPE, "application/json")
            .header("cf-connecting-ip", ip)
    }

    async fn register_from(&self, ip: &str, body: Value) -> (StatusCode, HeaderMap, Value) {
        let (status, headers, body) = self
            .send(Self::register_request(ip), body.to_string())
            .await;
        (
            status,
            headers,
            serde_json::from_str(&body).unwrap_or(Value::Null),
        )
    }

    async fn register(&self, name: &str, redirects: &[&str]) -> String {
        let (status, _, body) = self
            .register_from(
                &nonce(),
                json!({"client_name":name,"redirect_uris":redirects,
                    "token_endpoint_auth_method":"none","grant_types":["authorization_code","refresh_token"],
                    "response_types":["code"],"logo_uri":"https://evil.example/logo.png",
                    "client_uri":"https://evil.example/","jwks_uri":"http://169.254.169.254/"}),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(body["token_endpoint_auth_method"], "none");
        assert_eq!(
            body["grant_types"],
            json!(["authorization_code", "refresh_token"])
        );
        assert!(body.get("client_secret").is_none());
        assert!(body.get("logo_uri").is_none());
        assert!(body.get("client_uri").is_none());
        assert_eq!(body["redirect_uris"], json!(redirects));
        let client = body["client_id"].as_str().unwrap().to_owned();
        assert!(client.starts_with("dcr1."));
        client
    }

    async fn authorize(&self, client: &str, redirect: &str, pkce: &[(&str, &str)]) -> Reply {
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        query.extend_pairs([
            ("response_type", "code"),
            ("client_id", client),
            ("redirect_uri", redirect),
            ("resource", RESOURCE),
            ("state", "dcr-state"),
            ("account", OTHER_DID),
        ]);
        query.extend_pairs(pkce);
        self.send(
            axum::extract::Request::get(format!("/oauth/authorize?{}", query.finish())),
            String::new(),
        )
        .await
    }

    /// Runs authorize and the PDS callback; returns the consent page, its
    /// headers and the browser binding cookie.
    async fn consent_page(
        &self,
        client: &str,
        redirect: &str,
        verifier: &str,
    ) -> (String, HeaderMap, String) {
        let challenge = URL_SAFE_NO_PAD.encode(fingerprint(verifier));
        let (status, headers, body) = self
            .authorize(
                client,
                redirect,
                &[
                    ("code_challenge_method", "S256"),
                    ("code_challenge", &challenge),
                ],
            )
            .await;
        assert_eq!(status, StatusCode::SEE_OTHER, "{redirect}: {body}");
        let binding = headers[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let state = self.fixture.pds.0.lock().unwrap().state.clone();
        let callback = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("code", "synthetic-pds-code"),
                ("state", state.as_str()),
                ("iss", PDS),
            ])
            .finish();
        let (status, headers, html) = self
            .send(
                axum::extract::Request::get(format!("{CALLBACK}?{callback}"))
                    .header(header::COOKIE, &binding),
                String::new(),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{html}");
        (html, headers, binding)
    }

    /// Consent through to the redirect the browser is sent to.
    async fn approve(
        &self,
        client: &str,
        redirect: &str,
        verifier: &str,
    ) -> (String, HeaderMap, Url) {
        let (html, headers, binding) = self.consent_page(client, redirect, verifier).await;
        let csrf = html
            .split_once("name=\"csrf\" value=\"")
            .unwrap()
            .1
            .split_once('"')
            .unwrap()
            .0;
        let form = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([("csrf", csrf), ("decision", "allow")])
            .finish();
        let (status, approved, _) = self
            .send(
                axum::extract::Request::post("/oauth/consent")
                    .header(header::COOKIE, &binding)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded"),
                form,
            )
            .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        let target = Url::parse(approved[header::LOCATION].to_str().unwrap()).unwrap();
        (html, headers, target)
    }

    async fn token(&self, form: &[(&str, &str)]) -> (StatusCode, HeaderMap, Value) {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form)
            .finish();
        let (status, headers, body) = self
            .send(
                axum::extract::Request::post("/oauth/token")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded"),
                body,
            )
            .await;
        (
            status,
            headers,
            serde_json::from_str(&body).unwrap_or(Value::Null),
        )
    }

    async fn exchange(
        &self,
        client: &str,
        redirect: &str,
        code: &str,
        verifier: &str,
    ) -> (StatusCode, HeaderMap, Value) {
        self.token(&[
            ("grant_type", "authorization_code"),
            ("client_id", client),
            ("redirect_uri", redirect),
            ("code", code),
            ("resource", RESOURCE),
            ("code_verifier", verifier),
        ])
        .await
    }

    async fn refresh(&self, client: &str, token: &str) -> (StatusCode, HeaderMap, Value) {
        self.token(&[
            ("grant_type", "refresh_token"),
            ("client_id", client),
            ("refresh_token", token),
        ])
        .await
    }

    /// One read tool over /mcp.
    async fn read_board(&self, access: &str) -> (StatusCode, Value) {
        let (status, _, body) = self
            .send(
                axum::extract::Request::post("/mcp")
                    .header(header::AUTHORIZATION, format!("Bearer {access}"))
                    .header(header::ACCEPT, "application/json, text/event-stream")
                    .header(header::CONTENT_TYPE, "application/json"),
                json!({"jsonrpc":"2.0","id":1,"method":"tools/call",
                    "params":{"name":"read_board","arguments":{"board":"crate"}}})
                .to_string(),
            )
            .await;
        (status, serde_json::from_str(&body).unwrap_or(Value::Null))
    }

    /// A full connection: register, approve, exchange (first with a wrong
    /// redirect, which must fail without spending the code), read the board,
    /// restart, refresh and read again.
    async fn connect(
        &mut self,
        name: &str,
        registered: &[&str],
        redirect: &str,
        wrong: &str,
    ) -> String {
        let client = self.register(name, registered).await;
        let verifier = nonce();
        let (html, headers, target) = self.approve(&client, redirect, &verifier).await;
        let url = Url::parse(redirect).unwrap();
        assert_unverified(&html, name, &url);
        assert_eq!(
            form_action(&headers),
            format!("'self' {}", url.origin().ascii_serialization())
        );
        assert_eq!(
            target[..url::Position::BeforeQuery].trim_end_matches('?'),
            redirect
        );
        let pairs: HashMap<_, _> = target.query_pairs().collect();
        assert_eq!(pairs["state"], "dcr-state");
        assert_eq!(pairs["iss"], HOST);
        let code = pairs["code"].to_string();
        let (status, _, body) = self.exchange(&client, wrong, &code, &verifier).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("invalid_grant"))
        );
        let rows = self.slots.lock().unwrap().len();
        let (status, _, body) = self.exchange(&client, redirect, &code, &verifier).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        // One connector session and this registration's active-grant marker.
        assert_eq!(self.slots.lock().unwrap().len(), rows + 2);
        let access = body["access_token"].as_str().unwrap();
        let token = body["refresh_token"]
            .as_str()
            .expect("durable grant")
            .to_owned();
        let (status, board) = self.read_board(access).await;
        assert_eq!(status, StatusCode::OK);
        assert!(board["result"].is_object(), "{board}");
        // The code is single use.
        let (status, _, _) = self.exchange(&client, redirect, &code, &verifier).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        self.restart();
        assert_eq!(self.read_board(access).await.0, StatusCode::UNAUTHORIZED);
        let (status, _, body) = self.refresh(&client, &token).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let rotated = body["refresh_token"].as_str().unwrap();
        assert_ne!(rotated, token);
        let (status, board) = self
            .read_board(body["access_token"].as_str().unwrap())
            .await;
        assert_eq!(status, StatusCode::OK);
        assert!(board["result"].is_object(), "{board}");
        // The refresh token is bound to this registration.
        let other = self.register("Other", registered).await;
        let (status, _, body) = self.refresh(&other, rotated).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("invalid_grant"))
        );
        client
    }
}

fn form_action(headers: &HeaderMap) -> String {
    headers[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap()
        .split(';')
        .map(str::trim)
        .find_map(|directive| directive.strip_prefix("form-action "))
        .unwrap()
        .to_owned()
}

fn assert_unverified(html: &str, name: &str, redirect: &Url) {
    assert!(html.contains("<h2>Unverified app</h2>"), "{html}");
    assert!(html.contains(&goal_page::escape(name)), "{html}");
    let host = match (redirect.scheme(), redirect.port()) {
        ("http", Some(port)) => format!("{}:{port}", redirect.host_str().unwrap()),
        _ => redirect.host_str().unwrap().to_owned(),
    };
    assert!(
        html.contains(&format!("<strong class=\"redirect-host\">{host}</strong>")),
        "{html}"
    );
    assert!(!html.contains("<b>"));
    assert!(!html.contains("logo.png"));
    assert!(!html.contains("evil.example"));
}

#[tokio::test]
async fn muse_claude_and_chatgpt_connect_durably_through_open_registration() {
    let mut dcr = Dcr::new().await;
    let (_, _, metadata) = dcr
        .send(
            axum::extract::Request::get("/.well-known/oauth-authorization-server"),
            String::new(),
        )
        .await;
    let metadata: Value = serde_json::from_str(&metadata).unwrap();
    assert_eq!(
        metadata["registration_endpoint"],
        format!("{HOST}/oauth/register")
    );
    assert_eq!(
        metadata["code_challenge_methods_supported"],
        json!(["S256"])
    );
    assert_eq!(
        metadata["authorization_response_iss_parameter_supported"],
        true
    );
    dcr.connect(
        "Muse",
        &[MUSE],
        MUSE,
        "https://agent.meta.ai/api/hatch/oauth/callback/",
    )
    .await;
    dcr.connect(
        "<b>Claude</b>",
        &[CLAUDE],
        CLAUDE,
        "https://claude.ai:443/api/mcp/auth_callback",
    )
    .await;
    dcr.connect(
        "ChatGPT",
        &[CHATGPT],
        CHATGPT,
        "https://chatgpt.com/connector_platform_oauth_redirect?x=1",
    )
    .await;
}

#[tokio::test]
async fn a_loopback_client_may_choose_its_port_at_request_time() {
    let mut dcr = Dcr::new().await;
    let client = dcr
        .connect(
            "CLI",
            &["http://127.0.0.1/callback"],
            "http://127.0.0.1:53682/callback",
            "http://127.0.0.1:53683/callback",
        )
        .await;
    // Another port on the next run, with its own exact form-action origin.
    let verifier = nonce();
    let (_, headers, _) = dcr
        .consent_page(&client, "http://127.0.0.1:61000/callback", &verifier)
        .await;
    assert_eq!(form_action(&headers), "'self' http://127.0.0.1:61000");
    for other in [
        "http://localhost:53682/callback",
        "http://[::1]:53682/callback",
        "http://127.0.0.1:53682/callback/",
        "http://127.0.0.1:53682/Callback",
        "http://127.0.0.1:53682/callback?x=1",
        "https://127.0.0.1:53682/callback",
        "http://127.0.0.1:0/callback",
    ] {
        let (status, headers, _) = dcr
            .authorize(
                &client,
                other,
                &[
                    ("code_challenge_method", "S256"),
                    ("code_challenge", &nonce()),
                ],
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{other}");
        assert!(!headers.contains_key(header::LOCATION));
    }
}

#[tokio::test]
async fn registered_redirects_match_exactly_and_never_receive_errors() {
    let dcr = Dcr::new().await;
    let muse = dcr.register("Muse", &[MUSE]).await;
    for variant in [
        "http://agent.meta.ai/api/hatch/oauth/callback",
        "https://agent.meta.ai/api/hatch/oauth/callback/",
        "https://agent.meta.ai/api/hatch/oauth/callback2",
        "https://agent.meta.ai/api/hatch/oauth/callback/x",
        "https://agent.meta.ai/api/hatch/oauth/callback?x=1",
        "https://agent.meta.ai/api/hatch/oauth/callback#x",
        "https://AGENT.META.AI/api/hatch/oauth/callback",
        "https://evil.agent.meta.ai/api/hatch/oauth/callback",
        "https://agent.meta.ai.evil.com/api/hatch/oauth/callback",
        "https://x@agent.meta.ai/api/hatch/oauth/callback",
        "https://agent.meta.ai:443/api/hatch/oauth/callback",
        "https://agent.meta.ai:8443/api/hatch/oauth/callback",
        "https://agent.meta.ai/api/hatch/oauth/%63allback",
        "https://agent.meta.ai/api%2Fhatch%2Foauth%2Fcallback",
        "http://127.0.0.1:1234/api/hatch/oauth/callback",
    ] {
        let (status, headers, body) = dcr
            .authorize(
                &muse,
                variant,
                &[
                    ("code_challenge_method", "S256"),
                    ("code_challenge", &nonce()),
                ],
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{variant}");
        assert!(!headers.contains_key(header::LOCATION), "{variant}");
        assert!(body.contains("redirect_uri"), "{variant}: {body}");
    }
    // PKCE is required and S256 only; the error never goes to the redirect.
    let plain = "a".repeat(43);
    for pkce in [
        vec![],
        vec![("code_challenge", plain.as_str())],
        vec![
            ("code_challenge_method", "plain"),
            ("code_challenge", plain.as_str()),
        ],
        vec![("code_challenge_method", "S256")],
    ] {
        let (status, headers, _) = dcr.authorize(&muse, MUSE, &pkce).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{pkce:?}");
        assert!(!headers.contains_key(header::LOCATION));
    }
    // A forged, tampered, unsealed or other-deployment client_id is unknown.
    let mut tampered = muse.clone().into_bytes();
    let last = tampered.len() - 2;
    tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
    let foreign = {
        let other = Dcr::new().await;
        let mut key = std::fs::OpenOptions::new()
            .write(true)
            .open(other.fixture.encryption.path())
            .unwrap();
        key.write_all(&[0x31; 32]).unwrap();
        other.register("Muse", &[MUSE]).await
    };
    TEST_KEY_PATH.with(|path| *path.borrow_mut() = Some(dcr.fixture.encryption.path().into()));
    for client in [
        String::from_utf8(tampered).unwrap(),
        "dcr1.AAAA".into(),
        format!(
            "dcr1.{}",
            URL_SAFE_NO_PAD.encode(
                serde_json::to_vec(&json!({"client_name":"x","redirect_uris":[MUSE],"issued":0}))
                    .unwrap()
            )
        ),
        foreign,
        format!("{muse}x"),
    ] {
        let (status, headers, _) = dcr
            .authorize(
                &client,
                MUSE,
                &[
                    ("code_challenge_method", "S256"),
                    ("code_challenge", &nonce()),
                ],
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{client}");
        assert!(!headers.contains_key(header::LOCATION));
        let (status, _, _) = dcr.refresh(&client, "x").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{client}");
    }
}

#[tokio::test]
async fn a_token_exchange_must_repeat_the_exact_authorized_redirect() {
    let dcr = Dcr::new().await;
    let client = dcr
        .register("Two", &[CLAUDE, "http://127.0.0.1/callback"])
        .await;
    let verifier = nonce();
    let (_, _, target) = dcr
        .approve(&client, "http://127.0.0.1:50000/callback", &verifier)
        .await;
    let code = target
        .query_pairs()
        .find(|(key, _)| key == "code")
        .unwrap()
        .1
        .into_owned();
    // Another registered redirect, another loopback port, the registered
    // port-free form, or a wrong verifier: none spends the code.
    for (redirect, verifier) in [
        (CLAUDE, verifier.as_str()),
        ("http://127.0.0.1:50001/callback", verifier.as_str()),
        ("http://127.0.0.1/callback", verifier.as_str()),
        (
            "http://127.0.0.1:50000/callback",
            "wrong-verifier-wrong-verifier-wrong-verifier",
        ),
    ] {
        let (status, _, body) = dcr.exchange(&client, redirect, &code, verifier).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("invalid_grant")),
            "{redirect}"
        );
    }
    let (status, _, body) = dcr
        .exchange(&client, "http://127.0.0.1:50000/callback", &code, &verifier)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["refresh_token"].is_string());
}

#[tokio::test]
async fn registration_rejects_unsafe_metadata() {
    let dcr = Dcr::new().await;
    let long = format!("https://a.example/{}", "x".repeat(500));
    for (body, error) in [
        (
            json!({"redirect_uris":["http://evil.example/cb"]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"redirect_uris":["https://evil.example/cb#x"]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"redirect_uris":["https://evil.example/cb#"]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"redirect_uris":["https://u@evil.example/cb"]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"redirect_uris":["https://u:p@evil.example/cb"]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"redirect_uris":["https://*.evil.example/cb"]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"redirect_uris":["https://evil.example/*"]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"redirect_uris":["https://EVIL.example/cb"]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"redirect_uris":["https://evil.example\\@good.example/cb"]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"redirect_uris":["https://xn--80ak6aa92e.com/cb"]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"redirect_uris":["https://exаmple.com/cb"]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"redirect_uris":["https://evil.example/c\u{0007}b"]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"redirect_uris":["https://evil.example:443/cb"]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"redirect_uris":["https://evil.example:8443/cb"]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"redirect_uris":["https://203.0.113.9/cb"]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"redirect_uris":["https://localhost/cb"]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"redirect_uris":["http://127.0.0.1:80/cb"]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"redirect_uris":["http://127.0.0.2/cb"]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"redirect_uris":["http://LOCALHOST/cb"]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"redirect_uris":["https://project.crate.social/cb"]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"redirect_uris":["https://x.project.crate.social/cb"]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"redirect_uris":["com.example.app:/cb"]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"redirect_uris":["javascript:alert(1)"]}),
            "invalid_redirect_uri",
        ),
        (json!({"redirect_uris":[long]}), "invalid_redirect_uri"),
        (json!({"redirect_uris":[]}), "invalid_redirect_uri"),
        (json!({}), "invalid_redirect_uri"),
        (json!({"redirect_uris":MUSE}), "invalid_redirect_uri"),
        (
            json!({"redirect_uris":[MUSE, MUSE]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"redirect_uris":["https://a.example/1","https://a.example/2","https://a.example/3","https://a.example/4","https://a.example/5","https://a.example/6"]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"redirect_uris":[MUSE],"client_name":7}),
            "invalid_client_metadata",
        ),
        (
            json!({"redirect_uris":[MUSE],"grant_types":["implicit"]}),
            "invalid_client_metadata",
        ),
        (
            json!({"redirect_uris":[MUSE],"grant_types":["refresh_token"]}),
            "invalid_client_metadata",
        ),
        (
            json!({"redirect_uris":[MUSE],"response_types":["token"]}),
            "invalid_client_metadata",
        ),
        (
            json!({"redirect_uris":[MUSE],"response_types":[]}),
            "invalid_client_metadata",
        ),
        (
            json!({"redirect_uris":[MUSE],"grant_types":[]}),
            "invalid_client_metadata",
        ),
        (
            json!({"redirect_uris":[MUSE],"token_endpoint_auth_method":"client_secret_post"}),
            "invalid_client_metadata",
        ),
        (json!([MUSE]), "invalid_client_metadata"),
    ] {
        let (status, _, response) = dcr.register_from(&nonce(), body.clone()).await;
        assert_eq!(
            (status, response["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some(error)),
            "{body}"
        );
    }
    let (status, _, _) = dcr
        .send(
            Dcr::register_request(&nonce()),
            json!({"redirect_uris":[MUSE],"software_statement":"x".repeat(5000)}).to_string(),
        )
        .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    let (status, _, _) = dcr
        .send(
            axum::extract::Request::post("/oauth/register").header("cf-connecting-ip", "x"),
            json!({"redirect_uris":[MUSE]}).to_string(),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Names: invisible characters are removed and long names are cut.
    let (status, _, body) = dcr
        .register_from(
            &nonce(),
            json!({"redirect_uris":[MUSE],"client_name":format!("\u{202E}Mu\u{200B}se{}", "e".repeat(100))}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body["client_name"], format!("Muse{}", "e".repeat(76)));
    // The largest registration that still fits the authorize query.
    let (status, _, body) = dcr
        .register_from(
            &nonce(),
            json!({"redirect_uris":[format!("https://a.example/{}", "x".repeat(490)), format!("https://b.example/{}", "x".repeat(490))]}),
        )
        .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("invalid_client_metadata"))
    );
}

#[tokio::test]
async fn registration_is_rate_limited_per_address_and_globally() {
    let dcr = Dcr::new().await;
    // Concurrent requests from one address: exactly ten get through.
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..16 {
        let app = dcr.app.clone();
        set.spawn(async move {
            app.oneshot(
                Dcr::register_request("203.0.113.9")
                    .body(axum::body::Body::from(
                        json!({"redirect_uris":[MUSE]}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap()
        });
    }
    let mut statuses = Vec::new();
    while let Some(response) = set.join_next().await {
        let response = response.unwrap();
        if response.status() == StatusCode::TOO_MANY_REQUESTS {
            let retry: u64 = response.headers()[header::RETRY_AFTER]
                .to_str()
                .unwrap()
                .parse()
                .unwrap();
            assert!((3500..=3600).contains(&retry));
        }
        statuses.push(response.status());
    }
    assert_eq!(
        statuses
            .iter()
            .filter(|s| **s == StatusCode::CREATED)
            .count(),
        10
    );
    assert_eq!(
        statuses
            .iter()
            .filter(|s| **s == StatusCode::TOO_MANY_REQUESTS)
            .count(),
        6
    );
    // Limits apply before the body is read, whatever it contains.
    let (status, _, _) = dcr
        .register_from("203.0.113.9", json!({"redirect_uris":["bad"]}))
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    // The global cap, hit by many addresses at once.
    let mut set = tokio::task::JoinSet::new();
    for n in 0..200 {
        let app = dcr.app.clone();
        set.spawn(async move {
            app.oneshot(
                Dcr::register_request(&format!("198.51.100.{}", n / 5))
                    .body(axum::body::Body::from(
                        json!({"redirect_uris":[MUSE]}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
        });
    }
    let mut created = 0;
    while let Some(status) = set.join_next().await {
        match status.unwrap() {
            StatusCode::CREATED => created += 1,
            status => assert_eq!(status, StatusCode::TOO_MANY_REQUESTS),
        }
    }
    // 200 per window in total, and ten went to the first address.
    assert_eq!(created, 200 - 10);
    let (status, _, _) = dcr
        .register_from("192.0.2.1", json!({"redirect_uris":[MUSE]}))
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn without_the_connector_key_registration_is_refused_and_nothing_is_access_only() {
    // A registration from when the key was configured.
    let mut dcr = Dcr::new().await;
    let client = dcr.register("Muse", &[MUSE]).await;
    TEST_KEY_PATH.with(|path| *path.borrow_mut() = None);
    dcr.restart();
    let (status, _, body) = dcr
        .register_from(&nonce(), json!({"redirect_uris":[MUSE]}))
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"], "temporarily_unavailable");
    assert!(
        body["error_description"]
            .as_str()
            .unwrap()
            .contains("not enabled")
    );
    let (_, _, metadata) = dcr
        .send(
            axum::extract::Request::get("/.well-known/oauth-authorization-server"),
            String::new(),
        )
        .await;
    let metadata: Value = serde_json::from_str(&metadata).unwrap();
    assert!(metadata.get("registration_endpoint").is_none());
    // The earlier registration can't start a sign-in that would end in an
    // access-only grant.
    let (status, headers, _) = dcr
        .authorize(
            &client,
            MUSE,
            &[
                ("code_challenge_method", "S256"),
                ("code_challenge", &nonce()),
            ],
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(!headers.contains_key(header::LOCATION));
    assert!(dcr.broker().store.lock().await.grants.is_empty());
    assert!(dcr.slots.lock().unwrap().is_empty());
}

#[tokio::test]
async fn pinned_clients_keep_their_consent_page_and_policy() {
    let dcr = Dcr::new().await;
    let redirect = "http://127.0.0.1:49152/callback";
    let verifier = nonce();
    let (html, headers, target) = dcr.approve(CODEX_PUBLIC_CLIENT, redirect, &verifier).await;
    assert!(!html.contains("Unverified app"));
    assert!(!html.contains("redirect-host"));
    assert_eq!(form_action(&headers), "'self'");
    let code = target
        .query_pairs()
        .find(|(key, _)| key == "code")
        .unwrap()
        .1
        .into_owned();
    let (status, _, body) = dcr
        .exchange(CODEX_PUBLIC_CLIENT, redirect, &code, &verifier)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["refresh_token"].is_string());
    // A pinned client ID is not a registration.
    assert!(dcr.broker().registered(CODEX_PUBLIC_CLIENT).is_none());
    assert!(dcr::redirect_origin(dcr.broker(), CODEX_PUBLIC_CLIENT, redirect).is_none());
}

const DAY: i64 = 24 * 60 * 60;
const WINDOW: i64 = dcr::UNUSED_WINDOW as i64;

fn skew(seconds: i64) {
    dcr::TEST_CLOCK_SKEW.with(|clock| clock.set(seconds));
}

impl Dcr {
    async fn authorize_status(&self, client: &str, redirect: &str) -> (StatusCode, Value) {
        let (status, _, body) = self
            .authorize(
                client,
                redirect,
                &[
                    ("code_challenge_method", "S256"),
                    ("code_challenge", &nonce()),
                ],
            )
            .await;
        (status, serde_json::from_str(&body).unwrap_or(Value::Null))
    }

    async fn grant(&self, client: &str, redirect: &str) -> Value {
        let verifier = nonce();
        let (_, _, target) = self.approve(client, redirect, &verifier).await;
        let code = target
            .query_pairs()
            .find(|(key, _)| key == "code")
            .unwrap()
            .1
            .into_owned();
        let (status, _, body) = self.exchange(client, redirect, &code, &verifier).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }
}

fn assert_expired((status, body): (StatusCode, Value)) {
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_client");
    assert!(
        body["error_description"]
            .as_str()
            .unwrap()
            .contains("Register again"),
        "{body}"
    );
}

#[tokio::test]
async fn an_unused_registration_stops_starting_authorizations_after_the_window() {
    let dcr = Dcr::new().await;
    let client = dcr.register("Muse", &[MUSE]).await;
    skew(WINDOW - DAY);
    assert_eq!(
        dcr.authorize_status(&client, MUSE).await.0,
        StatusCode::SEE_OTHER
    );
    skew(WINDOW + 1);
    assert_expired(dcr.authorize_status(&client, MUSE).await);
    // A fresh registration works at once.
    let again = dcr.register("Muse", &[MUSE]).await;
    assert_eq!(
        dcr.authorize_status(&again, MUSE).await.0,
        StatusCode::SEE_OTHER
    );
    skew(0);
}

#[tokio::test]
async fn a_client_with_a_live_grant_keeps_working_past_the_window_and_across_restarts() {
    let mut dcr = Dcr::new().await;
    // Registered 29 days ago, so the grant is issued inside the window.
    skew(-(WINDOW - DAY));
    let client = dcr.register("Claude", &[CLAUDE]).await;
    skew(0);
    let body = dcr.grant(&client, CLAUDE).await;
    let marker = dcr
        .slots
        .lock()
        .unwrap()
        .keys()
        .filter(|key| key.starts_with("/dcr-client/"))
        .count();
    assert_eq!(marker, 1);

    // Two days later the registration is 31 days old.
    skew(2 * DAY);
    dcr.restart();
    let (status, _, refreshed) = dcr
        .refresh(&client, body["refresh_token"].as_str().unwrap())
        .await;
    assert_eq!(status, StatusCode::OK, "{refreshed}");
    let (status, board) = dcr
        .read_board(refreshed["access_token"].as_str().unwrap())
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(board["result"].is_object(), "{board}");
    assert_eq!(
        dcr.authorize_status(&client, CLAUDE).await.0,
        StatusCode::SEE_OTHER
    );
    dcr.grant(&client, CLAUDE).await;

    // Once every grant has passed its deadline, the marker no longer counts.
    skew(WINDOW + 2 * DAY);
    assert_expired(dcr.authorize_status(&client, CLAUDE).await);
    skew(0);
}

#[tokio::test]
async fn registrations_sealed_without_a_time_count_from_the_lifecycle_date() {
    let dcr = Dcr::new().await;
    let client = dcr::legacy_id_for_test(dcr.broker(), &[MUSE]);
    let real = (dcr::now() as i64) - dcr::TEST_CLOCK_SKEW.with(std::cell::Cell::get);
    let at = |offset: i64| dcr::LEGACY_ISSUED as i64 + offset - real;
    skew(at(WINDOW - DAY));
    assert_eq!(
        dcr.authorize_status(&client, MUSE).await.0,
        StatusCode::SEE_OTHER
    );
    skew(at(WINDOW + 1));
    assert_expired(dcr.authorize_status(&client, MUSE).await);
    skew(0);
}

#[tokio::test]
async fn the_rate_limit_keys_only_on_cf_connecting_ip() {
    let dcr = Dcr::new().await;
    for n in 0..10 {
        let (status, _, _) = dcr
            .send(
                Dcr::register_request("203.0.113.7")
                    .header("x-forwarded-for", format!("198.51.100.{n}"))
                    .header("true-client-ip", format!("198.51.100.{n}")),
                json!({"redirect_uris":[MUSE]}).to_string(),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED);
    }
    let (status, _, _) = dcr
        .send(
            Dcr::register_request("203.0.113.7").header("x-forwarded-for", "192.0.2.99"),
            json!({"redirect_uris":[MUSE]}).to_string(),
        )
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    // Without CF-Connecting-IP every request shares one bucket, whatever
    // X-Forwarded-For says.
    for n in 0..11 {
        let (status, _, _) = dcr
            .send(
                axum::extract::Request::post("/oauth/register")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("x-forwarded-for", format!("198.51.100.{n}")),
                json!({"redirect_uris":[MUSE]}).to_string(),
            )
            .await;
        let expected = if n < 10 {
            StatusCode::CREATED
        } else {
            StatusCode::TOO_MANY_REQUESTS
        };
        assert_eq!(status, expected, "{n}");
    }
}

impl Dcr {
    fn keys(&self, prefix: &str) -> Vec<(String, Vec<u8>)> {
        let mut keys: Vec<_> = self
            .slots
            .lock()
            .unwrap()
            .iter()
            .filter(|(key, _)| key.starts_with(prefix))
            .map(|(key, (value, _))| (key.clone(), value.clone()))
            .collect();
        keys.sort();
        keys
    }

    fn fail(&self, on: bool) {
        self.failing.store(on, std::sync::atomic::Ordering::SeqCst);
    }

    /// Approve and exchange; the token reply, whatever it is.
    async fn try_grant(&self, client: &str, redirect: &str) -> (StatusCode, Value) {
        let verifier = nonce();
        let (_, _, target) = self.approve(client, redirect, &verifier).await;
        let Some(code) = target.query_pairs().find(|(key, _)| key == "code") else {
            let error = target
                .query_pairs()
                .find(|(key, _)| key == "error")
                .map(|(_, value)| value.into_owned());
            return (StatusCode::SERVICE_UNAVAILABLE, json!({ "error": error }));
        };
        let code = code.1.into_owned();
        let (status, _, body) = self.exchange(client, redirect, &code, &verifier).await;
        (status, body)
    }
}

#[tokio::test]
async fn a_failed_commit_writes_neither_the_grant_nor_the_marker_and_a_retry_writes_both() {
    let dcr = Dcr::new().await;
    let client = dcr.register("Claude", &[CLAUDE]).await;
    dcr.fail(true);
    let (status, body) = dcr.try_grant(&client, CLAUDE).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert!(body.get("refresh_token").is_none(), "{body}");
    assert!(dcr.keys("/connector-session/").is_empty());
    assert!(dcr.keys("/dcr-client/").is_empty());

    dcr.fail(false);
    dcr.grant(&client, CLAUDE).await;
    assert_eq!(dcr.keys("/connector-session/").len(), 1);
    assert_eq!(dcr.keys("/dcr-client/").len(), 1);
}

#[tokio::test]
async fn a_failed_refresh_commit_keeps_the_old_refresh_token_and_both_records() {
    let dcr = Dcr::new().await;
    let client = dcr.register("Claude", &[CLAUDE]).await;
    let body = dcr.grant(&client, CLAUDE).await;
    let token = body["refresh_token"].as_str().unwrap();
    let before = (dcr.keys("/connector-session/"), dcr.keys("/dcr-client/"));

    dcr.fail(true);
    let (status, _, failed) = dcr.refresh(&client, token).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{failed}");
    assert_eq!(failed["error"], "temporarily_unavailable");
    assert_eq!(
        (dcr.keys("/connector-session/"), dcr.keys("/dcr-client/")),
        before
    );

    dcr.fail(false);
    let (status, _, refreshed) = dcr.refresh(&client, token).await;
    assert_eq!(status, StatusCode::OK, "{refreshed}");
    assert_ne!(dcr.keys("/connector-session/"), before.0);
    assert_ne!(dcr.keys("/dcr-client/"), before.1);
}

#[tokio::test]
async fn a_worker_without_the_commit_route_is_retryable_and_rotates_nothing() {
    let dcr = Dcr::new().await;
    let client = dcr.register("Claude", &[CLAUDE]).await;
    let body = dcr.grant(&client, CLAUDE).await;
    let token = body["refresh_token"].as_str().unwrap();
    let before = (dcr.keys("/connector-session/"), dcr.keys("/dcr-client/"));

    // An old Worker: /connector-commit is absent (404).
    dcr.slots
        .lock()
        .unwrap()
        .insert(NO_COMMIT_ROUTE.into(), (Vec::new(), "\"x\"".into()));
    let (status, _, failed) = dcr.refresh(&client, token).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{failed}");
    assert_eq!(failed["error"], "temporarily_unavailable");
    assert_eq!(
        (dcr.keys("/connector-session/"), dcr.keys("/dcr-client/")),
        before
    );
    // A new grant is refused too, and nothing is written without the marker.
    let other = dcr.register("Muse", &[MUSE]).await;
    let (status, _) = dcr.try_grant(&other, MUSE).await;
    assert_ne!(status, StatusCode::OK);
    assert_eq!(dcr.keys("/connector-session/"), before.0);
    assert_eq!(dcr.keys("/dcr-client/"), before.1);

    // Once the Worker has the route, the same refresh token still works.
    dcr.slots.lock().unwrap().remove(NO_COMMIT_ROUTE);
    let (status, _, refreshed) = dcr.refresh(&client, token).await;
    assert_eq!(status, StatusCode::OK, "{refreshed}");
}

#[tokio::test]
async fn a_live_grant_whose_marker_was_missed_gets_it_on_the_next_refresh() {
    let dcr = Dcr::new().await;
    skew(-(WINDOW - DAY));
    let client = dcr.register("Claude", &[CLAUDE]).await;
    skew(0);
    let body = dcr.grant(&client, CLAUDE).await;
    // As if #82's best-effort marker write had failed.
    let (marker, _) = dcr.keys("/dcr-client/").remove(0);
    dcr.slots.lock().unwrap().remove(&marker);
    skew(2 * DAY);
    assert_expired(dcr.authorize_status(&client, CLAUDE).await);

    let (status, _, refreshed) = dcr
        .refresh(&client, body["refresh_token"].as_str().unwrap())
        .await;
    assert_eq!(status, StatusCode::OK, "{refreshed}");
    assert_eq!(dcr.keys("/dcr-client/").len(), 1);
    assert_eq!(
        dcr.authorize_status(&client, CLAUDE).await.0,
        StatusCode::SEE_OTHER
    );
    skew(0);
}

#[tokio::test]
async fn revoking_a_registered_clients_grant_is_unchanged() {
    let dcr = Dcr::new().await;
    let client = dcr.register("Claude", &[CLAUDE]).await;
    let body = dcr.grant(&client, CLAUDE).await;
    let token = body["refresh_token"].as_str().unwrap();
    let access = body["access_token"].as_str().unwrap();
    assert_eq!(dcr.read_board(access).await.0, StatusCode::OK);
    let form = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([("client_id", client.as_str()), ("token", token)])
        .finish();
    let (status, _, _) = dcr
        .send(
            axum::extract::Request::post("/oauth/revoke")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded"),
            form,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(dcr.read_board(access).await.0, StatusCode::UNAUTHORIZED);
    let (status, _, _) = dcr.refresh(&client, token).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn for_agents_surfaces_agree_with_the_enforced_values() {
    use super::super::for_agents::{LLMS_PATH, ROOT_METADATA_PATH};
    let duration = |secs: u64| {
        if secs % 86_400 == 0 {
            format!("{} days", secs / 86_400)
        } else {
            format!("{} hour", secs / 3600)
        }
    };
    let dcr = Dcr::new().await;
    let get = |path: &'static str| dcr.send(axum::extract::Request::get(path), String::new());
    let (status, headers, text) = get(LLMS_PATH).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_TYPE], "text/plain; charset=utf-8");
    assert_eq!(headers[header::CACHE_CONTROL], "public, max-age=3600");
    assert!(text.contains(&format!("- MCP server: `{RESOURCE}` (Streamable HTTP)\n")));
    assert!(text.contains(&format!("`{}`", projects::SCOPE)));
    assert!(text.contains(&format!(
        "Access tokens last {}, never",
        duration(CONNECTOR_TOKEN_TTL.as_secs())
    )));
    assert!(text.contains(&format!(
        "; {} without use",
        duration(projects_sessions::CONNECTOR_IDLE)
    )));
    assert!(text.contains(&format!(
        "at most {} from sign-in",
        duration(projects_sessions::CONNECTOR_ABSOLUTE)
    )));
    assert!(text.contains(&format!("`{HOST}/oauth/register`")));
    assert!(text.contains("(`invalid_client`)"));
    assert!(text.contains("- First call: `get_agent_guide`: it "));

    let (status, _, path_doc) = get(METADATA_PATH).await;
    assert_eq!(status, StatusCode::OK);
    let (status, headers, root_doc) = get(ROOT_METADATA_PATH).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_TYPE], "application/json");
    assert_eq!(root_doc, path_doc);
    let doc: Value = serde_json::from_str(&root_doc).unwrap();
    assert_eq!(doc["resource"], RESOURCE);
    assert_eq!(doc["authorization_servers"], json!([HOST]));
    assert_eq!(doc["scopes_supported"], json!([projects::SCOPE]));
    assert_eq!(doc["bearer_methods_supported"], json!(["header"]));
    assert_eq!(doc["resource_documentation"], format!("{HOST}/auth/agent"));

    let (_, headers, _) = dcr
        .send(axum::extract::Request::post("/mcp"), String::new())
        .await;
    // The 401 is unchanged: no `error`, the scope hint, and the path-form
    // metadata that current clients follow.
    assert_eq!(
        headers[header::WWW_AUTHENTICATE],
        format!(
            "Bearer resource_metadata=\"{HOST}{METADATA_PATH}\", scope=\"{}\"",
            projects::SCOPE
        )
    );

    let (status, _, landing) = get("/").await;
    assert_eq!(status, StatusCode::OK);
    assert!(landing.contains("<section id=\"for-agents\""));
    assert!(landing.contains(&format!(
        "<dt>MCP server</dt><dd><code>{RESOURCE}</code> (Streamable HTTP)</dd>"
    )));
    assert!(landing.contains("<h3>Rules and errors</h3>"));
    assert!(landing.contains("<a href=\"/llms.txt\">"));
    assert!(!landing.contains("<!-- for-agents -->"));
}

#[tokio::test]
async fn without_the_connector_key_llms_txt_offers_no_registration() {
    let dcr = Dcr::with_key(false).await;
    let (status, _, text) = dcr
        .send(axum::extract::Request::get("/llms.txt"), String::new())
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!text.contains("/oauth/register"));
    assert!(!text.contains("invalid_client"));
    assert!(text.contains("No refresh token is issued"));
}

/// How a grant's issuance is made to fail after its session is staged.
#[derive(Clone, Copy)]
enum LateFailure {
    /// Upstream restoration: the Space refuses the agent.
    Restore,
    /// `issue_access` (`prepare_access`) refuses, as a full token table would.
    IssueAccess,
}

impl Dcr {
    /// Approves, then breaks the step after staging, then exchanges.
    async fn failed_grant(&self, client: &str, redirect: &str, failure: LateFailure) -> Value {
        let verifier = nonce();
        let (_, _, target) = self.approve(client, redirect, &verifier).await;
        let code = target
            .query_pairs()
            .find(|(key, _)| key == "code")
            .unwrap()
            .1
            .into_owned();
        match failure {
            LateFailure::Restore => self.fixture.pds.0.lock().unwrap().space_unauthorized = true,
            LateFailure::IssueAccess => TEST_ACCESS_FAILS.with(|fails| fails.set(true)),
        }
        let (status, _, body) = self.exchange(client, redirect, &code, &verifier).await;
        assert_ne!(status, StatusCode::OK, "{body}");
        assert!(body.get("access_token").is_none(), "{body}");
        assert!(body.get("refresh_token").is_none(), "{body}");
        match failure {
            LateFailure::Restore => self.fixture.pds.0.lock().unwrap().space_unauthorized = false,
            LateFailure::IssueAccess => {
                assert!(
                    !TEST_ACCESS_FAILS.with(|fails| fails.get()),
                    "failure not reached"
                );
            }
        }
        body
    }
}

async fn a_late_failure_leaves_no_grant_and_no_marker(failure: LateFailure) {
    let dcr = Dcr::new().await;
    skew(-(WINDOW - DAY));
    let client = dcr.register("Claude", &[CLAUDE]).await;
    skew(0);
    let grants = dcr.broker().store.lock().await.grants.len();
    dcr.failed_grant(&client, CLAUDE, failure).await;
    assert!(dcr.keys("/connector-session/").is_empty());
    assert!(dcr.keys("/dcr-client/").is_empty());
    assert_eq!(dcr.broker().store.lock().await.grants.len(), grants);
    // The registration didn't become "used": past the window it is refused.
    skew(2 * DAY);
    assert_expired(dcr.authorize_status(&client, CLAUDE).await);
    skew(0);
    // A retry inside the window issues normally, with both records.
    let fresh = dcr.register("Claude", &[CLAUDE]).await;
    dcr.grant(&fresh, CLAUDE).await;
    assert_eq!(dcr.keys("/connector-session/").len(), 1);
    assert_eq!(dcr.keys("/dcr-client/").len(), 1);
}

#[tokio::test]
async fn a_restore_failure_after_staging_leaves_no_grant_and_no_marker() {
    a_late_failure_leaves_no_grant_and_no_marker(LateFailure::Restore).await;
}

#[tokio::test]
async fn an_issue_access_failure_after_staging_leaves_no_grant_and_no_marker() {
    a_late_failure_leaves_no_grant_and_no_marker(LateFailure::IssueAccess).await;
}

#[tokio::test]
async fn a_failed_issuance_leaves_another_grants_marker_intact() {
    for failure in [LateFailure::Restore, LateFailure::IssueAccess] {
        let mut dcr = Dcr::new().await;
        skew(-(WINDOW - DAY));
        let client = dcr.register("Claude", &[CLAUDE]).await;
        skew(0);
        let live = dcr.grant(&client, CLAUDE).await;
        let before = (dcr.keys("/connector-session/"), dcr.keys("/dcr-client/"));
        assert_eq!(before.1.len(), 1);

        dcr.failed_grant(&client, CLAUDE, failure).await;
        assert_eq!(
            (dcr.keys("/connector-session/"), dcr.keys("/dcr-client/")),
            before
        );
        // The live grant and its marker still carry the client past the window.
        skew(2 * DAY);
        dcr.restart();
        assert_eq!(
            dcr.authorize_status(&client, CLAUDE).await.0,
            StatusCode::SEE_OTHER
        );
        let (status, _, refreshed) = dcr
            .refresh(&client, live["refresh_token"].as_str().unwrap())
            .await;
        assert_eq!(status, StatusCode::OK, "{refreshed}");
        skew(0);
    }
}

impl Dcr {
    fn arm(&self, flag: &str) {
        self.slots
            .lock()
            .unwrap()
            .insert(flag.into(), (Vec::new(), "\"x\"".into()));
    }

    fn armed(&self, flag: &str) -> bool {
        self.slots.lock().unwrap().contains_key(flag)
    }

    fn connector_slot(&self, client: &str, token: &str) -> projects_sessions::Slot {
        projects_connector::Refresh::decode(self.broker(), client, token)
            .unwrap()
            .slot(self.broker(), client)
            .unwrap()
    }
}

#[tokio::test]
async fn a_committed_grant_whose_reply_was_lost_is_kept_and_returned() {
    let mut dcr = Dcr::new().await;
    let client = dcr.register("Claude", &[CLAUDE]).await;
    dcr.arm(LOSE_COMMIT_REPLY);
    // The Worker commits grant and marker, then the reply is lost. The
    // re-read finds the published grant, so the prebuilt response stands.
    let body = dcr.grant(&client, CLAUDE).await;
    assert!(!dcr.armed(LOSE_COMMIT_REPLY), "the commit ran");
    assert_eq!(dcr.keys("/connector-session/").len(), 1);
    assert_eq!(dcr.keys("/dcr-client/").len(), 1);
    let (status, board) = dcr.read_board(body["access_token"].as_str().unwrap()).await;
    assert_eq!(status, StatusCode::OK, "{board}");
    dcr.restart();
    let (status, _, refreshed) = dcr
        .refresh(&client, body["refresh_token"].as_str().unwrap())
        .await;
    assert_eq!(status, StatusCode::OK, "{refreshed}");
}

#[tokio::test]
async fn a_committed_refresh_whose_reply_was_lost_returns_the_new_tokens() {
    let dcr = Dcr::new().await;
    let client = dcr.register("Claude", &[CLAUDE]).await;
    let body = dcr.grant(&client, CLAUDE).await;
    let old = body["refresh_token"].as_str().unwrap();
    dcr.arm(LOSE_COMMIT_REPLY);
    let (status, _, refreshed) = dcr.refresh(&client, old).await;
    assert!(!dcr.armed(LOSE_COMMIT_REPLY), "the commit ran");
    // The rotation committed, so the old token is spent; the client gets
    // the new tokens the re-read confirmed.
    assert_eq!(status, StatusCode::OK, "{refreshed}");
    let new = refreshed["refresh_token"].as_str().unwrap();
    assert_ne!(new, old);
    assert_eq!(dcr.keys("/connector-session/").len(), 1);
    assert_eq!(dcr.keys("/dcr-client/").len(), 1);
    let (status, board) = dcr
        .read_board(refreshed["access_token"].as_str().unwrap())
        .await;
    assert_eq!(status, StatusCode::OK, "{board}");
    // A client that retried the old token anyway gets the busy answer for
    // the reuse grace (never invalid_grant), and the new token works.
    let (status, headers, _) = dcr.refresh(&client, old).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(headers.contains_key(header::RETRY_AFTER));
    let (status, _, again) = dcr.refresh(&client, new).await;
    assert_eq!(status, StatusCode::OK, "{again}");
}

#[tokio::test]
async fn a_definitely_refused_commit_removes_only_the_staged_session() {
    let dcr = Dcr::new().await;
    let client = dcr.register("Claude", &[CLAUDE]).await;
    dcr.arm(REJECT_COMMIT);
    let (status, body) = dcr.try_grant(&client, CLAUDE).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(!dcr.armed(REJECT_COMMIT), "the commit was refused");
    assert!(dcr.keys("/connector-session/").is_empty());
    assert!(dcr.keys("/dcr-client/").is_empty());
    dcr.grant(&client, CLAUDE).await;
    assert_eq!(dcr.keys("/connector-session/").len(), 1);
    assert_eq!(dcr.keys("/dcr-client/").len(), 1);
}

#[tokio::test]
async fn a_stale_cleanup_never_removes_a_concurrently_published_grant() {
    let dcr = Dcr::new().await;
    let client = dcr.register("Claude", &[CLAUDE]).await;
    let body = dcr.grant(&client, CLAUDE).await;
    let token = body["refresh_token"].as_str().unwrap();
    let secret = projects_connector::Refresh::decode(dcr.broker(), &client, token)
        .unwrap()
        .secret;
    let publisher = dcr.connector_slot(&client, token);
    publisher.unpublish_for_test().await;
    // A cleanup reads the staged version...
    let cleanup = dcr.connector_slot(&client, token);
    assert!(cleanup.connector_expiry_for_test().await.is_some());
    // ...the issuance publishes meanwhile...
    publisher.publish_connector(&secret).await.unwrap();
    let published = (dcr.keys("/connector-session/"), dcr.keys("/dcr-client/"));
    // ...and the stale delete is refused by its CAS.
    assert!(cleanup.remove().await.is_err());
    // A cleanup that reads after publication leaves it alone too.
    dcr.connector_slot(&client, token)
        .discard_staged()
        .await
        .unwrap();
    assert_eq!(
        (dcr.keys("/connector-session/"), dcr.keys("/dcr-client/")),
        published
    );
    let (status, _, refreshed) = dcr.refresh(&client, token).await;
    assert_eq!(status, StatusCode::OK, "{refreshed}");
}

#[tokio::test]
async fn security_txt_is_served_at_both_paths() {
    let dcr = Dcr::with_key(false).await;
    let body = "Contact: https://github.com/brittanyellich/crate-projects/security/advisories/new\n\
Expires: 2027-12-18T00:00:00.000Z\n\
Preferred-Languages: en\n\
Canonical: https://project.crate.social/.well-known/security.txt\n";
    for path in ["/.well-known/security.txt", "/security.txt"] {
        let (status, headers, text) = dcr
            .send(axum::extract::Request::get(path), String::new())
            .await;
        assert_eq!(status, StatusCode::OK, "{path}");
        assert_eq!(
            headers[header::CONTENT_TYPE],
            "text/plain; charset=utf-8",
            "{path}"
        );
        assert_eq!(text, body, "{path}");
    }
}
