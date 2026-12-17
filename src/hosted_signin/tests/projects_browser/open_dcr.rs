//! Open dynamic client registration through the real router: register, then
//! /oauth/authorize, the PDS sign-in, consent, /oauth/token and /mcp.

use super::*;
use projects_connector::TEST_KEY_PATH;

const MUSE: &str = "https://agent.meta.ai/api/hatch/oauth/callback";
// Claude's published client metadata, https://claude.ai/oauth/mcp-oauth-client-metadata.
const CLAUDE: &str = "https://claude.ai/api/mcp/auth_callback";
// https://developers.openai.com/apps-sdk/build/auth (servers that return iss).
const CHATGPT: &str = "https://chatgpt.com/connector_platform_oauth_redirect";

struct Server {
    http: reqwest::Client,
    base: String,
    fixture: Fixture,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Server {
    async fn start() -> Self {
        let fixture = Fixture::new();
        TEST_KEY_PATH.with(|path| *path.borrow_mut() = Some(fixture.encryption.path().into()));
        let (base, task) = fixture.start().await;
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .unwrap();
        Self {
            http,
            base,
            fixture,
            task,
        }
    }

    async fn register_from(&self, ip: &str, body: Value) -> (StatusCode, Value) {
        let response = self
            .http
            .post(format!("{}/oauth/register", self.base))
            .header(header::CONTENT_TYPE, "application/json")
            .header("cf-connecting-ip", ip)
            .body(body.to_string())
            .send()
            .await
            .unwrap();
        let status = response.status();
        let bytes = response.bytes().await.unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn register(&self, name: &str, redirects: &[&str]) -> String {
        let (status, body) = self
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
        assert!(body.get("client_secret").is_none());
        assert!(body.get("logo_uri").is_none());
        assert_eq!(body["redirect_uris"], json!(redirects));
        body["client_id"].as_str().unwrap().to_owned()
    }

    fn authorize(
        &self,
        client: &str,
        redirect: &str,
        pkce: &[(&str, &str)],
    ) -> reqwest::RequestBuilder {
        let mut query = vec![
            ("response_type", "code"),
            ("client_id", client),
            ("redirect_uri", redirect),
            ("resource", RESOURCE),
            ("state", "dcr-state"),
            ("account", OTHER_DID),
        ];
        query.extend_from_slice(pkce);
        self.http
            .get(format!("{}/oauth/authorize", self.base))
            .query(&query)
    }

    /// Runs authorize, the PDS callback and consent; returns the consent
    /// page and the redirect the browser is sent to.
    async fn approve(&self, client: &str, redirect: &str, verifier: &str) -> (String, Url) {
        let challenge = URL_SAFE_NO_PAD.encode(fingerprint(verifier));
        let response = self
            .authorize(
                client,
                redirect,
                &[
                    ("code_challenge_method", "S256"),
                    ("code_challenge", &challenge),
                ],
            )
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER, "{redirect}");
        let binding = response.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let state = self.fixture.pds.0.lock().unwrap().state.clone();
        let consent = self
            .http
            .get(format!("{}{CALLBACK}", self.base))
            .query(&[
                ("code", "synthetic-pds-code"),
                ("state", &state),
                ("iss", PDS),
            ])
            .header(header::COOKIE, &binding)
            .send()
            .await
            .unwrap();
        assert_eq!(consent.status(), StatusCode::OK);
        let html = consent.text().await.unwrap();
        let csrf = html
            .split_once("name=\"csrf\" value=\"")
            .unwrap()
            .1
            .split_once('"')
            .unwrap()
            .0
            .to_owned();
        let approved = self
            .http
            .post(format!("{}/oauth/consent", self.base))
            .header(header::COOKIE, &binding)
            .form(&[("csrf", csrf.as_str()), ("decision", "allow")])
            .send()
            .await
            .unwrap();
        assert_eq!(approved.status(), StatusCode::SEE_OTHER);
        let target = Url::parse(approved.headers()[header::LOCATION].to_str().unwrap()).unwrap();
        (html, target)
    }

    async fn exchange(
        &self,
        client: &str,
        redirect: &str,
        code: &str,
        verifier: &str,
    ) -> (StatusCode, Value) {
        let response = self
            .http
            .post(format!("{}/oauth/token", self.base))
            .form(&[
                ("grant_type", "authorization_code"),
                ("client_id", client),
                ("redirect_uri", redirect),
                ("code", code),
                ("resource", RESOURCE),
                ("code_verifier", verifier),
            ])
            .send()
            .await
            .unwrap();
        let status = response.status();
        (
            status,
            serde_json::from_slice(&response.bytes().await.unwrap()).unwrap(),
        )
    }

    /// A full connection: register, approve, exchange (first with a wrong
    /// redirect, which must fail), then read the board over /mcp.
    async fn connect(
        &self,
        name: &str,
        registered: &[&str],
        redirect: &str,
        wrong: &str,
    ) -> String {
        let client = self.register(name, registered).await;
        let verifier = nonce();
        let (html, target) = self.approve(&client, redirect, &verifier).await;
        assert!(html.contains("Unverified app"), "{html}");
        assert!(html.contains(&goal_page::escape(name)), "{html}");
        let host = Url::parse(redirect).unwrap();
        let host = host.host_str().unwrap();
        assert!(
            html.contains(&format!("<strong class=\"redirect-host\">{host}")),
            "{html}"
        );
        assert!(!html.contains("<b>Claude"));
        assert!(!html.contains("logo.png"));
        assert!(!html.contains("evil.example"));
        assert_eq!(
            target[..url::Position::BeforeQuery].trim_end_matches('?'),
            redirect
        );
        let pairs: HashMap<_, _> = target.query_pairs().collect();
        assert_eq!(pairs["state"], "dcr-state");
        assert_eq!(pairs["iss"], HOST);
        let code = pairs["code"].to_string();
        let (status, body) = self.exchange(&client, wrong, &code, &verifier).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("invalid_grant"))
        );
        let (status, body) = self.exchange(&client, redirect, &code, &verifier).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let grant = body["access_token"].as_str().unwrap();
        assert!(mcp_board(&self.http, &self.base, grant).await["result"].is_object());
        client
    }
}

#[tokio::test]
async fn muse_claude_and_chatgpt_connect_through_open_registration() {
    let server = Server::start().await;
    let metadata: Value = server
        .http
        .get(format!(
            "{}/.well-known/oauth-authorization-server",
            server.base
        ))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .map(|bytes| serde_json::from_slice(&bytes).unwrap())
        .unwrap();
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
    server
        .connect(
            "Muse",
            &[MUSE],
            MUSE,
            "https://agent.meta.ai/api/hatch/oauth/callback/",
        )
        .await;
    server
        .connect(
            "<b>Claude</b>",
            &[CLAUDE],
            CLAUDE,
            "https://claude.ai:443/api/mcp/auth_callback",
        )
        .await;
    server
        .connect(
            "ChatGPT",
            &[CHATGPT],
            CHATGPT,
            "https://chatgpt.com/connector_platform_oauth_redirect?x=1",
        )
        .await;
}

#[tokio::test]
async fn a_loopback_client_may_choose_its_port_at_request_time() {
    let server = Server::start().await;
    let client = server
        .connect(
            "CLI",
            &["http://127.0.0.1/callback"],
            "http://127.0.0.1:53682/callback",
            "http://127.0.0.1:53683/callback",
        )
        .await;
    for other in [
        "http://localhost:53682/callback",
        "http://[::1]:53682/callback",
        "http://127.0.0.1:53682/callback/",
        "http://127.0.0.1:53682/Callback",
        "https://127.0.0.1:53682/callback",
    ] {
        let response = server
            .authorize(
                &client,
                other,
                &[
                    ("code_challenge_method", "S256"),
                    ("code_challenge", &nonce()),
                ],
            )
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{other}");
        assert!(!response.headers().contains_key(header::LOCATION));
    }
}

#[tokio::test]
async fn registered_redirects_match_exactly_and_never_receive_errors() {
    let server = Server::start().await;
    let muse = server.register("Muse", &[MUSE]).await;
    for variant in [
        "http://agent.meta.ai/api/hatch/oauth/callback",
        "https://agent.meta.ai/api/hatch/oauth/callback/",
        "https://agent.meta.ai/api/hatch/oauth/callback2",
        "https://agent.meta.ai/api/hatch/oauth/callback/x",
        "https://agent.meta.ai/api/hatch/oauth/callback?x=1",
        "https://agent.meta.ai/api/hatch/oauth/callback#x",
        "https://AGENT.META.AI/api/hatch/oauth/callback",
        "https://Agent.Meta.Ai/api/hatch/oauth/callback",
        "https://evil.agent.meta.ai/api/hatch/oauth/callback",
        "https://agent.meta.ai.evil.com/api/hatch/oauth/callback",
        "https://x@agent.meta.ai/api/hatch/oauth/callback",
        "https://agent.meta.ai:443/api/hatch/oauth/callback",
        "https://agent.meta.ai:8443/api/hatch/oauth/callback",
        "https://agent.meta.ai/api/hatch/oauth/%63allback",
        "https://agent.meta.ai/api%2Fhatch%2Foauth%2Fcallback",
        "http://127.0.0.1:1234/api/hatch/oauth/callback",
    ] {
        let response = server
            .authorize(
                &muse,
                variant,
                &[
                    ("code_challenge_method", "S256"),
                    ("code_challenge", &nonce()),
                ],
            )
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{variant}");
        assert!(
            !response.headers().contains_key(header::LOCATION),
            "{variant}"
        );
        let body: Value = serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
        assert!(
            body["error_description"]
                .as_str()
                .unwrap()
                .contains("redirect_uri"),
            "{variant}"
        );
    }
    // PKCE is required and S256 only; the error never goes to the redirect.
    for pkce in [
        vec![],
        vec![("code_challenge", "a".repeat(43))],
        vec![
            ("code_challenge_method", "plain".to_owned()),
            ("code_challenge", "a".repeat(43)),
        ],
        vec![("code_challenge_method", "S256".to_owned())],
    ] {
        let pkce: Vec<(&str, &str)> = pkce.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let response = server.authorize(&muse, MUSE, &pkce).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{pkce:?}");
        assert!(!response.headers().contains_key(header::LOCATION));
    }
    // A forged, tampered or foreign client_id is unknown.
    let mut tampered = muse.clone().into_bytes();
    let last = tampered.len() - 2;
    tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
    for client in [
        String::from_utf8(tampered).unwrap(),
        "dcr1.AAAA".into(),
        format!("dcr1.{}", URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&json!({"client_name":"x","redirect_uris":["https://evil.example/cb"],"issued":0})).unwrap())),
    ] {
        let response = server
            .authorize(&client, "https://evil.example/cb", &[("code_challenge_method", "S256"), ("code_challenge", &nonce())])
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(!response.headers().contains_key(header::LOCATION));
    }
}

#[tokio::test]
async fn registration_rejects_unsafe_metadata_and_is_rate_limited() {
    let server = Server::start().await;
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
            json!({"redirect_uris":["https://u@evil.example/cb"]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"redirect_uris":["https://*.evil.example/cb"]}),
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
            json!({"redirect_uris":["com.example.app:/cb"]}),
            "invalid_redirect_uri",
        ),
        (json!({"redirect_uris":[]}), "invalid_redirect_uri"),
        (json!({}), "invalid_redirect_uri"),
        (
            json!({"redirect_uris":[MUSE, MUSE]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"redirect_uris":["https://a.example/1","https://a.example/2","https://a.example/3","https://a.example/4","https://a.example/5"]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"redirect_uris":[format!("https://a.example/{}", "x".repeat(250))]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"redirect_uris":[MUSE],"client_name":"x".repeat(65)}),
            "invalid_client_metadata",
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
            json!({"redirect_uris":[MUSE],"response_types":["token"]}),
            "invalid_client_metadata",
        ),
        (json!([MUSE]), "invalid_client_metadata"),
    ] {
        let (status, response) = server.register_from(&nonce(), body.clone()).await;
        assert_eq!(
            (status, response["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some(error)),
            "{body}"
        );
    }
    let oversized = server
        .http
        .post(format!("{}/oauth/register", server.base))
        .header(header::CONTENT_TYPE, "application/json")
        .body(json!({"redirect_uris":[MUSE],"software_statement":"x".repeat(5000)}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(oversized.status(), StatusCode::PAYLOAD_TOO_LARGE);
    for _ in 0..5 {
        assert_eq!(
            server
                .register_from("203.0.113.9", json!({"redirect_uris":[MUSE]}))
                .await
                .0,
            StatusCode::CREATED
        );
    }
    let response = server
        .http
        .post(format!("{}/oauth/register", server.base))
        .header(header::CONTENT_TYPE, "application/json")
        .header("cf-connecting-ip", "203.0.113.9")
        .body(json!({"redirect_uris":[MUSE]}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(response.headers()[header::RETRY_AFTER], "60");
    let mut created = 5;
    loop {
        let (status, _) = server
            .register_from(&nonce(), json!({"redirect_uris":[MUSE]}))
            .await;
        if status == StatusCode::TOO_MANY_REQUESTS {
            break;
        }
        assert_eq!(status, StatusCode::CREATED);
        created += 1;
    }
    assert_eq!(created, 30);
}

#[tokio::test]
async fn without_the_connector_key_there_is_no_registration_endpoint() {
    TEST_KEY_PATH.with(|path| *path.borrow_mut() = None);
    let fixture = Fixture::new();
    let (base, task) = fixture.start().await;
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let response = http
        .post(format!("{base}/oauth/register"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(json!({"redirect_uris":[MUSE]}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let metadata: Value = http
        .get(format!("{base}/.well-known/oauth-authorization-server"))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .map(|bytes| serde_json::from_slice(&bytes).unwrap())
        .unwrap();
    assert!(metadata.get("registration_endpoint").is_none());
    task.abort();
}
