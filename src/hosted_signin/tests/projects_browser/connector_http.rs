//! Connector refresh, replay, revoke and lifetime checks through the real
//! `/oauth/token`, `/oauth/revoke` and `/mcp` routes, with the sealed
//! connector session in an in-process fake of `projects-policy-store.internal`.

use super::*;
use atrium_common::store::Store;
use projects_connector::{Refresh, TEST_KEY_PATH};
use projects_sessions::{CONNECTOR_IDLE, CONNECTOR_REUSE_GRACE, TEST_POLICY_STORE};
use tower::ServiceExt;

const DAY: u64 = 86400;
const SPACE_KEY: &str = "workspace-0123456789abcdef0123456789abcdef";

type Slots = Arc<Mutex<HashMap<String, (Vec<u8>, String)>>>;

/// The Worker's policy store contract: GET returns the value and an ETag
/// (`"empty"` when absent); PUT and DELETE require a matching If-Match.
async fn policy_store() -> (String, Slots) {
    let slots: Slots = Default::default();
    let state = slots.clone();
    let app = Router::new().fallback(move |request: axum::extract::Request| {
        let slots = state.clone();
        async move {
            let key = request.uri().path().to_owned();
            let method = request.method().clone();
            let tag = request
                .headers()
                .get(header::IF_MATCH)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned);
            let body = axum::body::to_bytes(request.into_body(), 1 << 20)
                .await
                .unwrap();
            let mut slots = slots.lock().unwrap();
            let current = slots
                .get(&key)
                .map_or_else(|| "\"empty\"".to_owned(), |(_, tag)| tag.clone());
            let status = |code: u16| StatusCode::from_u16(code).unwrap();
            match method.as_str() {
                "GET" => {
                    let value = slots.get(&key).map(|(value, _)| value.clone());
                    let mut response = match value {
                        Some(value) => value.into_response(),
                        None => status(404).into_response(),
                    };
                    response
                        .headers_mut()
                        .insert(header::ETAG, current.parse().unwrap());
                    response
                }
                "PUT" | "DELETE" if tag.as_deref() != Some(current.as_str()) => {
                    status(412).into_response()
                }
                "PUT" => {
                    slots.insert(key, (body.to_vec(), format!("\"{}\"", nonce())));
                    status(204).into_response()
                }
                "DELETE" => {
                    slots.remove(&key);
                    status(204).into_response()
                }
                _ => status(405).into_response(),
            }
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{address}"), slots)
}

struct ConnectorUpstream {
    metadata: Value,
    space: Arc<ProjectsSpace>,
}

impl Upstream for ConnectorUpstream {
    fn start(&self) -> LoginResult<UpstreamFlow> {
        Box::pin(async { Err(()) })
    }
    fn metadata(&self) -> Value {
        json!({})
    }
    fn browser_pds_origin(&self) -> Option<String> {
        Some(PDS.into())
    }
    fn selects_account(&self) -> bool {
        true
    }
    fn permits_account(&self, _: &str) -> bool {
        true
    }
    fn projects_owned_agent_metadata(&self, _: &str, _: &str) -> Option<Value> {
        Some(self.metadata.clone())
    }
    // The real restore re-reads the slot's subject and binds the Space; this
    // fake does the same without contacting the Space.
    fn restore_projects_invited_agent(
        &self,
        _: String,
        slot: projects_sessions::Slot,
    ) -> projects::RestoreBrowser {
        let space = self.space.clone();
        Box::pin(async move {
            let did = slot
                .subject()
                .await
                .map_err(|_| BoardError::Storage)?
                .ok_or(BoardError::Unauthorized)?;
            Ok(space.grant_for_test(
                did.as_str().into(),
                Arc::new(|_, _, _| panic!("no Space call in connector lifetime tests")),
            ))
        })
    }
}

struct Harness {
    app: Router,
    broker: Arc<Broker>,
    slots: Slots,
    seed: atrium_oauth::store::session::Session,
    invitation: String,
    _fixture: Fixture,
}

impl Harness {
    async fn new() -> Self {
        let fixture = Fixture::new();
        fixture.pds.0.lock().unwrap().returning_projects = true;
        let (store, slots) = policy_store().await;
        TEST_POLICY_STORE.with(|proxy| *proxy.borrow_mut() = Some(store));
        TEST_KEY_PATH.with(|path| *path.borrow_mut() = Some(fixture.encryption.path().into()));
        let owner: atrium_api::types::string::Did = DID.parse().unwrap();
        let space_uri = ProjectsSpace::owned_uri(DID, SPACE_KEY).unwrap();
        let scope = ProjectsSpace::policy_scope_for(&space_uri);
        let path = format!("/oauth/atproto/projects-owned-policy/{DID}/{SPACE_KEY}");
        let client = pds::PdsLogin::new(HOST, DID, PDS, fixture.signing.path().to_str().unwrap())
            .unwrap()
            .with_transport(fixture.pds.clone())
            .with_projects_client(&path, "Projects agent", scope)
            .unwrap();
        let metadata = client.metadata();
        fixture.pds.0.lock().unwrap().approved_apps.insert(
            metadata["client_id"].as_str().unwrap().into(),
            metadata["scope"].as_str().unwrap().into(),
        );
        let txn = client
            .for_projects_did(owner.clone())
            .begin_projects_session()
            .await
            .unwrap();
        (txn.finish)(atrium_oauth::CallbackParams {
            code: "synthetic-pds-code".into(),
            state: Some(txn.state),
            iss: Some(PDS.into()),
        })
        .await
        .unwrap();
        let seed = txn.sessions.get(&owner).await.unwrap().unwrap();
        let space = ProjectsSpace::new(
            DID,
            SPACE_KEY,
            PDS,
            std::collections::BTreeMap::from([
                (
                    DID.into(),
                    Profile {
                        label: "Owner".into(),
                        role: Role::Human,
                    },
                ),
                (
                    OTHER_DID.into(),
                    Profile {
                        label: "Agent".into(),
                        role: Role::Agent,
                    },
                ),
            ]),
        )
        .unwrap();
        let broker = Arc::new(Broker {
            resource: Url::parse(RESOURCE).unwrap(),
            issuer: HOST.into(),
            operator: "Projects".into(),
            scope: projects::SCOPE,
            goal_editing: false,
            goal_space_key: None,
            clients: HashMap::new(),
            upstream: Box::new(ConnectorUpstream { metadata, space }),
            store: Default::default(),
            starts: tokio::sync::Semaphore::new(4),
        });
        assert!(projects_connector::key_path(&broker).is_some());
        Self {
            app: router(Catalog::default(), broker.clone()),
            broker,
            slots,
            seed,
            invitation: format!(
                "at:space/{DID}/social.crate.projects.boardSpace/{SPACE_KEY}/{DID}/social.crate.projects.invitation/3222222222222"
            ),
            _fixture: fixture,
        }
    }

    /// A saved connector session, as the authorization-code exchange leaves
    /// it, with its refresh token.
    async fn connect(&self) -> (Refresh, String) {
        let refresh = Refresh {
            family: nonce(),
            secret: nonce(),
            invitation: self.invitation.clone(),
        };
        let slot = self.slot(&refresh);
        let _lock = slot.lock().await;
        slot.create_connector(self.seed.clone(), &DID.parse().unwrap(), &refresh.secret)
            .await
            .unwrap();
        let token = refresh.encode(&self.broker, CODEX_PUBLIC_CLIENT).unwrap();
        (refresh, token)
    }

    /// A fresh slot over the same storage, as a restarted container opens it.
    fn slot(&self, refresh: &Refresh) -> projects_sessions::Slot {
        refresh.slot(&self.broker, CODEX_PUBLIC_CLIENT).unwrap()
    }

    async fn post(&self, path: &str, form: &[(&str, &str)]) -> (StatusCode, HeaderMap, Value) {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form)
            .finish();
        let response = self
            .app
            .clone()
            .oneshot(
                axum::extract::Request::post(path)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(axum::body::Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (parts, body) = response.into_parts();
        let body = axum::body::to_bytes(body, 1 << 20).await.unwrap();
        let value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        (parts.status, parts.headers, value)
    }

    async fn refresh(&self, token: &str) -> (StatusCode, HeaderMap, Value) {
        self.post(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("client_id", CODEX_PUBLIC_CLIENT),
                ("refresh_token", token),
            ],
        )
        .await
    }

    async fn revoke(&self, token: &str) -> StatusCode {
        self.post(
            "/oauth/revoke",
            &[("client_id", CODEX_PUBLIC_CLIENT), ("token", token)],
        )
        .await
        .0
    }

    /// Whether `/mcp` accepts the bearer token (anything but 401).
    async fn authorized(&self, access: &str) -> bool {
        let response = self
            .app
            .clone()
            .oneshot(
                axum::extract::Request::post("/mcp")
                    .header(header::AUTHORIZATION, format!("Bearer {access}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(axum::body::Body::from("not json"))
                    .unwrap(),
            )
            .await
            .unwrap();
        response.status() != StatusCode::UNAUTHORIZED
    }
}

fn tokens(body: &Value) -> (String, String) {
    (
        body["access_token"].as_str().unwrap().into(),
        body["refresh_token"].as_str().unwrap().into(),
    )
}

#[tokio::test]
async fn legacy_connector_session_refreshes_after_restart() {
    let harness = Harness::new().await;
    let (refresh, token) = harness.connect().await;
    // Rewrite the record in the pre-cap format, created 20 days ago.
    harness
        .slot(&refresh)
        .age_connector_for_test(20 * DAY, true)
        .await;
    // A restarted broker: no access tokens in memory, a fresh slot.
    harness.broker.store.lock().await.grants.clear();
    let (status, _, body) = harness.refresh(&token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["expires_in"], 3600);
    let (access, rotated) = tokens(&body);
    assert_ne!(rotated, token);
    assert!(harness.authorized(&access).await);
    let slot = harness.slot(&refresh);
    let issued = slot.connector_issued_for_test().await.unwrap();
    assert!(issued.abs_diff(unix_now() - 20 * DAY) <= 5);
    let (status, _, _) = harness.refresh(&rotated).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn predecessor_within_grace_is_retryable_and_keeps_the_session() {
    let harness = Harness::new().await;
    let (_, token) = harness.connect().await;
    let (status, _, body) = harness.refresh(&token).await;
    assert_eq!(status, StatusCode::OK);
    let (access, rotated) = tokens(&body);
    let (status, headers, body) = harness.refresh(&token).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body, json!({"error": "temporarily_unavailable"}));
    assert_eq!(headers[header::RETRY_AFTER], "1");
    assert!(harness.authorized(&access).await);
    let (status, _, _) = harness.refresh(&rotated).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn predecessor_after_grace_revokes_only_that_session() {
    let harness = Harness::new().await;
    let (refresh, token) = harness.connect().await;
    let (_, other_token) = harness.connect().await;
    let (_, _, body) = harness.refresh(&token).await;
    let (access, rotated) = tokens(&body);
    let (_, _, body) = harness.refresh(&other_token).await;
    let (other_access, _) = tokens(&body);
    // An unrelated non-connector token and a browser token.
    let plain = nonce();
    let browser = nonce();
    {
        let mut store = harness.broker.store.lock().await;
        for (token, client) in [
            (&plain, CODEX_PUBLIC_CLIENT),
            (&browser, goal_page::BROWSER_CLIENT),
        ] {
            store.grants.insert(
                fingerprint(token),
                Grant {
                    expires: Instant::now() + TOKEN_TTL,
                    client: client.into(),
                    browser_goal: None,
                    connector_family: None,
                    login: VerifiedLogin {
                        did: OTHER_DID.into(),
                        goals: None,
                        weekly: None,
                        weekly_setup: None,
                        project: None,
                        rhythms: None,
                        weekly_session: None,
                        rhythm_agent: None,
                    },
                },
            );
        }
    }
    harness
        .slot(&refresh)
        .age_connector_for_test(CONNECTOR_REUSE_GRACE + 1, false)
        .await;
    let sessions = harness.slots.lock().unwrap().len();
    let (status, _, body) = harness.refresh(&token).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({"error": "invalid_grant"}));
    assert_eq!(harness.slots.lock().unwrap().len(), sessions - 1);
    assert!(!harness.authorized(&access).await);
    assert_eq!(harness.refresh(&rotated).await.0, StatusCode::BAD_REQUEST);
    // Other sessions and tokens are untouched.
    assert!(harness.authorized(&other_access).await);
    assert!(harness.authorized(&plain).await);
    assert!(
        harness
            .broker
            .store
            .lock()
            .await
            .grants
            .contains_key(&fingerprint(&browser))
    );
}

#[tokio::test]
async fn older_secret_is_refused_without_revoking() {
    let harness = Harness::new().await;
    let (_, first) = harness.connect().await;
    let (_, _, body) = harness.refresh(&first).await;
    let (_, second) = tokens(&body);
    let (_, _, body) = harness.refresh(&second).await;
    let (access, third) = tokens(&body);
    let (status, _, body) = harness.refresh(&first).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({"error": "invalid_grant"}));
    assert!(harness.authorized(&access).await);
    assert_eq!(harness.refresh(&third).await.0, StatusCode::OK);
}

#[tokio::test]
async fn revoke_ends_live_access_and_later_refresh() {
    let harness = Harness::new().await;
    let (_, token) = harness.connect().await;
    let (_, other_token) = harness.connect().await;
    let (_, _, body) = harness.refresh(&token).await;
    let (access, rotated) = tokens(&body);
    let (_, _, body) = harness.refresh(&other_token).await;
    let (other_access, _) = tokens(&body);
    assert!(harness.authorized(&access).await);
    assert_eq!(harness.revoke(&rotated).await, StatusCode::OK);
    assert!(!harness.authorized(&access).await);
    let (status, _, body) = harness.refresh(&rotated).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({"error": "invalid_grant"}));
    assert!(harness.authorized(&other_access).await);
}

#[tokio::test]
async fn access_is_clamped_to_the_cap_and_refused_past_it() {
    let harness = Harness::new().await;
    let (refresh, token) = harness.connect().await;
    let slot = harness.slot(&refresh);
    let mut token = token;
    // Refresh every 25 days until 30 minutes are left before the cap.
    for _ in 0..3 {
        slot.age_connector_for_test(25 * DAY, false).await;
        let (status, _, body) = harness.refresh(&token).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        token = tokens(&body).1;
    }
    slot.age_connector_for_test(15 * DAY - 1800, false).await;
    let (status, _, body) = harness.refresh(&token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let expires_in = body["expires_in"].as_u64().unwrap();
    assert!((1790..=1800).contains(&expires_in), "{expires_in}");
    let (access, token) = tokens(&body);
    assert!(harness.authorized(&access).await);
    assert!(expires_in < CONNECTOR_IDLE);
    // Past the cap the session is gone.
    slot.age_connector_for_test(1800, false).await;
    let (status, _, body) = harness.refresh(&token).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({"error": "invalid_grant"}));
}

#[tokio::test]
async fn connector_key_warms_the_published_client_metadata_only() {
    let harness = Harness::new().await;
    let expected = harness.broker.upstream.metadata();
    let response = harness
        .app
        .clone()
        .oneshot(
            axum::extract::Request::get(AT_CLIENT)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        body["grant_types"],
        json!(["authorization_code", "refresh_token"])
    );
    for field in [
        "client_id",
        "scope",
        "jwks",
        "token_endpoint_auth_method",
        "redirect_uris",
    ] {
        assert_eq!(body[field], expected[field], "{field}");
    }
}
