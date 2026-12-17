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

pub(super) type Slots = Arc<Mutex<HashMap<String, (Vec<u8>, String)>>>;

/// The Worker's policy store contract: GET returns the value and an ETag
/// (`"empty"` when absent); PUT and DELETE require a matching If-Match.
pub(super) async fn policy_store() -> (String, Slots) {
    let (url, slots, _) = failing_policy_store().await;
    (url, slots)
}

/// [`policy_store`] whose writes fail with 500 while the flag is set.
pub(super) async fn failing_policy_store() -> (String, Slots, Arc<std::sync::atomic::AtomicBool>) {
    let failing: Arc<std::sync::atomic::AtomicBool> = Default::default();
    let fail = failing.clone();
    let slots: Slots = Default::default();
    let state = slots.clone();
    let app = Router::new().fallback(move |request: axum::extract::Request| {
        let slots = state.clone();
        let fail = fail.load(std::sync::atomic::Ordering::SeqCst);
        async move {
            let key = request.uri().path().to_owned();
            let method = request.method().clone();
            if let Some(id) = key.strip_prefix("/connector-commit/") {
                return commit_connector(&slots, id, fail, request).await;
            }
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
                "PUT" if fail => status(500).into_response(),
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
    (format!("http://{address}"), slots, failing)
}

/// Slot key that, when present, makes the fake store behave like a Worker
/// that predates `/connector-commit` (route absent, 404).
pub(super) const NO_COMMIT_ROUTE: &str = "/test/no-connector-commit";
/// Slot key that makes the next `/connector-commit` commit and then drop the
/// connection without a reply (the client sees a transport error).
pub(super) const LOSE_COMMIT_REPLY: &str = "/test/lose-connector-commit-reply";
/// Slot key that makes the next `/connector-commit` refuse before writing
/// (a definite 412 grant conflict).
pub(super) const REJECT_COMMIT: &str = "/test/reject-connector-commit";

/// The Worker's `/connector-commit`: the connector grant and the DCR marker,
/// each CAS'd on its own version, written together or not at all.
async fn commit_connector(
    slots: &Slots,
    id: &str,
    fail: bool,
    request: axum::extract::Request,
) -> axum::response::Response {
    use base64::Engine as _;
    let status = |code: u16| StatusCode::from_u16(code).unwrap();
    let headers = request.headers().clone();
    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    let (version, marker_id, marker_version, sealed, until) = (
        header("if-match"),
        header("x-dcr-marker-id"),
        header("x-dcr-marker-if-match"),
        header("x-dcr-marker"),
        header("x-dcr-marker-until").and_then(|value| value.parse::<u64>().ok()),
    );
    let is_put = request.method() == axum::http::Method::PUT;
    let body = axum::body::to_bytes(request.into_body(), 1 << 20)
        .await
        .unwrap();
    let mut slots = slots.lock().unwrap();
    if slots.contains_key(NO_COMMIT_ROUTE) {
        return status(404).into_response();
    }
    if !is_put {
        return status(405).into_response();
    }
    let (Some(version), Some(marker_id), Some(marker_version), Some(sealed), Some(until)) =
        (version, marker_id, marker_version, sealed, until)
    else {
        return status(400).into_response();
    };
    if fail {
        return status(500).into_response();
    }
    if slots.remove(REJECT_COMMIT).is_some() {
        let mut response = status(412).into_response();
        response
            .headers_mut()
            .insert("x-conflict", "grant".parse().unwrap());
        return response;
    }
    let grant_key = format!("/connector-session/{id}");
    let marker_key = format!("/dcr-client/{marker_id}");
    let tag = |key: &str| {
        slots
            .get(key)
            .map_or_else(|| "\"empty\"".to_owned(), |(_, tag)| tag.clone())
    };
    let conflict = |what: &str| {
        let mut response = status(412).into_response();
        response
            .headers_mut()
            .insert("x-conflict", what.parse().unwrap());
        response
    };
    if tag(&grant_key) != version {
        return conflict("grant");
    }
    if tag(&marker_key) != marker_version {
        return conflict("marker");
    }
    let marker = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(sealed)
        .unwrap();
    let _ = until;
    slots.insert(grant_key, (body.to_vec(), format!("\"{}\"", nonce())));
    slots.insert(marker_key, (marker, format!("\"{}\"", nonce())));
    if slots.remove(LOSE_COMMIT_REPLY).is_some() {
        drop(slots);
        // Committed; aborting the handler drops the connection unanswered.
        std::panic::resume_unwind(Box::new("injected: connector commit reply lost"));
    }
    status(204).into_response()
}

#[derive(Clone)]
struct ConnectorUpstream {
    metadata: Value,
    space: Arc<ProjectsSpace>,
    /// The upstream session an agent sign-in hands over, if refreshable.
    seed: Arc<Mutex<Option<atrium_oauth::store::session::Session>>>,
    fail_restore: Arc<std::sync::atomic::AtomicBool>,
    /// Restores fail as the real upstream does during an outage.
    outage: Arc<std::sync::atomic::AtomicBool>,
}

impl ConnectorUpstream {
    /// A finished agent sign-in for the owner account, as the real upstream
    /// returns it.
    fn flow(&self, connector: bool) -> LoginResult<UpstreamFlow> {
        let space = self.space.clone();
        let seed = connector
            .then(|| self.seed.lock().unwrap().clone())
            .flatten();
        Box::pin(async move {
            Ok(UpstreamFlow {
                did: DID.into(),
                authorize: format!("{PDS}/authorize"),
                state: UPSTREAM_STATE.into(),
                issuer: PDS.into(),
                finish: Box::new(move |_| {
                    Box::pin(async move {
                        let mut grant = space.grant_for_test(
                            DID.into(),
                            Arc::new(|_, _, _| Box::pin(async { Err(BoardError::Unauthorized) })),
                        );
                        grant.connector_seed = seed;
                        Ok(VerifiedLogin {
                            did: DID.into(),
                            project: Some(grant),
                            goals: None,
                            weekly: None,
                            weekly_setup: None,
                            rhythms: None,
                            weekly_session: None,
                            rhythm_agent: None,
                        })
                    })
                }),
            })
        })
    }

    fn restore(&self, slot: projects_sessions::Slot) -> projects::RestoreBrowser {
        let space = self.space.clone();
        let fail = self.fail_restore.load(std::sync::atomic::Ordering::SeqCst);
        let outage = self.outage.load(std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move {
            if outage {
                return Err(BoardError::Storage);
            }
            if fail {
                return Err(BoardError::Unauthorized);
            }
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

const UPSTREAM_STATE: &str = "synthetic-upstream-state";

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
        self.restore(slot)
    }
    fn restore_projects_agent(&self, slot: projects_sessions::Slot) -> projects::RestoreBrowser {
        self.restore(slot)
    }
    fn projects_agent_metadata(&self) -> Option<Value> {
        Some(self.metadata.clone())
    }
    fn start_for(&self, _: String, _: bool) -> LoginResult<UpstreamFlow> {
        self.flow(false)
    }
    fn start_projects_agent(&self, _: String) -> LoginResult<UpstreamFlow> {
        self.flow(true)
    }
    fn start_projects_invited_agent(&self, _: String, _: String) -> LoginResult<UpstreamFlow> {
        self.flow(true)
    }
}

struct Harness {
    app: Router,
    broker: Arc<Broker>,
    upstream: ConnectorUpstream,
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
        let upstream = ConnectorUpstream {
            metadata,
            space,
            seed: Arc::new(Mutex::new(Some(seed.clone()))),
            fail_restore: Default::default(),
            outage: Default::default(),
        };
        let broker = connector_broker(&upstream);
        assert!(projects_connector::key_path(&broker).is_some());
        Self {
            app: router(Catalog::default(), broker.clone()),
            broker,
            upstream,
            slots,
            seed,
            invitation: format!(
                "at:space/{DID}/social.crate.projects.boardSpace/{SPACE_KEY}/{DID}/social.crate.projects.invitation/3222222222222"
            ),
            _fixture: fixture,
        }
    }

    /// A restarted container: no access tokens or flows in memory, the same
    /// key and connector storage.
    fn restart(&mut self) {
        self.broker = connector_broker(&self.upstream);
        self.app = router(Catalog::default(), self.broker.clone());
    }

    async fn send(
        &self,
        request: axum::http::request::Builder,
        body: String,
    ) -> (StatusCode, HeaderMap, String) {
        let response = self
            .app
            .clone()
            .oneshot(request.body(axum::body::Body::from(body)).unwrap())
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

    /// An agent consent through `/oauth/authorize`, the upstream callback and
    /// `/oauth/consent`, then the code exchange at `/oauth/token`.
    async fn consent(
        &self,
        client: &str,
        invitation: Option<&str>,
    ) -> (StatusCode, HeaderMap, Value) {
        let verifier = nonce();
        let redirect = redirect_for(client);
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        query.extend_pairs([
            ("response_type", "code"),
            ("client_id", client),
            ("redirect_uri", redirect),
            ("resource", RESOURCE),
            ("scope", projects::SCOPE),
            ("state", "connector-state"),
            ("code_challenge_method", "S256"),
            ("account", DID),
        ]);
        query.append_pair(
            "code_challenge",
            &URL_SAFE_NO_PAD.encode(fingerprint(&verifier)),
        );
        if let Some(invitation) = invitation {
            query.append_pair("project_invitation", invitation);
        }
        let (status, headers, _) = self
            .send(
                axum::extract::Request::get(format!("/oauth/authorize?{}", query.finish())),
                String::new(),
            )
            .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        let cookie = headers[header::SET_COOKIE].to_str().unwrap();
        let binding = cookie.split(';').next().unwrap().to_owned();
        let callback = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("code", "synthetic-pds-code"),
                ("state", UPSTREAM_STATE),
                ("iss", PDS),
            ])
            .finish();
        let (status, _, html) = self
            .send(
                axum::extract::Request::get(format!("{CALLBACK}?{callback}"))
                    .header(header::COOKIE, &binding),
                String::new(),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{html}");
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
        let (status, headers, _) = self
            .send(
                axum::extract::Request::post("/oauth/consent")
                    .header(header::COOKIE, &binding)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded"),
                form,
            )
            .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        let target = Url::parse(headers[header::LOCATION].to_str().unwrap()).unwrap();
        let code = target
            .query_pairs()
            .find(|(key, _)| key == "code")
            .unwrap()
            .1
            .into_owned();
        let exchange = |redirect: &str| {
            [
                ("grant_type", "authorization_code".to_owned()),
                ("client_id", client.to_owned()),
                ("redirect_uri", redirect.to_owned()),
                ("resource", RESOURCE.to_owned()),
                ("code", code.clone()),
                ("code_verifier", verifier.clone()),
            ]
        };
        // A mismatched redirect is refused without consuming the code.
        let wrong = exchange("http://127.0.0.1:49153/other");
        let wrong: Vec<_> = wrong.iter().map(|(k, v)| (*k, v.as_str())).collect();
        assert_eq!(
            self.post("/oauth/token", &wrong).await.0,
            StatusCode::BAD_REQUEST
        );
        let right = exchange(redirect);
        let right: Vec<_> = right.iter().map(|(k, v)| (*k, v.as_str())).collect();
        self.post("/oauth/token", &right).await
    }

    fn connector_rows(&self) -> usize {
        self.slots.lock().unwrap().len()
    }

    /// The live connector slot of a refresh token.
    fn slot_of(&self, client: &str, token: &str) -> projects_sessions::Slot {
        let refresh = Refresh::decode(&self.broker, client, token).unwrap();
        refresh.slot(&self.broker, client).unwrap()
    }

    /// A saved connector session, as the authorization-code exchange leaves
    /// it, with its refresh token.
    async fn connect(&self) -> (Refresh, String) {
        let refresh = Refresh {
            family: nonce(),
            secret: nonce(),
            invitation: Some(self.invitation.clone()),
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
        self.refresh_as(CODEX_PUBLIC_CLIENT, token).await
    }

    async fn refresh_as(&self, client: &str, token: &str) -> (StatusCode, HeaderMap, Value) {
        self.post(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("client_id", client),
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

fn connector_broker(upstream: &ConnectorUpstream) -> Arc<Broker> {
    Arc::new(Broker {
        resource: Url::parse(RESOURCE).unwrap(),
        issuer: HOST.into(),
        operator: "Projects".into(),
        scope: projects::SCOPE,
        goal_editing: false,
        goal_space_key: None,
        clients: HashMap::new(),
        upstream: Box::new(upstream.clone()),
        store: Default::default(),
        starts: tokio::sync::Semaphore::new(4),
    })
}

fn redirect_for(client: &str) -> &'static str {
    if client == OPENCODE_PUBLIC_CLIENT {
        "http://127.0.0.1:51234/callback"
    } else {
        "http://127.0.0.1:49152/callback"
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

/// Consent, exchange, restart, rotation, the benign race, replay and revoke
/// for one connector consent (ambient when `invitation` is `None`).
async fn durable_consent(invitation: Option<&str>) {
    let mut harness = Harness::new().await;
    let rows = harness.connector_rows();
    let (status, _, body) = harness.consent(CODEX_PUBLIC_CLIENT, invitation).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["expires_in"], 3600);
    let (access, token) = tokens(&body);
    assert!(harness.authorized(&access).await);
    assert_eq!(harness.connector_rows(), rows + 1);
    let refresh = Refresh::decode(&harness.broker, CODEX_PUBLIC_CLIENT, &token).unwrap();
    assert_eq!(refresh.invitation.as_deref(), invitation);
    let expiry = harness
        .slot_of(CODEX_PUBLIC_CLIENT, &token)
        .connector_expiry_for_test()
        .await
        .unwrap();
    assert!(expiry.abs_diff(unix_now() + CONNECTOR_IDLE) <= 5);

    // Another client can't use it.
    let (status, _, body) = harness.refresh_as(OPENCODE_PUBLIC_CLIENT, &token).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({"error": "invalid_grant"}));

    harness.restart();
    assert!(!harness.authorized(&access).await);
    let (status, _, body) = harness.refresh(&token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (access, rotated) = tokens(&body);
    assert_ne!(rotated, token);
    assert!(harness.authorized(&access).await);

    // The replaced token within the grace window: retry later, session kept.
    let (status, headers, _) = harness.refresh(&token).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(headers[header::RETRY_AFTER], "1");
    let (status, _, body) = harness.refresh(&rotated).await;
    assert_eq!(status, StatusCode::OK);
    let (access, latest) = tokens(&body);

    // A replay after the grace window ends the whole family.
    harness
        .slot_of(CODEX_PUBLIC_CLIENT, &latest)
        .age_connector_for_test(CONNECTOR_REUSE_GRACE + 1, false)
        .await;
    let (status, _, body) = harness.refresh(&rotated).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({"error": "invalid_grant"}));
    assert!(!harness.authorized(&access).await);
    assert_eq!(harness.refresh(&latest).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(harness.connector_rows(), rows);

    // Revoke ends a second consent's access and refresh.
    let (status, _, body) = harness.consent(CODEX_PUBLIC_CLIENT, invitation).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (access, token) = tokens(&body);
    assert_eq!(harness.revoke(&token).await, StatusCode::OK);
    assert!(!harness.authorized(&access).await);
    assert_eq!(harness.refresh(&token).await.0, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn ambient_agent_consent_is_durable_across_restart() {
    durable_consent(None).await;
}

#[tokio::test]
async fn invited_agent_consent_is_durable_across_restart() {
    let invitation = Harness::new().await.invitation;
    durable_consent(Some(&invitation)).await;
}

/// The response refuses without an access token, leaves no connector
/// session and carries only the allowlisted diagnostic.
fn assert_refused(status: StatusCode, headers: &HeaderMap, body: &Value, stage: &str) {
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body, &json!({"error": "temporarily_unavailable"}));
    assert_eq!(diag_stage(headers).as_deref(), Some(stage));
}

#[tokio::test]
async fn connector_consent_without_a_durable_upstream_session_is_refused() {
    let harness = Harness::new().await;
    *harness.upstream.seed.lock().unwrap() = None;
    for invitation in [None, Some(harness.invitation.as_str())] {
        let (status, headers, body) = harness.consent(CODEX_PUBLIC_CLIENT, invitation).await;
        assert_refused(status, &headers, &body, "connector_seed");
    }
    assert_eq!(harness.connector_rows(), 0);
    assert!(harness.broker.store.lock().await.grants.is_empty());
}

#[tokio::test]
async fn connector_consent_that_cannot_restore_leaves_nothing_behind() {
    let harness = Harness::new().await;
    harness
        .upstream
        .fail_restore
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (status, headers, body) = harness.consent(CODEX_PUBLIC_CLIENT, None).await;
    assert_refused(status, &headers, &body, "connector_restore");
    assert_eq!(harness.connector_rows(), 0);
    assert!(harness.broker.store.lock().await.grants.is_empty());
}

#[tokio::test]
async fn without_the_connector_key_consent_stays_access_only() {
    let mut harness = Harness::new().await;
    TEST_KEY_PATH.with(|path| *path.borrow_mut() = None);
    harness.restart();
    assert!(projects_connector::key_path(&harness.broker).is_none());
    for invitation in [None, Some(harness.invitation.clone())] {
        let (status, _, body) = harness
            .consent(CODEX_PUBLIC_CLIENT, invitation.as_deref())
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["expires_in"], TOKEN_TTL.as_secs());
        assert!(body.get("refresh_token").is_none());
        assert!(
            harness
                .authorized(body["access_token"].as_str().unwrap())
                .await
        );
    }
    assert_eq!(harness.connector_rows(), 0);
    let (_, _, metadata) = harness
        .send(
            axum::extract::Request::get("/.well-known/oauth-authorization-server"),
            String::new(),
        )
        .await;
    let metadata: Value = serde_json::from_str(&metadata).unwrap();
    assert_eq!(
        metadata["grant_types_supported"],
        json!(["authorization_code"])
    );
    let (_, _, client) = harness
        .send(axum::extract::Request::get(AT_CLIENT), String::new())
        .await;
    assert_eq!(client, "{}");
}

#[tokio::test]
async fn real_ambient_agent_sign_in_saves_a_refreshable_session_and_restores() {
    let fixture = Fixture::new();
    let (store, slots) = policy_store().await;
    TEST_POLICY_STORE.with(|proxy| *proxy.borrow_mut() = Some(store));
    TEST_KEY_PATH.with(|path| *path.borrow_mut() = Some(fixture.encryption.path().into()));
    let broker = || {
        fixture_broker(
            fixture.directory.path(),
            fixture.encryption.path(),
            fixture.signing.path(),
            fixture.pds.clone(),
            &[DID, OTHER_DID],
            true,
        )
    };
    let first = broker();
    let plain = first.upstream.metadata();
    let agent = first.upstream.projects_agent_metadata().unwrap();
    // The same client and scopes as a plain agent sign-in, plus refresh.
    assert_eq!(agent["client_id"], plain["client_id"]);
    assert_eq!(agent["scope"], plain["scope"]);
    assert_eq!(plain["grant_types"], json!(["authorization_code"]));
    assert_eq!(
        agent["grant_types"],
        json!(["authorization_code", "refresh_token"])
    );
    {
        let mut consent = fixture.pds.0.lock().unwrap();
        consent.returning_projects = true;
        consent.refresh_agent = true;
        consent.approved_apps.insert(
            agent["client_id"].as_str().unwrap().into(),
            agent["scope"].as_str().unwrap().into(),
        );
    }
    let flow = first
        .upstream
        .start_projects_agent(OTHER_DID.into())
        .await
        .unwrap();
    let login = (flow.finish)(atrium_oauth::CallbackParams {
        code: "synthetic-pds-code".into(),
        state: Some(flow.state),
        iss: Some(PDS.into()),
    })
    .await
    .unwrap();
    let grant = login.project.unwrap();
    assert_eq!(grant.actor, OTHER_DID);
    assert!(projects::role_matches(&grant, false, false));
    let seed = grant.connector_seed.clone().unwrap();
    drop(grant);
    assert!(seed.token_set.refresh_token.is_some());
    let refresh = Refresh {
        family: nonce(),
        secret: nonce(),
        invitation: None,
    };
    {
        let slot = refresh.slot(&first, CODEX_PUBLIC_CLIENT).unwrap();
        let _lock = slot.lock().await;
        slot.create_connector(seed, &OTHER_DID.parse().unwrap(), &refresh.secret)
            .await
            .unwrap();
    }
    assert_eq!(slots.lock().unwrap().len(), 1);
    drop(first);
    // After a restart the agent's grant comes back from the saved session.
    let restarted = broker();
    let slot = refresh.slot(&restarted, CODEX_PUBLIC_CLIENT).unwrap();
    let _lock = slot.lock().await;
    let restored = restarted
        .upstream
        .restore_projects_agent(slot.clone())
        .await
        .unwrap();
    assert_eq!(restored.actor, OTHER_DID);
    assert!(projects::role_matches(&restored, false, false));
    // Bound to its client: another client's slot doesn't open this session.
    let other = refresh.slot(&restarted, OPENCODE_PUBLIC_CLIENT).unwrap();
    assert!(other.subject().await.is_err());
}

/// A retryable renewal failure: 503 with Retry-After and the same connector.
fn assert_retryable(status: StatusCode, headers: &HeaderMap, body: &Value) {
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body, &json!({"error": "temporarily_unavailable"}));
    assert!(headers.contains_key(header::RETRY_AFTER));
}

async fn renewal_outage_keeps_the_connector(invitation: Option<&str>) {
    let harness = Harness::new().await;
    let (status, _, body) = harness.consent(CODEX_PUBLIC_CLIENT, invitation).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, token) = tokens(&body);
    let secret = Refresh::decode(&harness.broker, CODEX_PUBLIC_CLIENT, &token)
        .unwrap()
        .secret;
    let rows = harness.connector_rows();
    harness
        .upstream
        .outage
        .store(true, std::sync::atomic::Ordering::SeqCst);
    for _ in 0..2 {
        let (status, headers, body) = harness.refresh(&token).await;
        assert_retryable(status, &headers, &body);
    }
    assert_eq!(harness.connector_rows(), rows);
    let slot = harness.slot_of(CODEX_PUBLIC_CLIENT, &token);
    assert!(matches!(
        slot.connector_secret(&secret).await.unwrap(),
        projects_sessions::ConnectorSecret::Current(_)
    ));
    harness
        .upstream
        .outage
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let (status, _, body) = harness.refresh(&token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_ne!(tokens(&body).1, token);
}

#[tokio::test]
async fn ambient_renewal_during_an_outage_is_retryable_with_the_same_token() {
    renewal_outage_keeps_the_connector(None).await;
}

#[tokio::test]
async fn invited_renewal_during_an_outage_is_retryable_with_the_same_token() {
    let invitation = Harness::new().await.invitation;
    renewal_outage_keeps_the_connector(Some(&invitation)).await;
}

/// The real upstream and token endpoint: a connector for an ambient agent
/// whose upstream access token has expired, so renewal must refresh it.
struct RealRenewal {
    fixture: Fixture,
    broker: Arc<Broker>,
    slots: Arc<Mutex<HashMap<String, (Vec<u8>, String)>>>,
}

impl RealRenewal {
    async fn new() -> Self {
        let fixture = Fixture::new();
        let (store, slots) = policy_store().await;
        TEST_POLICY_STORE.with(|proxy| *proxy.borrow_mut() = Some(store));
        TEST_KEY_PATH.with(|path| *path.borrow_mut() = Some(fixture.encryption.path().into()));
        let broker = fixture_broker(
            fixture.directory.path(),
            fixture.encryption.path(),
            fixture.signing.path(),
            fixture.pds.clone(),
            &[DID, OTHER_DID],
            true,
        );
        let agent = broker.upstream.projects_agent_metadata().unwrap();
        {
            let mut consent = fixture.pds.0.lock().unwrap();
            consent.returning_projects = true;
            consent.refresh_agent = true;
            consent.approved_apps.insert(
                agent["client_id"].as_str().unwrap().into(),
                agent["scope"].as_str().unwrap().into(),
            );
        }
        Self {
            fixture,
            broker,
            slots,
        }
    }

    /// Signs the agent in upstream and saves its connector; returns the
    /// refresh token and its secret.
    async fn connector(&self) -> (String, String) {
        self.fixture.pds.0.lock().unwrap().expire_browser_access = false;
        let flow = self
            .broker
            .upstream
            .start_projects_agent(OTHER_DID.into())
            .await
            .unwrap();
        let login = (flow.finish)(atrium_oauth::CallbackParams {
            code: "synthetic-pds-code".into(),
            state: Some(flow.state),
            iss: Some(PDS.into()),
        })
        .await
        .unwrap();
        let seed = login.project.unwrap().connector_seed.clone().unwrap();
        let refresh = Refresh {
            family: nonce(),
            secret: nonce(),
            invitation: None,
        };
        let slot = refresh.slot(&self.broker, CODEX_PUBLIC_CLIENT).unwrap();
        let _lock = slot.lock().await;
        slot.create_connector(seed, &OTHER_DID.parse().unwrap(), &refresh.secret)
            .await
            .unwrap();
        // Its upstream access token has lapsed: renewal must refresh it.
        let mut consent = self.fixture.pds.0.lock().unwrap();
        consent.expire_browser_access = true;
        let issued: Vec<_> = consent.grants.keys().cloned().collect();
        consent.expired_tokens.extend(issued);
        drop(consent);
        (
            refresh.encode(&self.broker, CODEX_PUBLIC_CLIENT).unwrap(),
            refresh.secret,
        )
    }

    async fn refresh_as(&self, client: &str, token: &str) -> (StatusCode, HeaderMap, Value) {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("grant_type", "refresh_token"),
                ("client_id", client),
                ("refresh_token", token),
            ])
            .finish();
        let response = router(Catalog::default(), self.broker.clone())
            .oneshot(
                axum::extract::Request::post("/oauth/token")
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

    async fn secret_is_current(&self, token: &str, secret: &str) -> bool {
        let refresh = Refresh::decode(&self.broker, CODEX_PUBLIC_CLIENT, token).unwrap();
        let slot = refresh.slot(&self.broker, CODEX_PUBLIC_CLIENT).unwrap();
        matches!(
            slot.connector_secret(secret).await,
            Ok(projects_sessions::ConnectorSecret::Current(_))
        )
    }
}

#[tokio::test]
async fn real_upstream_outage_during_renewal_keeps_the_same_refresh_token() {
    let real = RealRenewal::new().await;
    for outage in [503, 0] {
        let (token, secret) = real.connector().await;
        let rows = real.slots.lock().unwrap().len();
        real.fixture.pds.0.lock().unwrap().token_outage = Some(outage);
        let (status, headers, body) = real.refresh_as(CODEX_PUBLIC_CLIENT, &token).await;
        assert_retryable(status, &headers, &body);
        assert_eq!(real.slots.lock().unwrap().len(), rows);
        assert!(real.secret_is_current(&token, &secret).await);
        real.fixture.pds.0.lock().unwrap().token_outage = None;
        let (status, _, body) = real.refresh_as(CODEX_PUBLIC_CLIENT, &token).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let rotated = body["refresh_token"].as_str().unwrap();
        assert_ne!(rotated, token);
        assert!(!real.secret_is_current(&token, &secret).await);
    }
}

#[tokio::test]
async fn real_terminal_renewal_failures_stay_invalid_grant() {
    let real = RealRenewal::new().await;
    let (token, _) = real.connector().await;
    let invalid = json!({"error": "invalid_grant"});
    // Another client.
    let (status, _, body) = real.refresh_as(OPENCODE_PUBLIC_CLIENT, &token).await;
    assert_eq!((status, &body), (StatusCode::BAD_REQUEST, &invalid));
    // No saved connector for the token.
    let absent = Refresh {
        family: nonce(),
        secret: nonce(),
        invitation: None,
    }
    .encode(&real.broker, CODEX_PUBLIC_CLIENT)
    .unwrap();
    let (status, _, body) = real.refresh_as(CODEX_PUBLIC_CLIENT, &absent).await;
    assert_eq!((status, &body), (StatusCode::BAD_REQUEST, &invalid));
    // The upstream refused the refresh: the saved session is gone.
    let rows = real.slots.lock().unwrap().len();
    real.fixture.pds.0.lock().unwrap().reject_refresh = true;
    let (status, _, body) = real.refresh_as(CODEX_PUBLIC_CLIENT, &token).await;
    assert_eq!((status, &body), (StatusCode::BAD_REQUEST, &invalid));
    assert_eq!(real.slots.lock().unwrap().len(), rows - 1);
    real.fixture.pds.0.lock().unwrap().reject_refresh = false;
    let (status, _, body) = real.refresh_as(CODEX_PUBLIC_CLIENT, &token).await;
    assert_eq!((status, &body), (StatusCode::BAD_REQUEST, &invalid));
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

/// The diagnostic stage a response carries, if any.
fn diag_stage(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(crate_projects::diag::HEADER)?.to_str().ok()?;
    assert!(crate_projects::diag::valid_header(value), "{value}");
    value
        .split(';')
        .next()?
        .strip_prefix("stage=")
        .map(str::to_owned)
}

async fn send(
    app: &Router,
    request: axum::http::request::Builder,
    body: String,
) -> (StatusCode, HeaderMap, String) {
    let response = app
        .clone()
        .oneshot(request.body(axum::body::Body::from(body)).unwrap())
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

/// The hosted agent sign-in end to end: the real `ProjectsUpstream` against
/// the fixture PDS, through `/oauth/authorize`, the upstream callback,
/// `/oauth/consent` and `/oauth/token`, with the connector key and the
/// Worker policy store configured.
struct RealConsent {
    fixture: Fixture,
    broker: Arc<Broker>,
    app: Router,
    slots: Slots,
    failing_store: Arc<std::sync::atomic::AtomicBool>,
}

/// Where a sign-in stopped, when it didn't reach `/oauth/token`.
#[derive(Debug, PartialEq)]
enum Stopped {
    Callback(StatusCode),
}

impl RealConsent {
    /// `agent` is on the Space roster as an agent; `open_members` accepts
    /// actors on their own PDS.
    async fn new(agent: Option<&str>, open_members: bool) -> Self {
        let fixture = Fixture::new();
        let (store, slots, failing_store) = failing_policy_store().await;
        TEST_POLICY_STORE.with(|proxy| *proxy.borrow_mut() = Some(store));
        TEST_KEY_PATH.with(|path| *path.borrow_mut() = Some(fixture.encryption.path().into()));
        let broker = fixture_broker_with(
            fixture.directory.path(),
            fixture.encryption.path(),
            fixture.signing.path(),
            fixture.pds.clone(),
            &[DID, OTHER_DID],
            agent,
            open_members,
        );
        let agent = broker.upstream.projects_agent_metadata().unwrap();
        {
            let mut consent = fixture.pds.0.lock().unwrap();
            consent.returning_projects = true;
            consent.refresh_agent = true;
            consent.approved_apps.insert(
                agent["client_id"].as_str().unwrap().into(),
                agent["scope"].as_str().unwrap().into(),
            );
        }
        Self {
            fixture,
            app: router(Catalog::default(), broker.clone()),
            broker,
            slots,
            failing_store,
        }
    }

    fn rows(&self) -> usize {
        self.slots.lock().unwrap().len()
    }

    /// Signs `account` in as an agent with a CIMD public client and exchanges
    /// the code; `before_token` runs between consent and the exchange.
    async fn consent(
        &self,
        account: &str,
        before_token: impl FnOnce(),
    ) -> Result<(StatusCode, HeaderMap, Value), Stopped> {
        let client = CODEX_PUBLIC_CLIENT;
        let verifier = nonce();
        let redirect = redirect_for(client);
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        query.extend_pairs([
            ("response_type", "code"),
            ("client_id", client),
            ("redirect_uri", redirect),
            ("resource", RESOURCE),
            ("scope", projects::SCOPE),
            ("state", "connector-state"),
            ("code_challenge_method", "S256"),
            ("account", account),
        ]);
        query.append_pair(
            "code_challenge",
            &URL_SAFE_NO_PAD.encode(fingerprint(&verifier)),
        );
        let (status, headers, body) = send(
            &self.app,
            axum::extract::Request::get(format!("/oauth/authorize?{}", query.finish())),
            String::new(),
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
        let cookie = headers[header::SET_COOKIE].to_str().unwrap();
        let binding = cookie.split(';').next().unwrap().to_owned();
        let (state, issuer) = {
            let consent = self.fixture.pds.0.lock().unwrap();
            (
                consent.state.clone(),
                consent.authorization_server.unwrap_or(PDS),
            )
        };
        let callback = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("code", "synthetic-pds-code"),
                ("state", state.as_str()),
                ("iss", issuer),
            ])
            .finish();
        let (status, _, html) = send(
            &self.app,
            axum::extract::Request::get(format!("{CALLBACK}?{callback}"))
                .header(header::COOKIE, &binding),
            String::new(),
        )
        .await;
        if status != StatusCode::OK {
            return Err(Stopped::Callback(status));
        }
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
        let (status, headers, _) = send(
            &self.app,
            axum::extract::Request::post("/oauth/consent")
                .header(header::COOKIE, &binding)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded"),
            form,
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        let target = Url::parse(headers[header::LOCATION].to_str().unwrap()).unwrap();
        let code = target
            .query_pairs()
            .find(|(key, _)| key == "code")
            .unwrap()
            .1
            .into_owned();
        before_token();
        let form = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("grant_type", "authorization_code"),
                ("client_id", client),
                ("redirect_uri", redirect),
                ("resource", RESOURCE),
                ("code", code.as_str()),
                ("code_verifier", verifier.as_str()),
            ])
            .finish();
        let (status, headers, body) = send(
            &self.app,
            axum::extract::Request::post("/oauth/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded"),
            form,
        )
        .await;
        Ok((
            status,
            headers,
            serde_json::from_str(&body).unwrap_or(Value::Null),
        ))
    }

    async fn refresh(&self, token: &str) -> (StatusCode, HeaderMap, Value) {
        let form = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("grant_type", "refresh_token"),
                ("client_id", CODEX_PUBLIC_CLIENT),
                ("refresh_token", token),
            ])
            .finish();
        // A fresh router over the same broker storage stands in for a restart.
        let (status, headers, body) = send(
            &router(Catalog::default(), self.broker.clone()),
            axum::extract::Request::post("/oauth/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded"),
            form,
        )
        .await;
        (
            status,
            headers,
            serde_json::from_str(&body).unwrap_or(Value::Null),
        )
    }

    /// A refused exchange: exactly 503 `temporarily_unavailable`, no access
    /// token, no connector session and no issued grant; returns the stage.
    async fn refused(&self, outcome: (StatusCode, HeaderMap, Value)) -> Option<String> {
        let (status, headers, body) = outcome;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(body, json!({"error": "temporarily_unavailable"}));
        assert_eq!(self.rows(), 0);
        assert!(self.broker.store.lock().await.grants.is_empty());
        diag_stage(&headers)
    }
}

/// Control: a roster agent whose PDS issues a refresh token gets a durable
/// connector that renews through the real upstream.
#[tokio::test]
async fn real_cimd_agent_consent_with_a_refreshable_seed_is_durable() {
    let real = RealConsent::new(Some(OTHER_DID), false).await;
    let (status, headers, body) = real.consent(OTHER_DID, || ()).await.unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(diag_stage(&headers), None);
    assert_eq!(body["expires_in"], 3600);
    let token = body["refresh_token"].as_str().unwrap().to_owned();
    assert_eq!(real.rows(), 1);
    let (status, _, body) = real.refresh(&token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_ne!(body["refresh_token"].as_str().unwrap(), token);
}

/// A PDS still holding the earlier agent client metadata (authorization_code
/// only) issues no refresh token. The fixture PDS doesn't fetch or cache
/// client metadata, so this models the effect: the token response omits
/// `refresh_token`. Consent succeeds; only the exchange refuses.
#[tokio::test]
async fn real_agent_consent_without_an_upstream_refresh_token_fails_at_the_seed() {
    let real = RealConsent::new(Some(OTHER_DID), false).await;
    real.fixture.pds.0.lock().unwrap().refresh_agent = false;
    let outcome = real.consent(OTHER_DID, || ()).await.unwrap();
    assert_eq!(
        real.refused(outcome).await.as_deref(),
        Some("connector_seed")
    );
}

#[tokio::test]
async fn real_agent_consent_whose_connector_cannot_be_saved_fails_at_the_store() {
    let real = RealConsent::new(Some(OTHER_DID), false).await;
    let failing = real.failing_store.clone();
    let outcome = real
        .consent(OTHER_DID, move || {
            failing.store(true, std::sync::atomic::Ordering::SeqCst)
        })
        .await
        .unwrap();
    assert_eq!(
        real.refused(outcome).await.as_deref(),
        Some("connector_store")
    );
}

/// `/oauth/token` checks Space access again through the saved session. If
/// the Space refuses it between consent and the exchange, the exchange
/// fails at the restore; the Space call's own diagnostic is the one kept.
#[tokio::test]
async fn real_agent_consent_whose_space_check_fails_at_the_exchange() {
    let real = RealConsent::new(Some(OTHER_DID), false).await;
    let pds = real.fixture.pds.clone();
    let outcome = real
        .consent(OTHER_DID, move || {
            pds.0.lock().unwrap().space_unauthorized = true
        })
        .await
        .unwrap();
    assert_eq!(
        real.refused(outcome).await.as_deref(),
        Some("get_delegation_token")
    );
}

/// Neither a granted scope narrower than requested, nor an agent off the
/// roster with no Space of its own, reaches `/oauth/token`: the callback
/// refuses them with 400, so neither can produce the exchange's 503.
#[tokio::test]
async fn real_agent_refusals_before_the_exchange() {
    let real = RealConsent::new(Some(OTHER_DID), false).await;
    let agent = real.broker.upstream.projects_agent_metadata().unwrap();
    let requested = agent["scope"].as_str().unwrap();
    let narrower: Vec<_> = requested
        .split_whitespace()
        .filter(|scope| !scope.contains("authority=*"))
        .collect();
    assert_ne!(narrower.len(), requested.split_whitespace().count());
    real.fixture.pds.0.lock().unwrap().agent_granted_scope = Some(narrower.join(" "));
    assert_eq!(
        real.consent(OTHER_DID, || ()).await.unwrap_err(),
        Stopped::Callback(StatusCode::BAD_REQUEST)
    );
    assert_eq!(real.rows(), 0);

    for open_members in [false, true] {
        let real = RealConsent::new(None, open_members).await;
        assert_eq!(
            real.consent(OTHER_DID, || ()).await.unwrap_err(),
            Stopped::Callback(StatusCode::BAD_REQUEST)
        );
        assert_eq!(real.rows(), 0);
    }
}

/// A roster agent whose DID document names another PDS (and another
/// authorization server), as the hosted release accepts: consent, the
/// exchange and a renewal all succeed against the configured Space.
#[tokio::test]
async fn real_cross_pds_agent_connector_is_durable() {
    const ACTOR_PDS: &str = "https://actor-pds.example";
    const ENTRYWAY: &str = "https://entryway.example";
    let real = RealConsent::new(Some(PERSONAL_DID), true).await;
    {
        let mut consent = real.fixture.pds.0.lock().unwrap();
        consent.personal_pds = Some(ACTOR_PDS);
        consent.authorization_server = Some(ENTRYWAY);
    }
    let (status, headers, body) = real.consent(PERSONAL_DID, || ()).await.unwrap();
    assert_eq!(status, StatusCode::OK, "{body} {:?}", diag_stage(&headers));
    let token = body["refresh_token"].as_str().unwrap().to_owned();
    assert_eq!(real.rows(), 1);
    let calls = real.fixture.pds.0.lock().unwrap().xrpc_hosts.len();
    let (status, headers, body) = real.refresh(&token).await;
    assert_eq!(status, StatusCode::OK, "{body} {:?}", diag_stage(&headers));
    // The renewal's Space calls go through the actor's own PDS.
    let hosts = real.fixture.pds.0.lock().unwrap().xrpc_hosts[calls..].to_vec();
    assert!(!hosts.is_empty());
    assert!(
        hosts.iter().all(|host| host.starts_with(ACTOR_PDS)),
        "{hosts:?}"
    );
}
