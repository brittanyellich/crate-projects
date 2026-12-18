use super::*;
use serde::Serialize;
use std::{
    io::Write,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Child, Command, Stdio},
};

use crate_projects::shared::SharedRecord;
use projects::ProjectsUpstream;
use projects_sessions::{BrowserSessions, MAX_AGE};
use projects_space::{COLLECTION, Profile, ProjectsSpace};

use crate::project_board::store::{Error as BoardError, Role};

mod connector_http;
mod open_dcr;

const HOST: &str = "https://project.crate.social";
const RESOURCE: &str = "https://project.crate.social/mcp";

pub(super) const PERSONAL_DID: &str = "did:plc:zzzzzzzzzzzzzzzzzzzzzzzz";

#[tokio::test]
async fn hosted_personal_picker_saves_a_refreshable_grant_without_setup_scope() {
    let fixture = Fixture::new();
    fixture.pds.0.lock().unwrap().returning_projects = true;
    let space = ProjectsSpace::new(
        DID,
        "projects",
        PDS,
        std::collections::BTreeMap::from([(
            DID.into(),
            Profile {
                role: Role::Human,
                label: "Owner".into(),
            },
        )]),
    )
    .unwrap();
    let browsers = BrowserSessions::open_worker_browser(
        fixture.encryption.path().into(),
        Url::parse(PDS).unwrap(),
        &format!("{HOST}{}", projects::BROWSER_METADATA),
        vec!["atproto".into(), space.scope()],
        vec!["atproto".into(), projects::spaces_scope(false)],
    )
    .unwrap();
    let projects = ProjectsUpstream {
        upstream: pds::PdsLogin::new(HOST, DID, PDS, fixture.signing.path().to_str().unwrap())
            .unwrap()
            .with_transport(fixture.pds.clone()),
        space,
        browsers: Some(browsers),
        policy_slot: None,
    };
    let meta = projects.projects_spaces_metadata(false).unwrap();
    let scope = meta["scope"].as_str().unwrap();
    assert!(!scope.contains("manage=create"));
    assert!(
        meta["grant_types"]
            .as_array()
            .unwrap()
            .contains(&json!("refresh_token"))
    );
    fixture
        .pds
        .0
        .lock()
        .unwrap()
        .approved_apps
        .insert(meta["client_id"].as_str().unwrap().into(), scope.into());
    let flow = projects
        .start_browser_for("personal.fixture.example".into(), false)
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
    assert_eq!(grant.actor, PERSONAL_DID);
    assert!(grant.owned_spaces);
    let seed = grant.browser_seed.unwrap();
    assert!(seed.token_set.refresh_token.is_some());
    let subject = PERSONAL_DID.parse().unwrap();
    let open = || {
        BrowserSessions::open(
            fixture.directory.path().into(),
            fixture.encryption.path().into(),
            Url::parse(PDS).unwrap(),
            &format!("{HOST}{}", projects::BROWSER_METADATA),
            vec!["atproto".into(), projects.space.scope()],
        )
        .unwrap()
        .with_test_owned_browser_scopes(vec!["atproto".into(), projects::spaces_scope(false)])
    };
    let cookie = nonce();
    let expiring_cookie = nonce();
    {
        let store = open();
        let slot = store.slot(&cookie).unwrap();
        assert_eq!(slot.max_age(), 7 * 24 * 60 * 60);
        slot.create(seed.clone(), &subject).await.unwrap();
        let expiring = store.slot(&expiring_cookie).unwrap();
        expiring.create(seed.clone(), &subject).await.unwrap();
        expiring.expire_for_test().await;
    }
    // A release that requests new scopes cannot use a session saved under the
    // old ones; the person is asked to sign in again, not shown a storage error.
    {
        let outdated_cookie = nonce();
        open()
            .slot(&outdated_cookie)
            .unwrap()
            .create(seed, &subject)
            .await
            .unwrap();
        let upgraded = BrowserSessions::open(
            fixture.directory.path().into(),
            fixture.encryption.path().into(),
            Url::parse(PDS).unwrap(),
            &format!("{HOST}{}", projects::BROWSER_METADATA),
            vec![
                "atproto".into(),
                format!("{}&action=delete", projects.space.scope()),
            ],
        )
        .unwrap()
        .with_test_owned_browser_scopes(vec![
            "atproto".into(),
            format!("{}&action=delete", projects::spaces_scope(false)),
        ]);
        let outdated = upgraded.slot(&outdated_cookie).unwrap();
        assert_eq!(
            projects
                .restore_projects_browser(outdated.clone())
                .await
                .err(),
            Some(BoardError::Reauthorize)
        );
        assert_eq!(
            projects.restore_projects_browser(outdated).await.err(),
            Some(BoardError::Unauthorized)
        );
    }
    let reopened = open();
    let expired = reopened.slot(&expiring_cookie).unwrap();
    assert!(projects.restore_projects_browser(expired).await.is_err());
    let slot = reopened.slot(&cookie).unwrap();
    let restored = projects
        .restore_projects_browser(slot.clone())
        .await
        .unwrap();
    assert_eq!(restored.actor, PERSONAL_DID);
    assert!(restored.is_owner());
    assert!(restored.owned_spaces);
    slot.remove_browser().await.unwrap();
    assert!(projects.restore_projects_browser(slot).await.is_err());

    fixture.pds.0.lock().unwrap().returning_projects = false;
    let flow = projects
        .start_browser_for("personal.fixture.example".into(), false)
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
    assert_eq!(grant.actor, PERSONAL_DID);
    assert!(grant.owned_spaces);
    assert!(grant.browser_seed.is_none());
}

#[tokio::test]
#[ignore = "requires local loopback"]
async fn projects_personal_owner_login_has_its_own_scope_and_keeps_mcp_roster() {
    let fixture = Fixture::new();
    let broker = fixture_broker(
        fixture.directory.path(),
        fixture.encryption.path(),
        fixture.signing.path(),
        fixture.pds.clone(),
        &[DID, OTHER_DID],
        true,
    );
    for setup in [false, true] {
        let meta = broker.upstream.projects_personal_metadata(setup).unwrap();
        let client = meta["client_id"].as_str().unwrap();
        let scope = meta["scope"].as_str().unwrap();
        assert!(scope.contains("authority=self") && scope.contains("skey=projects"));
        assert_eq!(scope.contains("manage=create"), setup);
        assert!(!scope.contains(DID));
        fixture
            .pds
            .0
            .lock()
            .unwrap()
            .approved_apps
            .insert(client.into(), scope.into());
        let flow = broker
            .upstream
            .start_browser_for("personal.fixture.example".into(), setup)
            .await
            .unwrap();
        assert_eq!(flow.did, PERSONAL_DID);
        assert_eq!(
            fixture.pds.0.lock().unwrap().pending_apps[client].2,
            PERSONAL_DID
        );
        let login = (flow.finish)(atrium_oauth::CallbackParams {
            code: "synthetic-pds-code".into(),
            state: Some(flow.state),
            iss: Some(PDS.into()),
        })
        .await
        .unwrap();
        let grant = login.project.unwrap();
        assert_eq!(grant.actor, PERSONAL_DID);
        assert!(grant.is_owner());
        assert_eq!(grant.setup, setup);
        assert!(grant.browser_seed.is_none());
    }
    let mcp = broker.upstream.metadata();
    fixture.pds.0.lock().unwrap().approved_apps.insert(
        mcp["client_id"].as_str().unwrap().into(),
        mcp["scope"].as_str().unwrap().into(),
    );
    let flow = broker
        .upstream
        .start_for(PERSONAL_DID.into(), false)
        .await
        .unwrap();
    assert!(
        (flow.finish)(atrium_oauth::CallbackParams {
            code: "synthetic-pds-code".into(),
            state: Some(flow.state),
            iss: Some(PDS.into()),
        })
        .await
        .is_err()
    );
}

struct Fixture {
    pds: SyntheticPds,
    directory: tempfile::TempDir,
    signing: tempfile::NamedTempFile,
    encryption: tempfile::NamedTempFile,
}

impl Fixture {
    fn new() -> Self {
        let mut encryption = tempfile::NamedTempFile::new().unwrap();
        encryption.as_file_mut().write_all(&[0x29; 32]).unwrap();
        encryption
            .as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))
            .unwrap();
        let directory = tempfile::tempdir().unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        Self {
            pds: SyntheticPds::default(),
            directory,
            signing: fixture_key(),
            encryption,
        }
    }

    async fn start(&self) -> (String, tokio::task::JoinHandle<()>) {
        self.start_with_members(&[DID, OTHER_DID]).await
    }

    async fn start_with_members(&self, members: &[&str]) -> (String, tokio::task::JoinHandle<()>) {
        self.start_with_roster(members, true).await
    }

    async fn start_with_roster(
        &self,
        members: &[&str],
        configure_agent: bool,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let broker = fixture_broker(
            self.directory.path(),
            self.encryption.path(),
            self.signing.path(),
            self.pds.clone(),
            members,
            configure_agent,
        );
        {
            let mut consent = self.pds.0.lock().unwrap();
            consent.returning_projects = true;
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
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            axum::serve(listener, router(Catalog::default(), broker))
                .await
                .unwrap()
        });
        (base, task)
    }
}

fn fixture_broker<T: HttpClient + Clone + Send + Sync + 'static>(
    directory: &Path,
    encryption: &Path,
    signing: &Path,
    transport: T,
    members: &[&str],
    configure_agent: bool,
) -> Arc<Broker> {
    fixture_broker_with(
        directory,
        encryption,
        signing,
        transport,
        members,
        configure_agent.then_some(OTHER_DID),
        false,
    )
}

/// [`fixture_broker`] with `agent` on the roster as an agent, optionally
/// accepting members on their own PDS as the hosted release does.
fn fixture_broker_with<T: HttpClient + Clone + Send + Sync + 'static>(
    directory: &Path,
    encryption: &Path,
    signing: &Path,
    transport: T,
    members: &[&str],
    agent: Option<&str>,
    open_members: bool,
) -> Arc<Broker> {
    let mut roster = std::collections::BTreeMap::from([(
        DID.into(),
        Profile {
            label: "Owner".into(),
            role: Role::Human,
        },
    )]);
    if let Some(agent) = agent {
        roster.insert(
            agent.into(),
            Profile {
                label: "Agent".into(),
                role: Role::Agent,
            },
        );
    }
    let space = ProjectsSpace::new(DID, "projects", PDS, roster).unwrap();
    *space.fixture_records.lock().unwrap() = Some(vec![SharedRecord {
        repo: DID.into(),
        collection: COLLECTION.into(),
        rkey: "catalog".into(),
        verified_cid: None,
        value: json!({"$type":COLLECTION,"catalog":{"crate":{
            "title":"Existing board","members":members,"revision":8,
            "streams": {"projects":{"title":"Projects","milestones":[],"decisions":[],
                "timeline":[{"text":"Existing timeline entry","evidence":[],
                    "author":DID,"at":"2026-11-29T00:00:00Z"}]}}
        }}}),
    }]);
    let scope = space.scope();
    let browser_client_id = format!("{HOST}{}", projects::BROWSER_METADATA);
    let browsers = BrowserSessions::open(
        directory.into(),
        encryption.into(),
        Url::parse(PDS).unwrap(),
        &browser_client_id,
        vec!["atproto".into(), scope.clone()],
    )
    .unwrap();
    let policy_directory = directory.join("policy");
    std::fs::create_dir_all(&policy_directory).unwrap();
    std::fs::set_permissions(&policy_directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let policy = BrowserSessions::open(
        policy_directory,
        encryption.into(),
        Url::parse(PDS).unwrap(),
        &format!("{HOST}{}", projects::POLICY_METADATA),
        vec!["atproto".into(), space.policy_scope()],
    )
    .unwrap();
    let policy_slot = policy.owner_policy_slot(&space.space.to_string(), false);
    let mut upstream = pds::PdsLogin::new(HOST, DID, PDS, signing.to_str().unwrap())
        .unwrap()
        .with_projects_scope(space.agent_scope())
        .with_transport(transport);
    if open_members {
        upstream = upstream.open_members_for_test();
    }
    let policy_client = upstream
        .clone()
        .with_projects_client(
            projects::POLICY_METADATA,
            "Projects private Space policy",
            space.policy_scope(),
        )
        .unwrap()
        .with_projects_browser(projects::POLICY_METADATA)
        .unwrap();
    projects::install_policy_restore(&space, policy_client, policy_slot.clone()).unwrap();
    Arc::new(Broker {
        resource: Url::parse(RESOURCE).unwrap(),
        issuer: HOST.into(),
        operator: DID.into(),
        scope: projects::SCOPE,
        goal_editing: false,
        goal_space_key: None,
        clients: HashMap::new(),
        upstream: Box::new(ProjectsUpstream {
            upstream,
            space,
            browsers: Some(browsers),
            policy_slot: Some(policy_slot),
        }),
        store: Default::default(),
        starts: tokio::sync::Semaphore::new(4),
    })
}

#[derive(Serialize, Deserialize)]
struct PdsMessage {
    target: String,
    method: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct PdsReply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn fixture_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_str().unwrap().into()))
        .collect()
}

async fn fixture_issuer(
    State(pds): State<SyntheticPds>,
    axum::Json(message): axum::Json<PdsMessage>,
) -> axum::Json<PdsReply> {
    let mut request = PdsRequest::builder()
        .uri(message.target)
        .method(message.method.as_str());
    for (name, value) in message.headers {
        request = request.header(name, value);
    }
    let response = pds
        .send_http(request.body(message.body).unwrap())
        .await
        .unwrap();
    axum::Json(PdsReply {
        status: response.status().as_u16(),
        headers: fixture_headers(response.headers()),
        body: response.into_body(),
    })
}

#[derive(Clone)]
struct ChildPds {
    endpoint: String,
    http: reqwest::Client,
}

impl HttpClient for ChildPds {
    async fn send_http(
        &self,
        request: PdsRequest<Vec<u8>>,
    ) -> Result<PdsResponse<Vec<u8>>, Box<dyn std::error::Error + Send + Sync>> {
        let message = PdsMessage {
            target: request.uri().to_string(),
            method: request.method().to_string(),
            headers: fixture_headers(request.headers()),
            body: request.into_body(),
        };
        let response = self
            .http
            .post(&self.endpoint)
            .header(header::CONTENT_TYPE, "application/json")
            .body(serde_json::to_vec(&message)?)
            .send()
            .await?
            .error_for_status()?;
        let reply: PdsReply = serde_json::from_slice(&response.bytes().await?)?;
        let mut response = PdsResponse::builder().status(reply.status);
        for (name, value) in reply.headers {
            response = response.header(name, value);
        }
        Ok(response.body(reply.body)?)
    }
}

#[tokio::test]
#[ignore = "started by the isolated process restart fixture"]
async fn returning_browser_child() {
    let Some(directory) = env::var_os("PROJECTS_TEST_CHILD_DIR") else {
        return;
    };
    let directory = Path::new(&directory);
    let pds = ChildPds {
        endpoint: env::var("PROJECTS_TEST_CHILD_PDS").unwrap(),
        http: reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap(),
    };
    let encryption = env::var_os("PROJECTS_TEST_CHILD_KEY").unwrap();
    let signing = env::var_os("PROJECTS_TEST_CHILD_SIGNING").unwrap();
    let broker = fixture_broker(
        directory,
        Path::new(&encryption),
        Path::new(&signing),
        pds,
        &[DID, OTHER_DID],
        true,
    );
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let ready = directory.join("child-address");
    let temporary = directory.join("child-address.tmp");
    std::fs::write(&temporary, listener.local_addr().unwrap().to_string()).unwrap();
    std::fs::rename(temporary, ready).unwrap();
    axum::serve(listener, router(Catalog::default(), broker))
        .await
        .unwrap();
}

struct FixtureChild(Child);

impl Drop for FixtureChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn serve_child_pds(pds: SyntheticPds) -> (String, tokio::task::JoinHandle<()>) {
    let issuer_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let issuer = format!("http://{}/fixture", issuer_listener.local_addr().unwrap());
    let issuer_router = Router::new()
        .route("/fixture", post(fixture_issuer))
        .with_state(pds);
    let issuer_server =
        tokio::spawn(async move { axum::serve(issuer_listener, issuer_router).await.unwrap() });
    (issuer, issuer_server)
}

async fn start_returning_child(fixture: &Fixture, pds: &str) -> (String, FixtureChild) {
    let ready = fixture.directory.path().join("child-address");
    let _ = std::fs::remove_file(&ready);
    let mut child = FixtureChild(
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "hosted_signin::tests::projects_browser::returning_browser_child",
            ])
            .env("PROJECTS_TEST_CHILD_DIR", fixture.directory.path())
            .env("PROJECTS_TEST_CHILD_KEY", fixture.encryption.path())
            .env("PROJECTS_TEST_CHILD_SIGNING", fixture.signing.path())
            .env("PROJECTS_TEST_CHILD_PDS", pds)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let address = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(value) = std::fs::read_to_string(&ready) {
                return value;
            }
            assert!(
                child.0.try_wait().unwrap().is_none(),
                "Projects fixture child exited at startup"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    (format!("http://{address}"), child)
}

async fn sign_in(http: &reqwest::Client, base: &str, pds: &SyntheticPds) -> String {
    let start = http
        .post(format!("{base}/auth/human"))
        .header(header::ORIGIN, HOST)
        .form(&[("account", DID)])
        .send()
        .await
        .unwrap();
    finish_browser_sign_in(http, base, pds, start, MAX_AGE).await
}

async fn finish_browser_sign_in(
    http: &reqwest::Client,
    base: &str,
    pds: &SyntheticPds,
    start: reqwest::Response,
    max_age: u64,
) -> String {
    // Plain sign-in goes straight to the board; member management still
    // asks for an explicit confirmation.
    let response = if max_age == MAX_AGE {
        let (response, _) = pds_callback(http, base, pds, start).await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        response
    } else {
        finish_projects_consent(http, base, pds, start).await
    };
    let cookie = response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|cookie| cookie.to_str().unwrap())
        .find(|cookie| cookie.starts_with("__Host-projects-browser="))
        .unwrap();
    assert!(cookie.contains(&format!("Max-Age={max_age}")));
    assert!(cookie.contains("Secure; HttpOnly; SameSite=Lax"));
    cookie.split(';').next().unwrap().into()
}

async fn pds_callback(
    http: &reqwest::Client,
    base: &str,
    pds: &SyntheticPds,
    start: reqwest::Response,
) -> (reqwest::Response, String) {
    pds_callback_with(http, base, pds, start, None).await
}

async fn pds_callback_with(
    http: &reqwest::Client,
    base: &str,
    pds: &SyntheticPds,
    start: reqwest::Response,
    extra_cookie: Option<&str>,
) -> (reqwest::Response, String) {
    assert!(matches!(
        start.status(),
        StatusCode::OK | StatusCode::SEE_OTHER
    ));
    let binding = start.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let state = pds.0.lock().unwrap().state.clone();
    let callback = http
        .get(format!("{base}{CALLBACK}"))
        .header(
            header::COOKIE,
            extra_cookie.map_or(binding.to_owned(), |extra| format!("{binding}; {extra}")),
        )
        .query(&[
            ("code", "synthetic-pds-code"),
            ("state", &state),
            ("iss", PDS),
        ])
        .send()
        .await
        .unwrap();
    (callback, binding.into())
}

async fn finish_projects_consent(
    http: &reqwest::Client,
    base: &str,
    pds: &SyntheticPds,
    start: reqwest::Response,
) -> reqwest::Response {
    let (callback, binding) = pds_callback(http, base, pds, start).await;
    let binding = binding.as_str();
    assert_eq!(callback.status(), StatusCode::OK);
    let html = callback.text().await.unwrap();
    let csrf = html
        .split_once("name=\"csrf\" value=\"")
        .unwrap()
        .1
        .split_once('"')
        .unwrap()
        .0;
    let response = http
        .post(format!("{base}/oauth/consent"))
        .header(header::COOKIE, binding)
        .form(&[("csrf", csrf), ("decision", "allow")])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    response
}

#[tokio::test]
async fn owner_policy_consent_persists_separately_from_browser_sign_in() {
    let fixture = Fixture::new();
    let (base, server) = fixture.start().await;
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let owner = sign_in(&http, &base, &fixture.pds).await;
    let start = http
        .post(format!("{base}/auth/policy"))
        .header(header::ORIGIN, HOST)
        .header(header::COOKIE, &owner)
        .send()
        .await
        .unwrap();
    // The board's own toggle needs no second confirmation either.
    let (response, _) = pds_callback(&http, &base, &fixture.pds, start).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        response.headers()[header::LOCATION],
        format!("{HOST}/?agents=on")
    );
    assert!(
        !response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .any(|cookie| {
                cookie
                    .to_str()
                    .unwrap()
                    .starts_with("__Host-projects-browser=")
            })
    );
    let policy_directory = fixture.directory.path().join("policy");
    assert_eq!(
        std::fs::read_dir(policy_directory)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "enc"))
            .count(),
        1
    );
    check_board(&http, &base, &owner).await;
    server.abort();
    let _ = server.await;
    let (issuer, issuer_task) = serve_child_pds(fixture.pds.clone()).await;
    let (restarted, child) = start_returning_child(&fixture, &issuer).await;
    let agent = authorize_selected_client(
        &http,
        &restarted,
        &fixture.pds,
        (CLAUDE_PUBLIC_CLIENT, false, Some(OTHER_DID)),
        (RESOURCE, projects::SCOPE),
    )
    .await;
    let result = mcp_tool(
        &http,
        &restarted,
        &agent,
        "poll_my_work",
        json!({"board":"crate"}),
    )
    .await;
    assert!(
        result["result"]["structuredContent"].is_object(),
        "{result}"
    );
    fixture.pds.0.lock().unwrap().projects_agent_revoked = true;
    let result = mcp_tool(
        &http,
        &restarted,
        &agent,
        "poll_my_work",
        json!({"board":"crate"}),
    )
    .await;
    assert_eq!(result["result"]["isError"], true, "{result}");
    drop(child);
    issuer_task.abort();
}

#[tokio::test]
async fn owner_can_remove_saved_policy_without_signing_out() {
    let fixture = Fixture::new();
    let (base, server) = fixture.start().await;
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let owner = sign_in(&http, &base, &fixture.pds).await;
    let start = http
        .post(format!("{base}/auth/policy"))
        .header(header::ORIGIN, HOST)
        .header(header::COOKIE, &owner)
        .send()
        .await
        .unwrap();
    let (response, _) = pds_callback(&http, &base, &fixture.pds, start).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let remove_url = format!("{base}/auth/policy/remove");
    let remove = |origin: &str| {
        http.post(&remove_url)
            .header(header::ORIGIN, origin)
            .header(header::COOKIE, &owner)
    };
    assert_eq!(
        remove("https://elsewhere.example")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        remove(HOST).send().await.unwrap().status(),
        StatusCode::SEE_OTHER
    );
    assert!(
        !std::fs::read_dir(fixture.directory.path().join("policy"))
            .unwrap()
            .filter_map(Result::ok)
            .any(|entry| entry.path().extension().is_some_and(|ext| ext == "enc"))
    );
    check_board(&http, &base, &owner).await;
    server.abort();
}

#[tokio::test]
async fn signed_in_visits_open_on_the_loader_instead_of_the_landing_page() {
    let fixture = Fixture::new();
    let (base, server) = fixture.start().await;
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let page = |cookie: Option<String>| {
        let mut request = http.get(format!("{base}/"));
        if let Some(cookie) = cookie {
            request = request.header(header::COOKIE, cookie);
        }
        async move { request.send().await.unwrap().text().await.unwrap() }
    };
    let signed_out = page(None).await;
    assert!(signed_out.contains(r#"<section id="oauth" aria-label"#));
    assert!(signed_out.contains(r#"<div id="opening" class="opening" role="status" hidden>"#));

    let hand_off = http
        .post(format!("{base}/auth/human"))
        .header(header::ORIGIN, HOST)
        .form(&[("account", DID)])
        .send()
        .await
        .unwrap();
    let hand_off_html = hand_off.text().await.unwrap();
    assert!(hand_off_html.contains("Opening your board…"));
    assert!(hand_off_html.contains("prefers-reduced-motion: no-preference"));

    let owner = sign_in(&http, &base, &fixture.pds).await;
    let signed_in = page(Some(owner)).await;
    assert!(signed_in.contains(r#"<section id="oauth" hidden"#));
    assert!(signed_in.contains(r#"<div id="opening" class="opening" role="status">"#));
    server.abort();
}

fn saved_policies(fixture: &Fixture) -> usize {
    std::fs::read_dir(fixture.directory.path().join("policy"))
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "enc"))
                .count()
        })
        .unwrap_or(0)
}

fn set_cookies(response: &reqwest::Response) -> Vec<String> {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|cookie| cookie.to_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn owner_sign_in_saves_agent_policy_by_default_until_turned_off() {
    let fixture = Fixture::new();
    let (base, server) = fixture.start().await;
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let start_sign_in = || async {
        http.post(format!("{base}/auth/human"))
            .header(header::ORIGIN, HOST)
            .form(&[("account", DID)])
            .send()
            .await
            .unwrap()
    };
    // First sign-in: the board session is set and the flow continues straight
    // to the PDS for the read-only policy grant.
    let (signed_in, _) = pds_callback(&http, &base, &fixture.pds, start_sign_in().await).await;
    assert_eq!(signed_in.status(), StatusCode::SEE_OTHER);
    assert!(
        !signed_in.headers()[header::LOCATION]
            .to_str()
            .unwrap()
            .starts_with(HOST)
    );
    let owner = set_cookies(&signed_in)
        .into_iter()
        .find(|cookie| cookie.starts_with("__Host-projects-browser="))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let (policy, _) = pds_callback(&http, &base, &fixture.pds, signed_in).await;
    assert_eq!(policy.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        policy.headers()[header::LOCATION],
        format!("{HOST}/?agents=on")
    );
    assert_eq!(saved_policies(&fixture), 1);
    check_board(&http, &base, &owner).await;

    // A saved policy that can no longer be opened (for example sealed under
    // another configuration) doesn't block the default: sign-in replaces it.
    let sealed = std::fs::read_dir(fixture.directory.path().join("policy"))
        .unwrap()
        .filter_map(Result::ok)
        .find(|entry| entry.path().extension().is_some_and(|ext| ext == "enc"))
        .unwrap()
        .path();
    let mut corrupted = std::fs::read(&sealed).unwrap();
    let last = corrupted.len() - 1;
    corrupted[last] ^= 0xff;
    std::fs::write(&sealed, corrupted).unwrap();
    let (replaced, _) = pds_callback(&http, &base, &fixture.pds, start_sign_in().await).await;
    assert!(
        !replaced.headers()[header::LOCATION]
            .to_str()
            .unwrap()
            .starts_with(HOST)
    );
    let (policy, _) = pds_callback(&http, &base, &fixture.pds, replaced).await;
    assert_eq!(
        policy.headers()[header::LOCATION],
        format!("{HOST}/?agents=on")
    );
    assert_eq!(saved_policies(&fixture), 1);

    // With a policy saved, signing in again does not ask for it again.
    let (again, _) = pds_callback(&http, &base, &fixture.pds, start_sign_in().await).await;
    assert_eq!(again.headers()[header::LOCATION], format!("{HOST}/"));

    // Turning it off revokes the saved grant and is remembered.
    let removed = http
        .post(format!("{base}/auth/policy/remove"))
        .header(header::ORIGIN, HOST)
        .header(header::COOKIE, &owner)
        .send()
        .await
        .unwrap();
    assert_eq!(removed.status(), StatusCode::SEE_OTHER);
    assert_eq!(saved_policies(&fixture), 0);
    let off = set_cookies(&removed)
        .into_iter()
        .find(|cookie| cookie.starts_with("__Host-projects-agents-off=1"))
        .expect("turning agents off is remembered");
    let off = off.split(';').next().unwrap();
    let (after_off, _) =
        pds_callback_with(&http, &base, &fixture.pds, start_sign_in().await, Some(off)).await;
    assert_eq!(after_off.headers()[header::LOCATION], format!("{HOST}/"));
    assert_eq!(saved_policies(&fixture), 0);

    // Turning it back on clears the reminder.
    let enable = http
        .post(format!("{base}/auth/policy"))
        .header(header::ORIGIN, HOST)
        .header(header::COOKIE, format!("{owner}; {off}"))
        .send()
        .await
        .unwrap();
    assert!(
        set_cookies(&enable).iter().any(|cookie| cookie
            .starts_with("__Host-projects-agents-off=;")
            || cookie.starts_with("__Host-projects-agents-off=1") && cookie.contains("Max-Age=0"))
    );
    server.abort();
}

async fn board(http: &reqwest::Client, base: &str, cookie: &str) -> reqwest::Response {
    http.get(format!("{base}/boards/crate"))
        .header(header::COOKIE, cookie)
        .send()
        .await
        .unwrap()
}

async fn check_board(http: &reqwest::Client, base: &str, cookie: &str) {
    let response = board(http, base, cookie).await;
    assert_eq!(response.status(), StatusCode::OK);
    let board: Value = serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
    assert_eq!(board["viewer"], DID);
    assert_eq!(board["revision"], 8);
}

#[tokio::test]
async fn original_cookie_reopens_an_existing_board_after_refresh_and_restart() {
    let fixture = Fixture::new();
    let client = || {
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .unwrap()
    };
    let http = client();
    let (base, server) = fixture.start().await;
    let original_cookie = sign_in(&http, &base, &fixture.pds).await;
    let signed_in = http
        .get(format!("{base}/auth/human"))
        .header(header::COOKIE, &original_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(signed_in.status(), StatusCode::SEE_OTHER);
    assert_eq!(signed_in.headers()[header::LOCATION], "/");
    let signed_out = http.get(format!("{base}/auth/human")).send().await.unwrap();
    assert_eq!(signed_out.status(), StatusCode::OK);
    check_board(&http, &base, &original_cookie).await;
    assert_eq!(fixture.pds.0.lock().unwrap().refreshes, 0);
    server.abort();
    let _ = server.await;

    fixture.pds.0.lock().unwrap().expire_browser_access = true;
    let (issuer, issuer_server) = serve_child_pds(fixture.pds.clone()).await;
    let new_browser = client();
    let (base, server) = start_returning_child(&fixture, &issuer).await;
    check_board(&new_browser, &base, &original_cookie).await;
    assert_eq!(fixture.pds.0.lock().unwrap().refreshes, 1);
    drop(server);

    let (base, server) = start_returning_child(&fixture, &issuer).await;
    check_board(&new_browser, &base, &original_cookie).await;
    assert_eq!(fixture.pds.0.lock().unwrap().refreshes, 1);
    let cookies = fixture
        .directory
        .path()
        .read_dir()
        .unwrap()
        .filter_map(Result::ok)
        .filter(|row| row.path().extension().is_some_and(|ext| ext == "enc"))
        .count();
    assert_eq!(cookies, 1);
    let response = new_browser
        .post(format!("{base}/auth/signout"))
        .header(header::COOKIE, &original_cookie)
        .header(header::ORIGIN, HOST)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        board(&new_browser, &base, &original_cookie).await.status(),
        StatusCode::UNAUTHORIZED
    );
    drop(server);

    let (base, server) = start_returning_child(&fixture, &issuer).await;
    assert_eq!(
        board(&new_browser, &base, &original_cookie).await.status(),
        StatusCode::UNAUTHORIZED
    );
    drop(server);
    issuer_server.abort();
}

async fn mcp_board(http: &reqwest::Client, base: &str, grant: &str) -> Value {
    mcp_tool(http, base, grant, "read_board", json!({"board":"crate"})).await
}

async fn mcp_tool(
    http: &reqwest::Client,
    base: &str,
    grant: &str,
    name: &str,
    arguments: Value,
) -> Value {
    let response = http.post(format!("{base}/mcp"))
        .header(header::HOST, "project.crate.social")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header(header::CONTENT_TYPE, "application/json")
        .bearer_auth(grant)
        .body(json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":arguments}}).to_string())
        .send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    serde_json::from_slice(&response.bytes().await.unwrap()).unwrap()
}

#[tokio::test]
async fn projects_openai_connectors_exchange_codes_and_read_the_shared_board() {
    let fixture = Fixture::new();
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .unwrap();
    let (base, server) = fixture.start().await;
    let cookie = sign_in(&http, &base, &fixture.pds).await;
    check_board(&http, &base, &cookie).await;
    for client in [
        CODEX_PUBLIC_CLIENT,
        CHATGPT_PUBLIC_CLIENT,
        OPENCODE_PUBLIC_CLIENT,
    ] {
        let grant = authorize_selected_client(
            &http,
            &base,
            &fixture.pds,
            (client, false, Some(OTHER_DID)),
            (RESOURCE, projects::SCOPE),
        )
        .await;
        let boards = mcp_tool(&http, &base, &grant, "list_boards", json!({})).await;
        assert_eq!(
            boards["result"]["structuredContent"]["boards"][0]["id"],
            "crate"
        );
        assert!(mcp_board(&http, &base, &grant).await["result"].is_object());
    }
    server.abort();
}

#[test]
fn codex_authorization_accepts_only_identical_resource_duplicates() {
    let fixture = Fixture::new();
    let broker = fixture_broker(
        fixture.directory.path(),
        fixture.encryption.path(),
        fixture.signing.path(),
        fixture.pds.clone(),
        &[DID],
        true,
    );
    assert_eq!(broker.upstream.browser_pds_origin().as_deref(), Some(PDS));
    let query = |client: &str, resources: &[&str], duplicate_state: bool| {
        let mut form = url::form_urlencoded::Serializer::new(String::new());
        form.extend_pairs([
            ("client_id", client),
            ("response_type", "code"),
            ("redirect_uri", "http://localhost:40404/callback"),
            ("scope", projects::SCOPE),
            ("state", "fixture-state"),
            ("code_challenge", "fixture-challenge"),
            ("code_challenge_method", "S256"),
        ]);
        for resource in resources {
            form.append_pair("resource", resource);
        }
        if duplicate_state {
            form.append_pair("state", "fixture-state");
        }
        form.finish()
    };
    let parsed = parse_authorize(
        &broker,
        &query(CODEX_PUBLIC_CLIENT, &[RESOURCE, RESOURCE], false),
    )
    .expect("Codex duplicate canonical resource");
    assert_eq!(parsed.resource, RESOURCE);
    assert!(
        parse_authorize(
            &broker,
            &query(
                CODEX_PUBLIC_CLIENT,
                &[RESOURCE, "https://other.example/mcp"],
                false
            )
        )
        .is_none()
    );
    assert!(
        parse_authorize(
            &broker,
            &query(CODEX_PUBLIC_CLIENT, &[RESOURCE, RESOURCE], true)
        )
        .is_none()
    );
    assert!(
        parse_authorize(
            &broker,
            &query(CHATGPT_PUBLIC_CLIENT, &[RESOURCE, RESOURCE], false)
        )
        .is_none()
    );
}

#[test]
fn codex_callbacks_match_only_the_published_loopback_shape() {
    for valid in [
        "http://localhost:4000/callback",
        "http://127.0.0.1:65535/callback",
    ] {
        assert!(codex_loopback(valid));
    }
    for invalid in [
        "https://localhost:4000/callback",
        "http://localhost/callback",
        "http://127.0.0.1:0/callback",
        "http://localhost:70000/callback",
        "http://localhost:4000/callback?next=https://example.com",
        "http://localhost:4000/other",
        "http://localhost:4000/callback#fragment",
        "http://localhost:4000@evil.example/callback",
        "http://localhost.evil.example:4000/callback",
    ] {
        assert!(!codex_loopback(invalid));
    }
}

#[test]
fn opencode_callbacks_match_its_published_loopback_redirects() {
    for valid in [
        "http://127.0.0.1:51234/callback",
        "http://localhost:19876/callback",
        "http://127.0.0.1:19876/mcp/oauth/callback",
    ] {
        assert!(opencode_loopback(valid), "{valid}");
    }
    for invalid in [
        "http://localhost:19876/mcp/oauth/callback",
        "http://127.0.0.1/mcp/oauth/callback",
        "https://127.0.0.1:19876/callback",
        "http://127.0.0.1:19876/mcp/oauth/callback?x=1",
        "http://evil.example:19876/callback",
        "http://127.0.0.1:19876/other",
    ] {
        assert!(!opencode_loopback(invalid), "{invalid}");
    }
}

#[tokio::test]
async fn rejected_authorization_requests_explain_why() {
    let fixture = Fixture::new();
    let (base, server) = fixture.start().await;
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .unwrap();
    let describe = |client: &'static str, redirect: &'static str| {
        let http = http.clone();
        let base = base.clone();
        async move {
            let response = http
                .get(format!("{base}/oauth/authorize"))
                .query(&[
                    ("response_type", "code"),
                    ("client_id", client),
                    ("redirect_uri", redirect),
                    ("resource", RESOURCE),
                    ("state", "fixture-state"),
                    ("code_challenge", &nonce()),
                    ("code_challenge_method", "S256"),
                ])
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            let body: Value = serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
            assert_eq!(body["error"], "invalid_request");
            body["error_description"].as_str().unwrap().to_owned()
        }
    };
    assert!(
        describe(
            "https://unknown.example/client.json",
            "http://127.0.0.1:4000/callback"
        )
        .await
        .contains("Unknown client_id")
    );
    assert!(
        describe(OPENCODE_PUBLIC_CLIENT, "http://127.0.0.1:4000/elsewhere")
            .await
            .contains("redirect_uri")
    );
    let missing = http
        .get(format!("{base}/oauth/authorize?client_id=x"))
        .send()
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&missing.bytes().await.unwrap()).unwrap();
    assert!(
        body["error_description"]
            .as_str()
            .unwrap()
            .contains("missing")
    );
    server.abort();
}

#[tokio::test]
async fn revoked_browser_grant_does_not_remove_separate_browser_or_agent_consent() {
    let fixture = Fixture::new();
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .unwrap();
    let (base, server) = fixture.start().await;
    let revoked = sign_in(&http, &base, &fixture.pds).await;
    let rejected = fixture
        .pds
        .0
        .lock()
        .unwrap()
        .browser_tokens
        .keys()
        .next()
        .unwrap()
        .clone();
    let survivor = sign_in(&http, &base, &fixture.pds).await;
    check_board(&http, &base, &survivor).await;

    let agent = authorize_selected_client(
        &http,
        &base,
        &fixture.pds,
        (CLAUDE_PUBLIC_CLIENT, false, Some(OTHER_DID)),
        (RESOURCE, projects::SCOPE),
    )
    .await;
    assert!(mcp_board(&http, &base, &agent).await["result"].is_object());

    {
        let mut consent = fixture.pds.0.lock().unwrap();
        consent.browser_tokens.remove(&rejected).unwrap();
        consent.expire_browser_access = true;
    }
    assert_eq!(
        board(&http, &base, &revoked).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        board(&http, &base, &revoked).await.status(),
        StatusCode::UNAUTHORIZED
    );
    check_board(&http, &base, &survivor).await;
    let agent_board = mcp_board(&http, &base, &agent).await;
    assert_eq!(
        agent_board["result"]["structuredContent"]["viewer"],
        OTHER_DID
    );
    fixture.pds.0.lock().unwrap().expire_browser_access = false;
    let signed_out = sign_in(&http, &base, &fixture.pds).await;
    check_board(&http, &base, &survivor).await;
    let logout = http
        .post(format!("{base}/auth/signout"))
        .header(header::COOKIE, &signed_out)
        .header(header::ORIGIN, HOST)
        .send()
        .await
        .unwrap();
    assert_eq!(logout.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        board(&http, &base, &signed_out).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        mcp_board(&http, &base, &agent).await["result"]["structuredContent"]["viewer"],
        OTHER_DID
    );
    let count = fixture
        .directory
        .path()
        .read_dir()
        .unwrap()
        .filter_map(Result::ok)
        .filter(|row| row.path().extension().is_some_and(|ext| ext == "enc"))
        .count();
    assert_eq!(count, 1);
    server.abort();
}

async fn owner_change(
    http: &reqwest::Client,
    base: &str,
    cookie: &str,
    change: Value,
) -> reqwest::Response {
    http.post(format!("{base}/boards/crate"))
        .header(header::ORIGIN, HOST)
        .header(header::COOKIE, cookie)
        .header(header::CONTENT_TYPE, "application/json")
        .body(change.to_string())
        .send()
        .await
        .unwrap()
}

#[tokio::test]
async fn owner_adds_agent_to_existing_board_then_agent_claims_and_reads_a_decision() {
    let fixture = Fixture::new();
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .unwrap();
    let (base, server) = fixture.start_with_members(&[DID]).await;
    let owner = sign_in(&http, &base, &fixture.pds).await;
    let metadata: Value = serde_json::from_slice(
        &http
            .get(format!("{base}{}", projects::MEMBERS_METADATA))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    let policy_metadata: Value = serde_json::from_slice(
        &http
            .get(format!("{base}{}", projects::POLICY_METADATA))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        policy_metadata["client_id"],
        format!("{HOST}{}", projects::POLICY_METADATA)
    );
    assert_eq!(
        policy_metadata["grant_types"],
        json!(["authorization_code", "refresh_token"])
    );
    assert_eq!(
        policy_metadata["scope"],
        format!(
            "atproto space:social.crate.projects.boardSpace?authority={DID}&skey=projects&action=read_self"
        )
    );
    let scope = metadata["scope"].as_str().unwrap();
    assert!(scope.contains(DID) && scope.contains("manage=update"));
    assert!(scope.contains("collection=social.crate.projects.invitation&"));
    assert!(!scope.contains("invitationAcceptance"));
    fixture
        .pds
        .0
        .lock()
        .unwrap()
        .approved_apps
        .insert(metadata["client_id"].as_str().unwrap().into(), scope.into());
    assert_eq!(
        http.post(format!("{base}/auth/members"))
            .header(header::ORIGIN, HOST)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let start = http
        .post(format!("{base}/auth/members"))
        .header(header::ORIGIN, HOST)
        .header(header::COOKIE, &owner)
        .send()
        .await
        .unwrap();
    let owner =
        finish_browser_sign_in(&http, &base, &fixture.pds, start, TOKEN_TTL.as_secs()).await;
    let agent = authorize_selected_client(
        &http,
        &base,
        &fixture.pds,
        (CLAUDE_PUBLIC_CLIENT, false, Some(OTHER_DID)),
        (RESOURCE, projects::SCOPE),
    )
    .await;
    let available = mcp_tool(&http, &base, &agent, "list_boards", json!({})).await;
    assert_eq!(
        available["result"]["structuredContent"]["boards"],
        json!([])
    );
    let before: Value =
        serde_json::from_slice(&board(&http, &base, &owner).await.bytes().await.unwrap()).unwrap();
    assert_eq!(
        before["workstreams"]["projects"]["timeline"][0]["text"],
        "Existing timeline entry"
    );
    let grant = json!({"revision":8,"request_id":"add-disposable-agent","operation":{"action":"add_agent","did":OTHER_DID}});
    let added = owner_change(&http, &base, &owner, grant.clone()).await;
    assert_eq!(added.status(), StatusCode::OK);
    let view: Value = serde_json::from_slice(&added.bytes().await.unwrap()).unwrap();
    assert_eq!(view["revision"], 9);
    assert_eq!(view["workstreams"], before["workstreams"]);
    let denied = mcp_tool(&http,&base,&agent,"update_board",json!({
        "board":"crate","change":{"revision":9,"request_id":"agent-cannot-add","operation":{"action":"add_agent","did":OTHER_DID}}
    })).await;
    assert!(
        denied["result"]["isError"] == true || denied["error"].is_object(),
        "{denied}"
    );
    assert_eq!(view["participants"].as_array().unwrap().len(), 2);
    assert_eq!(
        owner_change(&http, &base, &owner, grant.clone())
            .await
            .status(),
        StatusCode::OK
    );
    let invite_url = format!("{base}/boards/crate/invitations");
    let issue = http
        .post(&invite_url)
        .header(header::ORIGIN, HOST)
        .header(header::COOKIE, &owner)
        .header(header::CONTENT_TYPE, "application/json")
        .body(json!({"recipient":OTHER_DID}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(issue.status(), StatusCode::OK);
    let invitation: Value = serde_json::from_slice(&issue.bytes().await.unwrap()).unwrap();
    let locator = invitation["invitation"].as_str().unwrap();
    for _ in 0..2 {
        let receipt = mcp_tool(
            &http,
            &base,
            &agent,
            "accept_invitation",
            json!({"invitation":locator}),
        )
        .await;
        assert_eq!(
            receipt["result"]["structuredContent"],
            json!({"board":"crate","accepted":true}),
            "{receipt}"
        );
    }
    let stale = json!({"revision":8,"request_id":"stale-add","operation":{"action":"add_agent","did":OTHER_DID}});
    assert_eq!(
        owner_change(&http, &base, &owner, stale).await.status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        fixture.pds.0.lock().unwrap().projects_member_writes,
        [OTHER_DID]
    );
    let mutate = |revision, operation| {
        mcp_tool(
            &http,
            &base,
            &agent,
            "update_board",
            json!({
                "board":"crate","change":{"revision":revision,"workstream":"projects","operation":{"action":"plan","change":operation}}
            }),
        )
    };
    for (revision, operation) in [
        (
            9,
            json!({"kind":"save_milestone","milestone":"pilot","outcome":"Pilot is reviewed","acceptance":"A reviewer confirms the evidence"}),
        ),
        (
            10,
            json!({"kind":"save_step","milestone":"pilot","step":"verify","spec":{"change":"Verify the pilot","context":"Check the disposable project","verify":"Read fixture result","assignee":OTHER_DID}}),
        ),
        (
            11,
            json!({"kind":"claim","milestone":"pilot","step":"verify"}),
        ),
        (
            12,
            json!({"kind":"complete","milestone":"pilot","step":"verify","note":"Checked the disposable pilot","evidence":["https://example.com/fixture-evidence"]}),
        ),
        (
            13,
            json!({"kind":"ask","milestone":"pilot","decision":"ship","question":"Use this pilot as the next example?","addressed_to":DID}),
        ),
    ] {
        let result = mutate(revision, operation).await;
        assert_eq!(
            result["result"]["structuredContent"]["revision"],
            revision + 1,
            "{result}"
        );
    }
    let answer = json!({"revision":14,"workstream":"projects","operation":{
        "action":"plan","change":{"kind":"answer","milestone":"pilot","decision":"ship","text":"Yes, use the pilot."}
    }});
    assert_eq!(
        owner_change(&http, &base, &owner, answer).await.status(),
        StatusCode::OK
    );
    let view = mcp_tool(
        &http,
        &base,
        &agent,
        "read_milestone",
        json!({
            "board":"crate","workstream":"projects","milestone":"pilot"
        }),
    )
    .await["result"]["structuredContent"]
        .clone();
    let evidence = view.to_string();
    assert!(
        evidence.contains("https://example.com/fixture-evidence"),
        "{view}"
    );
    assert!(evidence.contains("Yes, use the pilot."), "{view}");
    assert!(evidence.contains(OTHER_DID), "{view}");
    fixture.pds.0.lock().unwrap().projects_agent_revoked = true;
    for (tool, args) in [
        ("poll_my_work", json!({"board":"crate"})),
        ("accept_invitation", json!({"invitation":locator})),
    ] {
        let result = mcp_tool(&http, &base, &agent, tool, args).await;
        assert_eq!(result["result"]["isError"], true, "{result}");
        assert!(result["result"]["structuredContent"].is_null(), "{result}");
    }
    assert_eq!(board(&http, &base, &owner).await.status(), StatusCode::OK);

    server.abort();
}

#[tokio::test]
async fn configured_owner_invites_unconfigured_agent_through_http_and_mcp() {
    let fixture = Fixture::new();
    let (base, server) = fixture.start_with_roster(&[DID], false).await;
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let key = "workspace-0123456789abcdef0123456789abcdef";
    let path = format!("/oauth/atproto/projects-owned-members/{DID}/{key}");
    let meta = http.get(format!("{base}{path}")).send().await.unwrap();
    assert_eq!(meta.status(), StatusCode::OK);
    let meta: Value = serde_json::from_slice(&meta.bytes().await.unwrap()).unwrap();
    assert_eq!(meta["client_id"], format!("{HOST}{path}"));
    let scope = meta["scope"].as_str().unwrap();
    assert!(scope.contains(&format!("authority={DID}&skey={key}")));
    assert!(scope.contains("manage=update"));
    let owner = sign_in(&http, &base, &fixture.pds).await;
    let view = http
        .get(format!("{base}/boards/crate"))
        .header(header::COOKIE, &owner)
        .send()
        .await
        .unwrap();
    let view: Value = serde_json::from_slice(&view.bytes().await.unwrap()).unwrap();
    assert_eq!(view["eligible_agents"], json!([]));
    assert_eq!(view["can_authorize_member_management"], true);
    assert_eq!(view["can_manage_space_members"], false);
    let meta_response = http
        .get(format!("{base}{}", projects::MEMBERS_METADATA))
        .send()
        .await
        .unwrap();
    let metadata: Value = serde_json::from_slice(&meta_response.bytes().await.unwrap()).unwrap();
    fixture.pds.0.lock().unwrap().approved_apps.insert(
        metadata["client_id"].as_str().unwrap().into(),
        metadata["scope"].as_str().unwrap().into(),
    );
    let start = http
        .post(format!("{base}/auth/members"))
        .header(header::ORIGIN, HOST)
        .header(header::COOKIE, &owner)
        .send()
        .await
        .unwrap();
    let ordinary_owner = owner.clone();
    let owner =
        finish_browser_sign_in(&http, &base, &fixture.pds, start, TOKEN_TTL.as_secs()).await;
    let issue = http
        .post(format!("{base}/boards/crate/invitations"))
        .header(header::ORIGIN, HOST)
        .header(header::COOKIE, &owner)
        .header(header::CONTENT_TYPE, "application/json")
        .body(json!({"recipient":"second.fixture.example"}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(issue.status(), StatusCode::OK);
    let invitation: Value = serde_json::from_slice(&issue.bytes().await.unwrap()).unwrap();
    let read_invitations = || async {
        let response = board(&http, &base, &ordinary_owner).await;
        assert_eq!(response.status(), StatusCode::OK);
        let view: Value = serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
        view["agent_invitations"].clone()
    };
    assert_eq!(
        read_invitations().await,
        json!([{"recipient":OTHER_DID,"invitation":invitation["invitation"],"accepted":false}])
    );
    assert_eq!(
        fixture.pds.0.lock().unwrap().projects_member_writes,
        [OTHER_DID]
    );
    let agent = authorize_selected_client(
        &http,
        &base,
        &fixture.pds,
        (CLAUDE_PUBLIC_CLIENT, false, Some(OTHER_DID)),
        (RESOURCE, projects::SCOPE),
    )
    .await;
    let before = mcp_tool(&http, &base, &agent, "list_boards", json!({})).await;
    assert_eq!(before["result"]["structuredContent"]["boards"], json!([]));
    let receipt = mcp_tool(
        &http,
        &base,
        &agent,
        "accept_invitation",
        invitation.clone(),
    )
    .await;
    assert_eq!(
        receipt["result"]["structuredContent"],
        json!({"board":"crate","accepted":true})
    );
    assert_eq!(
        read_invitations().await,
        json!([{"recipient":OTHER_DID,"invitation":invitation["invitation"],"accepted":true}])
    );
    let agent_view = mcp_board(&http, &base, &agent).await;
    assert!(agent_view["result"]["structuredContent"].is_object());
    assert!(
        agent_view["result"]["structuredContent"]
            .get("agent_invitations")
            .is_none()
    );
    let polled = mcp_tool(
        &http,
        &base,
        &agent,
        "poll_my_work",
        json!({"board":"crate"}),
    )
    .await;
    assert!(
        polled["result"]["structuredContent"].is_object(),
        "{polled}"
    );
    fixture.pds.0.lock().unwrap().projects_agent_revoked = true;
    let denied = mcp_tool(
        &http,
        &base,
        &agent,
        "poll_my_work",
        json!({"board":"crate"}),
    )
    .await;
    assert_eq!(denied["result"]["isError"], true, "{denied}");
    server.abort();
}

/// Exercises the connector's inactivity window, absolute cap, legacy-record
/// migration, restart (a freshly opened slot over the same storage), the
/// benign concurrent-refresh race and replay detection.
async fn connector_lifetimes(
    policy: &BrowserSessions,
    seed: &atrium_oauth::store::session::Session,
    owner: &atrium_api::types::string::Did,
) {
    use projects_sessions::{
        CONNECTOR_ABSOLUTE, CONNECTOR_IDLE, CONNECTOR_REUSE_GRACE, ConnectorSecret,
        connector_deadline,
    };
    const DAY: u64 = 86400;
    let clock = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    let start = |secret: String| async move {
        let family = super::super::nonce();
        let slot = policy.slot(&family).unwrap();
        slot.create_connector(seed.clone(), owner, &secret)
            .await
            .unwrap();
        family
    };

    // A record written before the absolute cap existed loads after a restart
    // without re-auth; its cap counts from its original creation.
    let secret = super::super::nonce();
    let family = start(secret.clone()).await;
    policy
        .slot(&family)
        .unwrap()
        .age_connector_for_test(20 * DAY, true)
        .await;
    let restarted = policy.slot(&family).unwrap();
    let issued = restarted.connector_issued_for_test().await.unwrap();
    assert!(issued.abs_diff(clock() - 20 * DAY) <= 5);
    assert_eq!(
        restarted.connector_secret(&secret).await.unwrap(),
        ConnectorSecret::Current(owner.clone())
    );
    let next = super::super::nonce();
    assert!(
        restarted
            .rotate_connector(&secret, &next)
            .await
            .unwrap()
            .is_some()
    );
    let expiry = restarted.connector_expiry_for_test().await.unwrap();
    assert!(expiry.abs_diff(clock() + CONNECTOR_IDLE) <= 5);
    assert_eq!(restarted.connector_issued_for_test().await, Some(issued));

    // Benign race: the replaced secret, presented within the grace window, is
    // refused but leaves the session (and the winner's secret) working.
    assert_eq!(
        restarted.connector_secret(&secret).await.unwrap(),
        ConnectorSecret::JustReplaced
    );
    assert!(
        restarted
            .rotate_connector(&secret, &super::super::nonce())
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        policy
            .slot(&family)
            .unwrap()
            .connector_secret(&next)
            .await
            .unwrap(),
        ConnectorSecret::Current(owner.clone())
    );
    // After the grace window the same secret is a replay.
    restarted
        .age_connector_for_test(CONNECTOR_REUSE_GRACE + 1, false)
        .await;
    assert_eq!(
        restarted.connector_secret(&secret).await.unwrap(),
        ConnectorSecret::Replayed
    );
    assert_eq!(
        restarted
            .connector_secret(&super::super::nonce())
            .await
            .unwrap(),
        ConnectorSecret::Unknown
    );

    // Two overlapping refreshes of one secret: exactly one rotation wins and
    // the loser sees the benign race, not a replay.
    let secret = super::super::nonce();
    let family = start(secret.clone()).await;
    let race = |replacement: String| {
        let (secret, family) = (secret.clone(), family.clone());
        async move {
            let slot = policy.slot(&family).unwrap();
            let _lock = slot.lock().await;
            match slot.connector_secret(&secret).await.unwrap() {
                ConnectorSecret::Current(_) => slot
                    .rotate_connector(&secret, &replacement)
                    .await
                    .unwrap()
                    .is_some(),
                ConnectorSecret::JustReplaced => false,
                other => panic!("unexpected {other:?}"),
            }
        }
    };
    let (a, b) = tokio::join!(race(super::super::nonce()), race(super::super::nonce()));
    assert!(a ^ b);
    assert!(
        policy
            .slot(&family)
            .unwrap()
            .connector_expiry_for_test()
            .await
            .is_some()
    );

    // Inactivity: unused for the whole window, the session ends.
    let secret = super::super::nonce();
    let family = start(secret.clone()).await;
    let slot = policy.slot(&family).unwrap();
    slot.age_connector_for_test(CONNECTOR_IDLE - DAY, false)
        .await;
    assert!(slot.connector_subject(&secret).await.unwrap().is_some());
    slot.age_connector_for_test(DAY, false).await;
    assert!(slot.connector_subject(&secret).await.unwrap().is_none());

    // Absolute cap: regular refreshes cannot carry a session past 90 days.
    let mut secret = super::super::nonce();
    let family = start(secret.clone()).await;
    let slot = policy.slot(&family).unwrap();
    for _ in 0..3 {
        slot.age_connector_for_test(25 * DAY, false).await;
        let next = super::super::nonce();
        assert!(
            slot.rotate_connector(&secret, &next)
                .await
                .unwrap()
                .is_some()
        );
        secret = next;
    }
    let issued = slot.connector_issued_for_test().await.unwrap();
    let expiry = slot.connector_expiry_for_test().await.unwrap();
    assert_eq!(expiry, issued + CONNECTOR_ABSOLUTE);
    assert!(expiry < clock() + CONNECTOR_IDLE);
    slot.age_connector_for_test(expiry - clock(), false).await;
    assert!(slot.connector_subject(&secret).await.unwrap().is_none());

    // The deadline is the earliest of inactivity, cap and an upstream ceiling.
    let now = 1_000_000_000;
    assert_eq!(connector_deadline(now, now, None), now + CONNECTOR_IDLE);
    assert_eq!(
        connector_deadline(now, now - 80 * DAY, None),
        now + 10 * DAY
    );
    assert_eq!(connector_deadline(now, now, Some(now + DAY)), now + DAY);
    assert_eq!(
        connector_deadline(now, now, Some(now + 365 * DAY)),
        now + CONNECTOR_IDLE
    );
}

#[tokio::test]
async fn revoking_a_connector_ends_its_live_access_tokens_at_once() {
    use tower::ServiceExt;
    let fixture = Fixture::new();
    let broker = fixture_broker(
        fixture.directory.path(),
        fixture.encryption.path(),
        fixture.signing.path(),
        fixture.pds.clone(),
        &[DID],
        true,
    );
    let app: Router = Router::new()
        .route("/mcp", axum::routing::post(|| async { "ok" }))
        .route_layer(middleware::from_fn_with_state(broker.clone(), bearer));
    let grant = |family: &str| Grant {
        expires: Instant::now() + CONNECTOR_TOKEN_TTL,
        client: CODEX_PUBLIC_CLIENT.into(),
        browser_goal: None,
        connector_family: Some(family.into()),
        login: VerifiedLogin {
            did: DID.into(),
            goals: None,
            weekly: None,
            weekly_setup: None,
            project: None,
            rhythms: None,
            weekly_session: None,
            rhythm_agent: None,
        },
    };
    let (revoked, kept) = (nonce(), nonce());
    {
        let mut store = broker.store.lock().await;
        store
            .grants
            .insert(fingerprint(&revoked), grant("family-a"));
        store.grants.insert(fingerprint(&kept), grant("family-b"));
    }
    let call = |token: String| {
        let app = app.clone();
        async move {
            app.oneshot(
                axum::extract::Request::post("/mcp")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
        }
    };
    assert_eq!(call(revoked.clone()).await, StatusCode::OK);
    purge_connector_access(&broker, CODEX_PUBLIC_CLIENT, "family-a").await;
    assert_eq!(call(revoked).await, StatusCode::UNAUTHORIZED);
    assert_eq!(call(kept).await, StatusCode::OK);
}

#[tokio::test]
async fn workspace_policy_slots_reopen_and_remove_independently() {
    use atrium_common::store::Store;

    let fixture = Fixture::new();
    fixture.pds.0.lock().unwrap().returning_projects = true;
    let keys = [
        "workspace-0123456789abcdef0123456789abcdef",
        "workspace-fedcba9876543210fedcba9876543210",
    ];
    let stores = keys.map(|key| {
        let space = ProjectsSpace::owned_uri(DID, key).unwrap();
        let scope = ProjectsSpace::policy_scope_for(&space);
        let path = format!("/oauth/atproto/projects-owned-policy/{DID}/{key}");
        let directory = fixture.directory.path().join(key);
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        (space, scope, path, directory)
    });
    let owner: atrium_api::types::string::Did = DID.parse().unwrap();
    for (space, scope, path, directory) in &stores {
        let client = pds::PdsLogin::new(HOST, DID, PDS, fixture.signing.path().to_str().unwrap())
            .unwrap()
            .with_transport(fixture.pds.clone())
            .with_projects_client(path, "Projects private Space policy", scope.clone())
            .unwrap()
            .with_projects_browser(path)
            .unwrap();
        let metadata = client.metadata();
        let client_id = metadata["client_id"].as_str().unwrap();
        fixture
            .pds
            .0
            .lock()
            .unwrap()
            .approved_apps
            .insert(client_id.into(), metadata["scope"].as_str().unwrap().into());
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
        let policy = BrowserSessions::open(
            directory.clone(),
            fixture.encryption.path().into(),
            Url::parse(PDS).unwrap(),
            client_id,
            vec!["atproto".into(), scope.clone()],
        )
        .unwrap();
        let family = super::super::nonce();
        let secret = super::super::nonce();
        let replacement = super::super::nonce();
        let connector = policy.slot(&family).unwrap();
        connector
            .create_connector(seed.clone(), &owner, &secret)
            .await
            .unwrap();
        assert!(
            connector
                .create_connector(seed.clone(), &owner, &secret)
                .await
                .is_err()
        );
        let reconstructed = policy.slot(&family).unwrap();
        {
            let _lock = reconstructed.lock().await;
            let expiry = reconstructed.connector_expiry_for_test().await.unwrap();
            assert_eq!(
                reconstructed.connector_subject(&secret).await.unwrap(),
                Some(owner.clone())
            );
            assert!(
                reconstructed
                    .rotate_connector(&secret, &replacement)
                    .await
                    .unwrap()
                    .is_some()
            );
            assert_eq!(
                reconstructed.connector_expiry_for_test().await,
                Some(expiry)
            );
            assert!(
                !reconstructed
                    .rotate_connector(&secret, &replacement)
                    .await
                    .unwrap()
                    .is_some()
            );
        }
        assert!(!connector.revoke_connector(&secret).await.unwrap());
        assert!(connector.revoke_connector(&replacement).await.unwrap());
        assert!(
            reconstructed
                .connector_subject(&replacement)
                .await
                .unwrap()
                .is_none()
        );
        let expired_family = super::super::nonce();
        let expired = policy.slot(&expired_family).unwrap();
        expired
            .create_connector(seed.clone(), &owner, &secret)
            .await
            .unwrap();
        expired.expire_for_test().await;
        let expired = policy.slot(&expired_family).unwrap();
        assert!(expired.connector_subject(&secret).await.unwrap().is_none());
        assert!(
            !expired
                .rotate_connector(&secret, &replacement)
                .await
                .unwrap()
                .is_some()
        );
        connector_lifetimes(&policy, &seed, &owner).await;
        let slot = policy.owner_policy_slot(&space.to_string(), true);
        slot.replace(seed, &owner).await.unwrap();
    }
    let reopened = stores.map(|(uri, scope, path, directory)| {
        let slot = BrowserSessions::open(
            directory,
            fixture.encryption.path().into(),
            Url::parse(PDS).unwrap(),
            &format!("{HOST}{path}"),
            vec!["atproto".into(), scope.clone()],
        )
        .unwrap()
        .owner_policy_slot(&uri.to_string(), true);
        let client = pds::PdsLogin::new(HOST, DID, PDS, fixture.signing.path().to_str().unwrap())
            .unwrap()
            .with_transport(fixture.pds.clone())
            .with_projects_client(&path, "Projects private Space policy", scope)
            .unwrap()
            .with_projects_browser(&path)
            .unwrap();
        let space = ProjectsSpace::new(
            DID,
            &uri.space_key.to_string(),
            PDS,
            std::collections::BTreeMap::from([(
                DID.into(),
                Profile {
                    label: "Owner".into(),
                    role: Role::Human,
                },
            )]),
        )
        .unwrap();
        projects::install_policy_restore(&space, client, slot.clone()).unwrap();
        (slot, space)
    });
    fixture.pds.0.lock().unwrap().expire_browser_access = true;
    for (_, space) in &reopened {
        space.durable_policy.get().unwrap()().await.unwrap();
    }
    reopened[0].0.remove().await.unwrap();
    assert!(matches!(
        reopened[0].1.durable_policy.get().unwrap()().await,
        Err(crate::project_board::store::Error::OwnerRequired)
    ));
    reopened[1].1.durable_policy.get().unwrap()().await.unwrap();
}

#[test]
fn owned_workspace_agent_client_advertises_exact_scope_and_upstream_refresh() {
    let fixture = Fixture::new();
    let broker = fixture_broker(
        fixture.directory.path(),
        fixture.encryption.path(),
        fixture.signing.path(),
        fixture.pds.clone(),
        &[DID, OTHER_DID],
        true,
    );
    let key = "workspace-0123456789abcdef0123456789abcdef";
    let space = ProjectsSpace::owned_uri(DID, key).unwrap();
    let metadata = broker
        .upstream
        .projects_owned_agent_metadata(DID, key)
        .unwrap();
    assert_eq!(
        metadata["client_id"],
        format!("{HOST}/oauth/atproto/projects-owned-agent/{DID}/{key}")
    );
    assert_eq!(
        metadata["scope"],
        format!("atproto {}", ProjectsSpace::agent_scope_for(&space))
    );
    assert_eq!(
        metadata["grant_types"],
        json!(["authorization_code", "refresh_token"])
    );
}

/// A bsky.social account: its PDS is a bsky.network host and the entryway
/// issues its tokens, so the token audience is that PDS, not the Crate PDS.
#[tokio::test]
async fn cross_pds_browser_session_is_bound_to_the_actors_resolved_pds() {
    const ALT_PDS: &str = "https://shimeji.us-east.host.bsky.network";
    let fixture = Fixture::new();
    fixture.pds.0.lock().unwrap().returning_projects = true;
    let space = ProjectsSpace::new(
        DID,
        "projects",
        PDS,
        std::collections::BTreeMap::from([(
            DID.into(),
            Profile {
                role: Role::Human,
                label: "Owner".into(),
            },
        )]),
    )
    .unwrap();
    let browsers = BrowserSessions::open_worker_browser(
        fixture.encryption.path().into(),
        Url::parse(PDS).unwrap(),
        &format!("{HOST}{}", projects::BROWSER_METADATA),
        vec!["atproto".into(), space.scope()],
        vec!["atproto".into(), projects::spaces_scope(false)],
    )
    .unwrap();
    let projects = ProjectsUpstream {
        upstream: pds::PdsLogin::new(HOST, DID, PDS, fixture.signing.path().to_str().unwrap())
            .unwrap()
            .with_transport(fixture.pds.clone()),
        space,
        browsers: Some(browsers),
        policy_slot: None,
    };
    let meta = projects.projects_spaces_metadata(false).unwrap();
    let scope = meta["scope"].as_str().unwrap().to_owned();
    fixture
        .pds
        .0
        .lock()
        .unwrap()
        .approved_apps
        .insert(meta["client_id"].as_str().unwrap().into(), scope);
    let flow = projects
        .start_browser_for("personal.fixture.example".into(), false)
        .await
        .unwrap();
    let login = (flow.finish)(atrium_oauth::CallbackParams {
        code: "synthetic-pds-code".into(),
        state: Some(flow.state),
        iss: Some(PDS.into()),
    })
    .await
    .unwrap();
    let mut seed = login.project.unwrap().browser_seed.unwrap();
    seed.token_set.iss = "https://bsky.social".into();
    seed.token_set.aud = ALT_PDS.into();
    let subject: atrium_api::types::string::Did = PERSONAL_DID.parse().unwrap();
    let open = || {
        BrowserSessions::open(
            fixture.directory.path().into(),
            fixture.encryption.path().into(),
            Url::parse(PDS).unwrap(),
            &format!("{HOST}{}", projects::BROWSER_METADATA),
            vec!["atproto".into(), projects.space.scope()],
        )
        .unwrap()
        .with_test_owned_browser_scopes(vec!["atproto".into(), projects::spaces_scope(false)])
    };
    let store = open();

    // Bound to the PDS the actor's DID document names, the session saves and
    // loads again, including in a new process (checked below).
    let cookie = nonce();
    let slot = store
        .slot(&cookie)
        .unwrap()
        .with_actor_pds(Url::parse(ALT_PDS).unwrap());
    slot.create(seed.clone(), &subject).await.unwrap();
    assert_eq!(slot.subject().await.unwrap(), Some(subject.clone()));

    // An audience that isn't the actor's PDS is refused, as a sign-in problem
    // rather than a storage failure.
    for bound in [None, Some("https://other-pds.example.com")] {
        let mut slot = store.slot(&nonce()).unwrap();
        if let Some(pds) = bound {
            slot = slot.with_actor_pds(Url::parse(pds).unwrap());
        }
        let error = slot.create(seed.clone(), &subject).await.unwrap_err();
        assert_eq!(
            error.kind(),
            std::io::ErrorKind::PermissionDenied,
            "{bound:?}"
        );
    }

    // A session bound to the actor's PDS accepts only that audience: a token
    // for the configured PDS is refused on save and on refresh.
    let mut crate_audience = seed.clone();
    crate_audience.token_set.aud = PDS.into();
    let bound = || {
        store
            .slot(&cookie)
            .unwrap()
            .with_actor_pds(Url::parse(ALT_PDS).unwrap())
    };
    let error = store
        .slot(&nonce())
        .unwrap()
        .with_actor_pds(Url::parse(ALT_PDS).unwrap())
        .create(crate_audience.clone(), &subject)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    use atrium_common::store::Store as _;
    // Refreshing through the saved record keeps its binding even when the
    // slot was reopened without one.
    for slot in [bound(), store.slot(&cookie).unwrap()] {
        let error = slot
            .set(subject.clone(), crate_audience.clone())
            .await
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(slot.subject().await.unwrap(), Some(subject.clone()));
    }
    bound().set(subject.clone(), seed.clone()).await.unwrap();

    // A Crate PDS session saved without a bound PDS still loads.
    let mut crate_seed = seed.clone();
    crate_seed.token_set.aud = PDS.into();
    crate_seed.token_set.iss = PDS.into();
    let crate_cookie = nonce();
    store
        .slot(&crate_cookie)
        .unwrap()
        .create(crate_seed, &subject)
        .await
        .unwrap();
    drop((slot, store));
    let reopened = open();
    for cookie in [cookie, crate_cookie] {
        assert_eq!(
            reopened.slot(&cookie).unwrap().subject().await.unwrap(),
            Some(subject.clone())
        );
    }
}

#[tokio::test]
async fn connector_renewal_keeps_the_grant_while_projects_is_unavailable() {
    for error in [
        BoardError::Storage,
        BoardError::OwnerRequired,
        BoardError::CatalogRequired,
        BoardError::InvitationIncomplete,
    ] {
        let response = connector_renewal_failure(error);
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({"error": "temporarily_unavailable"})
        );
    }
    for error in [
        BoardError::Unauthorized,
        BoardError::Reauthorize,
        BoardError::Forbidden,
    ] {
        let response = connector_renewal_failure(error);
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({"error": "invalid_grant"})
        );
    }
}

#[tokio::test]
async fn browser_navigation_errors_are_pages_and_api_errors_stay_json() {
    use axum::response::IntoResponse;
    let page = projects::navigation_error(BoardError::Storage, &"fixture cause did:plc:secret");
    assert_eq!(page.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        page.headers()[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );
    let policy = page.headers()[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap();
    assert!(policy.contains("default-src 'none'") || policy.contains("script-src 'nonce-"));
    let body = axum::body::to_bytes(page.into_body(), 1 << 20)
        .await
        .unwrap();
    let body = String::from_utf8(body.to_vec()).unwrap();
    assert!(body.contains("Projects couldn’t finish signing you in"));
    assert!(body.contains("Reference: <code>"));
    assert!(!body.contains("did:plc:secret"));
    assert!(!body.contains("The board store is unavailable."));

    let page = projects::navigation_error(BoardError::Reauthorize, &"aud mismatch");
    assert_eq!(page.status(), StatusCode::UNAUTHORIZED);
    let body = axum::body::to_bytes(page.into_body(), 1 << 20)
        .await
        .unwrap();
    assert!(String::from_utf8_lossy(&body).contains("Sign in again."));

    // API routes keep their JSON error body.
    let api = crate::project_board::web_result(Err(BoardError::Storage)).into_response();
    assert_eq!(api.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let body = axum::body::to_bytes(api.into_body(), 1024).await.unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({"error": "The board store is unavailable."})
    );
}

async fn start_create_space(
    fixture: &Fixture,
    http: &reqwest::Client,
    base: &str,
) -> (String, String) {
    let owner = sign_in(http, base, &fixture.pds).await;
    let start = http
        .post(format!("{base}/auth/spaces"))
        .header(header::ORIGIN, HOST)
        .header(header::COOKIE, &owner)
        .form(&[("title", "Garden")])
        .send()
        .await
        .unwrap();
    assert!(matches!(
        start.status(),
        StatusCode::OK | StatusCode::SEE_OTHER
    ));
    let binding = start.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let state = fixture.pds.0.lock().unwrap().state.clone();
    (binding, state)
}

async fn upstream_error(
    http: &reqwest::Client,
    base: &str,
    binding: &str,
    state: &str,
    error: &str,
) -> reqwest::Response {
    http.get(format!("{base}{CALLBACK}"))
        .header(header::COOKIE, binding)
        .query(&[("error", error), ("state", state), ("iss", PDS)])
        .send()
        .await
        .unwrap()
}

fn approve_create_space(fixture: &Fixture) {
    fixture.pds.0.lock().unwrap().approved_apps.insert(
        format!("{HOST}{}", projects::CREATE_SPACE_METADATA),
        format!("atproto {}", projects::spaces_scope(true)),
    );
}

#[tokio::test]
async fn create_space_upstream_invalid_scope_is_explained_not_invalid_grant() {
    let fixture = Fixture::new();
    approve_create_space(&fixture);
    let (base, _server) = fixture.start().await;
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let (binding, state) = start_create_space(&fixture, &http, &base).await;
    let callback = upstream_error(&http, &base, &binding, &state, "invalid_scope").await;
    assert_eq!(callback.status(), StatusCode::BAD_GATEWAY);
    let diag = callback.headers()[projects_diag_header()]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(crate_projects::diag::valid_header(&diag), "{diag}");
    assert!(diag.starts_with("stage=callback;status=0;error=invalid_scope;class=xrpc_auth;ref="));
    let page = callback.text().await.unwrap();
    assert!(!page.contains("invalid_grant"), "{page}");
    assert!(page.contains(&diag[diag.len() - 8..]));
    assert!(page.contains("refused the permissions Projects requested"));
    assert!(page.contains("Reference: <code>"));
}

#[tokio::test]
async fn upstream_error_with_unknown_state_stays_an_expired_callback() {
    let fixture = Fixture::new();
    approve_create_space(&fixture);
    let (base, _server) = fixture.start().await;
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let (binding, _) = start_create_space(&fixture, &http, &base).await;
    let callback = upstream_error(&http, &base, &binding, "forged-state", "invalid_scope").await;
    assert_eq!(callback.status(), StatusCode::BAD_REQUEST);
    let body = callback.text().await.unwrap();
    assert!(body.contains("invalid_grant"), "{body}");
    assert!(!body.contains("refused the permissions"));
}

#[tokio::test]
async fn unknown_upstream_error_gets_the_generic_message_without_echo() {
    let fixture = Fixture::new();
    approve_create_space(&fixture);
    let (base, _server) = fixture.start().await;
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let (binding, state) = start_create_space(&fixture, &http, &base).await;
    let raw = "evil_<b>marker</b>";
    let callback = upstream_error(&http, &base, &binding, &state, raw).await;
    assert_eq!(callback.status(), StatusCode::BAD_GATEWAY);
    let page = callback.text().await.unwrap();
    assert!(
        !page.contains("marker") && !page.contains("invalid_grant"),
        "{page}"
    );
    assert!(page.contains("stopped the sign-in with an error"));
    assert_eq!(
        projects::UpstreamError::classify(raw),
        projects::UpstreamError::Other
    );
}

#[tokio::test]
async fn upstream_access_denied_still_cancels_space_creation() {
    let fixture = Fixture::new();
    approve_create_space(&fixture);
    let (base, _server) = fixture.start().await;
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let (binding, state) = start_create_space(&fixture, &http, &base).await;
    let callback = upstream_error(&http, &base, &binding, &state, "access_denied").await;
    assert_eq!(callback.status(), StatusCode::SEE_OTHER);
    assert_eq!(callback.headers()[header::LOCATION], format!("{HOST}/"));
}

#[tokio::test]
async fn space_refusal_keeps_the_browser_session() {
    let fixture = Fixture::new();
    let (base, _server) = fixture.start().await;
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let owner = sign_in(&http, &base, &fixture.pds).await;
    let boards = || {
        http.get(format!("{base}/boards"))
            .header(header::COOKIE, &owner)
            .send()
    };
    assert_eq!(boards().await.unwrap().status(), StatusCode::OK);
    fixture.pds.0.lock().unwrap().space_unauthorized = true;
    let refused = boards().await.unwrap().status();
    assert_ne!(refused, StatusCode::UNAUTHORIZED);
    assert_ne!(refused, StatusCode::OK);
    fixture.pds.0.lock().unwrap().space_unauthorized = false;
    assert_eq!(boards().await.unwrap().status(), StatusCode::OK);
}

#[tokio::test]
async fn connector_callback_upstream_error_keeps_the_generic_response() {
    let fixture = Fixture::new();
    let (base, _server) = fixture.start().await;
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .unwrap();
    let verifier = nonce();
    let start = http
        .get(format!("{base}/oauth/authorize"))
        .query(&[
            ("response_type", "code"),
            ("client_id", CODEX_PUBLIC_CLIENT),
            ("redirect_uri", "http://127.0.0.1:49152/callback"),
            ("resource", RESOURCE),
            ("scope", projects::SCOPE),
            ("state", "connector-state"),
            ("code_challenge_method", "S256"),
            ("account", OTHER_DID),
        ])
        .query(&[(
            "code_challenge",
            URL_SAFE_NO_PAD.encode(fingerprint(&verifier)),
        )])
        .send()
        .await
        .unwrap();
    assert_eq!(start.status(), StatusCode::SEE_OTHER);
    let binding = start.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let state = fixture.pds.0.lock().unwrap().state.clone();
    let callback = upstream_error(&http, &base, &binding, &state, "invalid_scope").await;
    assert_eq!(callback.status(), StatusCode::BAD_REQUEST);
    assert!(!callback.headers().contains_key(projects_diag_header()));
    let body: Value = serde_json::from_slice(&callback.bytes().await.unwrap()).unwrap();
    assert_eq!(body["error"], "invalid_grant");
}

fn projects_diag_header() -> &'static str {
    crate_projects::diag::HEADER
}

#[tokio::test]
async fn create_space_keeps_the_durable_browser_session_across_restart() {
    let fixture = Fixture::new();
    fixture.pds.0.lock().unwrap().approved_apps.insert(
        format!("{HOST}{}", projects::CREATE_SPACE_METADATA),
        format!("atproto {}", projects::spaces_scope(true)),
    );
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .unwrap();
    let (base, server) = fixture.start().await;
    let cookie = sign_in(&http, &base, &fixture.pds).await;
    let saved = || {
        fixture
            .directory
            .path()
            .read_dir()
            .unwrap()
            .filter_map(Result::ok)
            .filter(|row| row.path().extension().is_some_and(|ext| ext == "enc"))
            .count()
    };
    let before = saved();
    let start = http
        .post(format!("{base}/auth/spaces"))
        .header(header::ORIGIN, HOST)
        .header(header::COOKIE, &cookie)
        .form(&[("title", "Garden")])
        .send()
        .await
        .unwrap();
    let (created, _) = pds_callback(&http, &base, &fixture.pds, start).await;
    assert_eq!(created.status(), StatusCode::SEE_OTHER);
    let location = created.headers()[header::LOCATION].to_str().unwrap();
    assert!(
        location.starts_with(&format!("{HOST}/?space=workspace-")),
        "{location}"
    );
    // No session, so no standing manage=create grant, is saved durably.
    assert_eq!(saved(), before);
    assert_eq!(fixture.pds.0.lock().unwrap().projects_created_records, 1);
    // What the browser holds after creation: a replacement cookie, if any.
    let cookie = set_cookies(&created)
        .into_iter()
        .find(|value| value.starts_with("__Host-projects-browser="))
        .map_or(cookie, |value| value.split(';').next().unwrap().to_owned());
    check_board(&http, &base, &cookie).await;
    server.abort();
    let _ = server.await;

    let (issuer, issuer_server) = serve_child_pds(fixture.pds.clone()).await;
    let (base, child) = start_returning_child(&fixture, &issuer).await;
    check_board(&http, &base, &cookie).await;
    drop(child);
    issuer_server.abort();
}

/// First load right after sign-in, before any session restore: an owner on
/// another PDS gets a Space runtime pinned to the PDS its DID document names,
/// with tokens from a separate entryway; a Crate owner keeps the Crate pin.
#[tokio::test]
async fn first_load_after_sign_in_uses_the_actors_bound_pds() {
    const ACTOR_PDS: &str = "https://actor-pds.example";
    const ENTRYWAY: &str = "https://entryway.example";
    for external in [false, true] {
        let fixture = Fixture::new();
        {
            let mut consent = fixture.pds.0.lock().unwrap();
            consent.returning_projects = true;
            if external {
                consent.personal_pds = Some(ACTOR_PDS);
                consent.authorization_server = Some(ENTRYWAY);
            }
        }
        let space = ProjectsSpace::new(
            DID,
            "projects",
            PDS,
            std::collections::BTreeMap::from([(
                DID.into(),
                Profile {
                    role: Role::Human,
                    label: "Owner".into(),
                },
            )]),
        )
        .unwrap();
        let browsers = BrowserSessions::open_worker_browser(
            fixture.encryption.path().into(),
            Url::parse(PDS).unwrap(),
            &format!("{HOST}{}", projects::BROWSER_METADATA),
            vec!["atproto".into(), space.scope()],
            vec!["atproto".into(), projects::spaces_scope(false)],
        )
        .unwrap();
        let projects = ProjectsUpstream {
            upstream: pds::PdsLogin::new(HOST, DID, PDS, fixture.signing.path().to_str().unwrap())
                .unwrap()
                .with_transport(fixture.pds.clone())
                .open_members_for_test(),
            space,
            browsers: Some(browsers),
            policy_slot: None,
        };
        let meta = projects.projects_spaces_metadata(false).unwrap();
        fixture.pds.0.lock().unwrap().approved_apps.insert(
            meta["client_id"].as_str().unwrap().into(),
            meta["scope"].as_str().unwrap().into(),
        );
        let flow = projects
            .start_browser_for("personal.fixture.example".into(), false)
            .await
            .unwrap();
        assert_eq!(flow.issuer, if external { ENTRYWAY } else { PDS });
        let login = (flow.finish)(atrium_oauth::CallbackParams {
            code: "synthetic-pds-code".into(),
            state: Some(flow.state),
            iss: Some(flow.issuer.clone()),
        })
        .await
        .unwrap();
        let grant = login.project.unwrap();
        let expected = if external { ACTOR_PDS } else { PDS };
        assert_eq!(grant.space_pds().trim_end_matches('/'), expected);
        assert_eq!(
            grant
                .actor_pds
                .as_ref()
                .map(|url| url.as_str().trim_end_matches('/')),
            Some(expected)
        );
        // The Crate PDS answers handle resolution only; it carries none of
        // this owner's Space or repo traffic.
        let calls = fixture.pds.0.lock().unwrap().xrpc_hosts.clone();
        if external {
            assert!(
                calls.iter().all(|call| !call.starts_with(PDS)
                    || call.ends_with("/com.atproto.identity.resolveHandle")),
                "{calls:?}"
            );
        }
    }
}

/// The agent-policy step is optional. Declined or refused by the server, it
/// returns to the boards with the session intact,
/// including across a restart.
#[tokio::test]
async fn optional_policy_step_failure_keeps_the_board_and_session() {
    let fixture = Fixture::new();
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .unwrap();
    let (base, server) = fixture.start().await;
    let owner = sign_in(&http, &base, &fixture.pds).await;
    for outcome in ["access_denied", "invalid_scope"] {
        let start = http
            .post(format!("{base}/auth/policy"))
            .header(header::ORIGIN, HOST)
            .header(header::COOKIE, &owner)
            .send()
            .await
            .unwrap();
        let binding = start.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let state = fixture.pds.0.lock().unwrap().state.clone();
        let callback = upstream_error(&http, &base, &binding, &state, outcome).await;
        assert_eq!(callback.status(), StatusCode::SEE_OTHER, "{outcome}");
        assert_eq!(
            callback.headers()[header::LOCATION],
            format!("{HOST}/?agent_access=skipped"),
            "{outcome}"
        );
        assert!(
            !set_cookies(&callback)
                .iter()
                .any(|value| value.starts_with("__Host-projects-browser=")),
            "{outcome}"
        );
        check_board(&http, &base, &owner).await;
    }
    server.abort();
    let _ = server.await;
    let (issuer, issuer_server) = serve_child_pds(fixture.pds.clone()).await;
    let (base, child) = start_returning_child(&fixture, &issuer).await;
    check_board(&http, &base, &owner).await;
    drop(child);
    issuer_server.abort();
}

#[test]
fn skipped_policy_redirect_keeps_only_a_valid_workspace_key_on_this_origin() {
    let fixture = Fixture::new();
    let broker = fixture_broker(
        fixture.directory.path(),
        fixture.encryption.path(),
        fixture.signing.path(),
        fixture.pds.clone(),
        &[DID],
        true,
    );
    let location = |workspace: Option<&str>| {
        let response = projects::policy_skipped(&broker, workspace);
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        response.headers()[header::LOCATION]
            .to_str()
            .unwrap()
            .to_owned()
    };
    let key = "workspace-0123456789abcdef0123456789abcdef";
    assert_eq!(
        location(Some(key)),
        format!("{HOST}/?space={key}&agent_access=skipped")
    );
    assert_eq!(location(None), format!("{HOST}/?agent_access=skipped"));
    for hostile in [
        "//evil.example",
        "https://evil.example",
        "workspace-0123456789ABCDEF0123456789abcdef",
        "workspace-0123456789abcdef0123456789abcde",
        "workspace-0123456789abcdef0123456789abcdef&x=1",
        "projects",
        "",
    ] {
        let target = location(Some(hostile));
        assert_eq!(target, format!("{HOST}/?agent_access=skipped"), "{hostile}");
        assert_eq!(
            Url::parse(&target).unwrap().origin(),
            Url::parse(HOST).unwrap().origin()
        );
    }
}

/// Declining the policy consent returns to the workspace the verified grant
/// is for; a main-Space or non-workspace grant gets no key.
#[tokio::test]
async fn declined_workspace_policy_consent_returns_to_that_workspace() {
    let fixture = Fixture::new();
    let broker = fixture_broker(
        fixture.directory.path(),
        fixture.encryption.path(),
        fixture.signing.path(),
        fixture.pds.clone(),
        &[DID],
        true,
    );
    let key = "workspace-0123456789abcdef0123456789abcdef";
    let configured = ProjectsSpace::new(
        DID,
        "projects",
        PDS,
        std::collections::BTreeMap::from([(
            DID.into(),
            Profile {
                role: Role::Human,
                label: "Owner".into(),
            },
        )]),
    )
    .unwrap();
    let sessions = tempfile::tempdir().unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(sessions.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let slot = BrowserSessions::open(
        sessions.path().into(),
        fixture.encryption.path().into(),
        Url::parse(PDS).unwrap(),
        &format!("{HOST}{}", projects::BROWSER_METADATA),
        vec!["atproto".into(), configured.scope()],
    )
    .unwrap()
    .slot(&nonce())
    .unwrap();
    let decline = |space: Arc<ProjectsSpace>, slot: Option<_>| {
        let mut grant = projects_space::ProjectGrant::offline_owner(space);
        grant.selected_policy_slot = slot;
        let login = VerifiedLogin {
            did: DID.into(),
            goals: None,
            weekly: None,
            weekly_setup: None,
            project: Some(grant),
            rhythms: None,
            weekly_session: None,
            rhythm_agent: None,
        };
        let broker = &broker;
        async move {
            let response = projects::complete_policy(broker, login, false).await;
            assert_eq!(response.status(), StatusCode::SEE_OTHER);
            assert!(!response.headers().contains_key(header::SET_COOKIE));
            response.headers()[header::LOCATION]
                .to_str()
                .unwrap()
                .to_owned()
        }
    };
    let workspace = configured.sibling(DID, key, PDS, "Owner".into()).unwrap();
    assert_eq!(
        decline(workspace.clone(), Some(slot.clone())).await,
        format!("{HOST}/?space={key}&agent_access=skipped")
    );
    // No workspace policy slot: the main Space's policy, no key.
    assert_eq!(
        decline(workspace, None).await,
        format!("{HOST}/?agent_access=skipped")
    );
    assert_eq!(
        decline(configured, Some(slot)).await,
        format!("{HOST}/?agent_access=skipped")
    );
}

#[tokio::test]
async fn action_api_and_did_document_sit_beside_unchanged_routes() {
    use tower::ServiceExt;
    let fixture = Fixture::new();
    let broker = fixture_broker(
        fixture.directory.path(),
        fixture.encryption.path(),
        fixture.signing.path(),
        fixture.pds.clone(),
        &[DID, OTHER_DID],
        true,
    );
    let app = router(Catalog::default(), broker);
    let send = |request: axum::http::Request<axum::body::Body>| {
        let app = app.clone();
        async move { app.oneshot(request).await.unwrap() }
    };
    let did = send(
        axum::http::Request::get("/.well-known/did.json")
            .body(axum::body::Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(did.status(), StatusCode::OK);
    // No OAuth client, no Projects session: only the service-auth token decides.
    let action = send(
        axum::http::Request::post("/api/actions/read_board")
            .header(header::CONTENT_TYPE, "application/json")
            .body(axum::body::Body::from(
                json!({"space": "x", "input": {}}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(action.status(), StatusCode::UNAUTHORIZED);
    let body = axum::body::to_bytes(action.into_body(), 1 << 16)
        .await
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["error"],
        "unauthorized"
    );
    let unknown = send(
        axum::http::Request::post("/api/actions/delete_board")
            .body(axum::body::Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
    // Existing routes keep their behavior.
    let mcp = send(
        axum::http::Request::post("/mcp")
            .body(axum::body::Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(mcp.status(), StatusCode::UNAUTHORIZED);
    for path in [
        "/",
        "/.well-known/oauth-protected-resource/mcp",
        "/.well-known/oauth-authorization-server",
    ] {
        let response = send(
            axum::http::Request::get(path)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK, "{path}");
    }
}

/// Every public route, as listed by the Worker, plus the patterned ones and
/// an unknown path, answers with nosniff and a Referrer-Policy.
#[tokio::test]
async fn every_route_sends_nosniff_and_a_referrer_policy() {
    use tower::ServiceExt;
    let fixture = Fixture::new();
    let broker = fixture_broker(
        fixture.directory.path(),
        fixture.encryption.path(),
        fixture.signing.path(),
        fixture.pds.clone(),
        &[DID, OTHER_DID],
        true,
    );
    let app = router(Catalog::default(), broker);
    let worker = include_str!("../../../deploy/projects/projects-worker.js");
    let listed = worker
        .split_once("const paths = new Set([")
        .and_then(|(_, rest)| rest.split_once("]);"))
        .unwrap()
        .0;
    let mut paths: Vec<String> = listed
        .split('"')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect();
    assert!(paths.len() > 20 && paths.iter().any(|path| path == "/auth/human"));
    paths.extend(
        [
            "/boards/crate",
            "/boards/crate/invitations",
            "/api/actions/read_board",
            "/.well-known/did.json",
            "/auth/guide/crate/enable",
            "/auth/members/workspace-team",
            "/auth/policy/workspace-team",
            "/not-a-route",
        ]
        .map(str::to_owned),
    );
    for path in &paths {
        for method in [axum::http::Method::GET, axum::http::Method::POST] {
            let request = axum::http::Request::builder()
                .method(method.clone())
                .uri(path)
                .header("cf-connecting-ip", "203.0.113.7")
                .body(axum::body::Body::empty())
                .unwrap();
            let response = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                app.clone().oneshot(request),
            )
            .await
            .unwrap_or_else(|_| panic!("{method} {path} timed out"))
            .unwrap();
            let headers = response.headers();
            assert_eq!(
                headers[header::X_CONTENT_TYPE_OPTIONS],
                "nosniff",
                "{method} {path}"
            );
            assert!(
                matches!(
                    headers[header::REFERRER_POLICY].to_str().unwrap(),
                    "same-origin" | "no-referrer"
                ),
                "{method} {path}"
            );
        }
    }
}

#[tokio::test]
async fn the_ninth_sign_in_start_from_one_address_gets_429() {
    use tower::ServiceExt;
    let fixture = Fixture::new();
    let broker = fixture_broker(
        fixture.directory.path(),
        fixture.encryption.path(),
        fixture.signing.path(),
        fixture.pds.clone(),
        &[DID, OTHER_DID],
        true,
    );
    let app = router(Catalog::default(), broker);
    let start = |ip: &'static str| {
        let app = app.clone();
        async move {
            app.oneshot(
                axum::http::Request::post("/auth/human")
                    .header(header::ORIGIN, HOST)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header("cf-connecting-ip", ip)
                    .body(axum::body::Body::from(format!(
                        "account={}",
                        url::form_urlencoded::byte_serialize(DID.as_bytes()).collect::<String>()
                    )))
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
        }
    };
    for _ in 0..8 {
        assert_ne!(start("203.0.113.1").await, StatusCode::TOO_MANY_REQUESTS);
    }
    assert_eq!(start("203.0.113.1").await, StatusCode::TOO_MANY_REQUESTS);
    assert_ne!(start("198.51.100.2").await, StatusCode::TOO_MANY_REQUESTS);
}
