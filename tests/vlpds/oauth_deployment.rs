use std::time::{Duration, Instant};

use axum::{
    extract::{Path as RoutePath, Query, Request, State},
    middleware::{self, Next},
    response::{Redirect, Response},
    routing::{any, get, post},
};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::never::NeverSessionManager,
};
use tower::ServiceExt;

use super::*;
use crate::{common::spaces::Holder, oauth};

const LOGIN_COOKIE: &str = "crate-board-login";
const SESSION_COOKIE: &str = "crate-board-browser";
const GRANT_COOKIE: &str = "crate-board-grant";
const FLOW_AGE: Duration = Duration::from_secs(300);
const SESSION_AGE: Duration = Duration::from_secs(1800);

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Audience {
    Human,
    Agent,
}

impl Audience {
    fn path(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::Agent => "agent",
        }
    }
}

struct Pending {
    audience: Audience,
    key: oauth::DpopKey,
    pkce: oauth::Pkce,
    started: Instant,
    browser_binding: String,
}

struct Session {
    show_grant: bool,
    actor: Arc<Actor>,
    audience: Audience,
    started: Instant,
}

struct Deployment {
    store: PrivateSpace,
    base: String,
    scope: String,
    pending: Mutex<BTreeMap<String, Pending>>,
    par_budget: tokio::sync::Semaphore,
    sessions: Mutex<BTreeMap<String, Session>>,
}

impl Deployment {
    fn actor(&self, audience: Audience) -> &Actor {
        match audience {
            Audience::Human => &self.store.0.human,
            Audience::Agent => &self.store.0.agent,
        }
    }

    fn redirect_uri(&self, audience: Audience) -> String {
        format!("{}/auth/{}/callback", self.base, audience.path())
    }

    fn client_id(&self, audience: Audience) -> String {
        oauth::loopback_client_id(&self.scope, &self.redirect_uri(audience))
    }

    fn flow<'a>(&self, audience: Audience, key: &'a oauth::DpopKey) -> oauth::Flow<'a> {
        oauth::Flow::new(
            &self.client_id(audience),
            &self.redirect_uri(audience),
            &self.scope,
            key,
        )
    }

    async fn session(&self, ticket: &str, audience: Audience) -> Option<Arc<Actor>> {
        let mut sessions = self.sessions.lock().await;
        sessions.retain(|_, session| session.started.elapsed() < SESSION_AGE);
        sessions
            .get(ticket)
            .filter(|session| session.audience.path() == audience.path())
            .map(|session| session.actor.clone())
    }
}

fn ticket() -> String {
    URL_SAFE_NO_PAD.encode(board_rand::random::<[u8; 32]>())
}

fn cookie(name: &str, value: &str, max_age: u64) -> String {
    // This fixture is restricted to an HTTP loopback address.
    format!("{name}={value}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age}")
}

fn cookie_value<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|item| item.trim().split_once('='))
        .find_map(|(key, value)| (key == name).then_some(value))
        .unwrap_or_default()
}

fn response(body: impl IntoResponse) -> Response {
    (
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::REFERRER_POLICY, "no-referrer"),
        ],
        body,
    )
        .into_response()
}

fn denied() -> Response {
    response((
        StatusCode::UNAUTHORIZED,
        "Authorization required. Start again from the project board.",
    ))
}

async fn begin(
    State(app): State<Arc<Deployment>>,
    RoutePath(audience): RoutePath<Audience>,
) -> Response {
    let Ok(_permit) = app.par_budget.try_acquire() else {
        return response(StatusCode::TOO_MANY_REQUESTS);
    };
    let state = ticket();
    let flow = Pending {
        audience,
        key: oauth::DpopKey::new(),
        pkce: oauth::pkce(),
        started: Instant::now(),
        browser_binding: ticket(),
    };
    let target = {
        let srv = &app.actor(audience).session.srv;
        let oauth = app.flow(audience, &flow.key);
        let par = oauth.par(srv, &flow.pkce, &state).await;
        if par.status != 201 {
            return response(StatusCode::BAD_GATEWAY);
        }
        let Some(uri) = par.body["request_uri"].as_str() else {
            return response(StatusCode::BAD_GATEWAY);
        };
        oauth.authorize_url(srv, uri)
    };
    let binding = flow.browser_binding.clone();
    {
        let mut pending = app.pending.lock().await;
        pending.retain(|_, flow| flow.started.elapsed() < FLOW_AGE);
        if pending.len() >= 24 {
            return response(StatusCode::TOO_MANY_REQUESTS);
        }
        pending.insert(state, flow);
    }
    response((
        [(
            header::SET_COOKIE,
            cookie(LOGIN_COOKIE, &binding, FLOW_AGE.as_secs()),
        )],
        Redirect::to(&target),
    ))
}

#[derive(Deserialize)]
struct Callback {
    state: String,
    iss: Option<String>,
    code: Option<String>,
}

async fn callback(
    State(app): State<Arc<Deployment>>,
    RoutePath(audience): RoutePath<Audience>,
    Query(query): Query<Callback>,
    headers: HeaderMap,
) -> Response {
    let flow = {
        let mut pending = app.pending.lock().await;
        let Some(flow) = pending.get(&query.state) else {
            return denied();
        };
        if flow.started.elapsed() >= FLOW_AGE
            || flow.audience.path() != audience.path()
            || !bool::from(
                flow.browser_binding
                    .as_bytes()
                    .ct_eq(cookie_value(&headers, LOGIN_COOKIE).as_bytes()),
            )
        {
            return denied();
        }
        pending.remove(&query.state).unwrap()
    };
    let profile = app.actor(audience);
    let srv = &profile.session.srv;
    let Some(code) = query
        .code
        .filter(|_| query.iss.as_deref() == Some(&srv.base))
    else {
        return denied();
    };
    let result = oauth::exchange(srv, &app.flow(audience, &flow.key), &code, &flow.pkce, &[]).await;
    let (Some(access), Some(scope)) = (
        result.body["access_token"].as_str(),
        result.body["scope"].as_str(),
    ) else {
        return denied();
    };
    if result.status != 200
        || result.body["token_type"] != "DPoP"
        || result.body["sub"] != profile.session.did
    {
        return denied();
    }
    let actor = Arc::new(Actor::new(
        SpaceClient {
            srv: oauth::Srv {
                app: srv.app.clone(),
                base: srv.base.clone(),
                http: srv.http.clone(),
            },
            did: profile.session.did.clone(),
            handle: profile.session.handle.clone(),
            // Runtime authorization uses only the new OAuth grant.
            session_jwt: String::new(),
            key: flow.key,
            access: access.into(),
            scope: scope.into(),
            holder: Holder::new(),
        },
        profile.label,
        profile.role,
    ));
    if !valid_grant(&actor.session, &app.scope) || app.store.credential(&actor).await.is_err() {
        return denied();
    }
    let ticket = actor.ticket.clone();
    {
        let mut sessions = app.sessions.lock().await;
        sessions.retain(|_, session| session.started.elapsed() < SESSION_AGE);
        if sessions.len() >= 24 {
            return response(StatusCode::TOO_MANY_REQUESTS);
        }
        sessions.insert(
            ticket.clone(),
            Session {
                show_grant: matches!(audience, Audience::Agent),
                actor,
                audience,
                started: Instant::now(),
            },
        );
    }
    let clear_login = [(header::SET_COOKIE, cookie(LOGIN_COOKIE, "", 0))];
    match audience {
        Audience::Human => response((
            clear_login,
            [(
                header::SET_COOKIE,
                cookie(SESSION_COOKIE, &ticket, SESSION_AGE.as_secs()),
            )],
            Redirect::to("/"),
        )),
        Audience::Agent => response((
            clear_login,
            [(header::SET_COOKIE, grant_cookie(&ticket, 120))],
            Redirect::to("/agent-grant"),
        )),
    }
}

fn grant_cookie(value: &str, max_age: u64) -> String {
    format!("{GRANT_COOKIE}={value}; HttpOnly; SameSite=Lax; Path=/agent-grant; Max-Age={max_age}")
}

async fn show_grant(State(app): State<Arc<Deployment>>, headers: HeaderMap) -> Response {
    let ticket = cookie_value(&headers, GRANT_COOKIE);
    {
        let mut sessions = app.sessions.lock().await;
        let Some(session) = sessions.get_mut(ticket) else {
            return denied();
        };
        if !session.show_grant || session.started.elapsed() > Duration::from_secs(120) {
            return denied();
        }
        session.show_grant = false;
    }
    response((
        [(header::SET_COOKIE, grant_cookie("", 0))],
        format!("MCP URL: {}/mcp\nBearer token: {ticket}\n", app.base),
    ))
}

async fn verify_host(State(app): State<Arc<Deployment>>, req: Request, next: Next) -> Response {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|host| host.to_str().ok());
    if host != app.base.strip_prefix("http://") {
        return response(StatusCode::MISDIRECTED_REQUEST);
    }
    next.run(req).await
}

fn same_origin(headers: &HeaderMap, base: &str) -> bool {
    headers
        .get(header::ORIGIN)
        .and_then(|origin| origin.to_str().ok())
        == Some(base)
}

async fn signout(State(app): State<Arc<Deployment>>, headers: HeaderMap) -> Response {
    if !same_origin(&headers, &app.base) {
        return response(StatusCode::FORBIDDEN);
    }
    let whose = cookie_value(&headers, SESSION_COOKIE);
    let mut sessions = app.sessions.lock().await;
    if sessions
        .get(whose)
        .is_some_and(|session| matches!(session.audience, Audience::Human))
    {
        sessions.remove(whose);
    }
    response((
        [(header::SET_COOKIE, cookie(SESSION_COOKIE, "", 0))],
        StatusCode::NO_CONTENT,
    ))
}

#[derive(Clone)]
struct OAuthAccess(Arc<Deployment>, Audience);

#[async_trait::async_trait]
impl BoardAccess for OAuthAccess {
    async fn access(
        &self,
        ticket: &str,
        board: &str,
        change: Option<Change>,
    ) -> Result<Value, Error> {
        let actor = self
            .0
            .session(ticket, self.1)
            .await
            .ok_or(Error::Unauthorized)?;
        self.0.store.access_as(&actor, board, change).await
    }
}

async fn browser_auth(
    State(app): State<Arc<Deployment>>,
    mut req: Request,
    next: Next,
) -> Response {
    if req.method() == axum::http::Method::POST && !same_origin(req.headers(), &app.base) {
        return response(StatusCode::FORBIDDEN);
    }
    let browser = cookie_value(req.headers(), SESSION_COOKIE);
    let auth = format!("Bearer {browser}").parse::<axum::http::HeaderValue>();
    req.headers_mut().remove(header::AUTHORIZATION);
    if let Ok(value) = auth {
        req.headers_mut().insert(header::AUTHORIZATION, value);
    }
    next.run(req).await
}

async fn mcp(State(app): State<Arc<Deployment>>, req: Request) -> Response {
    let ticket = bearer(req.headers()).to_owned();
    let Some(actor) = app.session(&ticket, Audience::Agent).await else {
        return denied();
    };
    if app.store.credential(&actor).await.is_err() {
        return denied();
    }
    let host = app.base.strip_prefix("http://").unwrap().to_owned();
    let config = StreamableHttpServerConfig::default()
        .with_allowed_hosts([host])
        .enforce_origin_validation()
        .with_legacy_session_mode(false)
        .with_json_response(true);
    let mcp = StreamableHttpService::new(
        move || {
            Ok(Mcp {
                store: OAuthAccess(app.clone(), Audience::Agent),
                token: ticket.clone(),
            })
        },
        Arc::new(NeverSessionManager::default()),
        config,
    );
    mcp.oneshot(req).await.unwrap().into_response()
}

async fn launch(provisioned: &Provisioned, port: u16) -> (Arc<Deployment>, JoinHandle<()>) {
    let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let app = Arc::new(Deployment {
        store: provisioned.backend(),
        base,
        scope: format!("atproto {}", provisioned.scope),
        pending: Mutex::new(BTreeMap::new()),
        par_budget: tokio::sync::Semaphore::new(4),
        sessions: Mutex::new(BTreeMap::new()),
    });
    let page = || async { super::super::board_page(true) };
    let board_api = Router::new()
        .route("/boards", get(list::<OAuthAccess>))
        .route(
            "/boards/{board}",
            get(read::<OAuthAccess>).post(write::<OAuthAccess>),
        )
        .with_state(OAuthAccess(app.clone(), Audience::Human))
        .route_layer(middleware::from_fn_with_state(app.clone(), browser_auth));
    let routes = Router::new()
        .route("/", get(page))
        .route("/auth/{audience}", get(begin))
        .route("/auth/{audience}/callback", get(callback))
        .route("/auth/signout", post(signout))
        .route("/mcp", any(mcp))
        .route("/agent-grant", get(show_grant))
        .with_state(app.clone())
        .merge(board_api)
        .layer(middleware::from_fn_with_state(app.clone(), verify_host));
    let server = tokio::spawn(async move { axum::serve(listener, routes).await.unwrap() });
    (app, server)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crate_board_private_space_oauth() {
    let provisioned = provision_board().await;
    let port = std::env::var("CRATE_BOARD_SERVE")
        .ok()
        .map(|port| port.parse::<u16>().unwrap());
    let (app, server) = launch(&provisioned, port.unwrap_or(0)).await;
    if port.is_some() {
        println!("Disposable OAuth board at {}", app.base);
        println!("Human handle: {}", provisioned.human.session.handle);
        println!("Agent handle: {}", provisioned.agent.session.handle);
        println!("Disposable password for both accounts: {}", oauth::PASSWORD);
        std::future::pending::<()>().await;
    }
    let output = tokio::process::Command::new("node")
        .arg(env!("CRATE_BOARD_OAUTH_SCRIPT"))
        .env("CRATE_BOARD_TEST_URL", &app.base)
        .env("CRATE_BOARD_TEST_HUMAN", &provisioned.human.session.handle)
        .env("CRATE_BOARD_TEST_AGENT", &provisioned.agent.session.handle)
        .env("CRATE_BOARD_TEST_PASSWORD", oauth::PASSWORD)
        .output()
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let tickets: Value = serde_json::from_slice(&output.stdout).unwrap();
    let browser = tickets["browser"].as_str().unwrap();
    let agent = tickets["agent"].as_str().unwrap();
    let (status, sessions) = provisioned
        .agent
        .session
        .srv
        .bearer(
            &provisioned.agent.session.session_jwt,
            "vlpds.oauth.listSessions",
            false,
            None,
        )
        .await;
    assert_eq!(status, 200);
    let client_id = app.client_id(Audience::Agent);
    let session = sessions["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|session| session["clientId"] == client_id)
        .unwrap();
    let (status, _) = provisioned
        .agent
        .session
        .srv
        .bearer(
            &provisioned.agent.session.session_jwt,
            "vlpds.oauth.revokeSession",
            true,
            Some(json!({"id": session["id"]})),
        )
        .await;
    assert_eq!(status, 200);
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let response = http.post(format!("{}/mcp", app.base)).bearer_auth(agent)
        .header(header::ACCEPT, "application/json, text/event-stream")
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_board","arguments":{"board":"crate"}}}))
        .send().await.unwrap();
    assert_eq!(response.status().as_u16(), 401);
    let human = http
        .get(format!("{}/boards/crate", app.base))
        .header(header::COOKIE, format!("{SESSION_COOKIE}={browser}"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(
        human["workstreams"]["planner"]["decisions"][0]["answer"]["text"],
        "The disposable agent can own it."
    );
    assert_eq!(human["viewer"], provisioned.human.session.did);
    let rebuilt = provisioned.backend();
    let actor = app.session(browser, Audience::Human).await.unwrap();
    assert_eq!(
        rebuilt.access_as(&actor, "crate", None).await.unwrap()["workstreams"],
        human["workstreams"]
    );
    server.abort();
    eprintln!(
        "Interactive Chrome OAuth, scoped MCP HTTP, answer readback, separate revocation, and Space-backed reconstruction passed"
    );
}
