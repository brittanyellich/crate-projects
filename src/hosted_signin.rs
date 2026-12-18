/// Maps any error to `BoardError::Storage`, recording a sanitized diagnostic
/// for the named stage (its type name only, never its text).
#[macro_export]
macro_rules! stage_error {
    ($stage:ident) => {
        |error| {
            $crate::stage_error!(@record $stage, &error);
            $crate::project_board::store::Error::Storage
        }
    };
    (@record $stage:ident, $error:expr) => {{
        fn kind<E>(_: &E) -> &'static str {
            let name = std::any::type_name::<E>();
            let name = name.split('<').next().unwrap_or(name);
            name.rsplit("::").next().unwrap_or(name)
        }
        let kind = kind($error);
        crate_projects::diag::record(
            crate_projects::diag::Stage::$stage,
            None,
            None,
            if kind == "Elapsed" {
                crate_projects::diag::Class::Timeout
            } else {
                crate_projects::diag::Class::Internal
            },
            &format!("{} at {}:{}", kind, file!(), line!()),
        );
    }};
}

/// Maps any error to `BoardError::Storage` with the generic `storage` stage.
#[macro_export]
macro_rules! storage_error {
    () => {
        $crate::stage_error!(Storage)
    };
    ($context:expr) => {
        $crate::stage_error!(Storage)
    };
}

use std::{
    collections::{HashMap, VecDeque},
    env,
    future::Future,
    path::Path,
    pin::Pin,
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, RawQuery, Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use url::Url;

use crate::{
    hosted::{MCP_PATH, METADATA_PATH, SCOPE, catalog_router, endpoint, json_response},
    mcp::Catalog,
};

mod actions;
mod dcr;
pub(crate) mod for_agents;
mod goal_page;
pub(crate) mod pds;
mod private;
pub(crate) mod projects;
mod projects_connector;
mod projects_sessions;
mod projects_space;
mod rhythm_agent;
mod rhythms;
mod space_index;
mod weekly;

const CHATGPT_PUBLIC_CLIENT: &str = "https://chatgpt.com/oauth/client.json";
const CHATGPT_REDIRECT: &str = "https://chatgpt.com/connector_platform_oauth_redirect";
const CODEX_PUBLIC_CLIENT: &str = "https://chatgpt.com/oauth/codex/client.json";
// OpenCode's published client metadata document: a native public client
// (`token_endpoint_auth_method: none`) with loopback callbacks on any port.
const OPENCODE_PUBLIC_CLIENT: &str = "https://opencode.ai/oauth/opencode/client.json";
const CLAUDE_PUBLIC_CLIENT: &str = "https://claude.ai/oauth/mcp-oauth-client-metadata";
const CLAUDE_REDIRECT: &str = "https://claude.ai/api/mcp/auth_callback";
const MUSE_METADATA: &str = "/.well-known/muse-client.json";
const MUSE_PUBLIC_CLIENT: &str = "https://planner.crate.social/.well-known/muse-client.json";
const MUSE_REDIRECT: &str = "https://agent.meta.ai/api/hatch/oauth/callback";
const CALLBACK: &str = "/oauth/atproto/callback";
const AT_CLIENT: &str = "/oauth/atproto/client-metadata.json";
const BROWSER_COOKIE: &str = "__Host-planner-oauth";
const LOGIN_TTL: Duration = Duration::from_secs(300);
const CODE_TTL: Duration = Duration::from_secs(60);
const TOKEN_TTL: Duration = Duration::from_secs(300);
/// Access tokens for a renewable agent connector. The Agent App Kit suggests
/// one hour (guides/mcp.md); revoke and replay detection purge them at once.
const CONNECTOR_TOKEN_TTL: Duration = Duration::from_secs(3600);
const LIMIT: usize = 64;
/// Sign-in starts per client address (or per shared bucket) per window.
const STARTS_PER_WINDOW: usize = 8;
/// A backstop across every client, well above one client's budget.
const GLOBAL_STARTS_PER_WINDOW: usize = 64;
const START_WINDOW: Duration = Duration::from_secs(60);
/// Client addresses tracked at once. Past this, new addresses share the
/// bucket used when the address is missing, so memory stays bounded.
const START_CLIENTS: usize = 4096;
/// Client address header the Worker sets from Cloudflare's edge value.
const CLIENT_ADDRESS: &str = "cf-connecting-ip";

tokio::task_local! {
    /// The edge client address of the request being served, if any.
    static CLIENT_IP: Option<String>;
}

/// The trusted client address for this request: only `CF-Connecting-IP`,
/// which the Worker overwrites from the edge value or drops.
fn client_address(headers: &axum::http::HeaderMap) -> Option<String> {
    headers
        .get(CLIENT_ADDRESS)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty() && value.len() <= 64)
        .map(str::to_owned)
}

fn current_client() -> Option<String> {
    CLIENT_IP.try_with(Clone::clone).ok().flatten()
}

type LoginResult<T> = Pin<Box<dyn Future<Output = Result<T, ()>> + Send>>;
type FinishLogin =
    Box<dyn FnOnce(atrium_oauth::CallbackParams) -> LoginResult<VerifiedLogin> + Send>;

struct VerifiedLogin {
    did: String,
    goals: Option<private::GoalGrant>,
    weekly: Option<weekly::WeeklyGrant>,
    weekly_setup: Option<weekly::SetupGrant>,
    project: Option<projects_space::ProjectGrant>,
    rhythms: Option<rhythms::BrowserGrant>,
    weekly_session: Option<atrium_oauth::store::session::Session>,
    rhythm_agent: Option<rhythm_agent::AgentGrant>,
}

struct UpstreamFlow {
    did: String,
    authorize: String,
    state: String,
    issuer: String,
    finish: FinishLogin,
}

trait Upstream: Send + Sync {
    fn start(&self) -> LoginResult<UpstreamFlow>;
    fn metadata(&self) -> Value;
    fn browser_pds_origin(&self) -> Option<String> {
        None
    }
    fn selects_account(&self) -> bool {
        false
    }
    fn permits_account(&self, _: &str) -> bool {
        false
    }
    fn start_for(&self, _: String, _: bool) -> LoginResult<UpstreamFlow> {
        Box::pin(async { Err(()) })
    }
    fn start_browser_for(&self, account: String, setup: bool) -> LoginResult<UpstreamFlow> {
        self.start_for(account, setup)
    }
    fn projects_browser_sessions(&self) -> Option<&projects_sessions::BrowserSessions> {
        None
    }
    fn restore_projects_browser(&self, _: projects_sessions::Slot) -> projects::RestoreBrowser {
        Box::pin(async { Err(crate::project_board::store::Error::Unauthorized) })
    }
    fn start_projects_spaces(&self, _: String) -> LoginResult<UpstreamFlow> {
        Box::pin(async { Err(()) })
    }
    fn projects_spaces_metadata(&self, _: bool) -> Option<Value> {
        None
    }
    fn start_projects_invited_agent(&self, _: String, _: String) -> LoginResult<UpstreamFlow> {
        Box::pin(async { Err(()) })
    }
    // The caller holds the connector slot lock through restoration and rotation.
    fn restore_projects_invited_agent(
        &self,
        _: String,
        _: projects_sessions::Slot,
    ) -> projects::RestoreBrowser {
        Box::pin(async { Err(crate::project_board::store::Error::Unauthorized) })
    }
    fn projects_owned_agent_metadata(&self, _: &str, _: &str) -> Option<Value> {
        None
    }
    /// An agent sign-in without an invitation whose upstream grant is saved
    /// for a connector refresh token.
    fn start_projects_agent(&self, _: String) -> LoginResult<UpstreamFlow> {
        Box::pin(async { Err(()) })
    }
    // The caller holds the connector slot lock through restoration and rotation.
    fn restore_projects_agent(&self, _: projects_sessions::Slot) -> projects::RestoreBrowser {
        Box::pin(async { Err(crate::project_board::store::Error::Unauthorized) })
    }
    /// The upstream client metadata [`Upstream::start_projects_agent`] uses.
    fn projects_agent_metadata(&self) -> Option<Value> {
        None
    }
    fn start_projects_members(
        &self,
        _: String,
        _: Option<Arc<projects_space::ProjectsSpace>>,
    ) -> LoginResult<UpstreamFlow> {
        Box::pin(async { Err(()) })
    }
    fn resolve_projects_invitee(&self, _: String) -> LoginResult<String> {
        Box::pin(async { Err(()) })
    }
    fn projects_workspace_policy_slot(
        &self,
        _: &projects_space::ProjectsSpace,
    ) -> Option<projects_sessions::Slot> {
        None
    }
    fn projects_policy_slot(&self) -> Option<projects_sessions::Slot> {
        None
    }
    /// The configured Projects Space, for action API lookups.
    fn projects_configured_space(&self) -> Option<Arc<projects_space::ProjectsSpace>> {
        None
    }
    fn start_projects_policy(
        &self,
        _: String,
        _: Option<Arc<projects_space::ProjectsSpace>>,
    ) -> LoginResult<UpstreamFlow> {
        Box::pin(async { Err(()) })
    }
    fn projects_policy_metadata(&self) -> Option<Value> {
        None
    }
    fn projects_owned_policy_metadata(&self, _: &str, _: &str) -> Option<Value> {
        None
    }
    fn projects_owned_members_metadata(&self, _: &str, _: &str) -> Option<Value> {
        None
    }
    fn projects_guide_metadata(&self, _: &str, _: &str) -> Option<Value> {
        None
    }
    fn start_projects_guide(
        &self,
        _: String,
        _: Arc<projects_space::ProjectsSpace>,
        _: bool,
    ) -> LoginResult<UpstreamFlow> {
        Box::pin(async { Err(()) })
    }
    fn projects_members_metadata(&self) -> Option<Value> {
        None
    }
    fn projects_personal_metadata(&self, _: bool) -> Option<Value> {
        None
    }
    fn projects_browser_metadata(&self) -> Option<Value> {
        None
    }
    fn weekly_browser_metadata(&self) -> Option<Value> {
        None
    }
    fn start_weekly_browser(&self, account: Option<String>) -> LoginResult<UpstreamFlow> {
        match account {
            Some(account) => self.start_for(account, false),
            None => self.start(),
        }
    }
    fn durable_weekly(&self) -> bool {
        false
    }
    fn persist_weekly(&self, _: &str, _: VerifiedLogin) -> LoginResult<()> {
        Box::pin(async { Err(()) })
    }
    fn restore_weekly(&self, _: &str) -> LoginResult<(VerifiedLogin, u64)> {
        Box::pin(async { Err(()) })
    }
    fn remove_weekly(&self, _: &str) -> Result<(), ()> {
        Ok(())
    }
    fn setup_metadata(&self) -> Option<Value> {
        None
    }
    fn rhythms_metadata(&self) -> Option<Value> {
        None
    }
    fn start_rhythms(&self, _: String) -> LoginResult<UpstreamFlow> {
        Box::pin(async { Err(()) })
    }
    fn start_setup(&self) -> LoginResult<UpstreamFlow> {
        Box::pin(async { Err(()) })
    }
}

struct Client {
    secret: [u8; 32],
}

struct Pending {
    draft: Option<projects::SpaceDraft>,
    /// The owned workspace a policy transaction is for, from the server-side
    /// Space it started with; never from the request.
    workspace: Option<String>,
    expires: Instant,
    request: Authorize,
    upstream_did: String,
    upstream_state: String,
    upstream_issuer: String,
    finish: FinishLogin,
}

struct Approval {
    expires: Instant,
    request: Authorize,
    login: VerifiedLogin,
    csrf: [u8; 32],
}

struct Code {
    expires: Instant,
    request: Authorize,
    login: VerifiedLogin,
}

struct Grant {
    expires: Instant,
    client: String,
    browser_goal: Option<String>,
    connector_family: Option<String>,
    login: VerifiedLogin,
}

#[derive(Default)]
struct FlowStore {
    sign_in_starts: VecDeque<Instant>,
    /// Recent starts per client address; `None` is the shared bucket for
    /// requests without an address and for addresses past `START_CLIENTS`.
    starts_by_client: HashMap<Option<String>, VecDeque<Instant>>,
    pending: HashMap<String, Pending>,
    approvals: HashMap<String, Approval>,
    codes: HashMap<[u8; 32], Code>,
    grants: HashMap<[u8; 32], Grant>,
    registrations: dcr::Limits,
}

impl FlowStore {
    fn prune(&mut self) {
        let now = Instant::now();
        self.pending.retain(|_, record| record.expires > now);
        self.approvals.retain(|_, record| record.expires > now);
        self.codes.retain(|_, record| record.expires > now);
        self.grants.retain(|_, record| record.expires > now);
    }

    fn admit_start(&mut self, client: Option<&str>, now: Instant) -> bool {
        let fresh = |times: &mut VecDeque<Instant>| {
            while times
                .front()
                .is_some_and(|time| now.duration_since(*time) >= START_WINDOW)
            {
                times.pop_front();
            }
        };
        fresh(&mut self.sign_in_starts);
        self.starts_by_client.retain(|_, times| {
            fresh(times);
            !times.is_empty()
        });
        let mut key = client.map(str::to_owned);
        if key.is_some()
            && !self.starts_by_client.contains_key(&key)
            && self.starts_by_client.len() >= START_CLIENTS
        {
            key = None;
        }
        let used = self.starts_by_client.get(&key).map_or(0, VecDeque::len);
        if self.pending.len() >= LIMIT
            || self.sign_in_starts.len() >= GLOBAL_STARTS_PER_WINDOW
            || used >= STARTS_PER_WINDOW
        {
            return false;
        }
        self.sign_in_starts.push_back(now);
        self.starts_by_client.entry(key).or_default().push_back(now);
        true
    }
}

struct Broker {
    resource: Url,
    issuer: String,
    operator: String,
    scope: &'static str,
    goal_editing: bool,
    goal_space_key: Option<String>,
    clients: HashMap<String, Client>,
    upstream: Box<dyn Upstream>,
    store: tokio::sync::Mutex<FlowStore>,
    starts: tokio::sync::Semaphore,
}

impl Broker {
    fn supports_claude_published_identity(&self) -> bool {
        matches!(
            self.scope,
            weekly::SCOPE | rhythm_agent::SCOPE | projects::SCOPE
        ) && self.upstream.selects_account()
    }

    fn muse_client_id(&self) -> Option<String> {
        if !self.upstream.selects_account() {
            return None;
        }
        match self.scope {
            weekly::SCOPE => Some(MUSE_PUBLIC_CLIENT.into()),
            rhythm_agent::SCOPE => Some(format!("{}{}", self.issuer, MUSE_METADATA)),
            _ => None,
        }
    }

    fn is_muse_client(&self, id: &str) -> bool {
        self.muse_client_id().as_deref() == Some(id)
    }

    fn supports_openai_connectors(&self) -> bool {
        self.scope == projects::SCOPE && self.upstream.selects_account()
    }

    fn is_public_client(&self, id: &str) -> bool {
        if matches!(
            id,
            CODEX_PUBLIC_CLIENT | CHATGPT_PUBLIC_CLIENT | OPENCODE_PUBLIC_CLIENT
        ) {
            return self.supports_openai_connectors();
        }
        if id == CLAUDE_PUBLIC_CLIENT {
            return self.supports_claude_published_identity();
        }
        self.is_muse_client(id) || self.registered(id).is_some()
    }

    fn registered(&self, id: &str) -> Option<dcr::Registration> {
        dcr::Registration::decode(self, id)
    }

    fn allows_redirect(&self, id: &str, redirect: &str) -> bool {
        if id == CHATGPT_PUBLIC_CLIENT {
            return self.supports_openai_connectors() && redirect == CHATGPT_REDIRECT;
        }
        if id == CODEX_PUBLIC_CLIENT {
            return self.supports_openai_connectors() && codex_loopback(redirect);
        }
        if id == OPENCODE_PUBLIC_CLIENT {
            return self.supports_openai_connectors() && opencode_loopback(redirect);
        }
        if self.is_muse_client(id) {
            return redirect == MUSE_REDIRECT;
        }
        if let Some(registration) = self.registered(id) {
            return registration.allows(redirect);
        }
        self.knows_client(id) && redirect == CLAUDE_REDIRECT
    }

    fn client_redirect(&self, request: &Authorize) -> Url {
        let mut url = Url::parse(&request.redirect_uri).expect("validated OAuth callback");
        if self.supports_openai_connectors() {
            url.query_pairs_mut().append_pair("iss", &self.issuer);
        }
        url
    }

    fn knows_client(&self, id: &str) -> bool {
        self.is_public_client(id) || self.clients.contains_key(id)
    }
}

// The pinned Codex document registers these loopback hosts without a port.
fn codex_loopback(redirect: &str) -> bool {
    let Some((authority, path)) = redirect
        .strip_prefix("http://")
        .and_then(|uri| uri.split_once('/'))
    else {
        return false;
    };
    let Some((host, port)) = authority.split_once(':') else {
        return false;
    };
    path == "callback"
        && matches!(host, "127.0.0.1" | "localhost")
        && port
            .parse::<u16>()
            .is_ok_and(|number| number > 0 && port == number.to_string())
}

// OpenCode's document lists `http://127.0.0.1/callback`,
// `http://localhost/callback` and `http://127.0.0.1/mcp/oauth/callback`; per
// RFC 8252 section 7.3 any loopback port matches.
fn opencode_loopback(redirect: &str) -> bool {
    codex_loopback(redirect)
        || redirect
            .strip_suffix("/mcp/oauth/callback")
            .and_then(|origin| codex_loopback(&format!("{origin}/callback")).then_some(origin))
            .is_some_and(|origin| origin.starts_with("http://127.0.0.1:"))
}

#[derive(Deserialize)]
struct Authorize {
    response_type: String,
    client_id: String,
    redirect_uri: String,
    resource: String,
    scope: Option<String>,
    state: String,
    code_challenge: String,
    code_challenge_method: String,
    account: Option<String>,
    project_invitation: Option<String>,
    #[serde(skip)]
    browser_goal: Option<String>,
    /// Decided when the agent sign-in starts: `/token` must then return a
    /// connector refresh token or an error, never access alone.
    #[serde(skip)]
    connector: bool,
}

#[derive(Deserialize)]
struct Exchange {
    grant_type: String,
    #[serde(default)]
    code: String,
    refresh_token: Option<String>,
    #[serde(default)]
    redirect_uri: String,
    #[serde(default)]
    resource: String,
    #[serde(default)]
    code_verifier: String,
    client_id: Option<String>,
    client_secret: Option<String>,
}

#[derive(Deserialize)]
struct Revoke {
    token: String,
    client_id: Option<String>,
    client_secret: Option<String>,
}

fn nonce() -> String {
    URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
}

fn fingerprint(value: &str) -> [u8; 32] {
    Sha256::digest(value.as_bytes()).into()
}

fn opaque(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c))
}

fn verifier(value: &str) -> bool {
    (43..=128).contains(&value.len())
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-._~".contains(&c))
}

fn no_store(mut response: Response) -> Response {
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        header::HeaderValue::from_static("no-referrer"),
    );
    response
}

fn error(status: StatusCode, code: &str) -> Response {
    let mut response = json_response(json!({"error":code}));
    *response.status_mut() = status;
    no_store(response)
}

fn invalid_authorize(description: &str) -> Response {
    let mut response =
        json_response(json!({"error":"invalid_request","error_description":description}));
    *response.status_mut() = StatusCode::BAD_REQUEST;
    no_store(response)
}

/// With the Projects connector key configured, the AT client metadata
/// advertises the `refresh_token` grant ahead of durable connector issuance,
/// so a PDS's cached copy (oauth-provider keeps it for up to 10 minutes)
/// already allows refresh when issuance is turned on. Only the published
/// grant types change: the client ID, scopes, keys and what `/oauth/token`
/// issues stay as they were.
fn at_client_metadata(mut metadata: Value, connector: bool) -> Value {
    if connector {
        metadata["grant_types"] = json!(["authorization_code", "refresh_token"]);
    }
    metadata
}

fn invalid_client() -> Response {
    let mut response = error(StatusCode::UNAUTHORIZED, "invalid_client");
    response.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        header::HeaderValue::from_static("Basic realm=\"planner\""),
    );
    response
}

fn redirect(location: &str, cookie: String) -> Response {
    no_store(
        (
            StatusCode::SEE_OTHER,
            [
                (header::LOCATION, location.to_owned()),
                (header::SET_COOKIE, cookie),
            ],
        )
            .into_response(),
    )
}

fn cookie(value: &str, seconds: u64) -> String {
    format!("{BROWSER_COOKIE}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={seconds}")
}

fn browser_binding(headers: &HeaderMap) -> Option<&str> {
    cookie_value(headers, BROWSER_COOKIE)
}

fn cookie_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|line| line.split(';'))
        .filter_map(|part| part.trim().split_once('='))
        .filter_map(|(key, value)| (key == name).then_some(value));
    let value = values.next().filter(|value| opaque(value))?;
    values.next().is_none().then_some(value)
}

fn sign_in_busy() -> Response {
    let mut response = error(StatusCode::TOO_MANY_REQUESTS, "temporarily_unavailable");
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, header::HeaderValue::from_static("60"));
    response
}

impl Broker {
    fn permits_account(&self, did: &str) -> bool {
        if self.upstream.selects_account() {
            self.upstream.permits_account(did)
        } else {
            self.operator == did
        }
    }
}

async fn authorize(State(broker): State<Arc<Broker>>, RawQuery(raw): RawQuery) -> Response {
    let Some(mut request) = raw
        .filter(|q| q.len() <= 4096)
        .and_then(|q| parse_authorize(&broker, &q))
    else {
        return invalid_authorize(
            "The authorization request is missing a required parameter or repeats one (needs response_type, client_id, redirect_uri, resource, state, code_challenge and code_challenge_method).",
        );
    };
    if request.project_invitation.as_deref() == Some("") {
        request.project_invitation = None;
    }
    if let Some(problem) = authorize_problem(&broker, &request) {
        return invalid_authorize(&problem);
    }
    match dcr::stale(&broker, &request.client_id).await {
        None => {}
        Some(dcr::Stale::Expired) => {
            let mut response = json_response(json!({
                "error": "invalid_client",
                "error_description": "This client registration expired unused. Register again at /oauth/register.",
            }));
            *response.status_mut() = StatusCode::BAD_REQUEST;
            return no_store(response);
        }
        Some(dcr::Stale::Unavailable) => {
            return error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
        }
    }
    if broker.upstream.selects_account() && request.account.is_none() {
        return if broker.scope == projects::SCOPE {
            projects::agent_account_page(&request)
        } else {
            weekly::agent_account_page(&request, broker.scope)
        };
    }
    start_authorization(&broker, request).await
}

fn authorize_problem(broker: &Broker, request: &Authorize) -> Option<String> {
    if request
        .project_invitation
        .as_ref()
        .is_some_and(|invite| broker.scope != projects::SCOPE || invite.len() > 512)
    {
        return Some("project_invitation is not valid here.".into());
    }
    if request.response_type != "code" {
        return Some("response_type must be code.".into());
    }
    if !broker.knows_client(&request.client_id) {
        return Some(format!(
            "Unknown client_id {}. {}",
            request.client_id,
            if dcr::enabled(broker) {
                "Register the client at /oauth/register first."
            } else {
                "This server accepts only its pinned client metadata documents and does not support dynamic client registration."
            }
        ));
    }
    if !broker.allows_redirect(&request.client_id, &request.redirect_uri) {
        return Some(format!(
            "redirect_uri {} is not registered for this client.",
            request.redirect_uri
        ));
    }
    if request.resource != broker.resource.as_str() {
        return Some(format!("resource must be {}.", broker.resource));
    }
    if request
        .scope
        .as_deref()
        .is_some_and(|scope| scope != broker.scope)
    {
        return Some(format!(
            "scope must be omitted or exactly {}.",
            broker.scope
        ));
    }
    if request.state.is_empty() || request.state.len() > 512 {
        return Some("state is required and must be at most 512 characters.".into());
    }
    if request.code_challenge_method != "S256" || !opaque(&request.code_challenge) {
        return Some(
            "PKCE requires code_challenge_method S256 and a 43-character code_challenge.".into(),
        );
    }
    None
}

fn parse_authorize(broker: &Broker, query: &str) -> Option<Authorize> {
    if let Ok(request) = serde_html_form::from_str(query) {
        return Some(request);
    }
    if !broker.supports_openai_connectors() {
        return None;
    }
    // Codex can send the same resource twice. Preserve strict parsing for
    // every other field and reject any resource other than this broker's.
    let mut normalized = url::form_urlencoded::Serializer::new(String::new());
    let mut seen_resource = false;
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        if key == "resource" {
            if value != broker.resource.as_str() {
                return None;
            }
            if std::mem::replace(&mut seen_resource, true) {
                continue;
            }
        }
        normalized.append_pair(&key, &value);
    }
    let request: Authorize = serde_html_form::from_str(&normalized.finish()).ok()?;
    (request.client_id == CODEX_PUBLIC_CLIENT).then_some(request)
}

fn planner_scope(scope: &str) -> bool {
    matches!(scope, weekly::SCOPE | rhythm_agent::SCOPE)
}

fn is_setup(scope: &str, target: Option<&str>) -> bool {
    (planner_scope(scope) && target == Some(weekly::SETUP_TARGET))
        || (scope == projects::SCOPE && target == Some(projects::SETUP_TARGET))
}

async fn start_authorization(broker: &Broker, request: Authorize) -> Response {
    start_authorization_with_space(broker, request, None, None).await
}

/// Starts a browser flow that the person is already in the middle of, so it
/// goes straight to the PDS without the "Continue" page.
async fn start_authorization_direct(
    broker: &Broker,
    request: Authorize,
    member_space: Option<Arc<projects_space::ProjectsSpace>>,
) -> Response {
    start_flow(broker, request, None, member_space, true).await
}

async fn start_authorization_with_space(
    broker: &Broker,
    request: Authorize,
    draft: Option<projects::SpaceDraft>,
    member_space: Option<Arc<projects_space::ProjectsSpace>>,
) -> Response {
    start_flow(broker, request, draft, member_space, false).await
}

async fn start_flow(
    broker: &Broker,
    mut request: Authorize,
    draft: Option<projects::SpaceDraft>,
    member_space: Option<Arc<projects_space::ProjectsSpace>>,
    direct: bool,
) -> Response {
    let policy_workspace = member_space
        .as_ref()
        .filter(|_| request.browser_goal.as_deref() == Some(projects::POLICY_TARGET))
        .map(|space| space.space.space_key.to_string());
    let Ok(_permit) = broker.starts.try_acquire() else {
        return sign_in_busy();
    };
    {
        let mut store = broker.store.lock().await;
        store.prune();
        if !store.admit_start(current_client().as_deref(), Instant::now()) {
            return sign_in_busy();
        }
    }
    let setup = is_setup(broker.scope, request.browser_goal.as_deref());
    let workspace = request.browser_goal.as_deref() == Some(rhythms::TARGET);
    request.connector = broker.scope == projects::SCOPE
        && request.browser_goal.is_none()
        && !setup
        && projects_connector::key_path(broker).is_some();
    let flow = match (broker.upstream.selects_account(), &request.account) {
        (true, Some(account)) if broker.scope == projects::SCOPE && draft.is_some() => {
            broker.upstream.start_projects_spaces(account.clone()).await
        }
        (true, Some(account))
            if broker.scope == projects::SCOPE
                && projects::guide_goal(request.browser_goal.as_deref()).is_some() =>
        {
            let enable = projects::guide_goal(request.browser_goal.as_deref())
                .is_some_and(|(enable, _)| enable);
            match member_space {
                Some(space) => {
                    broker
                        .upstream
                        .start_projects_guide(account.clone(), space, enable)
                        .await
                }
                None => Err(()),
            }
        }
        (true, Some(account))
            if broker.scope == projects::SCOPE
                && request.browser_goal.as_deref() == Some(projects::MEMBERS_TARGET) =>
        {
            broker
                .upstream
                .start_projects_members(account.clone(), member_space)
                .await
        }
        (true, Some(account))
            if broker.scope == projects::SCOPE
                && request.browser_goal.as_deref() == Some(projects::POLICY_TARGET) =>
        {
            broker
                .upstream
                .start_projects_policy(account.clone(), member_space)
                .await
        }
        (true, Some(account)) if workspace && account.len() <= 253 => {
            broker.upstream.start_rhythms(account.clone()).await
        }
        (true, Some(account))
            if request.browser_goal.as_deref() == Some(weekly::TARGET) && account.len() <= 253 =>
        {
            broker
                .upstream
                .start_weekly_browser(Some(account.clone()))
                .await
        }
        (false, None) if request.browser_goal.as_deref() == Some(weekly::TARGET) => {
            broker.upstream.start_weekly_browser(None).await
        }
        (true, Some(account))
            if broker.scope == projects::SCOPE
                && request.browser_goal.is_none()
                && request.project_invitation.is_some()
                && account.len() <= 253 =>
        {
            broker
                .upstream
                .start_projects_invited_agent(
                    account.clone(),
                    request
                        .project_invitation
                        .clone()
                        .expect("validated invitation"),
                )
                .await
        }
        (true, Some(account)) if account.len() <= 253 => {
            if request.browser_goal.is_some() {
                broker
                    .upstream
                    .start_browser_for(account.clone(), setup)
                    .await
            } else if request.connector {
                broker.upstream.start_projects_agent(account.clone()).await
            } else {
                broker.upstream.start_for(account.clone(), setup).await
            }
        }
        (false, None) if setup => broker.upstream.start_setup().await,
        (false, None) => broker.upstream.start().await,
        _ => return error(StatusCode::BAD_REQUEST, "invalid_request"),
    };
    let Ok(flow) = flow else {
        if broker.scope == projects::SCOPE {
            return projects::sign_in_unavailable(request.browser_goal.is_some());
        }
        return error(StatusCode::BAD_GATEWAY, "temporarily_unavailable");
    };
    let browser_goal = request.browser_goal.is_some();
    let direct_weekly = matches!(
        request.browser_goal.as_deref(),
        Some(weekly::TARGET | weekly::SETUP_TARGET)
    ) && broker.upstream.browser_pds_origin().is_some_and(|origin| {
        Url::parse(&flow.authorize).is_ok_and(|url| url.origin().ascii_serialization() == origin)
    });
    let weekly = planner_scope(broker.scope);
    let binding = nonce();
    let mut store = broker.store.lock().await;
    store.prune();
    if store.pending.len() >= LIMIT {
        return sign_in_busy();
    }
    store.pending.insert(
        binding.clone(),
        Pending {
            draft,
            workspace: policy_workspace,
            expires: Instant::now() + LOGIN_TTL,
            request,
            upstream_did: flow.did,
            upstream_state: flow.state,
            upstream_issuer: flow.issuer,
            finish: flow.finish,
        },
    );
    let cookie = cookie(&binding, LOGIN_TTL.as_secs());
    if browser_goal && !direct_weekly && !direct && broker.scope == projects::SCOPE {
        goal_page::continue_to_projects_pds(&flow.authorize, cookie)
    } else if browser_goal && !direct_weekly && !direct {
        goal_page::continue_to_pds(
            &flow.authorize,
            cookie,
            weekly || broker.scope == projects::SCOPE,
        )
    } else {
        redirect(&flow.authorize, cookie)
    }
}

#[derive(Deserialize)]
struct UpstreamCallback {
    state: String,
    iss: String,
    code: Option<String>,
    error: Option<String>,
}

fn deny_client(broker: &Broker, request: &Authorize) -> Response {
    let mut target = broker.client_redirect(request);
    target
        .query_pairs_mut()
        .append_pair("state", &request.state)
        .append_pair("error", "access_denied");
    redirect(target.as_str(), cookie("", 0))
}

async fn callback(
    State(broker): State<Arc<Broker>>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let Some(binding) = browser_binding(&headers) else {
        return if planner_scope(broker.scope) && broker.upstream.setup_metadata().is_some() {
            weekly::expired_setup()
        } else {
            error(StatusCode::BAD_REQUEST, "invalid_request")
        };
    };
    let Some(incoming) = raw
        .filter(|q| q.len() <= 4096)
        .and_then(|q| serde_html_form::from_str::<UpstreamCallback>(&q).ok())
    else {
        return expired_browser_consent(&broker);
    };
    // An upstream OAuth error is only classified once the callback is bound
    // to a live pending transaction below.
    let (cancelled, refused) = match (incoming.code.as_deref(), incoming.error.as_deref()) {
        (Some(code), None) if !code.is_empty() => (false, None),
        (None, Some("access_denied")) => (true, None),
        (None, Some(refused)) if broker.scope == projects::SCOPE => {
            (false, Some(projects::UpstreamError::classify(refused)))
        }
        _ => return expired_browser_consent(&broker),
    };
    let pending = {
        let mut store = broker.store.lock().await;
        store.prune();
        let matches = store.pending.get(binding).is_some_and(|pending| {
            pending.upstream_issuer == incoming.iss
                && bool::from(
                    pending
                        .upstream_state
                        .as_bytes()
                        .ct_eq(incoming.state.as_bytes()),
                )
        });
        if !matches {
            return expired_browser_consent(&broker);
        }
        store
            .pending
            .remove(binding)
            .expect("verified pending flow remains under lock")
    };
    // The agent-policy grant is optional and follows a finished sign-in or
    // Space creation: if it is declined, refused or fails, the browser goes
    // back to its boards with its session intact.
    let projects_policy_step = broker.scope == projects::SCOPE
        && pending.request.browser_goal.as_deref() == Some(projects::POLICY_TARGET);
    if projects_policy_step && (cancelled || refused.is_some()) {
        return projects::policy_skipped(&broker, pending.workspace.as_deref());
    }
    if let Some(refused) = refused {
        // Connector and MCP-client callbacks keep the generic response.
        if pending.request.browser_goal.is_none() {
            return expired_browser_consent(&broker);
        }
        return projects::authorization_refused(refused);
    }
    if cancelled {
        if let Some(goal) = &pending.request.browser_goal {
            return if broker.scope == projects::SCOPE {
                projects::cancel(&broker)
            } else if goal == rhythms::TARGET {
                rhythms::cancel(&broker)
            } else if planner_scope(broker.scope) {
                weekly::cancel(&broker)
            } else {
                goal_page::cancel(&broker, goal)
            };
        }
        return deny_client(&broker, &pending.request);
    }
    let params = atrium_oauth::CallbackParams {
        code: incoming.code.expect("success callback includes a code"),
        state: Some(incoming.state),
        iss: Some(incoming.iss),
    };
    let setup = is_setup(broker.scope, pending.request.browser_goal.as_deref());
    let Ok(login) = (pending.finish)(params).await else {
        if planner_scope(broker.scope)
            && pending.request.browser_goal.is_some()
            && broker.upstream.setup_metadata().is_some()
        {
            return weekly::setup_error(
                "We couldn’t verify your Planner Space. Try signing in again.",
            );
        }
        if projects_policy_step {
            return projects::policy_skipped(&broker, pending.workspace.as_deref());
        }
        if broker.scope == projects::SCOPE {
            return projects::sign_in_failed(&pending.upstream_did);
        }
        return error(StatusCode::BAD_REQUEST, "invalid_grant");
    };
    let workspace = pending.request.browser_goal.as_deref() == Some(rhythms::TARGET);
    if login.did != pending.upstream_did
        || !broker.permits_account(&login.did)
        || login.goals.is_some() != (broker.scope == private::SCOPE)
        || login.weekly_setup.is_some() != (setup && planner_scope(broker.scope))
        || login.project.is_some() != (broker.scope == projects::SCOPE)
        || login.project.as_ref().is_some_and(|grant| {
            !projects::role_matches(grant, pending.request.browser_goal.is_some(), setup)
        })
        || pending.expires <= Instant::now()
    {
        return error(StatusCode::FORBIDDEN, "access_denied");
    }
    if broker.scope == projects::SCOPE
        && let Some((enable, board)) = projects::guide_goal(pending.request.browser_goal.as_deref())
    {
        // The callback already wrote or deleted the pointer; the one-time
        // session is dropped with `login`.
        return projects::complete_guide(&broker, board, enable);
    }
    if let Some(draft) = pending.draft {
        return projects::complete_space_creation(&broker, login, &draft).await;
    }
    let missing_space = if workspace {
        login.rhythms.is_none()
    } else if pending.request.browser_goal.is_some() || broker.scope == weekly::SCOPE {
        login.weekly.is_none()
    } else {
        login.rhythm_agent.is_none()
    };
    if planner_scope(broker.scope) && !setup && missing_space {
        if pending.request.browser_goal.is_some() && broker.upstream.setup_metadata().is_some() {
            let mut request = pending.request;
            request.browser_goal = Some(weekly::SETUP_TARGET.into());
            request.account = broker.upstream.selects_account().then_some(login.did);
            return start_authorization(&broker, request).await;
        }
        if pending.request.browser_goal.is_none() {
            return deny_client(&broker, &pending.request);
        }
        return weekly::setup_error("This account doesn’t have a Planner Space.");
    }
    let account = if broker.upstream.selects_account() {
        format!(
            "<p>AT Protocol account: <code>{}</code></p>",
            goal_page::escape(&login.did)
        )
    } else {
        String::new()
    };
    let manage_projects_members =
        pending.request.browser_goal.as_deref() == Some(projects::MEMBERS_TARGET);
    let projects_policy = pending.request.browser_goal.as_deref() == Some(projects::POLICY_TARGET);
    let projects_owner = !setup
        && !projects_policy
        && !manage_projects_members
        && pending.request.browser_goal.is_some()
        && login
            .project
            .as_ref()
            .is_some_and(projects_space::ProjectGrant::is_owner);
    // A plain Projects sign-in was started by this browser (the callback is
    // bound to its cookie and OAuth state) and the person has just approved the
    // scopes on their PDS, so a second confirmation adds nothing. Setup, member
    // management and the saved agent policy still ask explicitly.
    if broker.scope == projects::SCOPE
        && !setup
        && !projects_policy
        && !manage_projects_members
        && pending.request.browser_goal.is_some()
    {
        let first_board = projects_owner.then_some("Projects");
        let enable_policy = projects::should_enable_policy(&broker, &headers, &login)
            && projects::policy_slot_empty(&broker).await;
        let account = login.did.clone();
        let response = projects::complete(&broker, login, true, first_board).await;
        return if enable_policy && response.status() == StatusCode::SEE_OTHER {
            projects::chain_policy(&broker, account, response).await
        } else {
            response
        };
    }
    // The saved agent policy is on by default for owners (and the owner chose
    // it from the board otherwise); the board says so and offers to turn it off.
    if broker.scope == projects::SCOPE && projects_policy {
        return projects::complete_policy(&broker, login, true).await;
    }
    let dcr_origin = dcr::redirect_origin(
        &broker,
        &pending.request.client_id,
        &pending.request.redirect_uri,
    );
    let projects_account = format!(
        "{}{}",
        dcr::consent_notice(
            &broker,
            &pending.request.client_id,
            &pending.request.redirect_uri
        ),
        projects::account_card("Signed in as", &login.did)
    );
    let projects_grant = match login.project.as_ref() {
        Some(grant)
            if broker.scope == projects::SCOPE
                && !setup
                && !projects_policy
                && !manage_projects_members
                && pending.request.browser_goal.is_none() =>
        {
            Some(projects::grant_summary(grant).await)
        }
        _ => None,
    };
    let mut store = broker.store.lock().await;
    store.prune();
    if store.approvals.len() >= LIMIT {
        return error(StatusCode::TOO_MANY_REQUESTS, "temporarily_unavailable");
    }
    let csrf = nonce();
    store.approvals.insert(
        binding.to_owned(),
        Approval {
            expires: pending.expires,
            request: pending.request,
            login,
            csrf: fingerprint(&csrf),
        },
    );
    let is_browser = store
        .approvals
        .get(binding)
        .is_some_and(|approval| approval.request.browser_goal.is_some());
    let (description, button) = if setup && broker.scope == projects::SCOPE {
        (
            "Create the private Projects Space on your AT Protocol account, or verify it if it already exists. This does not invite anyone or write board content.",
            "Create or verify private Space",
        )
    } else if projects_policy && broker.scope == projects::SCOPE {
        (
            "Allow Projects to keep checking this Space’s private policy across restarts. This grant has read-only policy access.",
            "Allow policy checks",
        )
    } else if manage_projects_members && broker.scope == projects::SCOPE {
        (
            "Manage agent membership in this private Projects Space and board for this session.",
            "Allow member management",
        )
    } else if broker.scope == projects::SCOPE {
        (
            "Read this private Projects Space and create attributed board events within your assigned role.",
            "Allow Projects access",
        )
    } else if workspace {
        (
            "Read your private Planner Space and save days, tasks, meeting links, reflections, Compass scores, goals, routines, and your annual plan from the browser.",
            "Open Planner",
        )
    } else if setup {
        (
            "Create a private Space on your AT Protocol account to store your weekly reflections. You’ll sign in separately to read and save reflections.",
            "Create Planner Space",
        )
    } else if broker.scope == rhythm_agent::SCOPE && !is_browser {
        (
            "Your agent can read your private Planner Space and change daily plans, tasks, calendar events, routines, meeting notes, goals, reviews, Compass scores and annual Realign drafts. It can also finalize an annual plan. Data it reads is shared with the connected agent.",
            "Allow Planner access",
        )
    } else if planner_scope(broker.scope) {
        if is_browser {
            (
                "Read and save weekly reflections in your private Planner Space.",
                "Open weekly review",
            )
        } else {
            (
                "Your agent can read and save weekly reflections in your private Planner Space. Reflections it reads are shared with the connected agent.",
                "Allow weekly reflection access",
            )
        }
    } else if is_browser {
        (
            "Open this goal in your private planner Space.",
            "Open planner goal",
        )
    } else if broker.scope == private::SCOPE {
        (
            "Claude can create goals and read goals by exact key in your private planner Space. Goal content returned by these tools is shared with Claude.",
            "Allow private goal access",
        )
    } else {
        (
            "Claude can list templates and read the planner package description. Your private planner records stay in your Space.",
            "Allow catalog access",
        )
    };
    let title = if setup && broker.scope == projects::SCOPE {
        "Set up your private Projects Space"
    } else if broker.scope == projects::SCOPE {
        "Connect to Projects"
    } else if workspace {
        "Open Planner"
    } else if setup {
        "Set up Planner Space"
    } else if is_browser && planner_scope(broker.scope) {
        "Open weekly review"
    } else if planner_scope(broker.scope) {
        "Connect your agent"
    } else {
        "Connect Claude to Planner"
    };
    if broker.scope == projects::SCOPE {
        let mut response = projects::consent_page(
            title,
            description,
            &projects_account,
            projects_grant.as_ref(),
            &csrf,
            button,
            projects_owner,
        );
        // The consent POST answers with a 303 to the client's redirect, and
        // Chromium and WebKit apply form-action to that redirect. A DCR
        // client's redirect origin is arbitrary, so this one response allows
        // exactly the validated origin of this request, never a wildcard.
        if let Some(origin) = dcr_origin {
            let name = header::CONTENT_SECURITY_POLICY;
            let policy = response.headers()[&name]
                .to_str()
                .expect("static policy")
                .replace(
                    "form-action 'self';",
                    &format!("form-action 'self' {origin};"),
                );
            response.headers_mut().insert(
                name,
                header::HeaderValue::from_str(&policy).expect("canonical redirect origin"),
            );
        }
        return response;
    }
    if matches!(broker.scope, weekly::SCOPE | rhythm_agent::SCOPE) {
        return weekly::consent_page(title, description, &account, &csrf, button);
    }
    no_store((
        [(header::CONTENT_SECURITY_POLICY, "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")],
        Html(format!(r#"<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>{title}</title><main><h1>{title}</h1><p>{description}</p>{account}<form action="/oauth/consent" method="post"><input type="hidden" name="csrf" value="{csrf}"><button name="decision" value="allow">{button}</button> <button name="decision" value="deny">Cancel</button></form></main></html>"#)),
    ).into_response())
}

#[derive(Deserialize)]
struct Decision {
    csrf: String,
    decision: String,
    first_board_name: Option<String>,
}

fn expired_browser_consent(broker: &Broker) -> Response {
    if planner_scope(broker.scope) && broker.upstream.setup_metadata().is_some() {
        return weekly::expired_setup();
    }
    error(StatusCode::BAD_REQUEST, "invalid_grant")
}

async fn consent(State(broker): State<Arc<Broker>>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(choice) = form::<Decision>(&headers, &body) else {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    if !opaque(&choice.csrf) || !matches!(choice.decision.as_str(), "allow" | "deny") {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    }
    let Some(binding) = browser_binding(&headers) else {
        return expired_browser_consent(&broker);
    };
    let mut store = broker.store.lock().await;
    store.prune();
    let Some(approval) = store.approvals.get(binding) else {
        return expired_browser_consent(&broker);
    };
    if !bool::from(approval.csrf.ct_eq(&fingerprint(&choice.csrf))) {
        return expired_browser_consent(&broker);
    }
    let approval = store
        .approvals
        .remove(binding)
        .expect("approval is present under lock");
    if let Some(goal) = approval.request.browser_goal {
        if broker.scope == projects::SCOPE {
            drop(store);
            return if goal == projects::SETUP_TARGET {
                projects::finish_setup(&broker, approval.login, choice.decision == "allow").await
            } else if goal == projects::POLICY_TARGET {
                projects::complete_policy(&broker, approval.login, choice.decision == "allow").await
            } else {
                projects::complete(
                    &broker,
                    approval.login,
                    choice.decision == "allow",
                    choice.first_board_name.as_deref(),
                )
                .await
            };
        }
        if goal == rhythms::TARGET {
            return rhythms::complete(
                &broker,
                &mut store,
                approval.login,
                choice.decision == "allow",
            );
        }
        if planner_scope(broker.scope) && goal == weekly::SETUP_TARGET {
            drop(store);
            return weekly::finish_setup(&broker, approval.login, choice.decision == "allow").await;
        }
        if planner_scope(broker.scope) {
            drop(store);
            return weekly::complete(&broker, approval.login, choice.decision == "allow").await;
        }
        return goal_page::complete(
            &broker,
            &mut store,
            approval.login,
            &goal,
            choice.decision == "allow",
        );
    }
    if choice.decision == "deny" {
        return deny_client(&broker, &approval.request);
    }
    let mut target = broker.client_redirect(&approval.request);
    target
        .query_pairs_mut()
        .append_pair("state", &approval.request.state);
    if store.codes.len() >= LIMIT {
        return error(StatusCode::TOO_MANY_REQUESTS, "temporarily_unavailable");
    }
    let code = nonce();
    target.query_pairs_mut().append_pair("code", &code);
    store.codes.insert(
        fingerprint(&code),
        Code {
            expires: Instant::now() + CODE_TTL,
            request: approval.request,
            login: approval.login,
        },
    );
    redirect(target.as_str(), cookie("", 0))
}

fn credentials(
    headers: &HeaderMap,
    id: Option<String>,
    secret: Option<String>,
) -> Option<(String, String)> {
    let mut auth = headers.get_all(header::AUTHORIZATION).iter();
    let Some(value) = auth.next() else {
        return Some((id?, secret?));
    };
    if auth.next().is_some() || id.is_some() || secret.is_some() {
        return None;
    }
    let (scheme, encoded) = value.to_str().ok()?.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Basic") || encoded.len() > 1024 {
        return None;
    }
    let decoded = STANDARD.decode(encoded).ok()?;
    let (id, secret) = std::str::from_utf8(&decoded).ok()?.split_once(':')?;
    let decode = |part: &str| {
        let form = format!("value={part}");
        let mut pairs = url::form_urlencoded::parse(form.as_bytes());
        let (_, value) = pairs.next()?;
        pairs.next().is_none().then(|| value.into_owned())
    };
    Some((decode(id)?, decode(secret)?))
}

fn client_id(
    broker: &Broker,
    headers: &HeaderMap,
    id: Option<String>,
    secret: Option<String>,
) -> Option<String> {
    if id.as_deref().is_some_and(|id| broker.is_public_client(id)) {
        return if !headers.contains_key(header::AUTHORIZATION) && secret.is_none() {
            id
        } else {
            None
        };
    }
    let (id, secret) = credentials(headers, id, secret)?;
    let client = broker.clients.get(&id)?;
    if broker.is_public_client(&id) {
        return None;
    }
    bool::from(client.secret.ct_eq(&fingerprint(&secret))).then_some(id)
}

fn form<T: serde::de::DeserializeOwned>(headers: &HeaderMap, body: &Bytes) -> Option<T> {
    let kind = headers
        .get(header::CONTENT_TYPE)?
        .to_str()
        .ok()?
        .split(';')
        .next()?;
    (kind.trim() == "application/x-www-form-urlencoded").then_some(())?;
    serde_html_form::from_str(std::str::from_utf8(body).ok()?).ok()
}

async fn exchange(State(broker): State<Arc<Broker>>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(request) = form::<Exchange>(&headers, &body) else {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let Some(client) = client_id(&broker, &headers, request.client_id, request.client_secret)
    else {
        return invalid_client();
    };
    if request.grant_type == "refresh_token" {
        if !request.resource.is_empty() && request.resource != broker.resource.as_str() {
            return error(StatusCode::BAD_REQUEST, "invalid_target");
        }
        return renew_connector(&broker, client, request.refresh_token).await;
    }
    if request.grant_type != "authorization_code"
        || !opaque(&request.code)
        || request.resource != broker.resource.as_str()
        || !verifier(&request.code_verifier)
    {
        return error(StatusCode::BAD_REQUEST, "invalid_grant");
    }
    let mut store = broker.store.lock().await;
    store.prune();
    let key = fingerprint(&request.code);
    let Some(code) = store.codes.get(&key) else {
        return error(StatusCode::BAD_REQUEST, "invalid_grant");
    };
    let challenge = URL_SAFE_NO_PAD.encode(fingerprint(&request.code_verifier));
    if code.request.client_id != client
        || code.request.redirect_uri != request.redirect_uri
        || code.request.resource != request.resource
        || !bool::from(
            challenge
                .as_bytes()
                .ct_eq(code.request.code_challenge.as_bytes()),
        )
    {
        return error(StatusCode::BAD_REQUEST, "invalid_grant");
    }
    if store.grants.len() >= LIMIT {
        return error(StatusCode::TOO_MANY_REQUESTS, "temporarily_unavailable");
    }
    let code = store
        .codes
        .remove(&key)
        .expect("code is present under lock");
    let mut login = code.login;
    if !code.request.connector {
        // A registered client only ever gets a durable connector grant.
        if broker.registered(&client).is_some() {
            return error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
        }
        return issue_access(&broker, &mut store, client, login, None);
    }
    drop(store);
    let refresh = projects_connector::Refresh {
        family: nonce(),
        secret: nonce(),
        invitation: code.request.project_invitation,
    };
    let issued = async {
        use crate_projects::diag::Stage;
        let failed = |stage: Stage| {
            crate_projects::diag::record(
                stage,
                None,
                None,
                crate_projects::diag::Class::Internal,
                stage.as_str(),
            );
        };
        // Without a refreshable upstream session the connector can't last;
        // refuse rather than hand out access that silently expires.
        let seed = login
            .project
            .as_mut()
            .and_then(|project| project.connector_seed.take())
            .ok_or_else(|| failed(Stage::ConnectorSeed))?;
        let encoded = refresh
            .encode(&broker, &client)
            .map_err(|()| failed(Stage::ConnectorSeal))?;
        let mut slot = refresh
            .slot(&broker, &client)
            .map_err(|()| failed(Stage::ConnectorSlot))?;
        if let Some(pds) = login.project.as_ref().and_then(|p| p.actor_pds.clone()) {
            slot = slot.with_actor_pds(pds);
        }
        let subject = login
            .did
            .parse()
            .map_err(|_| failed(Stage::ConnectorSubject))?;
        let _lock = slot.lock().await;
        // Everything that can fail runs against an unpublished session first;
        // the grant (and a DCR client's active marker) is committed last, so
        // a failed issuance leaves no grant and no marker.
        let deadline = slot
            .stage_connector(seed, &subject)
            .await
            .map_err(|_| failed(Stage::ConnectorStore))?;
        let restored = match refresh.invitation.clone() {
            Some(invitation) => {
                broker
                    .upstream
                    .restore_projects_invited_agent(invitation, slot.clone())
                    .await
            }
            None => broker.upstream.restore_projects_agent(slot.clone()).await,
        };
        let project = match restored {
            Ok(project) => project,
            Err(_) => {
                failed(Stage::ConnectorRestore);
                let _ = slot.discard_staged().await;
                return Err(());
            }
        };
        login.project = Some(project);
        let access = {
            let mut store = broker.store.lock().await;
            prepare_access(
                &broker,
                &mut store,
                client,
                login,
                Some((refresh.family, encoded, deadline)),
            )
        };
        let access = match access {
            Ok(access) => access,
            Err(response) => {
                let _ = slot.discard_staged().await;
                return Ok(response);
            }
        };
        // Cleanup of a failed or unknown commit happens inside, by CAS on
        // the staged version only. `Ok` includes a commit whose reply was
        // lost: the prebuilt response then matches the committed grant.
        if slot.publish_connector(&refresh.secret).await.is_err() {
            failed(Stage::ConnectorStore);
            return Err(());
        }
        Ok(access.publish(&mut *broker.store.lock().await))
    }
    .await;
    issued.unwrap_or_else(|()| error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable"))
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// A token response built and checked, not yet usable: [`Access::publish`]
/// (infallible) makes the access token live and returns the response.
struct Access {
    key: [u8; 32],
    grant: Grant,
    response: Response,
}

impl Access {
    fn publish(self, store: &mut FlowStore) -> Response {
        store.grants.insert(self.key, self.grant);
        self.response
    }
}

fn issue_access(
    broker: &Broker,
    store: &mut FlowStore,
    client: String,
    login: VerifiedLogin,
    refresh: Option<(String, String, u64)>,
) -> Response {
    match prepare_access(broker, store, client, login, refresh) {
        Ok(access) => access.publish(store),
        Err(response) => response,
    }
}

#[cfg(test)]
thread_local! {
    /// Makes the next `prepare_access` fail as a full token table would.
    static TEST_ACCESS_FAILS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn prepare_access(
    broker: &Broker,
    store: &mut FlowStore,
    client: String,
    login: VerifiedLogin,
    refresh: Option<(String, String, u64)>,
) -> Result<Access, Response> {
    let token = nonce();
    store.prune();
    #[cfg(test)]
    let full = TEST_ACCESS_FAILS.with(|fails| fails.replace(false));
    #[cfg(not(test))]
    let full = false;
    if full || store.grants.len() >= LIMIT {
        return Err(error(
            StatusCode::TOO_MANY_REQUESTS,
            "temporarily_unavailable",
        ));
    }
    // A connector's access never outlives its session deadline (the earlier
    // of its inactivity window and absolute cap).
    let ttl = match &refresh {
        Some((_, _, deadline)) => {
            let remaining = deadline.saturating_sub(unix_now());
            if remaining == 0 {
                return Err(error(StatusCode::BAD_REQUEST, "invalid_grant"));
            }
            CONNECTOR_TOKEN_TTL.min(Duration::from_secs(remaining))
        }
        None => TOKEN_TTL,
    };
    let mut response = json!({"access_token":token,"token_type":"Bearer","scope":broker.scope,"expires_in":ttl.as_secs()});
    let family = refresh.map(|(family, encoded, _)| {
        response["refresh_token"] = json!(encoded);
        family
    });
    Ok(Access {
        key: fingerprint(&token),
        grant: Grant {
            expires: Instant::now() + ttl,
            client,
            browser_goal: None,
            login,
            connector_family: family,
        },
        response: no_store(json_response(response)),
    })
}

/// Tells a connector whose grant is really gone (sign in again) apart from a
/// store, owner policy or Space that is briefly unavailable (retry later).
fn connector_renewal_failure(failure: crate::project_board::store::Error) -> Response {
    use crate::project_board::store::Error as BoardError;
    match failure {
        BoardError::Storage
        | BoardError::OwnerRequired
        | BoardError::CatalogRequired
        | BoardError::InvitationIncomplete => {
            eprintln!("projects: connector renewal unavailable: {failure:?}");
            // The connector is untouched; the same refresh token works on retry.
            let mut response = error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, header::HeaderValue::from_static("5"));
            response
        }
        _ => {
            eprintln!("projects: connector renewal refused: {failure:?}");
            error(StatusCode::BAD_REQUEST, "invalid_grant")
        }
    }
}

async fn renew_connector(broker: &Broker, client: String, token: Option<String>) -> Response {
    let invalid = || error(StatusCode::BAD_REQUEST, "invalid_grant");
    let unavailable = || error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    let renewed = async {
        let mut refresh =
            projects_connector::Refresh::decode(broker, &client, &token.ok_or_else(invalid)?)
                .map_err(|_| invalid())?;
        let slot = refresh.slot(broker, &client).map_err(|_| unavailable())?;
        let _lock = slot.lock().await;
        // A connection saved under different scopes (an older release) can't
        // be decrypted any more; the client must sign in again, not retry.
        let secret = slot
            .connector_secret(&refresh.secret)
            .await
            .map_err(|error| {
                if error.kind() == std::io::ErrorKind::InvalidData {
                    eprintln!(
                        "projects: saved connector has outdated scopes; asking to sign in again"
                    );
                    invalid()
                } else {
                    unavailable()
                }
            })?;
        let did = match secret {
            projects_sessions::ConnectorSecret::Current(did) => did,
            projects_sessions::ConnectorSecret::JustReplaced => {
                // A concurrent refresh won and its response holds the new
                // secret. Refuse without invalid_grant so the client keeps
                // its consent, and keep the session.
                let mut busy = unavailable();
                busy.headers_mut()
                    .insert(header::RETRY_AFTER, header::HeaderValue::from_static("1"));
                return Err(busy);
            }
            projects_sessions::ConnectorSecret::Replayed => {
                eprintln!("projects: replaced connector refresh replayed; ending the session");
                slot.remove().await.map_err(|_| unavailable())?;
                purge_connector_access(broker, &client, &refresh.family).await;
                return Err(invalid());
            }
            projects_sessions::ConnectorSecret::Unknown => return Err(invalid()),
        };
        if !broker.permits_account(did.as_str()) {
            return Err(invalid());
        }
        let restored = match refresh.invitation.clone() {
            Some(invitation) => {
                broker
                    .upstream
                    .restore_projects_invited_agent(invitation, slot.clone())
                    .await
            }
            None => broker.upstream.restore_projects_agent(slot.clone()).await,
        };
        let project = restored.map_err(connector_renewal_failure)?;
        let old = std::mem::replace(&mut refresh.secret, nonce());
        let encoded = refresh.encode(broker, &client).map_err(|_| unavailable())?;
        let mut store = broker.store.lock().await;
        store.prune();
        let same_family = |grant: &Grant| {
            grant.client == client && grant.connector_family.as_ref() == Some(&refresh.family)
        };
        if store.grants.len() >= LIMIT && !store.grants.values().any(same_family) {
            return Ok(error(
                StatusCode::TOO_MANY_REQUESTS,
                "temporarily_unavailable",
            ));
        }
        let Some(deadline) = slot
            .rotate_connector(&old, &refresh.secret)
            .await
            .map_err(|_| unavailable())?
        else {
            return Err(invalid());
        };
        store.grants.retain(|_, grant| !same_family(grant));
        let login = VerifiedLogin {
            did: did.as_str().into(),
            project: Some(project),
            goals: None,
            weekly: None,
            weekly_setup: None,
            rhythms: None,
            weekly_session: None,
            rhythm_agent: None,
        };
        Ok(issue_access(
            broker,
            &mut store,
            client,
            login,
            Some((refresh.family, encoded, deadline)),
        ))
    }
    .await;
    renewed.unwrap_or_else(|response| response)
}

/// Ends every live access token of one connector session.
async fn purge_connector_access(broker: &Broker, client: &str, family: &str) {
    broker.store.lock().await.grants.retain(|_, grant| {
        grant.client != client || grant.connector_family.as_deref() != Some(family)
    });
}

async fn revoke(State(broker): State<Arc<Broker>>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(request) = form::<Revoke>(&headers, &body) else {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let Some(client) = client_id(&broker, &headers, request.client_id, request.client_secret)
    else {
        return invalid_client();
    };
    if let Ok(refresh) = projects_connector::Refresh::decode(&broker, &client, &request.token) {
        let result = match refresh.slot(&broker, &client) {
            Ok(slot) => slot.revoke_connector(&refresh.secret).await,
            Err(()) => return error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable"),
        };
        match result {
            Ok(true) => purge_connector_access(&broker, &client, &refresh.family).await,
            Ok(false) => (),
            Err(_) => return error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable"),
        }
        return no_store(StatusCode::OK.into_response());
    }
    let mut store = broker.store.lock().await;
    store.prune();
    let key = fingerprint(&request.token);
    if store
        .grants
        .get(&key)
        .is_some_and(|grant| grant.client == client)
    {
        store.grants.remove(&key);
    }
    no_store(StatusCode::OK.into_response())
}

async fn bearer(State(broker): State<Arc<Broker>>, mut request: Request, next: Next) -> Response {
    let mut auth = request.headers().get_all(header::AUTHORIZATION).iter();
    let token = auth
        .next()
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(' '))
        .filter(|(scheme, value)| {
            scheme.eq_ignore_ascii_case("bearer") && opaque(value) && auth.next().is_none()
        })
        .map(|(_, value)| fingerprint(value));
    let grant = if let Some(token) = token {
        let mut store = broker.store.lock().await;
        store.prune();
        store
            .grants
            .get(&token)
            .filter(|grant| {
                broker.permits_account(&grant.login.did)
                    && grant.client != goal_page::BROWSER_CLIENT
                    && broker.knows_client(&grant.client)
            })
            .map(|grant| {
                (
                    grant.login.goals.clone(),
                    grant.login.weekly.clone(),
                    grant.login.project.clone(),
                    grant.login.rhythm_agent.clone(),
                )
            })
    } else {
        None
    };
    let Some((goals, weekly, project, rhythm_agent)) = grant else {
        let challenge = format!(
            "Bearer resource_metadata=\"{}{}\", scope=\"{}\"",
            broker.issuer, METADATA_PATH, broker.scope
        );
        return no_store(
            (
                StatusCode::UNAUTHORIZED,
                [(header::WWW_AUTHENTICATE, challenge)],
            )
                .into_response(),
        );
    };
    if let Some(goals) = goals {
        request.extensions_mut().insert(goals);
    }
    if let Some(weekly) = weekly {
        request.extensions_mut().insert(weekly);
    }
    if let Some(project) = project {
        request.extensions_mut().insert(project);
    }
    if let Some(rhythm_agent) = rhythm_agent {
        request.extensions_mut().insert(rhythm_agent);
    }
    request.headers_mut().remove(header::AUTHORIZATION);
    no_store(next.run(request).await)
}

fn router(catalog: Catalog, broker: Arc<Broker>) -> Router {
    routes(catalog, broker).layer(middleware::from_fn(edge))
}

/// Every response: record the edge client address for the sign-in limit,
/// and add the security headers a handler didn't set itself.
/// `Referrer-Policy: same-origin` is the strictest value that keeps the
/// same-origin `Origin` check on sign-in forms working: under
/// `no-referrer` browsers send `Origin: null` on those POSTs.
async fn edge(request: axum::extract::Request, next: Next) -> Response {
    let client = client_address(request.headers());
    let mut response = CLIENT_IP.scope(client, next.run(request)).await;
    let headers = response.headers_mut();
    headers
        .entry(header::X_CONTENT_TYPE_OPTIONS)
        .or_insert(header::HeaderValue::from_static("nosniff"));
    headers
        .entry(header::REFERRER_POLICY)
        .or_insert(header::HeaderValue::from_static("same-origin"));
    response
}

fn routes(catalog: Catalog, broker: Arc<Broker>) -> Router {
    let issuer = &broker.issuer;
    let scope = broker.scope;
    let mut metadata = json!({"issuer":issuer,"authorization_endpoint":format!("{issuer}/oauth/authorize"),
        "token_endpoint":format!("{issuer}/oauth/token"),"revocation_endpoint":format!("{issuer}/oauth/revoke"),
        "response_types_supported":["code"],"grant_types_supported":["authorization_code"],
        "code_challenge_methods_supported":["S256"],"scopes_supported":[scope],
        "token_endpoint_auth_methods_supported":["client_secret_basic","client_secret_post"],
        "revocation_endpoint_auth_methods_supported":["client_secret_basic","client_secret_post"]});
    if projects_connector::key_path(&broker).is_some() {
        metadata["grant_types_supported"] = json!(["authorization_code", "refresh_token"]);
    }
    if broker.supports_claude_published_identity() {
        // Only pinned client metadata documents are recognized. Request parameters
        // never control an outbound metadata fetch or expand the redirect allowlist.
        metadata["client_id_metadata_document_supported"] = json!(true);
        let methods = json!(["none", "client_secret_basic", "client_secret_post"]);
        metadata["token_endpoint_auth_methods_supported"] = methods.clone();
        metadata["revocation_endpoint_auth_methods_supported"] = methods;
    }
    if broker.supports_openai_connectors() {
        metadata["authorization_response_iss_parameter_supported"] = json!(true);
    }
    if dcr::enabled(&broker) {
        metadata["registration_endpoint"] = json!(format!("{issuer}{}", dcr::PATH));
        let methods = json!(["none", "client_secret_basic", "client_secret_post"]);
        metadata["token_endpoint_auth_methods_supported"] = methods.clone();
        metadata["revocation_endpoint_auth_methods_supported"] = methods;
    }
    let resource = if scope == projects::SCOPE {
        for_agents::ForAgents::from_broker(&broker).protected_resource()
    } else {
        json!({"resource":broker.resource.as_str(),"authorization_servers":[issuer],
            "scopes_supported":[scope],"bearer_methods_supported":["header"]})
    };
    let at_metadata = at_client_metadata(
        broker.upstream.metadata(),
        projects_connector::key_path(&broker).is_some(),
    );
    let mcp = if scope == projects::SCOPE {
        projects::mcp_router(&broker.resource)
    } else if scope == private::SCOPE {
        private::router(&broker.resource, broker.goal_editing)
    } else if scope == rhythm_agent::SCOPE {
        rhythm_agent::router(&broker.resource)
    } else if scope == weekly::SCOPE {
        weekly::mcp_router(&broker.resource)
    } else {
        catalog_router(catalog, &broker.resource)
    };
    let mcp = mcp
        .route_layer(middleware::from_fn_with_state(broker.clone(), bearer))
        .route("/healthz", get(|| async { StatusCode::NO_CONTENT }))
        .route(
            METADATA_PATH,
            get({
                let resource = resource.clone();
                move || async move { json_response(resource) }
            }),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(move || async move { json_response(metadata) }),
        )
        .route(
            AT_CLIENT,
            get(move || async move { json_response(at_metadata) }),
        )
        .merge(
            Router::new()
                .route("/oauth/authorize", get(authorize))
                .route(CALLBACK, get(callback))
                .route("/oauth/consent", post(consent))
                .route("/oauth/token", post(exchange))
                .route("/oauth/revoke", post(revoke))
                .route(dcr::PATH, post(dcr::register))
                .layer(DefaultBodyLimit::max(4096))
                .with_state(broker.clone()),
        );
    let mcp = if let Some(client_id) = broker.muse_client_id() {
        mcp.route(
            MUSE_METADATA,
            get(move || async move {
                json_response(json!({
                    "client_id": client_id,
                    "client_name": "Muse for Planner",
                    "redirect_uris": [MUSE_REDIRECT],
                    "grant_types": ["authorization_code"],
                    "response_types": ["code"],
                    "token_endpoint_auth_method": "none",
                    "scope": scope,
                }))
            }),
        )
    } else {
        mcp
    };
    if scope == projects::SCOPE {
        let mcp = match broker.upstream.projects_configured_space() {
            Some(configured) => match action_router(configured) {
                Ok(actions) => mcp.merge(actions),
                Err(error) => {
                    eprintln!("projects: action API unavailable: {error}");
                    mcp
                }
            },
            None => mcp,
        };
        // RFC 9728 root form, the same document as METADATA_PATH. Projects only,
        // so other connectors keep their discovery surface unchanged.
        let mcp = mcp
            .route(
                for_agents::ROOT_METADATA_PATH,
                get(move || async move { json_response(resource) }),
            )
            .route(
                for_agents::LLMS_PATH,
                get(for_agents::llms_txt).with_state(broker.clone()),
            )
            .route("/.well-known/security.txt", get(security_txt))
            .route("/security.txt", get(security_txt));
        mcp.merge(actions::did_router())
            .merge(projects::browser_router(broker))
            .layer(middleware::from_fn(projects::diag_header))
    } else if scope == private::SCOPE {
        mcp.merge(goal_page::router(broker))
    } else if planner_scope(scope) {
        let mcp = if let Some(metadata) = broker.upstream.rhythms_metadata() {
            mcp.merge(rhythms::router(broker.clone(), metadata))
        } else {
            mcp
        };
        mcp.merge(weekly::browser_router(broker))
    } else {
        mcp
    }
}

/// The action API router. It holds only the configured Space and a token
/// verifier: no broker, so no OAuth client allowlist or session is reachable.
fn action_router(configured: Arc<projects_space::ProjectsSpace>) -> Result<Router, String> {
    let plc = configured
        .plc
        .clone()
        .unwrap_or_else(|| Url::parse("https://plc.directory/").expect("valid PLC URL"));
    let resolver = actions::HttpResolver::new(plc)?;
    Ok(actions::router(actions::ActionState {
        verifier: Arc::new(actions::Verifier::new(
            Box::new(resolver),
            Arc::new(actions::WorkerReplayStore::new()?),
        )),
        spaces: Arc::new(move |uri| configured.action_space(uri)),
        clock: chrono::Utc::now,
    }))
}

pub(crate) fn weekly_preview_scope(
    package_path: &std::path::Path,
    did: &str,
    space_key: &str,
) -> Result<Value, String> {
    let package = crate_projects::TemplatePackage::load(package_path)?;
    let (config, reflection_create) = weekly::WeeklyConfig::new(package, did, space_key)?;
    let uri = config.space_uri()?;
    Ok(json!({
        "space": uri,
        "browserPdsScope": format!("atproto {reflection_create}"),
        "agentPdsScope": format!("atproto {reflection_create}"),
    }))
}

pub(crate) fn validate_pilot_key(key: &str) -> Result<(), String> {
    let valid = key.strip_prefix("pilot-").is_some_and(|suffix| {
        (16..=64).contains(&suffix.len())
            && suffix
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
    });
    if !valid {
        return Err(
            "expected a disposable Space key with pilot- and 16 to 64 lowercase letters or digits"
                .into(),
        );
    }
    Ok(())
}

pub(crate) async fn run(
    roots: &[impl AsRef<Path>],
    command: &std::ffi::OsStr,
) -> Result<(), String> {
    let weekly_release = command == "mcp-hosted-weekly-release";
    let weekly_preview = command == "mcp-hosted-weekly";
    let rhythm_release = command == "mcp-hosted-rhythms-release";
    let weekly = weekly_preview || weekly_release || rhythm_release;
    let full_mcp = rhythm_release
        || (weekly_release
            && env::var("SPACE_MCP_WEEKLY_RELEASE_ENABLE_FULL_MCP").as_deref() == Ok("true"));

    let private_goals = command == "mcp-hosted-private";
    let private = private_goals || weekly;
    let prefix = if rhythm_release {
        "SPACE_MCP_RHYTHMS_RELEASE_"
    } else if weekly_release {
        "SPACE_MCP_WEEKLY_RELEASE_"
    } else if weekly_preview {
        "SPACE_MCP_WEEKLY_"
    } else if private_goals {
        "SPACE_MCP_PRIVATE_"
    } else {
        "SPACE_MCP_"
    };
    let setting = |name| {
        let name = format!("{prefix}{name}");
        env::var(&name)
            .ok()
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| format!("set {name}"))
    };
    let resource = endpoint(&setting("RESOURCE")?)?;
    if resource.path() != MCP_PATH {
        return Err("planner resource must end in /mcp".into());
    }
    let issuer = resource.origin().ascii_serialization();
    let operator = setting("OPERATOR_DID")?;
    let pilot_space_key = if private {
        let key = setting("SPACE_KEY")?;
        if weekly_release || rhythm_release {
            weekly::validate_release_key(&key)?;
        } else {
            validate_pilot_key(&key)?;
        }
        Some(key)
    } else {
        None
    };
    let key_loader = if private {
        pds::PdsLogin::new_private
    } else {
        pds::PdsLogin::new
    };
    let mut upstream = key_loader(
        &issuer,
        &operator,
        &setting("LOGIN_PDS")?,
        &setting("AT_JWK_PATH")?,
    )?;
    let client = setting("CLIENT_ID")?;
    let secret = setting("CLIENT_SECRET")?;
    if !(32..=256).contains(&secret.len())
        || client.len() > 128
        || client == goal_page::BROWSER_CLIENT
    {
        return Err(
            "use a distinct 32–256 character connector secret and a client ID up to 128 characters"
                .into(),
        );
    }
    let (catalog, scope) = if let Some(space_key) = &pilot_space_key {
        let [root] = roots else {
            return Err("a private planner profile requires exactly one planner package".into());
        };
        let package = crate_projects::TemplatePackage::load(root.as_ref())?;
        if weekly {
            upstream = if weekly_release || rhythm_release {
                upstream.with_weekly_release(package, space_key)?
            } else {
                upstream.with_weekly_access(package, space_key)?
            };
            let scope = if full_mcp {
                rhythm_agent::SCOPE
            } else {
                weekly::SCOPE
            };
            (Catalog::default(), scope)
        } else {
            upstream = upstream.with_goal_access(package, space_key, false)?;
            (Catalog::default(), private::SCOPE)
        }
    } else {
        (Catalog::load(roots)?, SCOPE)
    };
    if weekly_release && let Ok(directory) = env::var(format!("{prefix}BROWSER_STORE_DIR")) {
        upstream = upstream.with_browser_store(
            Path::new(&directory),
            Path::new(&setting("BROWSER_STORE_KEY_FILE")?),
        )?;
    }
    if weekly_release || rhythm_release {
        if env::var(format!("{prefix}OPEN_SIGNUP")).as_deref() == Ok("true") {
            upstream = upstream.with_open_signup()?;
        } else if let Ok(accounts) = env::var(format!("{prefix}ALLOWED_DIDS")) {
            upstream = upstream.with_weekly_accounts(&accounts)?;
        }
    }
    if weekly_release && env::var(format!("{prefix}ENABLE_RHYTHMS")).as_deref() == Ok("true") {
        upstream = upstream.with_hosted_rhythms()?;
    }
    if full_mcp {
        if !upstream.selects_account() {
            return Err(
                "set ALLOWED_DIDS or OPEN_SIGNUP to enable rhythm account selection".into(),
            );
        }
        upstream = upstream.with_rhythm_agent()?;
    }
    let broker = Arc::new(Broker {
        resource,
        issuer,
        operator,
        scope,
        goal_editing: false,
        goal_space_key: pilot_space_key.filter(|_| private_goals),
        clients: HashMap::from([(
            client,
            Client {
                secret: fingerprint(&secret),
            },
        )]),
        upstream: Box::new(upstream),
        store: Default::default(),
        starts: tokio::sync::Semaphore::new(4),
    });
    let bind = env::var(format!("{prefix}BIND")).unwrap_or_else(|_| {
        if rhythm_release {
            "127.0.0.1:8084"
        } else if weekly {
            "127.0.0.1:8082"
        } else if private_goals {
            "127.0.0.1:8081"
        } else {
            "127.0.0.1:8080"
        }
        .to_owned()
    });
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .map_err(|error| error.to_string())?;
    axum::serve(listener, router(catalog, broker))
        .await
        .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests;

/// RFC 9116 contact for Projects, served at both the canonical and legacy paths.
pub(super) const SECURITY_TXT: &str = "Contact: https://github.com/brittanyellich/crate-projects/security/advisories/new\n\
Expires: 2027-12-18T00:00:00.000Z\n\
Preferred-Languages: en\n\
Canonical: https://project.crate.social/.well-known/security.txt\n";

async fn security_txt() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        SECURITY_TXT,
    )
        .into_response()
}
