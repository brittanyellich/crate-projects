//! The Projects side of the shared Atmosphere MCP action API.
//!
//! `POST /api/actions/<name>` takes `{space, input}` and a service-auth JWT
//! minted by the caller's PDS. The token proves who is acting; membership
//! decides what they may do. Queries return what the Projects MCP tool
//! returns. Writes run the same rules against the live board and return the
//! event the caller must write itself: Projects persists nothing here.
//!
//! This path never uses Projects' OAuth server, its client allowlist, or a
//! Projects session. It only needs the owner's saved grant to read the Space.

use std::collections::HashMap;

use atproto_identity::key::{KeyType, identify_key, validate};
use atproto_space::SpaceUri;
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path as RoutePath, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use super::projects_space::{COLLECTION, ProjectGrant, ProjectsSpace};
use crate::project_board::{
    BoardAccess, Mcp,
    store::{Change, Error as BoardError},
};

pub(super) const SERVICE_DID: &str = "did:web:project.crate.social";
pub(super) const SERVICE_ID: &str = "#crate_projects";
pub(super) const AUDIENCE: &str = "did:web:project.crate.social#crate_projects";
pub(super) const ORIGIN: &str = "https://project.crate.social";
const LXM_PREFIX: &str = "social.crate.projects.action.";
/// Longest token lifetime accepted, from now and from `iat`.
const MAX_TOKEN_SECONDS: i64 = 300;
/// The write deadline the shared MCP enforces for a proposal. Replay never
/// reads it.
const PROPOSAL_SECONDS: i64 = 60;
/// Clock skew allowed for an `iat` ahead of this server's clock.
const IAT_SKEW_SECONDS: i64 = 30;
/// A delegation token lives at most this long past its `iat`, plus skew.
const DELEGATION_SECONDS: i64 = 60;
const DELEGATION_SKEW_SECONDS: i64 = 5;
/// A delegation's lifetime, against this host's clock with 5 s of skew:
/// `iat <= now + 5`, `exp > now - 5`, `exp <= now + 65`, `exp > iat` and
/// `exp <= iat + 65`.
pub(super) fn delegation_times_ok(iat: i64, exp: i64, now: i64) -> bool {
    let (skew, life) = (DELEGATION_SKEW_SECONDS, DELEGATION_SECONDS);
    iat <= now + skew
        && exp > now - skew
        && exp <= now + life + skew
        && exp > iat
        && exp <= iat + life + skew
}

/// Header carrying the caller's own delegation token for the Space.
pub(super) const DELEGATION_HEADER: &str = "atproto-space-delegation";
const KEY_TTL: Duration = Duration::from_secs(300);
const KEY_CAPACITY: usize = 1_000;

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Kind {
    Query,
    Write,
}

pub(super) struct Action {
    pub(super) name: &'static str,
    pub(super) kind: Kind,
    pub(super) description: &'static str,
}

pub(super) const ACTIONS: &[Action] = &[
    Action {
        name: "get_agent_guide",
        kind: Kind::Query,
        description: "Read this Space's agent guide: the agent-guide craft and, with role, that role's craft.",
    },
    Action {
        name: "list_members",
        kind: Kind::Query,
        description: "List the members of this Projects Space and their roles.",
    },
    Action {
        name: "read_board",
        kind: Kind::Query,
        description: "Read a board's items, workstreams and revision.",
    },
    Action {
        name: "next_item",
        kind: Kind::Query,
        description: "Pick the best next item for you on a board.",
    },
    Action {
        name: "claim",
        kind: Kind::Write,
        description: "Claim an item with a lease. Pass the board revision you read.",
    },
    Action {
        name: "heartbeat",
        kind: Kind::Write,
        description: "Extend your lease on an item you hold.",
    },
    Action {
        name: "update",
        kind: Kind::Write,
        description: "Report progress on an item, with an optional note and links.",
    },
    Action {
        name: "done",
        kind: Kind::Write,
        description: "Finish an item with at least one https link as evidence.",
    },
];

/// `get_agent_guide` → `social.crate.projects.action.getAgentGuide`.
pub(super) fn lxm(name: &str) -> String {
    let mut out = String::from(LXM_PREFIX);
    let mut upper = false;
    for character in name.chars() {
        if character == '_' {
            upper = true;
        } else if upper {
            out.extend(character.to_uppercase());
            upper = false;
        } else {
            out.push(character);
        }
    }
    out
}

pub(super) fn did_document() -> Value {
    json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": SERVICE_DID,
        "service": [{"id": SERVICE_ID, "type": "CrateProjects", "serviceEndpoint": ORIGIN}],
    })
}

/// The `at.agentapps.space.guide/self` record the owner writes to enable agents.
pub(super) fn guide_pointer(updated_at: &str) -> Value {
    let lexicons: Vec<_> = [
        COLLECTION,
        "social.crate.projects.member",
        "social.crate.projects.invitation",
        "social.crate.projects.invitationAcceptance",
    ]
    .iter()
    .map(|nsid| json!({"nsid": nsid, "mode": "app-ruled"}))
    .collect();
    let actions: Vec<_> = ACTIONS
        .iter()
        .map(|action| {
            json!({
                "name": action.name,
                "kind": if action.kind == Kind::Write { "write" } else { "query" },
                "lxm": lxm(action.name),
                "endpoint": format!("{ORIGIN}/api/actions/{}", action.name),
                "description": action.description,
            })
        })
        .collect();
    json!({
        "$type": super::projects_space::GUIDE_POINTER_COLLECTION,
        "app": {"did": SERVICE_DID, "serviceId": SERVICE_ID, "origin": ORIGIN},
        "lexicons": lexicons,
        "actAs": "agent",
        "allowPersonMode": false,
        "guideAction": "get_agent_guide",
        "actions": actions,
        "updatedAt": updated_at,
    })
}

pub(super) type KeyFuture<'a> = Pin<Box<dyn Future<Output = Result<String, ()>> + Send + 'a>>;

/// Finds the `#atproto` signing key (multibase) in a DID's document.
pub(super) trait DidResolver: Send + Sync {
    fn signing_key<'a>(&'a self, did: &'a str) -> KeyFuture<'a>;
}

/// Resolves `did:plc` through a PLC directory and `did:web` on public HTTPS
/// hosts only, with a short cache.
pub(super) struct HttpResolver {
    http: reqwest::Client,
    plc: url::Url,
    cache: Mutex<HashMap<String, (Instant, String)>>,
}

impl HttpResolver {
    pub(super) fn new(plc: url::Url) -> Result<Self, String> {
        Ok(Self {
            http: crate_projects::net_guard::public_client(Duration::from_secs(5))?,
            plc,
            cache: Default::default(),
        })
    }

    async fn fetch(&self, did: &str) -> Result<String, ()> {
        let url = if did.starts_with("did:plc:") {
            super::pds::plc_did(did).map_err(|_| ())?;
            self.plc.join(did).map_err(|_| ())?
        } else if let Some(host) = did.strip_prefix("did:web:") {
            if !crate_projects::projects_members::member_did(did) {
                return Err(());
            }
            crate_projects::net_guard::public_origin(&format!("https://{host}/"))
                .map_err(|_| ())?
                .join("/.well-known/did.json")
                .map_err(|_| ())?
        } else {
            return Err(());
        };
        let response = self.http.get(url).send().await.map_err(|_| ())?;
        if !response.status().is_success() {
            return Err(());
        }
        let body = response.bytes().await.map_err(|_| ())?;
        if body.len() > 64 * 1024 {
            return Err(());
        }
        let document: Value = serde_json::from_slice(&body).map_err(|_| ())?;
        signing_key_of(&document, did).ok_or(())
    }
}

/// The `#atproto` verification method's key, if the document is for `did`.
pub(super) fn signing_key_of(document: &Value, did: &str) -> Option<String> {
    if document["id"] != did {
        return None;
    }
    document["verificationMethod"]
        .as_array()?
        .iter()
        .find(|method| {
            method["id"]
                .as_str()
                .is_some_and(|id| id == "#atproto" || id == format!("{did}#atproto"))
        })?["publicKeyMultibase"]
        .as_str()
        .map(str::to_owned)
}

impl DidResolver for HttpResolver {
    fn signing_key<'a>(&'a self, did: &'a str) -> KeyFuture<'a> {
        Box::pin(async move {
            let now = Instant::now();
            if let Some((at, key)) = self.cache.lock().map_err(|_| ())?.get(did)
                && now.duration_since(*at) < KEY_TTL
            {
                return Ok(key.clone());
            }
            let key = self.fetch(did).await?;
            let mut cache = self.cache.lock().map_err(|_| ())?;
            cache.retain(|_, (at, _)| now.duration_since(*at) < KEY_TTL);
            if cache.len() < KEY_CAPACITY {
                cache.insert(did.to_owned(), (now, key.clone()));
            }
            Ok(key)
        })
    }
}

/// Spends one-use token ids. Implementations must insert atomically and
/// keep each id until its token expires.
pub(super) trait ReplayStore: Send + Sync {
    /// `Ok(true)` when `key` was new, `Ok(false)` when it was already spent.
    fn claim<'a>(
        &'a self,
        key: &'a str,
        exp: i64,
    ) -> Pin<Box<dyn Future<Output = Result<bool, ()>> + Send + 'a>>;
}

/// The Durable Object's `(iss, jti)` slot, reached through the container's
/// internal store interception. Only `sha256(iss|jti)` and `exp` leave here.
pub(super) struct WorkerReplayStore(reqwest::Client);

impl WorkerReplayStore {
    const ENDPOINT: &str = "http://projects-policy-store.internal/jti/";

    pub(super) fn new() -> Result<Self, String> {
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()
            .map(Self)
            .map_err(|_| "could not build the replay store client".into())
    }
}

impl ReplayStore for WorkerReplayStore {
    fn claim<'a>(
        &'a self,
        key: &'a str,
        exp: i64,
    ) -> Pin<Box<dyn Future<Output = Result<bool, ()>> + Send + 'a>> {
        Box::pin(async move {
            let response = self
                .0
                .post(format!("{}{key}", Self::ENDPOINT))
                .header("x-jti-exp", exp.to_string())
                .send()
                .await
                .map_err(|_| ())?;
            match response.status().as_u16() {
                201 => Ok(true),
                409 => Ok(false),
                _ => Err(()),
            }
        })
    }
}

/// The replay store key for a token: never the token or its `jti` itself.
pub(super) fn replay_key(iss: &str, jti: &str) -> String {
    use sha2::Digest;
    URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(format!("{iss}|{jti}").as_bytes()))
}

/// Verifies service-auth tokens and delegation tokens. Used `jti`s are kept
/// in the Durable Object, so they stay spent across restarts; if that store
/// can't answer, every token is refused.
pub(super) struct Verifier {
    resolver: Box<dyn DidResolver>,
    store: Arc<dyn ReplayStore>,
}

#[derive(Debug, PartialEq)]
pub(super) enum AuthError {
    Invalid,
    /// This token's `jti` was already used.
    Replay,
    /// The replay store is unreachable, failing, or full: fail closed.
    StoreUnavailable,
}

fn invalid<E>(_: E) -> AuthError {
    AuthError::Invalid
}

#[derive(Deserialize)]
struct Header {
    alg: String,
}

#[derive(Deserialize)]
struct Claims {
    iss: String,
    aud: String,
    exp: i64,
    iat: i64,
    lxm: String,
    jti: String,
}

impl Verifier {
    pub(super) fn new(resolver: Box<dyn DidResolver>, store: Arc<dyn ReplayStore>) -> Self {
        Self { resolver, store }
    }

    /// Checks an `Atproto-Space-Delegation` token: signed by `iss`'s
    /// `#atproto` key, for exactly `space` at its authority's space host,
    /// fresh, and short-lived. The authority spends its `jti` on exchange.
    pub(super) async fn verify_delegation(
        &self,
        token: &str,
        iss: &str,
        space: &str,
        now: i64,
    ) -> Result<(), AuthError> {
        if token.is_empty() || token.len() > 8192 {
            return Err(AuthError::Invalid);
        }
        let uri = SpaceUri::parse(space).map_err(invalid)?;
        let key = self.resolver.signing_key(iss).await.map_err(invalid)?;
        let key = identify_key(&key).map_err(invalid)?;
        // The kit checks typ, kid, alg, the signature, aud, sub, a non-empty
        // jti and `exp + 5 > now`, and needs integer `iat`/`exp` to decode.
        // It doesn't bound `iat` or how far ahead `exp` is, so all the time
        // rules are enforced here.
        let claims = atproto_space::verify_delegation_token(token, &uri.space_did, &uri, &key)
            .map_err(invalid)?;
        let (Ok(exp), Ok(iat)) = (i64::try_from(claims.exp), i64::try_from(claims.iat)) else {
            return Err(AuthError::Invalid);
        };
        if claims.iss != iss
            || claims.sub != space
            || claims.aud != format!("{}#atproto_pds", uri.space_did)
            || claims.jti.is_empty()
            || !delegation_times_ok(iat, exp, now)
        {
            return Err(AuthError::Invalid);
        }
        Ok(())
    }

    /// Returns the verified issuer DID: the only identity an action acts as.
    pub(super) async fn verify(
        &self,
        token: &str,
        expected_lxm: &str,
        now: i64,
    ) -> Result<String, AuthError> {
        if token.len() > 8192 {
            return Err(AuthError::Invalid);
        }
        let mut parts = token.split('.');
        let (Some(header), Some(payload), Some(signature), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(AuthError::Invalid);
        };
        let header: Header =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).map_err(invalid)?)
                .map_err(invalid)?;
        let claims: Claims =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).map_err(invalid)?)
                .map_err(invalid)?;
        let signature = URL_SAFE_NO_PAD.decode(signature).map_err(invalid)?;
        let key_type = match header.alg.as_str() {
            "ES256K" => KeyType::K256Public,
            "ES256" => KeyType::P256Public,
            _ => return Err(AuthError::Invalid),
        };
        let plain_did =
            claims.iss.starts_with("did:") && !claims.iss.contains('#') && claims.iss.len() <= 2048;
        if !plain_did
            || claims.aud != AUDIENCE
            || claims.lxm != expected_lxm
            || claims.exp <= now
            || claims.exp > now + MAX_TOKEN_SECONDS
            || claims.iat > now + IAT_SKEW_SECONDS
            || claims.exp.saturating_sub(claims.iat) > MAX_TOKEN_SECONDS
            || claims.jti.is_empty()
            || claims.jti.len() > 256
        {
            return Err(AuthError::Invalid);
        }
        let key = self
            .resolver
            .signing_key(&claims.iss)
            .await
            .map_err(invalid)?;
        let key = identify_key(&key).map_err(invalid)?;
        if *key.key_type() != key_type {
            return Err(AuthError::Invalid);
        }
        let signed = &token[..token.rfind('.').ok_or(AuthError::Invalid)?];
        validate(&key, &signature, signed.as_bytes()).map_err(invalid)?;
        match self
            .store
            .claim(&replay_key(&claims.iss, &claims.jti), claims.exp)
            .await
        {
            Ok(true) => Ok(claims.iss),
            Ok(false) => Err(AuthError::Replay),
            Err(()) => Err(AuthError::StoreUnavailable),
        }
    }
}

pub(super) type SpaceLookup = Arc<dyn Fn(&SpaceUri) -> Option<Arc<ProjectsSpace>> + Send + Sync>;

#[derive(Clone)]
pub(super) struct ActionState {
    pub(super) verifier: Arc<Verifier>,
    pub(super) spaces: SpaceLookup,
    /// The clock every time check reads; `chrono::Utc::now` in production.
    pub(super) clock: fn() -> chrono::DateTime<chrono::Utc>,
}

pub(super) fn router(state: ActionState) -> Router {
    Router::new()
        .route("/api/actions/{name}", post(act))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .with_state(state)
}

pub(super) fn did_router() -> Router {
    Router::new().route(
        "/.well-known/did.json",
        get(|| async {
            (
                [
                    (header::CONTENT_TYPE, "application/json"),
                    (header::CACHE_CONTROL, "public, max-age=300"),
                ],
                did_document().to_string(),
            )
        }),
    )
}

fn fail(status: StatusCode, code: &str, message: &str) -> Response {
    (
        status,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({"error": code, "message": message})),
    )
        .into_response()
}

/// The status and code for a board error; the message is the MCP's text.
fn board_failure(error: BoardError, message: Option<String>) -> Response {
    let (status, code) = match &error {
        BoardError::Unauthorized | BoardError::Reauthorize => {
            (StatusCode::UNAUTHORIZED, "unauthorized")
        }
        BoardError::Forbidden => (StatusCode::FORBIDDEN, "forbidden"),
        BoardError::Missing | BoardError::SpaceAbsent => (StatusCode::NOT_FOUND, "not_found"),
        BoardError::Conflict => (StatusCode::CONFLICT, "conflict"),
        BoardError::Invalid => (StatusCode::UNPROCESSABLE_ENTITY, "invalid"),
        BoardError::OwnerRequired => (StatusCode::SERVICE_UNAVAILABLE, "owner_required"),
        BoardError::CatalogRequired => (StatusCode::SERVICE_UNAVAILABLE, "catalog_required"),
        BoardError::Storage | BoardError::InvitationIncomplete => {
            (StatusCode::BAD_GATEWAY, "unavailable")
        }
    };
    let message = message.unwrap_or_else(|| crate::project_board::message(error).into());
    fail(status, code, &message)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    space: String,
    #[serde(default)]
    input: Value,
}

#[derive(Clone)]
struct ActionAccess(ProjectGrant);

#[async_trait::async_trait]
impl BoardAccess for ActionAccess {
    async fn access(
        &self,
        _: &str,
        board: &str,
        change: Option<Change>,
    ) -> Result<Value, BoardError> {
        self.0.access(board, change).await
    }
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

async fn act(
    State(state): State<ActionState>,
    RoutePath(name): RoutePath<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let Some(action) = ACTIONS.iter().find(|action| action.name == name) else {
        return fail(StatusCode::NOT_FOUND, "unknown_action", "Unknown action.");
    };
    let now = (state.clock)();
    let Some(token) = bearer(&headers) else {
        return fail(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "Send a service-auth token.",
        );
    };
    let actor = match state
        .verifier
        .verify(token, &lxm(action.name), now.timestamp())
        .await
    {
        Ok(actor) => actor,
        Err(AuthError::Invalid) => {
            return fail(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "The service-auth token is invalid, expired, already used, or not for this action.",
            );
        }
        Err(AuthError::Replay) => {
            return fail(
                StatusCode::UNAUTHORIZED,
                "replay",
                "This service-auth token was already used. Mint a new one for each call.",
            );
        }
        Err(AuthError::StoreUnavailable) => return replay_store_unavailable(),
    };
    let Ok(body) = serde_json::from_slice::<Body>(&body) else {
        return fail(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "Invalid project board arguments",
        );
    };
    let Some(space) = SpaceUri::parse(&body.space)
        .ok()
        .and_then(|uri| (state.spaces)(&uri))
    else {
        return fail(
            StatusCode::NOT_FOUND,
            "unknown_space",
            "Projects doesn't host that Space.",
        );
    };
    let Some(delegation) = headers
        .get(DELEGATION_HEADER)
        .and_then(|value| value.to_str().ok())
    else {
        return delegation_invalid();
    };
    if state
        .verifier
        .verify_delegation(delegation, &actor, &body.space, now.timestamp())
        .await
        .is_err()
    {
        return delegation_invalid();
    }
    run(action, space, actor, body.input, now, delegation.to_owned()).await
}

// Never echo a token: these messages are fixed text.
fn delegation_invalid() -> Response {
    fail(
        StatusCode::UNAUTHORIZED,
        "delegation_invalid",
        "Send a fresh Atproto-Space-Delegation token for this Space, issued by the same account as the service-auth token.",
    )
}

fn replay_store_unavailable() -> Response {
    fail(
        StatusCode::SERVICE_UNAVAILABLE,
        "replay_store_unavailable",
        "Projects can't check token reuse right now. Try again shortly.",
    )
}

/// Runs one action for a verified actor. Shared by the route and tests.
pub(super) async fn run(
    action: &Action,
    space: Arc<ProjectsSpace>,
    actor: String,
    input: Value,
    now: chrono::DateTime<chrono::Utc>,
    delegation: String,
) -> Response {
    let (grant, proposal) = match space.action_grant(actor.clone(), delegation).await {
        Ok(grant) => grant,
        Err(super::projects_space::ActionDenied::AgentsDisabled) => {
            return fail(
                StatusCode::FORBIDDEN,
                "agents_disabled",
                "The Space owner has turned off agents for this Space.",
            );
        }
        Err(super::projects_space::ActionDenied::DelegationRejected) => {
            return delegation_invalid();
        }
        Err(super::projects_space::ActionDenied::CheckUnavailable) => {
            return fail(
                StatusCode::SERVICE_UNAVAILABLE,
                "agents_check_unavailable",
                "Projects couldn't confirm agents are enabled for this Space. Try again shortly.",
            );
        }
        Err(super::projects_space::ActionDenied::Board(BoardError::Forbidden))
            if action.name == "list_members" =>
        {
            let message = format!(
                "{actor} isn't a member of Space {}, so it can't list members. Only the owner and members can.",
                space.space
            );
            return board_failure(BoardError::Forbidden, Some(message));
        }
        Err(super::projects_space::ActionDenied::Board(error)) => {
            return board_failure(error, None);
        }
    };
    let mut input = match input {
        Value::Null => json!({}),
        Value::Object(map) => Value::Object(map),
        _ => {
            return fail(
                StatusCode::BAD_REQUEST,
                "invalid_input",
                "Invalid project board arguments",
            );
        }
    };
    if action.name == "list_members" {
        if input.as_object().is_some_and(|args| {
            args.keys().any(|key| key != "board")
                || args.get("board").is_some_and(|board| !board.is_string())
        }) {
            return fail(
                StatusCode::BAD_REQUEST,
                "invalid_input",
                "Invalid project board arguments",
            );
        }
        return match grant.list_members().await {
            Ok(members) => (
                [(header::CACHE_CONTROL, "no-store")],
                Json(json!({"result": members})),
            )
                .into_response(),
            Err(BoardError::Forbidden) => {
                board_failure(BoardError::Forbidden, Some(grant.not_member_message()))
            }
            Err(error) => board_failure(error, None),
        };
    }
    let based_on = input["revision"].as_u64();
    if action.kind == Kind::Write {
        if based_on.is_none() {
            return fail(
                StatusCode::BAD_REQUEST,
                "invalid_input",
                "Writes need the board revision you read.",
            );
        }
        // The shared MCP names evidence `links`; the Projects tools call it `evidence`.
        if let Some(links) = input.as_object_mut().and_then(|args| args.remove("links")) {
            if input.get("evidence").is_some() {
                return fail(
                    StatusCode::BAD_REQUEST,
                    "invalid_input",
                    "Invalid project board arguments",
                );
            }
            input["evidence"] = links;
        }
    }
    let tools = Mcp {
        store: ActionAccess(grant),
        token: String::new(),
        role: None,
        board: None,
    };
    let result = match tools.call(action.name, input).await {
        Ok(Ok(result)) => result,
        Ok(Err(error)) => return board_failure(error, None),
        Err(error) => {
            return fail(StatusCode::BAD_REQUEST, "invalid_input", &error.message);
        }
    };
    if action.kind == Kind::Query {
        return (
            [(header::CACHE_CONTROL, "no-store")],
            Json(json!({"result": result})),
        )
            .into_response();
    }
    let records: Vec<_> = proposal
        .lock()
        .map(|records| records.clone())
        .unwrap_or_default()
        .into_iter()
        .filter(|record| record.repo == actor)
        .map(|record| {
            json!({"repo": record.repo, "collection": record.collection,
                "rkey": record.rkey, "value": record.value})
        })
        .collect();
    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({
            "result": result,
            "records": records,
            "basedOnRevision": based_on,
            "notAfter": (now + chrono::Duration::seconds(PROPOSAL_SECONDS))
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        })),
    )
        .into_response()
}

#[cfg(test)]
mod tests;
