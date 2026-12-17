use super::*;

mod interop;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use atproto_identity::key::{KeyData, generate_key, sign, to_public};
use axum::{body::Body as HttpBody, http::Request};
use crate_projects::shared::SharedRecord;
use tower::ServiceExt;

use super::super::projects::Access;
use super::super::projects_space::{Call, Profile, owner_policy_check};
use crate::project_board::store::Role;
use crate_projects::projects_members::MemberRole;

const OWNER: &str = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa";
const AGENT: &str = "did:plc:dddddddddddddddddddddddd";
const RIVAL: &str = "did:plc:eeeeeeeeeeeeeeeeeeeeeeee";
const OUTSIDER: &str = "did:plc:ffffffffffffffffffffffff";
const LEFT: &str = "did:plc:gggggggggggggggggggggggg";

struct Keys(HashMap<String, String>);

impl DidResolver for Keys {
    fn signing_key<'a>(&'a self, did: &'a str) -> KeyFuture<'a> {
        Box::pin(async move { self.0.get(did).cloned().ok_or(()) })
    }
}

fn public_multibase(private: &KeyData) -> String {
    to_public(private)
        .unwrap()
        .to_string()
        .trim_start_matches("did:key:")
        .to_owned()
}

fn token(key: &KeyData, alg: &str, claims: Value) -> String {
    let header = URL_SAFE_NO_PAD.encode(json!({"alg": alg, "typ": "JWT"}).to_string());
    let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
    let signed = format!("{header}.{payload}");
    let signature = sign(key, signed.as_bytes()).unwrap();
    format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature))
}

/// The one instant every action test signs against and every router reads,
/// so a boundary fixture can't cross a wall-clock second before it's checked.
fn pinned_now() -> chrono::DateTime<chrono::Utc> {
    static NOW: std::sync::LazyLock<chrono::DateTime<chrono::Utc>> =
        std::sync::LazyLock::new(chrono::Utc::now);
    *NOW
}

fn claims(iss: &str, name: &str, now: i64, jti: &str) -> Value {
    json!({"iss": iss, "aud": AUDIENCE, "lxm": lxm(name), "iat": now, "exp": now + 60, "jti": jti})
}

struct Board {
    space: Arc<ProjectsSpace>,
    pds_writes: Arc<AtomicUsize>,
    /// Every call through the owner's grant, reads included.
    owner_calls: Arc<AtomicUsize>,
    reader: Call,
}

fn guide_row(repo: &str) -> SharedRecord {
    let mut row = row(repo, "self", guide_pointer("2026-12-16T00:00:00Z"));
    row.collection = "at.agentapps.space.guide".into();
    row
}

/// A fresh opaque delegation for `run`; the fake authority exchanges each once.
fn next_delegation() -> String {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    format!("delegation-{}", NEXT.fetch_add(1, Ordering::SeqCst))
}

/// A Durable Object `(iss, jti)` slot stand-in that survives "restarts".
#[derive(Default)]
struct FakeStore {
    rows: Mutex<HashMap<String, i64>>,
    down: std::sync::atomic::AtomicBool,
    now: std::sync::atomic::AtomicI64,
}

impl ReplayStore for FakeStore {
    fn claim<'a>(
        &'a self,
        key: &'a str,
        exp: i64,
    ) -> Pin<Box<dyn Future<Output = Result<bool, ()>> + Send + 'a>> {
        Box::pin(async move {
            if self.down.load(Ordering::SeqCst) {
                return Err(());
            }
            let now = match self.now.load(Ordering::SeqCst) {
                0 => pinned_now().timestamp(),
                now => now,
            };
            let mut rows = self.rows.lock().unwrap();
            rows.retain(|_, expires| *expires > now);
            if rows.contains_key(key) {
                return Ok(false);
            }
            rows.insert(key.to_owned(), exp);
            Ok(true)
        })
    }
}

fn row(repo: &str, rkey: &str, value: Value) -> SharedRecord {
    SharedRecord {
        repo: repo.into(),
        collection: COLLECTION.into(),
        rkey: rkey.into(),
        verified_cid: Some(
            "QmYwAPJzv5CZsnAzt8auVZRnGi2C7HHtT2pVnqAeAYwvyy"
                .parse()
                .unwrap(),
        ),
        value,
    }
}

fn board() -> Board {
    let mut roster = BTreeMap::new();
    for (did, role) in [
        (OWNER, Role::Human),
        (AGENT, Role::Agent),
        (RIVAL, Role::Agent),
        (OUTSIDER, Role::Agent),
        (LEFT, Role::Agent),
    ] {
        roster.insert(
            did.to_owned(),
            Profile {
                label: did.into(),
                role,
            },
        );
    }
    let space = ProjectsSpace::new(OWNER, "projects", "https://pds.example", roster).unwrap();
    let at = (pinned_now() - chrono::Duration::minutes(5)).to_rfc3339();
    *space.fixture_records.lock().unwrap() = Some(vec![
        row(
            OWNER,
            "catalog",
            json!({"$type": COLLECTION, "catalog": {"crate": {"title": "Test board",
                "members": [OWNER, AGENT, RIVAL, LEFT], "revision": 1, "streams": {}}}}),
        ),
        row(
            OWNER,
            "crate-1",
            json!({"$type": COLLECTION, "event": {"board": "crate", "at": at, "change": {
                "revision": 1, "operation": {"action": "future", "change": {"kind": "add",
                "item": "fix-login", "title": "Fix login", "note": "Queued."}}}}}),
        ),
        guide_row(OWNER),
    ]);
    *space.fixture_exchanges.lock().unwrap() = Some(Default::default());
    let uri = space.space.to_string();
    let pds_writes = Arc::new(AtomicUsize::new(0));
    let writes = pds_writes.clone();
    let owner_calls = Arc::new(AtomicUsize::new(0));
    let calls = owner_calls.clone();
    let reader: Call = Arc::new(move |nsid, _, _| {
        calls.fetch_add(1, Ordering::SeqCst);
        let value = match nsid {
            "com.atproto.space.getSpace" => json!({"space": uri, "policy": {
                "$type": "com.atproto.memberspace.policy", "publicRead": false,
                "publicWrite": false, "publishPolicy": false, "publishMembers": false}}),
            "com.atproto.space.getDelegationToken" => json!({"token": "fixture"}),
            _ => {
                writes.fetch_add(1, Ordering::SeqCst);
                Value::Null
            }
        };
        Box::pin(async move { Ok(value) })
    });
    assert!(
        space
            .durable_policy
            .set(owner_policy_check(reader.clone(), space.space.clone()))
            .is_ok()
    );
    Board {
        space,
        pds_writes,
        owner_calls,
        reader,
    }
}

fn action(name: &str) -> &'static Action {
    ACTIONS.iter().find(|action| action.name == name).unwrap()
}

async fn call(board: &Board, actor: &str, name: &str, input: Value) -> (StatusCode, Value) {
    let response = run(
        action(name),
        board.space.clone(),
        actor.into(),
        input,
        pinned_now(),
        next_delegation(),
    )
    .await;
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}

/// What the Projects MCP tool returns to the same identity.
async fn mcp(board: &Board, actor: &str, name: &str, input: Value) -> Value {
    let grant = board
        .space
        .bind_call(actor.into(), false, board.reader.clone())
        .unwrap();
    let tools = Mcp {
        store: Access(Some(grant)),
        token: String::new(),
        role: None,
        board: None,
    };
    tools.call(name, input).await.unwrap().unwrap()
}

fn persist(board: &Board, records: &Value) {
    let mut rows = board.space.fixture_records.lock().unwrap();
    for record in records.as_array().unwrap() {
        rows.as_mut().unwrap().push(row(
            record["repo"].as_str().unwrap(),
            record["rkey"].as_str().unwrap(),
            record["value"].clone(),
        ));
    }
}

#[test]
fn lxm_follows_the_naming_rule() {
    assert_eq!(
        lxm("get_agent_guide"),
        "social.crate.projects.action.getAgentGuide"
    );
    assert_eq!(lxm("claim"), "social.crate.projects.action.claim");
    assert_eq!(lxm("next_item"), "social.crate.projects.action.nextItem");
}

#[tokio::test]
async fn queries_return_the_mcp_tool_output() {
    let board = board();
    for (name, input) in [
        ("read_board", json!({"board": "crate"})),
        ("next_item", json!({"board": "crate"})),
        ("get_agent_guide", json!({"board": "crate"})),
    ] {
        let (status, body) = call(&board, AGENT, name, input.clone()).await;
        assert_eq!(status, StatusCode::OK, "{name}: {body}");
        assert_eq!(
            body["result"],
            mcp(&board, AGENT, name, input).await,
            "{name}"
        );
    }
    let (status, body) = call(&board, AGENT, "list_members", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let grant = board
        .space
        .bind_call(AGENT.into(), false, board.reader.clone())
        .unwrap();
    assert_eq!(body["result"], grant.list_members().await.unwrap());
    assert_eq!(board.pds_writes.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_write_proposes_the_event_and_persists_nothing_until_written() {
    let board = board();
    let before = board.space.fixture_records.lock().unwrap().clone();
    let (status, body) = call(
        &board,
        AGENT,
        "claim",
        json!({"board": "crate", "item": "fix-login", "revision": 2}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(board.pds_writes.load(Ordering::SeqCst), 0);
    assert_eq!(
        board
            .space
            .fixture_records
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .len(),
        before.unwrap().len()
    );
    assert_eq!(body["basedOnRevision"], 2);
    assert_eq!(body["result"]["revision"], 3);
    let not_after = chrono::DateTime::parse_from_rfc3339(body["notAfter"].as_str().unwrap())
        .unwrap()
        .with_timezone(&chrono::Utc);
    let ahead = not_after - pinned_now();
    assert!(ahead > chrono::Duration::seconds(50) && ahead <= chrono::Duration::seconds(60));
    let records = &body["records"];
    assert_eq!(records.as_array().unwrap().len(), 1, "{body}");
    let record = &records[0];
    assert_eq!(record["repo"], AGENT);
    assert_eq!(record["collection"], COLLECTION);
    assert_eq!(record["rkey"], "crate-2");
    assert_eq!(record["value"]["$type"], COLLECTION);
    assert_eq!(record["value"]["event"]["board"], "crate");
    assert_eq!(record["value"]["event"]["change"]["revision"], 2);
    assert_eq!(
        record["value"]["event"]["change"]["operation"]["change"],
        json!({"kind": "lease", "item": "fix-login"})
    );

    // Nothing changed on the board yet.
    let (_, unchanged) = call(&board, AGENT, "read_board", json!({"board": "crate"})).await;
    assert_eq!(unchanged["result"]["revision"], 2);

    // The caller writes the record; replay then applies it.
    persist(&board, records);
    let (_, after) = call(&board, AGENT, "read_board", json!({"board": "crate"})).await;
    assert_eq!(after["result"]["revision"], 3);
    assert_eq!(after["result"]["future"]["fix-login"]["claimed_by"], AGENT);

    // The same proposal again is a stale revision.
    let (status, stale) = call(
        &board,
        AGENT,
        "claim",
        json!({"board": "crate", "item": "fix-login", "revision": 2}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{stale}");
    assert_eq!(stale["error"], "conflict");
    assert_eq!(
        stale["message"],
        crate::project_board::message(BoardError::Conflict)
    );

    // Another agent can't take a leased item.
    let (status, held) = call(
        &board,
        RIVAL,
        "claim",
        json!({"board": "crate", "item": "fix-login", "revision": 3}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{held}");

    // Done needs a link, as in the MCP.
    let (status, unlinked) = call(
        &board,
        AGENT,
        "done",
        json!({"board": "crate", "item": "fix-login", "revision": 3}),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{unlinked}");
    assert_eq!(
        unlinked["message"],
        crate::project_board::message(BoardError::Invalid)
    );
    let (status, done) = call(
        &board,
        AGENT,
        "done",
        json!({"board": "crate", "item": "fix-login", "revision": 3,
            "links": ["https://github.com/example/repo/pull/1"]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{done}");
    assert_eq!(done["records"][0]["rkey"], "crate-3");
    assert_eq!(board.pds_writes.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn writes_need_a_revision() {
    let board = board();
    let (status, body) = call(
        &board,
        AGENT,
        "claim",
        json!({"board": "crate", "item": "fix-login"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

#[tokio::test]
async fn non_members_and_removed_members_are_refused() {
    let board = board();
    // In the Space roster but not on this board: the MCP says the board is unavailable.
    let (status, body) = call(&board, OUTSIDER, "read_board", json!({"board": "crate"})).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(
        body["message"],
        crate::project_board::message(BoardError::Missing)
    );
    let (status, _) = call(
        &board,
        OUTSIDER,
        "claim",
        json!({"board": "crate", "item": "fix-login", "revision": 2}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Added by the owner, then removed.
    let reader = board.reader.clone();
    let owner_call: Call = Arc::new(move |nsid, method, body| match nsid {
        "com.atproto.memberspace.putMembers" | "com.atproto.memberspace.removeMembers" => {
            Box::pin(async { Ok(Value::Null) })
        }
        _ => reader(nsid, method, body),
    });
    let mut owner = board
        .space
        .bind_call(OWNER.into(), false, owner_call)
        .unwrap();
    owner.manage_members = true;
    owner
        .put_member(LEFT, MemberRole::Agent, None)
        .await
        .unwrap();
    let (status, body) = call(&board, LEFT, "read_board", json!({"board": "crate"})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    owner.remove_member(LEFT).await.unwrap();
    let (status, body) = call(&board, LEFT, "read_board", json!({"board": "crate"})).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, body) = call(&board, LEFT, "list_members", json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let left = board
        .space
        .bind_call(LEFT.into(), false, board.reader.clone())
        .unwrap();
    assert_eq!(body["message"], left.not_member_message());
}

struct Signer {
    k256: KeyData,
    p256: KeyData,
    router: Router,
    board: Board,
    store: Arc<FakeStore>,
}

fn delegation_jwt(key: &KeyData, alg: &str, claims: Value) -> String {
    let header = URL_SAFE_NO_PAD.encode(
        json!({"alg": alg, "typ": "atproto-space-delegation+jwt", "kid": "#atproto"}).to_string(),
    );
    let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
    let signed = format!("{header}.{payload}");
    let signature = sign(key, signed.as_bytes()).unwrap();
    format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature))
}

fn delegation_claims(iss: &str, space: &str, now: i64, jti: &str) -> Value {
    let did = SpaceUri::parse(space).unwrap().space_did;
    json!({"iss": iss, "aud": format!("{did}#atproto_pds"), "sub": space,
        "iat": now, "exp": now + 60, "jti": jti})
}

fn iss_of(token: &str) -> Option<String> {
    let payload = URL_SAFE_NO_PAD.decode(token.split('.').nth(1)?).ok()?;
    serde_json::from_slice::<Value>(&payload).ok()?["iss"]
        .as_str()
        .map(str::to_owned)
}

impl Signer {
    fn key(&self, did: &str) -> Option<(&KeyData, &'static str)> {
        match did {
            AGENT => Some((&self.k256, "ES256K")),
            RIVAL => Some((&self.p256, "ES256")),
            _ => None,
        }
    }

    /// A valid delegation from `iss` for `space`, as the shared MCP sends.
    fn delegation(&self, iss: &str, space: &str) -> Option<String> {
        let (key, alg) = self.key(iss)?;
        let jti = next_delegation();
        Some(delegation_jwt(
            key,
            alg,
            delegation_claims(iss, space, pinned_now().timestamp(), &jti),
        ))
    }

    async fn post(&self, name: &str, token: Option<&str>, body: Value) -> (StatusCode, Value) {
        self.post_to(&self.router, name, token, body).await
    }

    async fn post_to(
        &self,
        router: &Router,
        name: &str,
        token: Option<&str>,
        body: Value,
    ) -> (StatusCode, Value) {
        let delegation = token
            .and_then(iss_of)
            .zip(body["space"].as_str())
            .and_then(|(iss, space)| self.delegation(&iss, space));
        post(router, name, token, delegation.as_deref(), body).await
    }
}

fn signer() -> Signer {
    let k256 = generate_key(KeyType::K256Private).unwrap();
    let p256 = generate_key(KeyType::P256Private).unwrap();
    let keys = Keys(HashMap::from([
        (AGENT.to_owned(), public_multibase(&k256)),
        (RIVAL.to_owned(), public_multibase(&p256)),
    ]));
    let board = board();
    let store = Arc::new(FakeStore::default());
    let router = action_router(&board, keys, store.clone());
    Signer {
        k256,
        p256,
        router,
        board,
        store,
    }
}

/// A new process: a fresh verifier and router over the same store.
fn action_router(board: &Board, keys: Keys, store: Arc<FakeStore>) -> Router {
    let space = board.space.clone();
    router(ActionState {
        verifier: Arc::new(Verifier::new(Box::new(keys), store)),
        spaces: Arc::new(move |uri| space.action_space(uri)),
        clock: pinned_now,
    })
}

async fn post(
    router: &Router,
    name: &str,
    token: Option<&str>,
    delegation: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    let mut request = Request::post(format!("/api/actions/{name}"))
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(token) = token {
        request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    if let Some(delegation) = delegation {
        request = request.header("Atproto-Space-Delegation", delegation);
    }
    let response = router
        .clone()
        .oneshot(request.body(HttpBody::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn service_auth_is_checked_before_anything_else() {
    let signer = signer();
    let space = signer.board.space.space.to_string();
    let read = json!({"space": space, "input": {"board": "crate"}});
    let now = pinned_now().timestamp();

    // Valid ES256K and ES256 tokens.
    let good = token(
        &signer.k256,
        "ES256K",
        claims(AGENT, "read_board", now, "a1"),
    );
    let (status, body) = signer.post("read_board", Some(&good), read.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["result"],
        mcp(
            &signer.board,
            AGENT,
            "read_board",
            json!({"board": "crate"})
        )
        .await
    );
    let p256 = token(
        &signer.p256,
        "ES256",
        claims(RIVAL, "read_board", now, "r1"),
    );
    let (status, _) = signer.post("read_board", Some(&p256), read.clone()).await;
    assert_eq!(status, StatusCode::OK);

    // A replayed jti.
    let (status, body) = signer.post("read_board", Some(&good), read.clone()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "replay");

    let mut cases = Vec::new();
    let mut bad_aud = claims(AGENT, "read_board", now, "b1");
    bad_aud["aud"] = json!("did:web:project.crate.social");
    cases.push(("bad aud", token(&signer.k256, "ES256K", bad_aud)));
    cases.push((
        "other endpoint's lxm",
        token(&signer.k256, "ES256K", claims(AGENT, "claim", now, "b2")),
    ));
    let mut expired = claims(AGENT, "read_board", now - 120, "b3");
    expired["exp"] = json!(now - 1);
    cases.push(("expired", token(&signer.k256, "ES256K", expired)));
    let mut long = claims(AGENT, "read_board", now, "b4");
    long["exp"] = json!(now + 301);
    cases.push(("exp over five minutes", token(&signer.k256, "ES256K", long)));
    let mut no_iat = claims(AGENT, "read_board", now, "b9");
    no_iat.as_object_mut().unwrap().remove("iat");
    cases.push(("no iat", token(&signer.k256, "ES256K", no_iat)));
    let mut future_iat = claims(AGENT, "read_board", now, "b10");
    future_iat["iat"] = json!(now + 31);
    cases.push((
        "iat over 30 s ahead",
        token(&signer.k256, "ES256K", future_iat),
    ));
    let mut min_iat = claims(AGENT, "read_board", now, "b11");
    min_iat["iat"] = json!(i64::MIN);
    cases.push(("iat at i64::MIN", token(&signer.k256, "ES256K", min_iat)));
    let mut long_from_iat = claims(AGENT, "read_board", now - 100, "b5");
    long_from_iat["exp"] = json!(now + 250);
    cases.push((
        "exp over five minutes after iat",
        token(&signer.k256, "ES256K", long_from_iat),
    ));
    cases.push((
        "bad signature",
        token(
            &signer.p256,
            "ES256K",
            claims(AGENT, "read_board", now, "b6"),
        ),
    ));
    cases.push((
        "alg doesn't match the key",
        token(
            &signer.p256,
            "ES256",
            claims(AGENT, "read_board", now, "b7"),
        ),
    ));
    cases.push((
        "unknown DID",
        token(
            &signer.k256,
            "ES256K",
            claims(OUTSIDER, "read_board", now, "b8"),
        ),
    ));
    let mut no_jti = claims(AGENT, "read_board", now, "");
    no_jti.as_object_mut().unwrap().remove("jti");
    cases.push(("no jti", token(&signer.k256, "ES256K", no_jti)));
    let mut tampered = good.clone();
    tampered.insert(good.find('.').unwrap() + 1, 'x');
    cases.push(("tampered payload", tampered));
    cases.push(("garbage", "not-a-jwt".into()));
    for (case, token) in cases {
        let (status, body) = signer.post("read_board", Some(&token), read.clone()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{case}: {body}");
    }
    let (status, _) = signer.post("read_board", None, read.clone()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let unknown = token(
        &signer.k256,
        "ES256K",
        claims(AGENT, "read_board", now, "u1"),
    );
    let (status, _) = signer.post("delete_board", Some(&unknown), read).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(signer.board.pds_writes.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn identity_in_the_body_is_ignored() {
    let signer = signer();
    let space = signer.board.space.space.to_string();
    let now = pinned_now().timestamp();
    // Extra identity fields are refused, not trusted.
    let spoof = token(&signer.k256, "ES256K", claims(AGENT, "claim", now, "s1"));
    let (status, _) = signer.post(
        "claim",
        Some(&spoof),
        json!({"space": space, "actor": RIVAL, "input": {"board": "crate", "item": "fix-login", "revision": 2}}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // The record is always for the token's issuer.
    let claim = token(&signer.k256, "ES256K", claims(AGENT, "claim", now, "s2"));
    let (status, body) = signer.post(
        "claim",
        Some(&claim),
        json!({"space": space, "input": {"board": "crate", "item": "fix-login", "revision": 2}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["records"][0]["repo"], AGENT);
    let other = token(
        &signer.k256,
        "ES256K",
        claims(AGENT, "read_board", now, "s3"),
    );
    let (status, _) = signer.post(
        "read_board",
        Some(&other),
        json!({"space": "at:space/did:plc:bbbbbbbbbbbbbbbbbbbbbbbb/social.crate.projects.boardSpace/projects", "input": {"board": "crate"}}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[test]
fn signing_key_comes_from_the_atproto_method_of_the_right_document() {
    let document = json!({"id": AGENT, "verificationMethod": [
        {"id": format!("{AGENT}#other"), "publicKeyMultibase": "zOther"},
        {"id": "#atproto", "publicKeyMultibase": "zKey"},
    ]});
    assert_eq!(signing_key_of(&document, AGENT).as_deref(), Some("zKey"));
    assert_eq!(signing_key_of(&document, RIVAL), None);
}

#[tokio::test]
async fn did_document_has_the_service_and_no_keys() {
    let response = did_router()
        .oneshot(
            Request::get("/.well-known/did.json")
                .body(HttpBody::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
    assert_eq!(
        response.headers()[header::CACHE_CONTROL],
        "public, max-age=300"
    );
    let body = axum::body::to_bytes(response.into_body(), 1 << 16)
        .await
        .unwrap();
    let document: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        document,
        json!({"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:web:project.crate.social",
            "service": [{"id": "#crate_projects", "type": "CrateProjects",
                "serviceEndpoint": "https://project.crate.social"}]})
    );
}

#[tokio::test]
async fn enabling_agents_writes_the_exact_pointer() {
    let board = board();
    let owner = board
        .space
        .bind_call(OWNER.into(), false, board.reader.clone())
        .unwrap();
    owner.activate_owner().await.unwrap();
    owner.set_guide(None).await.unwrap();
    assert!(!owner.agents_enabled("crate").await.unwrap());
    // Disabling twice is fine.
    owner.set_guide(None).await.unwrap();
    let pointer = guide_pointer("2026-12-16T00:00:00Z");
    owner.set_guide(Some(pointer.clone())).await.unwrap();
    // Enabling again replaces it rather than failing.
    owner.set_guide(Some(pointer.clone())).await.unwrap();
    assert!(owner.agents_enabled("crate").await.unwrap());
    let rows = board.space.fixture_records.lock().unwrap().clone().unwrap();
    let written: Vec<_> = rows
        .iter()
        .filter(|row| row.collection == "at.agentapps.space.guide")
        .collect();
    assert_eq!(written.len(), 1);
    assert_eq!(
        (written[0].repo.as_str(), written[0].rkey.as_str()),
        (OWNER, "self")
    );
    let mode = |nsid: &str| json!({"nsid": nsid, "mode": "app-ruled"});
    let entry = |name: &str, kind: &str, lxm: &str, description: &str| {
        json!({"name": name, "kind": kind, "lxm": lxm,
            "endpoint": format!("https://project.crate.social/api/actions/{name}"),
            "description": description})
    };
    let descriptions: HashMap<_, _> = ACTIONS
        .iter()
        .map(|action| (action.name, action.description))
        .collect();
    assert_eq!(
        written[0].value,
        json!({
            "$type": "at.agentapps.space.guide",
            "app": {"did": "did:web:project.crate.social", "serviceId": "#crate_projects",
                "origin": "https://project.crate.social"},
            "lexicons": [mode("social.crate.projects.event"), mode("social.crate.projects.member"),
                mode("social.crate.projects.invitation"), mode("social.crate.projects.invitationAcceptance")],
            "actAs": "agent",
            "allowPersonMode": false,
            "guideAction": "get_agent_guide",
            "actions": [
                entry("get_agent_guide", "query", "social.crate.projects.action.getAgentGuide", descriptions["get_agent_guide"]),
                entry("list_members", "query", "social.crate.projects.action.listMembers", descriptions["list_members"]),
                entry("read_board", "query", "social.crate.projects.action.readBoard", descriptions["read_board"]),
                entry("next_item", "query", "social.crate.projects.action.nextItem", descriptions["next_item"]),
                entry("claim", "write", "social.crate.projects.action.claim", descriptions["claim"]),
                entry("heartbeat", "write", "social.crate.projects.action.heartbeat", descriptions["heartbeat"]),
                entry("update", "write", "social.crate.projects.action.update", descriptions["update"]),
                entry("done", "write", "social.crate.projects.action.done", descriptions["done"]),
            ],
            "updatedAt": "2026-12-16T00:00:00Z",
        })
    );

    // Only the owner may enable agents.
    let agent = board
        .space
        .bind_call(AGENT.into(), false, board.reader.clone())
        .unwrap();
    assert_eq!(
        agent.set_guide(Some(pointer)).await,
        Err(BoardError::Forbidden)
    );
    assert_eq!(agent.set_guide(None).await, Err(BoardError::Forbidden));
    assert!(agent.guide_space("crate").is_err());
    assert_eq!(
        owner.guide_space("crate").unwrap().space.to_string(),
        board.space.space.to_string()
    );
}

#[tokio::test]
async fn write_proposals_carry_a_sixty_second_deadline() {
    let board = board();
    let now = chrono::DateTime::parse_from_rfc3339("2026-12-16T12:00:00Z")
        .unwrap()
        .with_timezone(&chrono::Utc);
    let body = |response: Response| async move {
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        serde_json::from_slice::<Value>(&bytes).unwrap()
    };
    let write = run(
        action("claim"),
        board.space.clone(),
        AGENT.into(),
        json!({"board": "crate", "item": "fix-login", "revision": 2}),
        now,
        next_delegation(),
    )
    .await;
    assert_eq!(write.status(), StatusCode::OK);
    assert_eq!(body(write).await["notAfter"], "2026-12-16T12:01:00Z");
    // Queries have no deadline.
    let read = run(
        action("read_board"),
        board.space.clone(),
        AGENT.into(),
        json!({"board": "crate"}),
        now,
        next_delegation(),
    )
    .await;
    assert!(body(read).await.get("notAfter").is_none());
}

#[tokio::test]
async fn one_use_tokens_stay_spent_across_a_restart() {
    let signer = signer();
    let space = signer.board.space.space.to_string();
    let read = json!({"space": space, "input": {"board": "crate"}});
    let now = pinned_now().timestamp();
    // The first valid token on a cold boot works.
    let first = token(
        &signer.k256,
        "ES256K",
        claims(AGENT, "read_board", now, "j1"),
    );
    let (status, body) = signer.post("read_board", Some(&first), read.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // Only the hash and exp are stored, never the token or jti.
    let rows = signer.store.rows.lock().unwrap().clone();
    assert_eq!(rows.len(), 1);
    let (key, exp) = rows.iter().next().unwrap();
    assert_eq!(
        (key.as_str(), *exp),
        (replay_key(AGENT, "j1").as_str(), now + 60)
    );
    assert!(!key.contains("j1") && !first.contains(key.as_str()));

    // A restart: new process, same Durable Object store.
    let keys = Keys(HashMap::from([(
        AGENT.to_owned(),
        public_multibase(&signer.k256),
    )]));
    let restarted = action_router(&signer.board, keys, signer.store.clone());
    let (status, body) = signer
        .post_to(&restarted, "read_board", Some(&first), read.clone())
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "replay");
    // A fresh token right after the restart works: no start-time cutoff.
    let fresh = token(
        &signer.k256,
        "ES256K",
        claims(AGENT, "read_board", now, "j2"),
    );
    let (status, body) = signer
        .post_to(&restarted, "read_board", Some(&fresh), read.clone())
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // iat is still required and at most 30 s ahead.
    let future = token(
        &signer.k256,
        "ES256K",
        claims(AGENT, "read_board", now + 40, "j3"),
    );
    let (status, _) = signer
        .post_to(&restarted, "read_board", Some(&future), read.clone())
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // After expiry the row is cleaned (the token itself is refused by exp by then).
    signer.store.now.store(now + 61, Ordering::SeqCst);
    assert_eq!(
        signer
            .store
            .claim(&replay_key(AGENT, "other"), now + 120)
            .await,
        Ok(true)
    );
    assert!(
        !signer
            .store
            .rows
            .lock()
            .unwrap()
            .contains_key(&replay_key(AGENT, "j1"))
    );
    signer.store.now.store(0, Ordering::SeqCst);

    // The store is down: fail closed.
    signer.store.down.store(true, Ordering::SeqCst);
    let unseen = token(
        &signer.k256,
        "ES256K",
        claims(AGENT, "read_board", now, "j4"),
    );
    let (status, body) = signer
        .post_to(&restarted, "read_board", Some(&unseen), read)
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"], "replay_store_unavailable");
}

#[tokio::test]
async fn the_worker_store_fails_closed_without_interception() {
    // No Worker intercepts this host outside the container: refuse.
    let store = WorkerReplayStore::new().unwrap();
    assert_eq!(store.claim(&replay_key(AGENT, "x"), 1).await, Err(()));
}

#[tokio::test]
async fn turning_agents_off_blocks_direct_action_calls() {
    let signer = signer();
    let space = signer.board.space.space.to_string();
    let now = pinned_now().timestamp();
    let read = json!({"space": space, "input": {"board": "crate"}});
    let claim =
        json!({"space": space, "input": {"board": "crate", "item": "fix-login", "revision": 2}});
    // A member with valid tokens is allowed while the pointer exists.
    let token_for =
        |name: &str, jti: &str| token(&signer.k256, "ES256K", claims(AGENT, name, now, jti));
    let (status, body) = signer
        .post(
            "read_board",
            Some(&token_for("read_board", "p1")),
            read.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // The owner turns agents off.
    let owner = signer
        .board
        .space
        .bind_call(OWNER.into(), false, signer.board.reader.clone())
        .unwrap();
    owner.set_guide(None).await.unwrap();
    for (name, body, jti) in [("read_board", &read, "p2"), ("claim", &claim, "p3")] {
        let (status, response) = signer
            .post(name, Some(&token_for(name, jti)), body.clone())
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{name}: {response}");
        assert_eq!(response["error"], "agents_disabled");
    }

    // A pointer in a member's repo doesn't count.
    signer
        .board
        .space
        .fixture_records
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .push(guide_row(AGENT));
    let (status, response) = signer
        .post(
            "read_board",
            Some(&token_for("read_board", "p4")),
            read.clone(),
        )
        .await;
    assert_eq!(
        (status, response["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("agents_disabled"))
    );
    // Nor does an unverified one in the authority's repo.
    let mut unverified = guide_row(OWNER);
    unverified.verified_cid = None;
    signer
        .board
        .space
        .fixture_records
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .push(unverified);
    let (status, _) = signer
        .post(
            "read_board",
            Some(&token_for("read_board", "p5")),
            read.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Back on: allowed again.
    owner
        .set_guide(Some(guide_pointer("2026-12-16T00:00:00Z")))
        .await
        .unwrap();
    let (status, body) = signer
        .post(
            "read_board",
            Some(&token_for("read_board", "p6")),
            read.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn a_pointer_check_that_errors_fails_closed() {
    let board = board();
    let delegation = next_delegation();
    // The authority can't be reached.
    *board.space.fixture_authority.lock().unwrap() = Some(Err(()));
    let response = run(
        action("read_board"),
        board.space.clone(),
        AGENT.into(),
        json!({"board": "crate"}),
        pinned_now(),
        delegation,
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = axum::body::to_bytes(response.into_body(), 1 << 16)
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["error"], "agents_check_unavailable");
}

#[tokio::test]
async fn action_reads_use_only_the_callers_delegation() {
    let signer = signer();
    let space = signer.board.space.space.to_string();
    let now = pinned_now().timestamp();
    let read = json!({"space": space, "input": {"board": "crate"}});
    let service = |jti: &str| {
        token(
            &signer.k256,
            "ES256K",
            claims(AGENT, "read_board", now, jti),
        )
    };
    let owner_before = signer.board.owner_calls.load(Ordering::SeqCst);

    // Valid: the query works on delegated reads, exchanged once.
    let delegation = signer.delegation(AGENT, &space).unwrap();
    let (status, body) = post(
        &signer.router,
        "read_board",
        Some(&service("d1")),
        Some(&delegation),
        read.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        signer.board.owner_calls.load(Ordering::SeqCst),
        owner_before,
        "the owner's grant isn't used"
    );
    assert!(
        signer
            .board
            .space
            .fixture_exchanges
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .contains(&delegation)
    );

    // Reusing the delegation: the authority refuses the second exchange.
    let (status, body) = post(
        &signer.router,
        "read_board",
        Some(&service("d2")),
        Some(&delegation),
        read.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "delegation_invalid");
    assert!(!body.to_string().contains(&delegation));

    let other_space =
        "at:space/did:plc:bbbbbbbbbbbbbbbbbbbbbbbb/social.crate.projects.boardSpace/projects";
    let mut cases: Vec<(&str, Option<String>)> = vec![("missing header", None)];
    cases.push((
        "another agent's delegation",
        signer.delegation(RIVAL, &space),
    ));
    cases.push((
        "sub for another Space",
        Some(delegation_jwt(
            &signer.k256,
            "ES256K",
            delegation_claims(AGENT, other_space, now, "x1"),
        )),
    ));
    let mut aud = delegation_claims(AGENT, &space, now, "x2");
    aud["aud"] = json!(format!("{OWNER}#crate_projects"));
    cases.push((
        "wrong aud",
        Some(delegation_jwt(&signer.k256, "ES256K", aud)),
    ));
    let mut expired = delegation_claims(AGENT, &space, now - 70, "x3");
    expired["exp"] = json!(now - 6);
    cases.push((
        "expired beyond skew",
        Some(delegation_jwt(&signer.k256, "ES256K", expired)),
    ));
    let mut long = delegation_claims(AGENT, &space, now, "x4");
    long["exp"] = json!(now + 66);
    cases.push((
        "exp too far ahead",
        Some(delegation_jwt(&signer.k256, "ES256K", long)),
    ));
    cases.push((
        "bad signature",
        Some(delegation_jwt(
            &signer.p256,
            "ES256K",
            delegation_claims(AGENT, &space, now, "x5"),
        )),
    ));
    let mut no_jti = delegation_claims(AGENT, &space, now, "");
    no_jti.as_object_mut().unwrap().remove("jti");
    cases.push((
        "no jti",
        Some(delegation_jwt(&signer.k256, "ES256K", no_jti)),
    ));
    let unsigned = format!(
        "{}.e30.",
        URL_SAFE_NO_PAD.encode(
            json!({"alg":"none","typ":"atproto-space-delegation+jwt","kid":"#atproto"}).to_string()
        )
    );
    cases.push(("unsigned", Some(unsigned)));
    for (index, (case, delegation)) in cases.into_iter().enumerate() {
        let (status, body) = post(
            &signer.router,
            "read_board",
            Some(&service(&format!("c{index}"))),
            delegation.as_deref(),
            read.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{case}: {body}");
        assert_eq!(body["error"], "delegation_invalid", "{case}");
        if let Some(delegation) = delegation {
            assert!(
                !body.to_string().contains(&delegation),
                "{case}: token echoed"
            );
        }
    }
    // Within skew: a delegation that expired 3 s ago is still accepted.
    let mut recent = delegation_claims(AGENT, &space, now - 60, "x6");
    recent["exp"] = json!(now - 3);
    let recent = delegation_jwt(&signer.k256, "ES256K", recent);
    let (status, body) = post(
        &signer.router,
        "read_board",
        Some(&service("d3")),
        Some(&recent),
        read,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        signer.board.owner_calls.load(Ordering::SeqCst),
        owner_before
    );
}

#[test]
fn standing_owner_scopes_are_unchanged_and_the_guide_consent_is_pinned() {
    let board = board();
    let space = board.space.as_ref();
    let t = "social.crate.projects.boardSpace";
    let member = ProjectsSpace::member_scope();
    assert_eq!(
        space.scope(),
        format!(
            "space:{t}?authority={OWNER}&skey=projects&action=read&action=read_self&action=create&action=delete&collection=social.crate.projects.event&collection=social.crate.projects.member {member}"
        )
    );
    assert_eq!(
        member,
        format!(
            "space:{t}?authority=*&skey=*&action=read&action=read_self&action=create&collection=social.crate.projects.event&collection=social.crate.projects.invitationAcceptance"
        )
    );
    assert_eq!(
        ProjectsSpace::policy_scope_for(&space.space),
        format!("space:{t}?authority={OWNER}&skey=projects&action=read_self")
    );
    assert_eq!(
        space.policy_scope(),
        ProjectsSpace::policy_scope_for(&space.space)
    );
    assert_eq!(
        space.members_scope(),
        ProjectsSpace::members_scope_for(&space.space)
    );
    assert_eq!(
        super::super::projects::spaces_scope(false),
        format!(
            "space:{t}?authority=self&skey=*&action=read&action=read_self&action=create&collection=social.crate.projects.event {member}"
        )
    );
    let guide = ProjectsSpace::guide_scope_for(&space.space);
    assert_eq!(
        guide,
        format!(
            "space:{t}?authority={OWNER}&skey=projects&action=create&action=delete&collection=at.agentapps.space.guide"
        )
    );
    let owned = ProjectsSpace::owned_uri(OWNER, "workspace-abc").unwrap();
    assert_eq!(
        ProjectsSpace::guide_scope_for(&owned),
        format!(
            "space:{t}?authority={OWNER}&skey=workspace-abc&action=create&action=delete&collection=at.agentapps.space.guide"
        )
    );
    for scope in [guide, ProjectsSpace::guide_scope_for(&owned)] {
        assert!(
            !scope.contains("authority=self")
                && !scope.contains("skey=*")
                && !scope.contains("read")
        );
    }
}

#[test]
fn guide_consent_goals_name_the_toggle_and_board() {
    use super::super::projects::guide_goal;
    assert_eq!(
        guide_goal(Some("projects-guide:enable:crate")),
        Some((true, "crate"))
    );
    assert_eq!(
        guide_goal(Some("projects-guide:disable:workspace-x")),
        Some((false, "workspace-x"))
    );
    assert_eq!(guide_goal(Some("projects-guide:toggle:crate")), None);
    assert_eq!(guide_goal(Some("projects-policy")), None);
    assert_eq!(guide_goal(None), None);
}

#[test]
fn delegation_lifetime_boundaries() {
    let now = 1_000_000;
    // exp ahead: now + 65 accepted, now + 66 refused.
    assert!(delegation_times_ok(now + 5, now + 65, now));
    assert!(!delegation_times_ok(now + 5, now + 66, now));
    // A far-future exp with a matching iat is refused.
    assert!(!delegation_times_ok(now + 3540, now + 3600, now));
    // iat: now + 5 accepted, now + 6 refused.
    assert!(delegation_times_ok(now + 5, now + 60, now));
    assert!(!delegation_times_ok(now + 6, now + 60, now));
    // exp behind: now - 4 accepted, now - 5 refused.
    assert!(delegation_times_ok(now - 60, now - 4, now));
    assert!(!delegation_times_ok(now - 60, now - 5, now));
    // exp must follow iat, by at most 65 s.
    assert!(!delegation_times_ok(now, now, now));
    assert!(delegation_times_ok(now - 5, now + 60, now));
    assert!(!delegation_times_ok(now - 10, now + 56, now));
}

#[tokio::test]
async fn delegation_time_rules_apply_to_signed_tokens() {
    let signer = signer();
    let space = signer.board.space.space.to_string();
    let now = pinned_now().timestamp();
    let read = json!({"space": space, "input": {"board": "crate"}});
    let service = |jti: &str| {
        token(
            &signer.k256,
            "ES256K",
            claims(AGENT, "read_board", now, jti),
        )
    };
    let signed = |iat: i64, exp: i64, jti: &str| {
        let mut claims = delegation_claims(AGENT, &space, iat, jti);
        claims["exp"] = json!(exp);
        delegation_jwt(&signer.k256, "ES256K", claims)
    };
    // A far-future exp the kit alone would accept.
    let far = signed(now + 3540, now + 3600, "t1");
    assert!(
        atproto_space::verify_delegation_token(
            &far,
            OWNER,
            &SpaceUri::parse(&space).unwrap(),
            &identify_key(&public_multibase(&signer.k256)).unwrap()
        )
        .is_ok()
    );
    let (status, body) = post(
        &signer.router,
        "read_board",
        Some(&service("t1")),
        Some(&far),
        read.clone(),
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("delegation_invalid"))
    );
    // A forward-dated iat.
    let ahead = signed(now + 30, now + 60, "t2");
    let (status, _) = post(
        &signer.router,
        "read_board",
        Some(&service("t2")),
        Some(&ahead),
        read.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // Inside every bound.
    let fine = signed(now, now + 60, "t3");
    let (status, body) = post(
        &signer.router,
        "read_board",
        Some(&service("t3")),
        Some(&fine),
        read,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn authority_refusal_is_invalid_and_outage_is_unavailable() {
    let signer = signer();
    let space = signer.board.space.space.to_string();
    let now = pinned_now().timestamp();
    let read = json!({"space": space, "input": {"board": "crate"}});
    let service = |jti: &str| {
        token(
            &signer.k256,
            "ES256K",
            claims(AGENT, "read_board", now, jti),
        )
    };
    // A reused delegation: the fake authority answers 400 InvalidToken.
    let delegation = signer.delegation(AGENT, &space).unwrap();
    let (status, _) = post(
        &signer.router,
        "read_board",
        Some(&service("a1")),
        Some(&delegation),
        read.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = post(
        &signer.router,
        "read_board",
        Some(&service("a2")),
        Some(&delegation),
        read.clone(),
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("delegation_invalid"))
    );
    assert!(!body.to_string().contains(&delegation));
    for (status, expected) in [
        (401, StatusCode::UNAUTHORIZED),
        (403, StatusCode::UNAUTHORIZED),
        (500, StatusCode::SERVICE_UNAVAILABLE),
        (502, StatusCode::SERVICE_UNAVAILABLE),
        (429, StatusCode::SERVICE_UNAVAILABLE),
    ] {
        *signer.board.space.fixture_authority.lock().unwrap() = Some(Ok(status));
        let fresh = signer.delegation(AGENT, &space).unwrap();
        let (got, body) = post(
            &signer.router,
            "read_board",
            Some(&service(&format!("s{status}"))),
            Some(&fresh),
            read.clone(),
        )
        .await;
        assert_eq!(got, expected, "authority {status}: {body}");
    }
    *signer.board.space.fixture_authority.lock().unwrap() = Some(Err(()));
    let fresh = signer.delegation(AGENT, &space).unwrap();
    let (status, body) = post(
        &signer.router,
        "read_board",
        Some(&service("conn")),
        Some(&fresh),
        read,
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Some("agents_check_unavailable")
        )
    );
}

#[test]
fn authority_status_mapping() {
    use crate_projects::shared_sync::{AUTHORITY_DENIED, authority_response};
    for status in [400, 401, 403, 404] {
        assert_eq!(authority_response(status), Err(AUTHORITY_DENIED.into()));
    }
    assert_eq!(authority_response(200), Ok(()));
    for status in [302, 429, 500, 502, 503] {
        assert!(authority_response(status).is_err_and(|e| e != AUTHORITY_DENIED));
    }
}
