use std::sync::{Arc, Mutex};

use atproto_space::{
    CommitContext, LtHash, MacProfile, SerializedRecord, SetHash, commit_mac_headers,
    create_commit, create_space_credential, decapsulate, parse_mac_request, serialize_repo,
    set_hash::record_element_bytes,
};
use atrium_xrpc::{
    HttpClient,
    http::{Request, Response},
};
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response as AxumResponse},
    routing::{get, post},
};

use super::*;
use crate::TemplatePackage;

const OWNER: &str = "did:plc:abcdefghijklmnopqrstuvwx";
const MEMBER: &str = "did:plc:bcdefghijklmnopqrstuvwxy";
const GROCERY: &str = "social.crate.meal.grocery";
const RKEY: &str = "3jzfcijpj2z2a";
const KEY: &str = "m5-fixture";

#[derive(Default)]
struct Room {
    installed: bool,
    member: bool,
    record: Option<Value>,
    corrupt: bool,
    create_receipt: Option<Value>,
    repo_reads: usize,
    delegations: usize,
    policy: Option<Value>,
    repeat_writer_cursor: bool,
}

struct Session {
    did: &'static str,
    origin: Url,
    room: Arc<Mutex<Room>>,
}

impl XrpcClient for Session {
    fn base_uri(&self) -> String {
        self.origin.to_string()
    }
}

impl HttpClient for Session {
    async fn send_http(
        &self,
        request: Request<Vec<u8>>,
    ) -> Result<Response<Vec<u8>>, Box<dyn std::error::Error + Send + Sync>> {
        let url = Url::parse(&request.uri().to_string())?;
        assert_eq!(url.origin(), self.origin.origin());
        let input = if request.method() == atrium_xrpc::http::Method::GET {
            json!(url.query_pairs().collect::<BTreeMap<_, _>>())
        } else {
            serde_json::from_slice(request.body())?
        };
        let mut room = self.room.lock().unwrap();
        let space = space_uri();
        let result = match url.path().rsplit('.').next().unwrap() {
            "createSpace" => {
                assert_eq!(self.did, OWNER);
                assert_eq!(input["skey"], KEY);
                assert_eq!(input["policy"]["publicRead"], false);
                assert_eq!(input["policy"]["publicWrite"], false);
                assert_eq!(input["policy"]["publishPolicy"], false);
                assert_eq!(input["policy"]["publishMembers"], false);
                if room.installed {
                    return Ok(Response::builder()
                        .status(400)
                        .header("content-type", "application/json")
                        .body(serde_json::to_vec(&json!({"error":"SpaceAlreadyExists"}))?)?);
                }
                room.installed = true;
                json!({"space":space})
            }
            "getSpace" => {
                assert_eq!(self.did, OWNER);
                assert!(room.installed);
                assert_eq!(input["space"], space);
                let policy = room.policy.clone().unwrap_or_else(private_policy);
                json!({"space":space,"policy":policy})
            }
            "putMembers" => {
                assert_eq!(self.did, OWNER);
                assert_eq!(input["space"], space);
                assert_eq!(
                    input["members"],
                    json!([{"did":MEMBER,"read":true,"write":true}])
                );
                room.member = true;
                Value::Null
            }
            "listMembers" => {
                assert_eq!(self.did, OWNER);
                assert_eq!(input["space"], space);
                json!({"members": if room.member {json!([{"did":MEMBER,"read":true,"write":true}])} else {json!([])}})
            }
            "removeMembers" => {
                assert_eq!(self.did, OWNER);
                assert_eq!(input["space"], space);
                assert_eq!(input["dids"], json!([MEMBER]));
                room.member = false;
                Value::Null
            }
            "getDelegationToken" => {
                room.delegations += 1;
                assert_eq!(input["space"], space);
                json!({"token":self.did})
            }
            "createRecord" => {
                assert_eq!(self.did, MEMBER);
                assert_eq!(input["space"], space);
                assert_eq!(input["repo"], MEMBER);
                assert_eq!(input["collection"], GROCERY);
                assert!(room.member);
                room.record = Some(input["record"].clone());
                room.create_receipt
                    .take()
                    .unwrap_or_else(|| json!({"uri":format!("{space}/{MEMBER}/{GROCERY}/{RKEY}")}))
            }
            _ => panic!("unexpected synthetic OAuth XRPC"),
        };
        Ok(Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .body(serde_json::to_vec(&result)?)?)
    }
}

struct Fixture {
    room: Arc<Mutex<Room>>,
    origin: Url,
    writer_origin: Url,
    signing_key: KeyData,
    kem_key: KeyData,
}

async fn document(State(f): State<Arc<Fixture>>, Path(did): Path<String>) -> Json<Value> {
    assert!(did == OWNER || did == MEMBER);
    let key = to_public(&f.kem_key).unwrap().to_string();
    let origin = if did == OWNER {
        &f.origin
    } else {
        &f.writer_origin
    };
    Json(json!({
        "id":did,
        "service":[{"id":"#atproto_pds","type":"AtprotoPersonalDataServer","serviceEndpoint":origin.as_str()}],
        "verificationMethod":[{"id":format!("{did}#atproto_kem"),"type":"Multikey",
            "controller":did,"publicKeyMultibase":key.strip_prefix("did:key:").unwrap()}]
    }))
}

async fn authorize(
    State(f): State<Arc<Fixture>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> AxumResponse {
    assert!(!headers.contains_key("authorization"));
    assert!(!headers.contains_key("dpop"));
    assert_eq!(body["space"], space_uri());
    let room = f.room.lock().unwrap();
    if !room.installed
        || !(body["delegationToken"] == OWNER || body["delegationToken"] == MEMBER && room.member)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":"SpaceNotFound"})),
        )
            .into_response();
    }
    let minted = create_space_credential(
        OWNER,
        &SpaceUri::parse(&space_uri()).unwrap(),
        body["credentialKey"].as_str().unwrap(),
        None,
        &f.signing_key,
        60,
    )
    .unwrap();
    Json(json!({"credential":minted.token})).into_response()
}

async fn writers(
    State(f): State<Arc<Fixture>>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
) -> Json<Value> {
    assert_eq!(query["space"], space_uri());
    assert_eq!(headers["atproto-space-audience"], OWNER);
    assert!(headers.contains_key("signature"));
    let room = f.room.lock().unwrap();
    match query.get("cursor").map(String::as_str) {
        None => return Json(json!({"repos":[],"cursor":"z-page"})),
        Some("z-page") => return Json(json!({"repos":[],"cursor":"a-page"})),
        Some("a-page") if room.repeat_writer_cursor => {
            return Json(json!({"repos":[],"cursor":"z-page"}));
        }
        Some("a-page") => {}
        _ => panic!("unexpected fixture writer cursor"),
    }
    let repos = if room.record.is_none() {
        json!([])
    } else if room.member {
        json!([{"$type":"com.atproto.space.defs#repoWrite","repo":MEMBER,
            "repoRev":RKEY,"spaceRev":RKEY,"data":{"$bytes":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}}])
    } else {
        json!([{"$type":"com.atproto.space.defs#repoRemoved","repo":MEMBER,"spaceRev":RKEY}])
    };
    Json(json!({"repos":repos}))
}

async fn repo(
    State(f): State<Arc<Fixture>>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
) -> AxumResponse {
    assert_eq!(query["space"], space_uri());
    assert_eq!(query["repo"], MEMBER);
    assert_eq!(headers["atproto-space-audience"], MEMBER);
    assert!(headers.contains_key("signature"));
    let mut room = f.room.lock().unwrap();
    room.repo_reads += 1;
    let row = SerializedRecord::encode(GROCERY, RKEY, room.record.as_ref().unwrap()).unwrap();
    let mut hash = LtHash::empty();
    hash.add(&record_element_bytes(GROCERY, RKEY, &row.cid.to_string()));
    let commit = create_commit(
        &hash,
        &CommitContext {
            space: space_uri(),
            repo: MEMBER.into(),
            rev: RKEY.into(),
        },
    );
    let want = parse_mac_request(
        Some(headers["accept-signature"].to_str().unwrap()),
        MacProfile::Commit,
    )
    .unwrap()
    .unwrap();
    let secret = decapsulate(&f.kem_key, &want.key_share).unwrap();
    let response_mac = commit_mac_headers(&commit, &want, &secret).unwrap();
    let mut archive = serialize_repo(&commit, [row]).unwrap();
    if room.corrupt {
        archive.pop();
    }
    Response::builder()
        .header("content-type", "application/vnd.dasl.star")
        .header(response_mac.covered_name, response_mac.covered)
        .header("signature-input", response_mac.signature_input)
        .header("signature", response_mac.signature)
        .body(axum::body::Body::from(archive))
        .unwrap()
}

fn private_policy() -> Value {
    json!({"$type":"com.atproto.memberspace.policy","publicRead":false,"publicWrite":false,
        "publishPolicy":false,"publishMembers":false})
}

fn space_uri() -> String {
    format!("at:space/{OWNER}/{}/{KEY}", crate::shared::SPACE_TYPE)
}

#[tokio::test]
async fn second_member_write_is_verified_and_removal_revokes_fresh_access() {
    let package = TemplatePackage::load(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("templates/meal-planner")
            .as_path(),
    )
    .unwrap();
    let owner = Household::new(&package, OWNER, OWNER, KEY).unwrap();
    let member = Household::new(&package, MEMBER, OWNER, KEY).unwrap();
    let room = Arc::new(Mutex::new(Room::default()));
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let origin = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let writer_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let writer_origin = Url::parse(&format!(
        "http://{}/",
        writer_listener.local_addr().unwrap()
    ))
    .unwrap();
    assert_ne!(origin, writer_origin);
    let owner_pds = Session {
        did: OWNER,
        origin: origin.clone(),
        room: room.clone(),
    };
    let member_pds = Session {
        did: MEMBER,
        origin: writer_origin.clone(),
        room: room.clone(),
    };
    let fixture = Arc::new(Fixture {
        room: room.clone(),
        origin: origin.clone(),
        writer_origin: writer_origin.clone(),
        signing_key: generate_key(KeyType::P256Private).unwrap(),
        kem_key: generate_key(KeyType::P256Private).unwrap(),
    });
    let router = Router::new()
        .route("/plc/{did}", get(document))
        .route(
            "/xrpc/com.atproto.space.authorizeSpaceSync",
            post(authorize),
        )
        .route("/xrpc/com.atproto.space.listWriters", get(writers))
        .with_state(fixture.clone());
    let writer_router = Router::new()
        .route("/xrpc/com.atproto.space.getRepo", get(repo))
        .with_state(fixture);
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let writer_server =
        tokio::spawn(async move { axum::serve(writer_listener, writer_router).await.unwrap() });
    let mut sync = SharedSync {
        projects_snapshot_http: None,
        open_members: None,
        http: reqwest::Client::builder().no_proxy().build().unwrap(),
        origins: BTreeSet::from([origin.clone()]),
        plc_directory: origin.join("./plc/").unwrap(),
        authority_origin: origin,
        project_heads: ProjectHeads::default(),
    };

    use crate::shared::Permission;
    assert!(member.scope(Permission::ManageMembers).is_err());
    assert!(
        member
            .scope(Permission::Create("com.example.other"))
            .is_err()
    );
    let scope = member.scope(Permission::Create(GROCERY)).unwrap();
    let filters: Vec<_> =
        url::form_urlencoded::parse(scope.split_once('?').unwrap().1.as_bytes()).collect();
    assert_eq!(
        filters,
        [
            ("authority".into(), OWNER.into()),
            ("skey".into(), KEY.into()),
            ("action".into(), "read".into()),
            ("action".into(), "create".into()),
            ("collection".into(), GROCERY.into())
        ]
    );

    let isolated = Household::new(&package, OWNER, OWNER, "m5-fixture").unwrap();
    assert!(isolated.uri().ends_with("/m5-fixture"));
    assert!(
        isolated
            .scope(Permission::Read)
            .unwrap()
            .contains("skey=m5-fixture")
    );
    assert!(Household::new(&package, OWNER, OWNER, "two/keys").is_err());

    owner.install(&owner_pds, true).await.unwrap();
    assert!(owner.install(&owner_pds, true).await.is_err());
    owner.install(&owner_pds, false).await.unwrap();
    for field in [
        "publicRead",
        "publicWrite",
        "publishPolicy",
        "publishMembers",
    ] {
        for replacement in [
            None,
            Some(Value::Null),
            Some(json!("false")),
            Some(json!(true)),
        ] {
            let mut policy = private_policy();
            if let Some(value) = replacement {
                policy[field] = value;
            } else {
                policy.as_object_mut().unwrap().remove(field);
            }
            room.lock().unwrap().policy = Some(policy);
            assert!(
                owner.add_member(&owner_pds, MEMBER).await.is_err(),
                "{field}"
            );
            assert!(!room.lock().unwrap().member);
        }
    }
    room.lock().unwrap().policy = None;
    owner.add_member(&owner_pds, MEMBER).await.unwrap();
    assert_eq!(
        owner.list_members(&owner_pds).await.unwrap()["members"][0]["did"],
        MEMBER
    );
    assert_eq!(
        sync.pull(&owner_pds, &owner_pds, &owner).await.unwrap()["records"],
        json!([])
    );
    room.lock().unwrap().repeat_writer_cursor = true;
    let error = sync.pull(&owner_pds, &owner_pds, &owner).await.unwrap_err();
    assert!(error.contains("cursor was empty or repeated"), "{error}");
    room.lock().unwrap().repeat_writer_cursor = false;
    let grocery = json!({"$type":GROCERY, "name":"Synthetic beans", "checked":false});
    assert!(
        owner
            .scope(Permission::Read)
            .unwrap()
            .ends_with("action=read&action=read_self")
    );
    assert!(
        owner
            .scope(Permission::Create(GROCERY))
            .unwrap()
            .ends_with("action=read_self")
    );
    let error = sync
        .pull(&member_pds, &member_pds, &member)
        .await
        .unwrap_err();
    assert!(
        error.contains("outside the verified authority PDS origin"),
        "{error}"
    );
    let delegations_before_drift = room.lock().unwrap().delegations;
    for field in [
        "publicRead",
        "publicWrite",
        "publishPolicy",
        "publishMembers",
    ] {
        let mut policy = private_policy();
        policy[field] = json!(true);
        room.lock().unwrap().policy = Some(policy);
        for (actor_pds, household) in [(&owner_pds, &owner), (&member_pds, &member)] {
            let error = sync
                .pull(actor_pds, &owner_pds, household)
                .await
                .unwrap_err();
            assert!(
                error.contains("exact private household"),
                "{field}: {error}"
            );
            let error = sync
                .create_record(actor_pds, &owner_pds, household, GROCERY, grocery.clone())
                .await
                .unwrap_err();
            assert!(
                error.contains("exact private household"),
                "{field}: {error}"
            );
        }
    }
    assert_eq!(room.lock().unwrap().repo_reads, 0);
    assert_eq!(room.lock().unwrap().delegations, delegations_before_drift);
    assert!(room.lock().unwrap().record.is_none());
    room.lock().unwrap().policy = None;
    let receipt = sync
        .create_record(&member_pds, &owner_pds, &member, GROCERY, grocery.clone())
        .await
        .unwrap();
    let expected_uri = format!("{}/{MEMBER}/{GROCERY}/{RKEY}", space_uri());
    assert_eq!(receipt["uri"], expected_uri);
    for bad in [
        json!({}),
        json!({"uri": false}),
        json!({"uri": format!("at:space/{OWNER}/{}/different/{MEMBER}/{GROCERY}/{RKEY}", crate::shared::SPACE_TYPE)}),
        json!({"uri": format!("{}/{OWNER}/{GROCERY}/{RKEY}", space_uri())}),
        json!({"uri": format!("{}/{MEMBER}/social.crate.meal.meal/{RKEY}", space_uri())}),
        json!({"uri": format!("{}/{MEMBER}/{GROCERY}/bad key", space_uri())}),
        json!({"uri": format!("{}/{MEMBER}/{GROCERY}/valid-record-key-but-no-tid", space_uri())}),
        json!({"uri": format!("{expected_uri}/extra")}),
    ] {
        room.lock().unwrap().create_receipt = Some(bad);
        let error = sync
            .create_record(&member_pds, &owner_pds, &member, GROCERY, grocery.clone())
            .await
            .unwrap_err();
        assert!(error.contains("the write may have committed"), "{error}");
    }
    let error = sync.pull(&owner_pds, &owner_pds, &owner).await.unwrap_err();
    assert!(error.contains("outside the approved origins"), "{error}");
    assert_eq!(room.lock().unwrap().repo_reads, 0);
    sync.origins.insert(writer_origin);
    assert_eq!(
        sync.pull(&owner_pds, &owner_pds, &owner).await.unwrap()["records"],
        json!([{"repo":MEMBER,"collection":GROCERY,"rkey":RKEY,"value":grocery}])
    );

    assert_eq!(
        sync.pull(&member_pds, &owner_pds, &member).await.unwrap()["records"],
        json!([{"repo":MEMBER,"collection":GROCERY,"rkey":RKEY,"value":grocery}])
    );

    room.lock().unwrap().corrupt = true;
    assert!(sync.pull(&owner_pds, &owner_pds, &owner).await.is_err());
    room.lock().unwrap().corrupt = false;
    assert!(
        owner
            .remove_member(&owner_pds, MEMBER, "wrong target")
            .await
            .is_err()
    );
    owner
        .remove_member(&owner_pds, MEMBER, &owner.removal_target(MEMBER).unwrap())
        .await
        .unwrap();
    assert!(sync.pull(&member_pds, &owner_pds, &member).await.is_err());
    assert!(
        sync.create_record(&member_pds, &owner_pds, &member, GROCERY, grocery)
            .await
            .is_err()
    );
    assert_eq!(
        sync.pull(&owner_pds, &owner_pds, &owner).await.unwrap()["records"],
        json!([])
    );
    assert!(
        room.lock().unwrap().record.is_some(),
        "membership removal is not remote record deletion"
    );
    server.abort();
    writer_server.abort();
}

#[test]
fn explicit_writer_origins_require_bare_https() {
    let owner = "https://owner.example";
    assert!(SharedSync::new(owner, owner, &["https://writer.example"]).is_ok());
    for origin in [
        "http://writer.example",
        "https://writer.example/path",
        "https://user@writer.example",
        "https://writer.example/?q=1",
    ] {
        assert!(
            SharedSync::new(owner, owner, &[origin]).is_err(),
            "{origin}"
        );
    }
}

#[test]
fn snapshot_validates_declared_record_keys_without_restricting_space_keys() {
    let package = TemplatePackage::load(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("templates/meal-planner"),
    )
    .unwrap();
    let household = Household::new(&package, OWNER, OWNER, "named-household").unwrap();
    assert!(household.uri().ends_with("/named-household"));
    for (collection, value) in [
        (
            GROCERY,
            json!({"$type":GROCERY,"name":"Synthetic beans","checked":false}),
        ),
        (
            "social.crate.meal.meal",
            json!({"$type":"social.crate.meal.meal","date":"2027-01-12","name":"Tomato soup"}),
        ),
    ] {
        let row = |rkey: &str| SharedRecord {
            repo: MEMBER.into(),
            collection: collection.into(),
            rkey: rkey.into(),
            verified_cid: None,
            value: value.clone(),
        };
        assert_eq!(
            household.checked_snapshot(vec![row(RKEY)]).unwrap()["records"][0]["rkey"],
            RKEY
        );
        let err = household
            .checked_snapshot(vec![row("named-record")])
            .unwrap_err();
        assert!(err.contains("require TID keys"), "{err}");
    }
    let snapshot = household
        .checked_snapshot(vec![SharedRecord {
            repo: MEMBER.into(),
            collection: "com.example.other".into(),
            rkey: "named-record".into(),
            verified_cid: None,
            value: json!({"$type":"com.example.other"}),
        }])
        .unwrap();
    assert_eq!(snapshot["records"], json!([]));
}

const EVENT: &str = "social.crate.projects.event";
const CHAT: &str = "chat.atagents.message";

/// (rev, collection, rkey, cid, prev, value)
type LoggedOp = (
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<Value>,
);

#[derive(Default)]
struct ChattyRepo {
    log: Vec<LoggedOp>,
    current: BTreeMap<(String, String), (String, Value)>,
    next: u32,
    repo_reads: usize,
    op_reads: usize,
    ops_served: usize,
    chat_ops_served: usize,
    tamper: bool,
}

impl ChattyRepo {
    fn rev(&mut self) -> String {
        const ALPHABET: &[u8] = b"234567abcdefghijklmnopqrstuvwxyz";
        self.next += 1;
        let mut n = self.next;
        let mut tail = [b'2'; 4];
        for slot in tail.iter_mut().rev() {
            *slot = ALPHABET[(n % 32) as usize];
            n /= 32;
        }
        format!("3jzfcijpj{}", std::str::from_utf8(&tail).unwrap())
    }

    fn put(&mut self, collection: &str, rkey: &str, value: Value) {
        let rev = self.rev();
        let cid = SerializedRecord::encode(collection, rkey, &value)
            .unwrap()
            .cid
            .to_string();
        let key = (collection.to_owned(), rkey.to_owned());
        let prev = self.current.insert(key, (cid.clone(), value.clone()));
        self.log.push((
            rev,
            collection.into(),
            rkey.into(),
            Some(cid),
            prev.map(|p| p.0),
            Some(value),
        ));
    }

    fn delete(&mut self, collection: &str, rkey: &str) {
        let rev = self.rev();
        let prev = self
            .current
            .remove(&(collection.to_owned(), rkey.to_owned()))
            .unwrap();
        self.log.push((
            rev,
            collection.into(),
            rkey.into(),
            None,
            Some(prev.0),
            None,
        ));
    }

    fn commit(&self) -> atproto_space::Commit {
        let mut hash = LtHash::empty();
        for ((collection, rkey), (cid, _)) in &self.current {
            hash.add(&record_element_bytes(collection, rkey, cid));
        }
        create_commit(
            &hash,
            &CommitContext {
                space: space_uri(),
                repo: OWNER.into(),
                rev: self.log.last().unwrap().0.clone(),
            },
        )
    }
}

struct ChattyFixture {
    repo: Mutex<ChattyRepo>,
    origin: Url,
    signing_key: KeyData,
    kem_key: KeyData,
}

fn chatty_mac(
    f: &ChattyFixture,
    headers: &HeaderMap,
    commit: &atproto_space::Commit,
) -> atproto_space::mac::MacHeaders {
    let want = parse_mac_request(
        Some(headers["accept-signature"].to_str().unwrap()),
        MacProfile::Commit,
    )
    .unwrap()
    .unwrap();
    let secret = decapsulate(&f.kem_key, &want.key_share).unwrap();
    commit_mac_headers(commit, &want, &secret).unwrap()
}

#[tokio::test]
async fn projects_sync_follows_the_oplog_and_never_holds_chat_records() {
    async fn document(State(f): State<Arc<ChattyFixture>>, Path(did): Path<String>) -> Json<Value> {
        assert_eq!(did, OWNER);
        let key = to_public(&f.kem_key).unwrap().to_string();
        Json(json!({
            "id":did,
            "service":[{"id":"#atproto_pds","type":"AtprotoPersonalDataServer","serviceEndpoint":f.origin.as_str()}],
            "verificationMethod":[{"id":format!("{did}#atproto_kem"),"type":"Multikey",
                "controller":did,"publicKeyMultibase":key.strip_prefix("did:key:").unwrap()}]
        }))
    }
    async fn authorize(
        State(f): State<Arc<ChattyFixture>>,
        Json(body): Json<Value>,
    ) -> Json<Value> {
        assert_eq!(body["delegationToken"], "fixture");
        let minted = create_space_credential(
            OWNER,
            &SpaceUri::parse(&space_uri()).unwrap(),
            body["credentialKey"].as_str().unwrap(),
            None,
            &f.signing_key,
            60,
        )
        .unwrap();
        Json(json!({"credential":minted.token}))
    }
    async fn repo(State(f): State<Arc<ChattyFixture>>, headers: HeaderMap) -> AxumResponse {
        let mut room = f.repo.lock().unwrap();
        room.repo_reads += 1;
        let commit = room.commit();
        let rows = room.current.iter().map(|((collection, rkey), (_, value))| {
            SerializedRecord::encode(collection.as_str(), rkey.as_str(), value).unwrap()
        });
        let archive = serialize_repo(&commit, rows).unwrap();
        let mac = chatty_mac(&f, &headers, &commit);
        Response::builder()
            .header("content-type", "application/vnd.dasl.star")
            .header(mac.covered_name, mac.covered)
            .header("signature-input", mac.signature_input)
            .header("signature", mac.signature)
            .body(axum::body::Body::from(archive))
            .unwrap()
    }
    async fn ops(
        State(f): State<Arc<ChattyFixture>>,
        headers: HeaderMap,
        Query(query): Query<BTreeMap<String, String>>,
    ) -> AxumResponse {
        let mut room = f.repo.lock().unwrap();
        room.op_reads += 1;
        let since = query["since"].clone();
        let mut ops = Vec::new();
        for (rev, collection, rkey, cid, prev, value) in &room.log {
            if *rev <= since {
                continue;
            }
            let current = room
                .current
                .get(&(collection.clone(), rkey.clone()))
                .map(|c| &c.0);
            let mut value = value.clone().filter(|_| current == cid.as_ref());
            if room.tamper && collection == EVENT {
                value = value.map(|_| json!({"$type": EVENT, "title": "forged"}));
            }
            ops.push(json!({"rev":rev,"collection":collection,"rkey":rkey,"cid":cid,"prev":prev,"value":value}));
        }
        room.ops_served += ops.len();
        room.chat_ops_served += ops.iter().filter(|op| op["collection"] == CHAT).count();
        let commit = room.commit();
        let mac = chatty_mac(&f, &headers, &commit);
        Response::builder()
            .header("content-type", "application/json")
            .header(mac.covered_name, mac.covered)
            .header("signature-input", mac.signature_input)
            .header("signature", mac.signature)
            .body(axum::body::Body::from(
                serde_json::to_vec(&json!({"ops":ops,"commit":commit})).unwrap(),
            ))
            .unwrap()
    }

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let origin = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let fixture = Arc::new(ChattyFixture {
        repo: Mutex::default(),
        origin: origin.clone(),
        signing_key: generate_key(KeyType::P256Private).unwrap(),
        kem_key: generate_key(KeyType::P256Private).unwrap(),
    });
    {
        let mut room = fixture.repo.lock().unwrap();
        room.put(EVENT, "first", json!({"$type": EVENT, "title": "first"}));
        for i in 0..500 {
            room.put(
                CHAT,
                &format!("m{i}"),
                json!({"$type": CHAT, "text": format!("hi {i}")}),
            );
        }
    }
    let router = Router::new()
        .route("/plc/{did}", get(document))
        .route(
            "/xrpc/com.atproto.space.authorizeSpaceSync",
            post(authorize),
        )
        .route("/xrpc/com.atproto.space.getRepo", get(repo))
        .route("/xrpc/com.atproto.space.listRepoOps", get(ops))
        .with_state(fixture.clone());
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let sync = SharedSync {
        projects_snapshot_http: None,
        open_members: None,
        http: reqwest::Client::builder().no_proxy().build().unwrap(),
        origins: BTreeSet::from([origin.clone()]),
        plc_directory: origin.join("./plc/").unwrap(),
        authority_origin: origin,
        project_heads: ProjectHeads::default(),
    };
    let space = SpaceUri::parse(&space_uri()).unwrap();
    let pull = || sync.pull_project_records(&space, "fixture", |_| Ok(BTreeSet::new()));
    let titles = |rows: &[SharedRecord]| -> Vec<String> {
        assert!(
            rows.iter()
                .all(|row| row.collection == EVENT && row.verified_cid.is_some())
        );
        rows.iter()
            .map(|row| row.value["title"].as_str().unwrap().to_owned())
            .collect()
    };

    // A cold read takes the verified archive once, keeping only Projects rows.
    assert_eq!(titles(&pull().await.unwrap()), ["first"]);
    assert_eq!(fixture.repo.lock().unwrap().repo_reads, 1);

    // A busy chat, a board edit and a delete: the next read follows only the
    // new ops and still never holds a chat record.
    {
        let mut room = fixture.repo.lock().unwrap();
        for i in 500..800 {
            room.put(
                CHAT,
                &format!("m{i}"),
                json!({"$type": CHAT, "text": "busy"}),
            );
        }
        room.put(EVENT, "second", json!({"$type": EVENT, "title": "second"}));
        room.delete(EVENT, "first");
        room.delete(CHAT, "m0");
    }
    assert_eq!(titles(&pull().await.unwrap()), ["second"]);
    {
        let room = fixture.repo.lock().unwrap();
        assert_eq!((room.repo_reads, room.op_reads), (1, 1));
        assert_eq!((room.ops_served, room.chat_ops_served), (303, 301));
    }

    // Nothing new: an empty oplog page, no archive.
    assert_eq!(titles(&pull().await.unwrap()), ["second"]);
    {
        let room = fixture.repo.lock().unwrap();
        assert_eq!(
            (room.repo_reads, room.op_reads, room.ops_served),
            (1, 2, 303)
        );
    }

    // A value that does not match its folded CID is never trusted: the read
    // falls back to the verified archive.
    {
        let mut room = fixture.repo.lock().unwrap();
        room.put(EVENT, "second", json!({"$type": EVENT, "title": "edited"}));
        room.tamper = true;
    }
    assert_eq!(titles(&pull().await.unwrap()), ["edited"]);
    assert_eq!(fixture.repo.lock().unwrap().repo_reads, 2);
    server.abort();
}

#[tokio::test]
async fn failed_space_credential_exchange_records_only_allowlisted_diagnostics() {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let origin = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let router = Router::new().route(
        "/xrpc/com.atproto.space.authorizeSpaceSync",
        post(|| async {
            (
                StatusCode::BAD_GATEWAY,
                Json(json!({
                    "error": "UpstreamFailure",
                    "message": "token eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ4In0.sig for did:plc:abcdefghijklmnopqrstuvwx",
                })),
            )
        }),
    );
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let sync = SharedSync {
        projects_snapshot_http: None,
        open_members: None,
        http: reqwest::Client::builder().no_proxy().build().unwrap(),
        origins: BTreeSet::from([origin.clone()]),
        plc_directory: origin.join("./plc/").unwrap(),
        authority_origin: origin.clone(),
        project_heads: ProjectHeads::default(),
    };
    let (result, diag) = crate::diag::scope(sync.exchange_credential(
        &space_uri(),
        OWNER,
        &origin,
        "delegation-secret-token",
    ))
    .await;
    assert_eq!(
        result.unwrap_err(),
        "unexpected shared Spaces server response"
    );
    let diag = diag.unwrap();
    assert_eq!(diag.stage, crate::diag::Stage::AuthorizeSpaceSync);
    assert_eq!((diag.status, diag.error), (502, "UpstreamFailure"));
    let header = diag.header_value();
    assert!(crate::diag::valid_header(&header), "{header}");
    assert!(!header.contains("did:") && !header.contains("eyJ"));
    let lines = crate::diag::CAPTURED.lock().unwrap().join("\n");
    assert!(lines.contains(&format!("ref={}", diag.reference)));
    assert!(
        !lines.contains("did:plc")
            && !lines.contains("eyJ")
            && !lines.contains("delegation-secret")
    );
    server.abort();
}

#[test]
fn bound_authority_keeps_the_configured_pin_and_guards_other_owners() {
    let crate_pds = "https://crate-pds.example";
    let sync = SharedSync::new(crate_pds, crate_pds, &[]).unwrap();
    let same = sync.for_bound_authority(&format!("{crate_pds}/")).unwrap();
    assert_eq!(same.authority_origin, sync.authority_origin);
    assert_eq!(same.origins, sync.origins);

    let actor = sync
        .for_bound_authority("https://actor-pds.example/")
        .unwrap();
    assert_eq!(
        actor.authority_origin.as_str(),
        "https://actor-pds.example/"
    );
    // Only the bound owner PDS is approved; the Crate PDS is not its authority.
    assert_eq!(
        actor.origins,
        BTreeSet::from([Url::parse("https://actor-pds.example/").unwrap()])
    );
    assert!(actor.projects_snapshot_http.is_none());
    for refused in [
        "http://actor-pds.example/",
        "https://127.0.0.1/",
        "https://10.0.0.8/",
        "https://[::1]/",
        "https://pds.localhost/",
        "https://pds.internal/",
        "https://actor-pds.example/path",
    ] {
        assert!(sync.for_bound_authority(refused).is_err(), "{refused}");
    }
}

#[tokio::test]
async fn bound_authority_rejects_an_owner_whose_did_resolves_elsewhere() {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let directory = Url::parse(&format!("http://{}/plc/", listener.local_addr().unwrap())).unwrap();
    let router = Router::new().route(
        "/plc/{did}",
        get(|Path(did): Path<String>| async move {
            Json(json!({
                "id": did,
                "service": [{"id": "#atproto_pds", "type": "AtprotoPersonalDataServer",
                    "serviceEndpoint": "https://other-pds.example"}],
            }))
        }),
    );
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let mut sync = SharedSync::new(
        "https://crate-pds.example",
        "https://crate-pds.example",
        &[],
    )
    .unwrap()
    .for_bound_authority("https://actor-pds.example/")
    .unwrap();
    sync.http = reqwest::Client::builder().no_proxy().build().unwrap();
    sync.plc_directory = directory;
    let space = SpaceUri::parse(&space_uri()).unwrap();
    let refused = sync
        .projects_credential(&space, "delegation")
        .await
        .unwrap_err();
    assert!(
        refused.contains("outside the approved origins") || refused.contains("differs"),
        "{refused}"
    );
    server.abort();
}

/// A cross-PDS owner's Space credential is exchanged with the owner's own
/// PDS, never with the Crate PDS. Three distinct servers: the actor PDS, the
/// Crate PDS and the directory that resolves the owner's DID.
#[tokio::test]
async fn bound_authority_exchanges_the_credential_with_the_actor_pds_only() {
    #[derive(Clone)]
    struct Pds {
        exchanges: Arc<Mutex<usize>>,
        signing_key: Arc<atproto_identity::key::KeyData>,
    }
    async fn authorize(State(pds): State<Pds>, Json(body): Json<Value>) -> Json<Value> {
        *pds.exchanges.lock().unwrap() += 1;
        assert_eq!(body["delegationToken"], "delegation");
        let minted = create_space_credential(
            OWNER,
            &SpaceUri::parse(&space_uri()).unwrap(),
            body["credentialKey"].as_str().unwrap(),
            None,
            &pds.signing_key,
            60,
        )
        .unwrap();
        Json(json!({"credential": minted.token}))
    }
    async fn serve(router: Router) -> (Url, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let origin = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        (
            origin,
            tokio::spawn(async move { axum::serve(listener, router).await.unwrap() }),
        )
    }
    let pds = || Pds {
        exchanges: Arc::default(),
        signing_key: Arc::new(generate_key(KeyType::P256Private).unwrap()),
    };
    let (actor, crate_pds) = (pds(), pds());
    let route = |state: Pds| {
        Router::new()
            .route(
                "/xrpc/com.atproto.space.authorizeSpaceSync",
                post(authorize),
            )
            .with_state(state)
    };
    let (actor_origin, actor_server) = serve(route(actor.clone())).await;
    let (crate_origin, crate_server) = serve(route(crate_pds.clone())).await;
    let endpoint = actor_origin.to_string();
    let (directory, directory_server) = serve(Router::new().route(
        "/plc/{did}",
        get(move |Path(did): Path<String>| {
            let endpoint = endpoint.clone();
            async move {
                Json(json!({"id": did, "service": [{"id": "#atproto_pds",
                    "type": "AtprotoPersonalDataServer", "serviceEndpoint": endpoint}]}))
            }
        }),
    ))
    .await;
    assert!(actor_origin != crate_origin && crate_origin != directory);

    // Production construction: the Crate pin plus the actor's bound PDS.
    let bound = SharedSync::new(
        "https://crate-pds.example",
        "https://crate-pds.example",
        &[],
    )
    .unwrap()
    .for_bound_authority("https://actor-pds.example/")
    .unwrap();
    assert_eq!(bound.origins.len(), 1);
    // Loopback test servers cannot be HTTPS public origins, so only the
    // transport is redirected to them; the pin shape stays the same.
    let mut sync = bound.clone();
    sync.http = reqwest::Client::builder().no_proxy().build().unwrap();
    sync.origins = BTreeSet::from([actor_origin.clone()]);
    sync.authority_origin = actor_origin;
    sync.plc_directory = directory.join("./plc/").unwrap();

    let space = SpaceUri::parse(&space_uri()).unwrap();
    sync.projects_credential(&space, "delegation")
        .await
        .unwrap();
    assert_eq!(*actor.exchanges.lock().unwrap(), 1);
    assert_eq!(*crate_pds.exchanges.lock().unwrap(), 0);

    // The same owner through a Crate-pinned runtime is refused before any
    // exchange: its DID resolves to the actor PDS, not the pinned authority.
    let mut pinned = sync.clone();
    pinned.origins = BTreeSet::from([crate_origin.clone()]);
    pinned.authority_origin = crate_origin;
    assert!(
        pinned
            .projects_credential(&space, "delegation")
            .await
            .is_err()
    );
    assert_eq!(*crate_pds.exchanges.lock().unwrap(), 0);
    for server in [actor_server, crate_server, directory_server] {
        server.abort();
    }
}

#[test]
fn only_projects_records_are_kept_and_the_retired_guide_pointer_is_skipped() {
    assert!(kept("social.crate.projects.event", "crate-1"));
    assert!(kept("social.crate.projects.member", "x"));
    assert!(!kept("at.agentapps.space.guide", "self"));
    assert!(!kept("app.bsky.feed.post", "self"));
}
