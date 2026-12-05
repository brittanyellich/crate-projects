#[path = "oauth_deployment.rs"]
mod oauth_deployment;

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::SystemTime,
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Serialize;
use subtle::ConstantTimeEq;
use tokio::{net::TcpListener, sync::Mutex, task::JoinHandle};

use super::{
    store::{Board, Member, Role, seed},
    *,
};
use crate::common::{TestServer, spaces::SpaceClient, use_plc};

const SPACE_TYPE: &str = "social.crate.projects.boardSpace";
const COLLECTION: &str = "social.crate.projects.event";
const KEY: &str = "project-boards";

struct Actor {
    session: SpaceClient,
    ticket: String,
    label: &'static str,
    role: Role,
}

impl Actor {
    fn new(session: SpaceClient, label: &'static str, role: Role) -> Self {
        let ticket = URL_SAFE_NO_PAD.encode(board_rand::random::<[u8; 32]>());
        Self {
            session,
            ticket,
            label,
            role,
        }
    }

    fn member(&self) -> Member {
        Member {
            did: self.session.did.clone(),
            label: self.label.into(),
            role: self.role,
            token: self.ticket.clone(),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Event {
    board: String,
    change: Change,
    at: String,
}

#[derive(Clone)]
struct PrivateSpace(Arc<Fixture>);

struct Fixture {
    uri: String,
    human: Arc<Actor>,
    agent: Arc<Actor>,
    outsider: Arc<Actor>,
    transaction: Mutex<()>,
}

impl PrivateSpace {
    async fn credential(&self, actor: &Actor) -> Result<String, Error> {
        let session = &actor.session;
        let delegation = session.delegation_token(&self.0.uri).await;
        if delegation.status == 401 {
            return Err(Error::Unauthorized);
        }
        if !delegation.is_ok() {
            return Err(Error::Missing);
        }
        let token = delegation.json["token"].as_str().ok_or(Error::Storage)?;
        let exchange = session
            .exchange(&session.srv.base, &self.0.uri, token)
            .await;
        if !exchange.is_ok() {
            return Err(Error::Missing);
        }
        exchange.json["credential"]
            .as_str()
            .map(str::to_owned)
            .ok_or(Error::Storage)
    }

    async fn load(&self, actor: &Actor, credential: &str) -> Result<LoadedBoardRecords<'_>, Error> {
        let session = &actor.session;
        let mut events = Vec::new();
        let mut catalog = None;
        for writer in [&self.0.human, &self.0.agent] {
            let response = session
                .signed_get(
                    &session.srv.base,
                    "com.atproto.space.listRecords",
                    &[
                        ("space", &self.0.uri),
                        ("repo", &writer.session.did),
                        ("collection", COLLECTION),
                        ("excludeValues", "true"),
                    ],
                    credential,
                    &writer.session.did,
                )
                .await;
            if response.error_name() == Some("RepoNotFound") {
                continue;
            }
            if !response.is_ok() || !response.json["cursor"].is_null() {
                eprintln!(
                    "board fixture signed list failed: status={} error={:?}",
                    response.status,
                    response.error_name()
                );
                return Err(Error::Storage);
            }
            for row in response.json["records"].as_array().ok_or(Error::Storage)? {
                let key = row["rkey"].as_str().ok_or(Error::Storage)?;
                if row["collection"] != COLLECTION {
                    return Err(Error::Storage);
                }
                let record = session
                    .signed_get(
                        &session.srv.base,
                        "com.atproto.space.getRecord",
                        &[
                            ("space", &self.0.uri),
                            ("repo", &writer.session.did),
                            ("collection", COLLECTION),
                            ("rkey", key),
                        ],
                        credential,
                        &writer.session.did,
                    )
                    .await;
                let expected = format!("{}/{}/{COLLECTION}/{key}", self.0.uri, writer.session.did);
                if !record.is_ok()
                    || record.json["uri"] != expected
                    || record.json["cid"] != row["cid"]
                    || record.json["value"]["$type"] != COLLECTION
                {
                    return Err(Error::Storage);
                }
                let value = &record.json["value"];
                if key == "catalog" {
                    if writer.session.did != self.0.human.session.did || catalog.is_some() {
                        return Err(Error::Storage);
                    }
                    catalog = Some(
                        serde_json::from_value(value["catalog"].clone())
                            .map_err(|_| Error::Storage)?,
                    );
                    continue;
                }
                let event: Event =
                    serde_json::from_value(value["event"].clone()).map_err(|_| Error::Storage)?;
                if key != format!("{}-{}", event.board, event.change.revision) {
                    return Err(Error::Storage);
                }
                events.push((event, writer.ticket.as_str()));
            }
        }
        events.sort_by(|a, b| {
            (&a.0.board, a.0.change.revision).cmp(&(&b.0.board, b.0.change.revision))
        });
        Ok(LoadedBoardRecords {
            catalog: catalog.ok_or(Error::Storage)?,
            events,
        })
    }
}

struct LoadedBoardRecords<'a> {
    catalog: BTreeMap<String, Board>,
    events: Vec<(Event, &'a str)>,
}

#[async_trait::async_trait]
impl BoardAccess for PrivateSpace {
    async fn access(
        &self,
        token: &str,
        board: &str,
        change: Option<Change>,
    ) -> Result<Value, Error> {
        let actor = [&self.0.human, &self.0.agent, &self.0.outsider]
            .into_iter()
            .find(|actor| bool::from(actor.ticket.as_bytes().ct_eq(token.as_bytes())))
            .ok_or(Error::Unauthorized)?;
        self.access_as(actor, board, change).await
    }
}

impl PrivateSpace {
    async fn access_as(
        &self,
        actor: &Actor,
        board: &str,
        change: Option<Change>,
    ) -> Result<Value, Error> {
        let token = [&self.0.human, &self.0.agent, &self.0.outsider]
            .into_iter()
            .find(|member| member.session.did == actor.session.did)
            .ok_or(Error::Unauthorized)?
            .ticket
            .as_str();
        let _guard = self.0.transaction.lock().await;
        // Every operation obtains fresh OAuth-bound Space authorization.
        let credential = self.credential(actor).await?;
        let records = self.load(actor, &credential).await?;
        let mut state = super::store::State {
            boards: records.catalog,
            members: vec![
                self.0.human.member(),
                self.0.agent.member(),
                self.0.outsider.member(),
            ],
        };
        for (event, author) in records.events {
            state
                .access(author, &event.board, Some(event.change), event.at)
                .map_err(|_| Error::Storage)?;
        }
        let at = chrono::DateTime::<chrono::Utc>::from(SystemTime::now()).to_rfc3339();
        let before = state.access(token, board, None, at.clone())?["revision"].as_u64();
        let view = state.access(token, board, change.clone(), at.clone())?;
        if let Some(change) = change.filter(|_| view["revision"].as_u64() != before) {
            let key = format!("{board}-{}", change.revision);
            let response = actor.session.create_record(
                &self.0.uri,
                COLLECTION,
                Some(&key),
                json!({"$type": COLLECTION, "event": Event { board: board.into(), change, at }}),
            ).await;
            if !response.is_ok() {
                eprintln!(
                    "board fixture create failed: status={} error={:?}",
                    response.status,
                    response.error_name()
                );
                return Err(Error::Storage);
            }
            let expected = format!("{}/{}/{COLLECTION}/{key}", self.0.uri, actor.session.did);
            if response.json["uri"] != expected {
                return Err(Error::Storage);
            }
        }
        Ok(view)
    }
}

fn valid_grant(session: &SpaceClient, expected_scope: &str) -> bool {
    let Some(claims) = session
        .access
        .split('.')
        .nth(1)
        .and_then(|payload| URL_SAFE_NO_PAD.decode(payload).ok())
        .and_then(|payload| serde_json::from_slice::<Value>(&payload).ok())
    else {
        return false;
    };
    let terms = |scope: &str| {
        let mut values = BTreeSet::new();
        for term in scope.split_whitespace() {
            let (name, query) = term.split_once('?').unwrap_or((term, ""));
            values.insert((
                name.to_owned(),
                url::form_urlencoded::parse(query.as_bytes())
                    .into_owned()
                    .collect::<BTreeSet<_>>(),
            ));
        }
        values
    };
    claims["sub"] == session.did
        && claims["cnf"]["jkt"] == session.key.jkt()
        && terms(&session.scope) == terms(expected_scope)
}

async fn web(store: PrivateSpace) -> (String, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    (
        base,
        tokio::spawn(async move { axum::serve(listener, router(store)).await.unwrap() }),
    )
}

async fn connect_agent(
    store: PrivateSpace,
    ticket: &str,
) -> (
    rmcp::service::RunningService<rmcp::RoleClient, ()>,
    rmcp::service::RunningService<RoleServer, Mcp<PrivateSpace>>,
) {
    let (client, server) = tokio::io::duplex(32 * 1024);
    let service = Mcp {
        store,
        token: ticket.into(),
    };
    let (client, server) = tokio::join!(().serve(client), service.serve(server));
    (client.unwrap(), server.unwrap())
}

fn request(name: &'static str, args: Value) -> CallToolRequestParams {
    CallToolRequestParams::new(name).with_arguments(args.as_object().unwrap().clone())
}

struct Provisioned {
    _pds: TestServer,
    _plc: vlpds::plc::mock::MockPlc,
    uri: String,
    scope: String,
    human: Arc<Actor>,
    agent: Arc<Actor>,
    outsider: Arc<Actor>,
}

impl Provisioned {
    fn backend(&self) -> PrivateSpace {
        PrivateSpace(Arc::new(Fixture {
            uri: self.uri.clone(),
            human: self.human.clone(),
            agent: self.agent.clone(),
            outsider: self.outsider.clone(),
            transaction: Mutex::new(()),
        }))
    }
}

async fn provision_board() -> Provisioned {
    let plc = vlpds::plc::mock::MockPlc::start().await;
    let pds = TestServer::spawn_with(|config| {
        use_plc(
            config,
            plc.url.clone(),
            Arc::new(vlatproto::crypto::Keypair::generate()),
        );
        config.spaces = true;
    })
    .await;
    let provision_scope =
        format!("space:{SPACE_TYPE}?skey={KEY}&action=read_self&manage=create&manage=update");
    let provision = SpaceClient::new(&pds, "br-human", &provision_scope).await;
    let uri = provision.create_space(SPACE_TYPE, KEY).await;
    assert_eq!(
        uri,
        format!("at:space/{}/{SPACE_TYPE}/{KEY}", provision.did)
    );
    let actual = provision
        .get("com.atproto.space.getSpace", &[("space", &uri)])
        .await
        .ok();
    assert_eq!(actual["space"], uri);
    assert_eq!(actual["policy"]["$type"], "com.atproto.memberspace.policy");
    for field in [
        "publicRead",
        "publicWrite",
        "publishPolicy",
        "publishMembers",
    ] {
        assert_eq!(actual["policy"][field], false);
    }

    let scope = format!(
        "space:{SPACE_TYPE}?authority={}&skey={KEY}&action=read&action=create&collection={COLLECTION}",
        provision.did
    );
    let human = SpaceClient::for_account(
        &pds,
        &provision.did,
        &provision.handle,
        &provision.session_jwt,
        &scope,
    )
    .await;
    let agent = SpaceClient::new(&pds, "br-agent", &scope).await;
    let outsider = SpaceClient::new(&pds, "br-other", &scope).await;
    for session in [&human, &agent, &outsider] {
        assert!(valid_grant(session, &format!("atproto {scope}")));
    }
    assert_eq!(
        BTreeSet::from([&human.did, &agent.did, &outsider.did]).len(),
        3
    );
    provision
        .post(
            "com.atproto.memberspace.putMembers",
            json!({
                "space": uri, "members": [{"did": agent.did, "read": true, "write": true}]
            }),
        )
        .await
        .ok();
    let different_space = format!("at:space/{}/{SPACE_TYPE}/outside-scope", provision.did);
    agent
        .delegation_token(&different_space)
        .await
        .err(403, "ScopeMissingError");
    agent
        .create_record(
            &uri,
            "social.crate.projects.other",
            None,
            json!({"$type":"social.crate.projects.other"}),
        )
        .await
        .err(403, "ScopeMissingError");

    let human = Arc::new(Actor::new(human, "Brittany (test)", Role::Human));
    let agent = Arc::new(Actor::new(agent, "Coordinator (test)", Role::Agent));
    let outsider = Arc::new(Actor::new(outsider, "Outsider (test)", Role::Human));
    let mut initial = seed::state(human.member(), agent.member(), outsider.member());
    // The other demo board represents an independent access boundary. Its
    // contents do not belong in this shared Space catalog.
    initial.boards.remove("other");
    human
        .session
        .create_record(
            &uri,
            COLLECTION,
            Some("catalog"),
            json!({"$type": COLLECTION, "catalog": initial.boards}),
        )
        .await
        .ok();
    Provisioned {
        _pds: pds,
        _plc: plc,
        uri,
        scope,
        human,
        agent,
        outsider,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crate_board_private_space() {
    let provisioned = provision_board().await;
    let (human, agent, outsider) = (
        &provisioned.human,
        &provisioned.agent,
        &provisioned.outsider,
    );
    let backend = || provisioned.backend();
    let store = backend();
    let (base, frontend) = web(store.clone()).await;
    let (mcp, mcp_server) = connect_agent(store.clone(), &agent.ticket).await;
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let read = || request("read_board", json!({"board":"crate"}));
    let update = |revision, operation| {
        request(
            "update_board",
            json!({
                "board": "crate", "change": {"revision":revision, "workstream":"planner", "operation":operation}
            }),
        )
    };
    let listed = mcp
        .call_tool(request("list_boards", json!({})))
        .await
        .unwrap();
    assert!(listed.structured_content.is_some(), "{listed:?}");
    assert_eq!(
        listed.structured_content.unwrap()["boards"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let first = mcp
        .call_tool(read())
        .await
        .unwrap()
        .structured_content
        .unwrap();
    assert_eq!(first["viewer"], agent.session.did);
    let record = json!({"action":"record","progress":{
        "summary":"Reviewed the hosted check.","evidence":["https://example.com/disposable-check"],
        "next_step":"Confirm who owns the check."
    }});
    let recorded = mcp.call_tool(update(1, record.clone())).await.unwrap();
    assert!(recorded.structured_content.is_some(), "{recorded:?}");
    assert_eq!(
        mcp.call_tool(update(1, record)).await.unwrap().is_error,
        Some(true)
    );
    let task = mcp
        .call_tool(update(
            2,
            json!({"action":"set_task","task":"follow-up","done":true}),
        ))
        .await
        .unwrap();
    assert_eq!(
        task.structured_content.unwrap()["workstreams"]["planner"]["completed"],
        2
    );
    let ask = mcp.call_tool(update(3, json!({
        "action":"ask","question":"Who should own the hosted check?","addressed_to":human.session.did
    }))).await.unwrap();
    assert!(ask.structured_content.is_some(), "{ask:?}");

    let outsider_result = http
        .get(format!("{base}/boards/crate"))
        .bearer_auth(&outsider.ticket)
        .send()
        .await
        .unwrap();
    assert_eq!(outsider_result.status().as_u16(), 404);
    let outsider_write = http
        .post(format!("{base}/boards/crate"))
        .bearer_auth(&outsider.ticket)
        .json(&json!({
            "revision":4,"workstream":"planner","operation":{"action":"answer","text":"Denied"}
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(outsider_write.status().as_u16(), 404);
    assert!(matches!(
        store.credential(&outsider).await,
        Err(Error::Missing)
    ));

    let browser = tokio::process::Command::new("node")
        .arg(env!("CRATE_BOARD_BROWSER_SCRIPT"))
        .env("CRATE_BOARD_TEST_URL", &base)
        .env("CRATE_BOARD_TEST_TICKET", &human.ticket)
        .status()
        .await
        .unwrap();
    assert!(browser.success(), "Chromium board walkthrough failed");

    frontend.abort();
    frontend.await.unwrap_err();
    mcp.cancel().await.unwrap();
    mcp_server.cancel().await.unwrap();
    drop(store);

    let store = backend();
    let (base, frontend) = web(store.clone()).await;
    let (mcp, _mcp_server) = connect_agent(store, &agent.ticket).await;
    let readback = mcp
        .call_tool(read())
        .await
        .unwrap()
        .structured_content
        .unwrap();
    let planner = &readback["workstreams"]["planner"];
    assert_eq!(planner["milestones"][1]["author"], agent.session.did);
    assert_eq!(
        planner["decisions"][0]["opened"]["author"],
        agent.session.did
    );
    assert_eq!(
        planner["decisions"][0]["answer"]["text"],
        "Assign the disposable agent."
    );
    assert_eq!(
        planner["decisions"][0]["answer"]["author"],
        human.session.did
    );
    assert_eq!(readback["revision"], 5);

    let (status, sessions) = agent
        .session
        .srv
        .bearer(
            &agent.session.session_jwt,
            "vlpds.oauth.listSessions",
            false,
            None,
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(sessions["sessions"].as_array().unwrap().len(), 1);
    let (status, _) = agent
        .session
        .srv
        .bearer(
            &agent.session.session_jwt,
            "vlpds.oauth.revokeSession",
            true,
            Some(json!({"id": sessions["sessions"][0]["id"]})),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(mcp.call_tool(read()).await.unwrap().is_error, Some(true));
    let human_after = http
        .get(format!("{base}/boards/crate"))
        .bearer_auth(&human.ticket)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(human_after["viewer"], human.session.did);
    assert_eq!(human_after["workstreams"], readback["workstreams"]);
    frontend.abort();
    eprintln!(
        "Disposable OAuth + private Space passed: Chrome, actual MCP transport, two boards, revision, fresh app backend, outsider denial, agent-only revocation"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crate_board_private_space_owner_bootstrap() {
    let plc = vlpds::plc::mock::MockPlc::start().await;
    let pds = TestServer::spawn_with(|config| {
        use_plc(
            config,
            plc.url.clone(),
            Arc::new(vlatproto::crypto::Keypair::generate()),
        );
        config.spaces = true;
    })
    .await;
    let identity = SpaceClient::new(&pds, "setup-owner", "atproto").await;
    let setup_scope = format!(
        "space:{SPACE_TYPE}?authority={}&skey={KEY}&action=read_self&manage=create",
        identity.did
    );
    let setup = SpaceClient::for_account(
        &pds,
        &identity.did,
        &identity.handle,
        &identity.session_jwt,
        &setup_scope,
    )
    .await;
    assert!(valid_grant(&setup, &format!("atproto {setup_scope}")));
    let uri = format!("at:space/{}/{SPACE_TYPE}/{KEY}", identity.did);
    let before = setup
        .get("com.atproto.space.getSpace", &[("space", &uri)])
        .await;
    assert_eq!(before.error_name(), Some("SpaceNotFound"));
    assert_eq!(setup.create_space(SPACE_TYPE, KEY).await, uri);
    let policy = setup
        .get("com.atproto.space.getSpace", &[("space", &uri)])
        .await
        .ok();
    for flag in [
        "publicRead",
        "publicWrite",
        "publishPolicy",
        "publishMembers",
    ] {
        assert_eq!(policy["policy"][flag], false);
    }
    let catalog = json!({"$type": COLLECTION, "catalog": {"crate": {
        "title":"Projects", "members":[identity.did], "revision":1, "streams":{}
    }}});
    setup
        .create_record(&uri, COLLECTION, Some("catalog"), catalog.clone())
        .await
        .err(403, "ScopeMissingError");
    let board_scope = format!(
        "space:{SPACE_TYPE}?authority={}&skey={KEY}&action=read&action=read_self&action=create&collection={COLLECTION}",
        identity.did
    );
    let board = SpaceClient::for_account(
        &pds,
        &identity.did,
        &identity.handle,
        &identity.session_jwt,
        &board_scope,
    )
    .await;
    board.post("com.atproto.space.createSpace", json!({
        "spaceType": SPACE_TYPE, "skey":"other", "policy":{"$type":"com.atproto.memberspace.policy"}
    })).await.err(403, "ScopeMissingError");
    board
        .create_record(&uri, COLLECTION, Some("catalog"), catalog.clone())
        .await
        .ok();
    let duplicate = board
        .create_record(&uri, COLLECTION, Some("catalog"), catalog.clone())
        .await;
    assert!(!duplicate.is_ok());
    let readback = board
        .get(
            "com.atproto.space.getRecord",
            &[
                ("space", &uri),
                ("repo", &identity.did),
                ("collection", COLLECTION),
                ("rkey", "catalog"),
            ],
        )
        .await
        .ok();
    assert_eq!(readback["value"], catalog);
    eprintln!(
        "Disposable owner setup scopes, exact private policy, create-only catalog and retry verified."
    );
}
