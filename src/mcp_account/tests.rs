use super::*;
use std::sync::Mutex;

use atrium_xrpc::{
    HttpClient,
    http::{Request, Response},
};
use axum::{
    body::{Body, to_bytes},
    http::StatusCode,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, ReadHalf, WriteHalf};
use tower::ServiceExt as _;

const DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";
const SPACE: &str = "at:space/did:plc:abcdefghijklmnopqrstuvwx/social.crate.planner.notebook/self";
const GOAL: &str = "social.crate.planner.goal";
const TOKEN: [u8; 64] = [b'a'; 64];
const LEGACY_SPACE: &str =
    "at://did:plc:abcdefghijklmnopqrstuvwx/space/social.crate.planner.notebook/self";
const POLICY: &str = "com.atproto.personalspace.policy";

#[derive(Default)]
pub(crate) struct MemoryPds(Mutex<Repo>);

#[derive(Default)]
struct Repo {
    installed: bool,
    did: Option<String>,
    space_key: Option<String>,
    legacy: bool,
    records: std::collections::BTreeMap<(String, String), Value>,
    calls: usize,
    create_attempts: usize,
    space_create_attempts: usize,
    fail_after_create: Option<String>,
    create_receipt: Option<Value>,
}

impl XrpcClient for MemoryPds {
    fn base_uri(&self) -> String {
        "https://pds.example".into()
    }
}

impl HttpClient for MemoryPds {
    async fn send_http(
        &self,
        request: Request<Vec<u8>>,
    ) -> Result<Response<Vec<u8>>, Box<dyn std::error::Error + Send + Sync>> {
        let mut repo = self.0.lock().unwrap();
        repo.calls += 1;
        let url = url::Url::parse(&request.uri().to_string())?;
        let query: std::collections::BTreeMap<_, _> = url.query_pairs().collect();
        let space_key = repo.space_key.as_deref().unwrap_or("self");
        let did = repo.did.clone().unwrap_or_else(|| DID.into());
        let space = format!("at:space/{did}/social.crate.planner.notebook/{space_key}");
        let mut status = 200;
        let result = match url.path().rsplit('.').next().unwrap() {
            "createSpace" => {
                let body: Value = serde_json::from_slice(request.body())?;
                assert_eq!(body["spaceType"], "social.crate.planner.notebook");
                assert_eq!(body["skey"], space_key);
                assert_eq!(body["policy"]["$type"], POLICY);
                repo.space_create_attempts += 1;
                if repo.installed {
                    status = 400;
                    json!({"error":"SpaceAlreadyExists"})
                } else {
                    repo.installed = true;
                    json!({"space": if repo.legacy { LEGACY_SPACE } else { &space }})
                }
            }
            "getSpace" => {
                if repo.legacy && query["space"] == space {
                    status = 400;
                    json!({"error":"InvalidRequest"})
                } else {
                    let expected = if repo.legacy { LEGACY_SPACE } else { &space };
                    assert_eq!(query["space"], expected);
                    if repo.installed {
                        json!({"space":expected,"policy":{"$type":POLICY}})
                    } else {
                        status = 400;
                        json!({"error":"SpaceNotFound"})
                    }
                }
            }
            "createRecord" => {
                repo.create_attempts += 1;
                let body: Value = serde_json::from_slice(request.body())?;
                assert_eq!(body["space"], space);
                assert_eq!(body["repo"], did);
                let collection = body["collection"].as_str().unwrap();
                let key = body["rkey"].as_str().unwrap_or("synthetic");
                if let std::collections::btree_map::Entry::Vacant(entry) =
                    repo.records.entry((collection.into(), key.into()))
                {
                    entry.insert(body["record"].clone());
                    if repo.fail_after_create.as_deref() == Some(key) {
                        repo.fail_after_create = None;
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::ConnectionReset,
                            "fixture lost the response",
                        )
                        .into());
                    }
                    repo.create_receipt.take().unwrap_or_else(|| json!({"uri":format!("{space}/{did}/{collection}/{key}"),"cid":"fixture"}))
                } else {
                    status = 400;
                    json!({"error":"RecordAlreadyExists"})
                }
            }
            "getRecord" => {
                assert_eq!(query["repo"], did);
                assert_eq!(query["space"], space);
                let collection = query["collection"].as_ref();
                let key = query["rkey"].as_ref();
                match repo.records.get(&(collection.into(), key.into())) {
                    Some(value) => {
                        json!({"uri":format!("{space}/{did}/{collection}/{key}"), "value":value, "cid":"fixture"})
                    }
                    None => {
                        status = 400;
                        json!({"error":"RecordNotFound"})
                    }
                }
            }
            "deleteRecord" => {
                let body: Value = serde_json::from_slice(request.body())?;
                assert_eq!(body["space"], space);
                assert_eq!(body["repo"], did);
                let key = (
                    body["collection"].as_str().unwrap().into(),
                    body["rkey"].as_str().unwrap().into(),
                );
                if repo.records.remove(&key).is_none() {
                    status = 404;
                    json!({"error":"RecordNotFound"})
                } else {
                    json!({})
                }
            }
            "applyWrites" => {
                let body: Value = serde_json::from_slice(request.body())?;
                assert_eq!(body["repo"], did);
                assert_eq!(body["space"], space);
                let operation = &body["writes"][0];
                let key = (
                    operation["collection"].as_str().unwrap().into(),
                    operation["rkey"].as_str().unwrap().into(),
                );
                *repo.records.get_mut(&key).expect("update target exists") =
                    operation["value"].clone();
                json!({"results":[]})
            }
            "listRecords" => {
                assert_eq!(query["repo"], did);
                assert_eq!(query["space"], space);
                let collection = query["collection"].as_ref();
                let records: Vec<_> = repo.records.iter().filter(|((id, _), _)| id == collection)
                    .map(|((_, key), value)| json!({"collection":collection, "rkey":key, "value":value})).collect();
                if collection == GOAL && !records.is_empty() && !query.contains_key("cursor") {
                    json!({"records":[], "cursor":"fixture-page-2"})
                } else {
                    json!({"records":records})
                }
            }
            method => panic!("unexpected PDS method {method}"),
        };
        Ok(Response::builder()
            .status(status)
            .header("content-type", "application/json")
            .body(serde_json::to_vec(&result)?)?)
    }
}

pub(crate) fn fixture_backup_account<X: XrpcClient + Send + Sync + 'static>(
    pds: X,
    write_collections: BTreeSet<String>,
) -> Result<AccountServer<X>, String> {
    let package =
        TemplatePackage::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("templates/planner"))?;
    AccountServer::from_package(package, DID.into(), write_collections, pds, false)
}

impl MemoryPds {
    pub(crate) fn for_owner(did: &str, space_key: &str) -> Self {
        Self(Mutex::new(Repo {
            did: Some(did.into()),
            space_key: Some(space_key.into()),
            ..Repo::default()
        }))
    }

    pub(crate) fn space_create_attempts(&self) -> usize {
        self.0.lock().unwrap().space_create_attempts
    }

    pub(crate) fn create_attempts(&self) -> usize {
        self.0.lock().unwrap().create_attempts
    }

    pub(crate) fn call_count(&self) -> usize {
        self.0.lock().unwrap().calls
    }

    pub(crate) fn set_space_key(&self, key: &str) {
        self.0.lock().unwrap().space_key = Some(key.into());
    }

    pub(crate) fn set_create_receipt(&self, receipt: Value) {
        self.0.lock().unwrap().create_receipt = Some(receipt);
    }

    pub(crate) fn seed_synthetic_backup(&self, collection: &str, key: &str, value: Value) {
        let mut repo = self.0.lock().unwrap();
        repo.installed = true;
        repo.records.insert((collection.into(), key.into()), value);
    }

    pub(crate) fn clear_synthetic_backup(&self) {
        self.0.lock().unwrap().records.clear();
    }
}

fn server() -> AccountServer<MemoryPds> {
    server_with_fresh_mode(false)
}

fn server_with_fresh_mode(fresh: bool) -> AccountServer<MemoryPds> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("templates/planner");
    AccountServer::from_package(
        TemplatePackage::load(&root).unwrap(),
        DID.into(),
        BTreeSet::from([GOAL.into()]),
        MemoryPds::default(),
        fresh,
    )
    .unwrap()
}

struct Client {
    read: BufReader<ReadHalf<DuplexStream>>,
    write: WriteHalf<DuplexStream>,
    id: u32,
}

impl Client {
    async fn send(&mut self, message: Value) {
        self.write
            .write_all(format!("{message}\n").as_bytes())
            .await
            .unwrap();
    }

    async fn call(&mut self, method: &str, params: Value) -> Value {
        self.id += 1;
        self.send(json!({"jsonrpc":"2.0","id":self.id,"method":method,"params":params}))
            .await;
        let mut line = String::new();
        assert!(self.read.read_line(&mut line).await.unwrap() > 0, "MCP EOF");
        let message: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(message["id"], self.id);
        assert!(message.get("error").is_none(), "{message}");
        message["result"].clone()
    }

    async fn tool(&mut self, name: &str, arguments: Value) -> Value {
        self.call("tools/call", json!({"name":name,"arguments":arguments}))
            .await
    }
}

fn initialization() -> Value {
    json!({"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}})
}

#[tokio::test]
async fn fresh_stdio_client_installs_writes_and_exports_with_operator_scope() {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let service = server();
        let (peer, transport) = tokio::io::duplex(65536);
        let serving = tokio::spawn({
            let service = service.clone();
            async move {
                service
                    .serve(tokio::io::split(transport))
                    .await
                    .unwrap()
                    .waiting()
                    .await
                    .unwrap();
            }
        });
        let (read, write) = tokio::io::split(peer);
        let mut client = Client {
            read: BufReader::new(read),
            write,
            id: 0,
        };
        let init = client.call("initialize", initialization()).await;
        assert!(
            init["instructions"]
                .as_str()
                .unwrap()
                .contains("export_space")
        );
        client
            .send(json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
            .await;
        let describe = client
            .tool("describe_template", json!({"id":"planner"}))
            .await;
        let example =
            describe["structuredContent"]["manifest"]["collections"][GOAL]["examples"][0].clone();
        assert_eq!(example["$type"], GOAL);
        assert_eq!(
            client
                .tool("install_template", json!({"id":"planner"}))
                .await["structuredContent"]["space"],
            SPACE
        );

        let calls = service.0.pds.0.lock().unwrap().calls;
        for args in [
            json!({"id":"planner","collection":GOAL,"record":{"$type":GOAL}}),
            json!({"id":"planner","collection":"social.crate.planner.note","record":example}),
            json!({"id":"planner","collection":"social.crate.planner.routine","record":example}),
            json!({"id":"planner","collection":GOAL,"record":example,"did":"did:plc:other"}),
            json!({"id":"other","collection":GOAL,"record":example}),
        ] {
            assert_eq!(client.tool("create_record", args).await["isError"], true);
        }
        assert_eq!(service.0.pds.0.lock().unwrap().calls, calls);

        let record = client
            .tool(
                "create_record",
                json!({"id":"planner","collection":GOAL,"record":example}),
            )
            .await;
        assert!(
            record["structuredContent"]["uri"]
                .as_str()
                .unwrap()
                .ends_with("/synthetic")
        );
        let export = client.tool("export_space", json!({"id":"planner"})).await;
        let backup = &export["structuredContent"];
        assert_eq!(backup["formatVersion"], 1);
        assert_eq!(backup["space"], SPACE);
        for collection in [planner::TASK, planner::DAY, planner::MEETING_NOTE] {
            assert_eq!(backup["collections"][collection], json!([]));
        }
        assert_eq!(
            backup["collections"][GOAL],
            json!([{"rkey":"synthetic","value":example}])
        );
        drop(client);
        serving.await.unwrap();
    })
    .await
    .expect("bounded MCP test");
}

fn http_request(
    method: &str,
    parameters: Value,
    token: Option<&[u8]>,
    session: Option<&str>,
    origin: Option<&str>,
) -> axum::http::Request<Body> {
    let mut request = axum::http::Request::post("/mcp")
        .header("host", "127.0.0.1:3000")
        .header("accept", "application/json, text/event-stream")
        .header("content-type", "application/json");
    if let Some(token) = token {
        request = request.header(
            "authorization",
            format!("Bearer {}", std::str::from_utf8(token).unwrap()),
        );
    }
    if let Some(session) = session {
        request = request
            .header("mcp-session-id", session)
            .header("mcp-protocol-version", "2025-11-25");
    }
    if let Some(origin) = origin {
        request = request.header("origin", origin);
    }
    let mut body = json!({"jsonrpc":"2.0","method":method,"params":parameters});
    if !method.starts_with("notifications/") {
        body["id"] = json!(1);
    }
    request.body(Body::from(body.to_string())).unwrap()
}

#[tokio::test]
async fn streamable_http_requires_bound_bearer_on_every_request() {
    let service = server();
    let router = crate::mcp_http::router(service.clone(), TOKEN);
    let bad = [b'b'; 64];
    for token in [None, Some(bad.as_slice())] {
        let response = router
            .clone()
            .oneshot(http_request(
                "initialize",
                initialization(),
                token,
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    let response = router
        .clone()
        .oneshot(http_request(
            "initialize",
            initialization(),
            Some(&TOKEN),
            None,
            Some("https://unknown.example"),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let initialized = router
        .clone()
        .oneshot(http_request(
            "initialize",
            initialization(),
            Some(&TOKEN),
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(initialized.status(), StatusCode::OK);
    let session = initialized.headers()["mcp-session-id"]
        .to_str()
        .unwrap()
        .to_owned();
    let body = to_bytes(initialized.into_body(), 65536).await.unwrap();
    assert!(String::from_utf8_lossy(&body).contains("export_space"));
    let params = json!({"name":"install_template","arguments":{"id":"planner"}});
    let refused = router
        .clone()
        .oneshot(http_request(
            "tools/call",
            params.clone(),
            None,
            Some(&session),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(service.0.pds.0.lock().unwrap().calls, 0);
    let notification = router
        .clone()
        .oneshot(http_request(
            "notifications/initialized",
            json!({}),
            Some(&TOKEN),
            Some(&session),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(notification.status(), StatusCode::ACCEPTED);
    let installed = router
        .oneshot(http_request(
            "tools/call",
            params,
            Some(&TOKEN),
            Some(&session),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(installed.status(), StatusCode::OK);
    let body = to_bytes(installed.into_body(), 65536).await.unwrap();
    assert!(String::from_utf8_lossy(&body).contains(SPACE));
}

#[tokio::test]
async fn account_stdio_uses_checked_snapshot_and_reports_negotiated_install_uri() {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("templates/planner");
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("lexicons")).unwrap();
    for file in ["template.json", "AGENT.md"] {
        std::fs::copy(source.join(file), root.path().join(file)).unwrap();
    }
    for file in std::fs::read_dir(source.join("lexicons")).unwrap() {
        let file = file.unwrap();
        std::fs::copy(
            file.path(),
            root.path().join("lexicons").join(file.file_name()),
        )
        .unwrap();
    }
    let package = TemplatePackage::load(root.path()).unwrap();
    let guide = package.files()["AGENT.md"].clone();
    std::fs::write(root.path().join("AGENT.md"), "changed after validation").unwrap();
    let pds = MemoryPds(Mutex::new(Repo {
        legacy: true,
        ..Default::default()
    }));
    let server = AccountServer::from_package(
        package,
        DID.into(),
        BTreeSet::from([GOAL.into()]),
        pds,
        false,
    )
    .unwrap();
    let (peer, transport) = tokio::io::duplex(65536);
    let serving = tokio::spawn(async move {
        server
            .serve(tokio::io::split(transport))
            .await
            .unwrap()
            .waiting()
            .await
            .unwrap();
    });
    let (read, write) = tokio::io::split(peer);
    let mut client = Client {
        read: BufReader::new(read),
        write,
        id: 0,
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        client.call("initialize", initialization()).await;
        client
            .send(json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
            .await;
        let content = client
            .call(
                "resources/read",
                json!({"uri":"space-templates://planner/AGENT.md"}),
            )
            .await;
        assert_eq!(content["contents"][0]["text"], guide);
        let receipt = client
            .tool("install_template", json!({"id":"planner"}))
            .await;
        assert_eq!(
            receipt["structuredContent"],
            json!({"space":LEGACY_SPACE,"canonicalSpace":SPACE})
        );
        drop(client);
        serving.await.unwrap();
    })
    .await
    .expect("bounded MCP test");
}

pub(crate) async fn invoke<X: XrpcClient + Send + Sync + 'static>(
    service: &AccountServer<X>,
    tool: &str,
    args: Value,
) -> Result<Value, String> {
    service
        .account_tool(tool, Some(args.as_object().unwrap().clone()))
        .await
}

fn example(service: &AccountServer<MemoryPds>, collection: &str) -> Value {
    json!(service.0.package.manifest().collections[collection].examples[0])
}

async fn create(
    service: &AccountServer<MemoryPds>,
    collection: &str,
    key: &str,
    value: Value,
) -> Result<Value, String> {
    invoke(
        service,
        "create_record",
        json!({"id":"planner","collection":collection,"rkey":key,"record":value}),
    )
    .await
}

async fn ritual(service: &AccountServer<MemoryPds>, ritual: &str, period: &str) -> Value {
    invoke(
        service,
        "planner_context",
        json!({"id":"planner","ritual":ritual,"period":period}),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn planner_rituals_resume_link_and_round_trip() {
    let mut service = server();
    let account = Arc::get_mut(&mut service.0).unwrap();
    account.write_collections = account
        .package
        .manifest()
        .collections
        .keys()
        .cloned()
        .collect();
    invoke(&service, "install_template", json!({"id":"planner"}))
        .await
        .unwrap();

    // The saved artifacts and checkpoints are only in the PDS, so a fresh
    // reader sees progress even after the first ritual session stops.
    let checkpoint =
        |step| json!({"$type":planner::CHECKPOINT,"year":2027,"path":"short","step":step});
    assert_eq!(
        ritual(&service, "annual-realign", "2027").await["progress"]["next"],
        "checkin"
    );
    assert!(
        create(
            &service,
            planner::CHECKPOINT,
            "2027-compass",
            checkpoint("compass")
        )
        .await
        .is_err()
    );
    let checkin = "social.crate.planner.checkin";
    create(
        &service,
        checkin,
        "3jzfcijpj2z2a",
        example(&service, checkin),
    )
    .await
    .unwrap();
    create(
        &service,
        planner::CHECKPOINT,
        "2027-checkin",
        checkpoint("checkin"),
    )
    .await
    .unwrap();
    let resumed = service.clone();
    let context = ritual(&resumed, "annual-realign", "2027").await;
    assert_eq!(context["progress"]["completed"], json!(["checkin"]));
    assert_eq!(context["progress"]["next"], "compass");
    let baseline = example(&resumed, planner::COMPASS);
    create(
        &resumed,
        planner::COMPASS,
        "3jzfcijpj2z2b",
        baseline.clone(),
    )
    .await
    .unwrap();
    create(
        &resumed,
        planner::CHECKPOINT,
        "2027-compass",
        checkpoint("compass"),
    )
    .await
    .unwrap();
    let intentions = "social.crate.planner.intentions";
    create(&resumed, intentions, "2027", example(&resumed, intentions))
        .await
        .unwrap();
    create(
        &resumed,
        planner::CHECKPOINT,
        "2027-intentions",
        checkpoint("intentions"),
    )
    .await
    .unwrap();
    assert!(ritual(&resumed, "annual-realign", "2027").await["progress"]["next"].is_null());

    let annual_key = "3jzfcijpj2z2c";
    let monthly_key = "3jzfcijpj2z2d";
    let weekly_key = "3jzfcijpj2z2e";
    let annual = example(&service, GOAL);
    create(&service, GOAL, annual_key, annual.clone())
        .await
        .unwrap();
    let monthly_input = ritual(&service, "monthly-goals", "2027-01").await;
    assert_eq!(monthly_input["goals"][0]["rkey"], annual_key);
    let mut monthly = annual.clone();
    monthly["horizon"] = json!("monthly");
    monthly["period"] = json!("2027-01");
    monthly["parentGoal"] = json!(annual_key);
    create(&service, GOAL, monthly_key, monthly.clone())
        .await
        .unwrap();

    let weekly_input = ritual(&service, "weekly-review", "2027-W02").await;
    assert!(
        weekly_input["goals"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["rkey"] == monthly_key)
    );
    let mut weekly = monthly.clone();
    weekly["horizon"] = json!("weekly");
    weekly["period"] = json!("2027-W02");
    assert!(
        create(&service, GOAL, weekly_key, weekly.clone())
            .await
            .is_err()
    );
    weekly["parentGoal"] = json!(monthly_key);
    create(&service, GOAL, weekly_key, weekly.clone())
        .await
        .unwrap();
    let reflection = example(&service, planner::REFLECTION);
    create(&service, planner::REFLECTION, "3jzfcijpj2z2f", reflection)
        .await
        .unwrap();
    assert_eq!(
        ritual(&service, "monthly-goals", "2027-01").await["weeklyReflections"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let mut previous_compass = baseline.clone();
    previous_compass["period"] = json!("2027-Q1");
    create(
        &service,
        planner::COMPASS,
        "3jzfcijpj2z2g",
        previous_compass,
    )
    .await
    .unwrap();

    let first_compass = ritual(&service, "quarterly-compass", "2027-Q2").await;
    assert!(first_compass.get("compassHistory").is_none());
    let mut new_compass = baseline;
    new_compass["period"] = json!("2027-Q2");
    let new_compass_key = "3jzfcijpj2z2h";
    create(&service, planner::COMPASS, new_compass_key, new_compass)
        .await
        .unwrap();
    let compared = invoke(&service, "planner_context", json!({
        "id":"planner","ritual":"quarterly-compass","period":"2027-Q2","freshCompass":new_compass_key,
    })).await.unwrap();
    let comparisons = compared["compassHistory"].as_array().unwrap();
    assert_eq!(comparisons.len(), 1);
    assert_eq!(comparisons[0]["rkey"], "3jzfcijpj2z2b");
    weekly["status"] = json!("released");
    invoke(
        &service,
        "update_record",
        json!({"id":"planner","collection":GOAL,"rkey":weekly_key,"record":weekly}),
    )
    .await
    .unwrap();

    let backup = invoke(&service, "export_space", json!({"id":"planner"}))
        .await
        .unwrap();
    let markdown = invoke(
        &service,
        "export_space",
        json!({"id":"planner","format":"markdown"}),
    )
    .await
    .unwrap();
    let text = markdown["markdown"].as_str().unwrap();
    assert!(
        text.contains("released")
            && text.contains("parentGoal")
            && text.contains(monthly_key)
            && text.contains("What worked")
    );
    let count: usize = backup["collections"]
        .as_object()
        .unwrap()
        .values()
        .map(|rows| rows.as_array().unwrap().len())
        .sum();

    // Restore into a test server with the same account and installed space.
    let mut restored = server();
    let account = Arc::get_mut(&mut restored.0).unwrap();
    account.write_collections = account
        .package
        .manifest()
        .collections
        .keys()
        .cloned()
        .collect();
    invoke(&restored, "install_template", json!({"id":"planner"}))
        .await
        .unwrap();
    let import = json!({"id":"planner","backup":backup});
    assert_eq!(
        invoke(&restored, "import_space", import.clone())
            .await
            .unwrap(),
        json!({"created":count,"unchanged":0})
    );
    assert_eq!(
        invoke(&restored, "import_space", import.clone())
            .await
            .unwrap(),
        json!({"created":0,"unchanged":count})
    );
    let mut conflicting = import.clone();
    conflicting["backup"]["collections"][GOAL][0]["value"]["title"] = json!("Different text");
    assert!(
        invoke(&restored, "import_space", conflicting)
            .await
            .unwrap_err()
            .contains("conflict")
    );
    let mut wrong_account = import;
    wrong_account["backup"]["space"] =
        json!("at:space/did:plc:other/social.crate.planner.notebook/self");
    assert!(
        invoke(&restored, "import_space", wrong_account)
            .await
            .unwrap_err()
            .contains("account")
    );
    assert_eq!(
        invoke(&restored, "export_space", json!({"id":"planner"}))
            .await
            .unwrap(),
        backup
    );
}

#[tokio::test]
async fn fresh_space_preflight_only_accepts_an_explicit_absence() {
    let server = server();
    let space = server.personal("planner").unwrap();
    space.require_uninstalled(&server.0.pds).await.unwrap();
    assert_eq!(server.0.pds.0.lock().unwrap().calls, 1);
    server.0.pds.0.lock().unwrap().legacy = true;
    space.require_uninstalled(&server.0.pds).await.unwrap();
    {
        let mut repo = server.0.pds.0.lock().unwrap();
        assert_eq!(repo.calls, 3);
        assert!(repo.records.is_empty());
        repo.installed = true;
    }
    let error = space.require_uninstalled(&server.0.pds).await.unwrap_err();
    assert!(error.contains("already has the template space"), "{error}");
    assert_eq!(server.0.pds.0.lock().unwrap().calls, 5);
}

#[tokio::test]
async fn import_recovers_after_the_pds_commits_but_loses_the_response() {
    let service = server();
    let annual = example(&service, GOAL);
    let annual_key = "3jzfcijpj2z2a";
    let monthly_key = "3jzfcijpj2z2b";
    let mut monthly = annual.clone();
    monthly["horizon"] = json!("monthly");
    monthly["period"] = json!("2027-01");
    monthly["parentGoal"] = json!(annual_key);
    let backup = json!({"id":"planner","backup":{
        "formatVersion":1,"template":"planner","space":SPACE,
        "collections":{GOAL:[
            {"rkey":monthly_key,"value":monthly},
            {"rkey":annual_key,"value":annual}
        ]}
    }});
    invoke(&service, "install_template", json!({"id":"planner"}))
        .await
        .unwrap();
    service.0.pds.0.lock().unwrap().fail_after_create = Some(annual_key.into());

    assert!(
        invoke(&service, "import_space", backup.clone())
            .await
            .is_err()
    );
    let after_failure = invoke(&service, "export_space", json!({"id":"planner"}))
        .await
        .unwrap();
    assert_eq!(
        after_failure["collections"][GOAL],
        json!([{"rkey":annual_key,"value":annual}])
    );
    let restored = invoke(&service, "import_space", backup.clone())
        .await
        .unwrap();
    assert_eq!(restored, json!({"created":1,"unchanged":1}));
    let repeated = invoke(&service, "import_space", backup).await.unwrap();
    assert_eq!(repeated, json!({"created":0,"unchanged":2}));
}

#[tokio::test]
async fn empty_restore_requires_an_installed_space() {
    let service = server();
    let backup = json!({"id":"planner","backup":{
        "formatVersion":1, "template":"planner", "space":SPACE, "collections":{GOAL:[]}
    }});
    let error = invoke(&service, "import_space", backup.clone())
        .await
        .unwrap_err();
    assert!(error.contains("SpaceNotFound"), "{error}");
    invoke(&service, "install_template", json!({"id":"planner"}))
        .await
        .unwrap();
    assert_eq!(
        invoke(&service, "import_space", backup).await.unwrap(),
        json!({"created":0,"unchanged":0})
    );
}

#[tokio::test]
async fn fresh_space_refuses_a_concurrent_create_before_any_record_access() {
    let service = server_with_fresh_mode(true);
    service
        .personal("planner")
        .unwrap()
        .require_uninstalled(&service.0.pds)
        .await
        .unwrap();
    service.0.pds.0.lock().unwrap().installed = true;

    for name in [
        "export_space",
        "install_template",
        "export_space",
        "install_template",
    ] {
        let result = invoke(&service, name, json!({"id":"planner"})).await;
        assert!(result.is_err(), "{name} unexpectedly succeeded");
    }
    let repo = service.0.pds.0.lock().unwrap();
    assert_eq!(repo.calls, 2, "one preflight and one rejected create only");
    assert!(repo.records.is_empty());
}

#[tokio::test]
async fn fresh_space_allows_record_access_only_after_its_install() {
    let service = server_with_fresh_mode(true);
    service
        .personal("planner")
        .unwrap()
        .require_uninstalled(&service.0.pds)
        .await
        .unwrap();
    assert!(
        invoke(&service, "export_space", json!({"id":"planner"}))
            .await
            .is_err()
    );
    invoke(&service, "install_template", json!({"id":"planner"}))
        .await
        .unwrap();
    assert_eq!(
        invoke(&service, "export_space", json!({"id":"planner"}))
            .await
            .unwrap()["space"],
        SPACE
    );
}

fn realign_fixture() -> Value {
    serde_json::from_str(include_str!(
        "../../tests/fixtures/realign/browser-state.json"
    ))
    .unwrap()
}

fn realign_server() -> AccountServer<MemoryPds> {
    let mut service = server();
    let account = Arc::get_mut(&mut service.0).unwrap();
    account.write_collections = account
        .package
        .manifest()
        .collections
        .keys()
        .cloned()
        .collect();
    service
}

async fn ui(
    router: &axum::Router,
    method: &str,
    path: &str,
    authenticated: bool,
    value: Option<Value>,
) -> (StatusCode, Value) {
    let mut request = axum::http::Request::builder()
        .method(method)
        .uri(path)
        .header("host", "127.0.0.1:3000");
    if authenticated {
        request = request.header(
            "authorization",
            format!("Bearer {}", std::str::from_utf8(&TOKEN).unwrap()),
        );
    }
    let body = match value {
        Some(value) => {
            request = request.header("content-type", "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    let response = router
        .clone()
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 2 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or_default())
}

#[tokio::test]
async fn browser_weekly_review_is_idempotent_and_visible_to_planner_tools() {
    let service = realign_server();
    let router = crate::mcp_http::realign_router(service.clone(), TOKEN);
    let path = "/realign/api/weekly-review";
    let mut review = json!({
        "period":"2025-W01", "wins":"  Finished a draft  ",
        "worked":"", "challenges":"", "lessons":"", "adjustments":""
    });

    assert_eq!(
        ui(&router, "POST", path, false, Some(review.clone()))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    review["period"] = json!("2025-W53");
    assert_eq!(
        ui(&router, "POST", path, true, Some(review.clone()))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    review["period"] = json!("2025-W01");
    assert_eq!(
        ui(&router, "POST", "/realign/api/install", true, None)
            .await
            .0,
        StatusCode::OK
    );
    let (status, first) = ui(&router, "POST", path, true, Some(review.clone())).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(
        ui(&router, "POST", path, true, Some(review)).await,
        (status, first)
    );
    assert_eq!(
        ui(
            &router,
            "GET",
            "/realign/api/weekly-review/2025-W01",
            false,
            None
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        ui(
            &router,
            "GET",
            "/realign/api/weekly-review/2025-W02",
            true,
            None
        )
        .await,
        (StatusCode::OK, json!({"reflections":[]}))
    );
    assert_eq!(
        ui(
            &router,
            "GET",
            "/realign/api/weekly-review/2025-W01",
            true,
            None
        )
        .await,
        (
            StatusCode::OK,
            json!({"reflections":[[{"prompt":"What went well?","answer":"Finished a draft"}]]})
        )
    );
    let context = invoke(
        &service,
        "planner_context",
        json!({"id":"planner","ritual":"monthly-goals","period":"2025-01"}),
    )
    .await
    .unwrap();
    assert_eq!(
        context["weeklyReflections"],
        json!([{
            "$type": "social.crate.planner.reflection",
            "year": 2025, "period": "2025-W01", "ritual": "weekly",
            "answers": [{"prompt":"What went well?","answer":"Finished a draft"}]
        }])
    );
}

#[tokio::test]
#[ignore = "requires Node.js, Playwright and a local Chromium installation"]
async fn planner_weekly_browser_journey() {
    tokio::time::timeout(std::time::Duration::from_secs(45), async {
        let service = realign_server();
        let (peer, transport) = tokio::io::duplex(65536);
        let agent_service = service.clone();
        let agent = tokio::spawn(async move {
            agent_service
                .serve(tokio::io::split(transport))
                .await
                .unwrap()
                .waiting()
                .await
                .unwrap();
        });
        let (read, write) = tokio::io::split(peer);
        let mut client = Client {
            read: BufReader::new(read),
            write,
            id: 0,
        };
        client.call("initialize", initialization()).await;
        client
            .send(json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
            .await;
        let installed = client
            .tool("install_template", json!({"id":"planner"}))
            .await;
        assert_ne!(installed["isError"], true, "{installed}");

        let reflection = |answer: &str| {
            json!({
                "$type":planner::REFLECTION,
                "year":2025, "period":"2025-W01", "ritual":"weekly",
                "answers":[{"prompt":"What went well?","answer":answer}],
            })
        };
        let agent_answer = reflection("Reflection saved by the agent");
        let created = client
            .tool(
                "create_record",
                json!({
                    "id":"planner", "collection":planner::REFLECTION, "record":agent_answer,
                }),
            )
            .await;
        assert_ne!(created["isError"], true, "{created}");
        let browser_answer = reflection("Reflection saved in Chrome");
        let key = planner::stable_record_key(
            format!("browser-weekly-review/v1/{browser_answer}").as_bytes(),
        );
        service.0.pds.0.lock().unwrap().fail_after_create = Some(key);
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let router = crate::mcp_http::realign_router(service, TOKEN);
        let server = tokio::spawn(async { axum::serve(listener, router).await.unwrap() });
        let script =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/realign/weekly-browser.cjs");
        let browser = tokio::task::spawn_blocking(move || {
            std::process::Command::new("node")
                .arg(script)
                .arg(origin)
                .arg(std::str::from_utf8(&TOKEN).unwrap())
                .status()
                .expect("run Node.js")
        })
        .await
        .unwrap();
        assert!(browser.success(), "Chrome journey failed");
        let monthly = client
            .tool(
                "planner_context",
                json!({
                    "id":"planner", "ritual":"monthly-goals", "period":"2025-01",
                }),
            )
            .await;
        let reflections = monthly["structuredContent"]["weeklyReflections"]
            .as_array()
            .expect("monthly reflection context");
        assert_eq!(reflections.len(), 2);
        assert!(reflections.contains(&agent_answer));
        assert!(reflections.contains(&browser_answer));

        server.abort();
        drop(client);
        agent.await.unwrap();
    })
    .await
    .expect("bounded Chrome journey");
}

#[tokio::test]
async fn realign_import_retries_and_preserves_original_browser_state() {
    let service = realign_server();
    let router = crate::mcp_http::realign_router(service.clone(), TOKEN);
    assert_eq!(
        ui(&router, "GET", "/realign/api", false, None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(service.0.pds.0.lock().unwrap().calls, 0);
    assert_eq!(
        ui(&router, "POST", "/realign/api/install", true, None)
            .await
            .0,
        StatusCode::OK
    );
    let state = realign_fixture();
    let planned = crate_projects::realign::backup(&state, SPACE).unwrap();
    let goal_key = planned["collections"][GOAL][0]["rkey"]
        .as_str()
        .unwrap()
        .to_owned();
    service.0.pds.0.lock().unwrap().fail_after_create = Some(goal_key);
    assert_eq!(
        ui(
            &router,
            "POST",
            "/realign/api/import",
            true,
            Some(state.clone())
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    let before = ui(&router, "GET", "/realign/api", true, None).await.1;
    assert_eq!(
        before["state"],
        json!({}),
        "draft is the last record to be created"
    );
    let (status, retried) = ui(
        &router,
        "POST",
        "/realign/api/import",
        true,
        Some(state.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{retried}");
    assert!(retried["created"].as_u64().unwrap() > 0 && retried["unchanged"].as_u64().unwrap() > 0);
    let (_, repeated) = ui(
        &router,
        "POST",
        "/realign/api/import",
        true,
        Some(state.clone()),
    )
    .await;
    assert_eq!(repeated["created"], 0);
    assert_eq!(repeated["unchanged"], 12);
    let stored = ui(&router, "GET", "/realign/api", true, None).await.1;
    assert_eq!(stored["state"], state);
    let mut changed = state.clone();
    changed["intent"]["word"] = json!("A different word");
    assert_eq!(
        ui(
            &router,
            "POST",
            "/realign/api/import",
            true,
            Some(changed.clone())
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        ui(
            &router,
            "PUT",
            "/realign/api",
            true,
            Some(json!({"state":changed,"revision":"stale"}))
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    let (status, saved) = ui(
        &router,
        "PUT",
        "/realign/api",
        true,
        Some(json!({"state":changed,"revision":stored["revision"]})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(
        ui(&router, "GET", "/realign/api", true, None).await.1["state"],
        changed
    );
}

#[tokio::test]
async fn realign_partial_draft_does_not_invent_scores_or_goal_links() {
    let service = realign_server();
    let router = crate::mcp_http::realign_router(service.clone(), TOKEN);
    ui(&router, "POST", "/realign/api/install", true, None).await;
    let state = json!({"compass":{"fun":{"now":6,"goal":null}}, "focus":["fun"],
        "intent":{"meaning":"A draft without a selected word"}, "routines":[{"intent":"Unfinished"}]});
    let (status, receipt) = ui(
        &router,
        "POST",
        "/realign/api/import",
        true,
        Some(state.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    assert_eq!(receipt["created"], 1);
    assert_eq!(
        ui(&router, "GET", "/realign/api", true, None).await.1["state"],
        state
    );
}

#[tokio::test]
async fn realign_invalid_compass_scores_do_not_replace_draft() {
    let service = realign_server();
    let router = crate::mcp_http::realign_router(service.clone(), TOKEN);
    ui(&router, "POST", "/realign/api/install", true, None).await;

    let state = json!({"compass":{
        "fun":{"now":1,"goal":10,"note":"Keep this note","extra":{"label":"Keep this field"}},
        "work":{"now":null,"goal":""},
        "health":{"goal":" "},
        "futureArea":{"now":"unknown format"}
    }});
    let (status, saved) = ui(
        &router,
        "PUT",
        "/realign/api",
        true,
        Some(json!({"state":state,"revision":null})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");

    for value in [
        json!("7"),
        json!(0),
        json!(11),
        json!(4.5),
        json!(false),
        json!({}),
    ] {
        for field in ["now", "goal"] {
            let mut malformed = state.clone();
            malformed["compass"]["fun"][field] = value.clone();
            for (method, path, body) in [
                ("POST", "/realign/api/import", malformed.clone()),
                (
                    "PUT",
                    "/realign/api",
                    json!({"state":malformed,"revision":saved["revision"]}),
                ),
            ] {
                let (status, response) = ui(&router, method, path, true, Some(body)).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
                assert!(
                    response["error"]
                        .as_str()
                        .unwrap()
                        .contains(&format!("compass.fun.{field}"))
                );
            }
        }
    }
    let (status, stored) = ui(&router, "GET", "/realign/api", true, None).await;
    assert_eq!(status, StatusCode::OK, "{stored}");
    assert_eq!(stored["state"], state);
    assert_eq!(stored["revision"], saved["revision"]);
    assert_eq!(service.0.pds.0.lock().unwrap().records.len(), 1);

    let mut old_state = state;
    old_state["compass"]["fun"]["now"] = json!("7");
    use crate_projects::realign::{DRAFT, KEY};
    service.0.pds.0.lock().unwrap().records.insert(
        (DRAFT.into(), KEY.into()),
        json!({"$type":DRAFT,"year":2027,"stateJson":old_state.to_string()}),
    );
    let (status, response) = ui(&router, "GET", "/realign/api", true, None).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{response}");
    assert!(response.get("state").is_none());
    let repo = service.0.pds.0.lock().unwrap();
    assert_eq!(
        repo.records[&(DRAFT.into(), KEY.into())]["stateJson"],
        old_state.to_string()
    );
}

#[tokio::test]
async fn read_only_backup_restores_exactly_with_a_separate_write_grant() {
    let source = server();
    let goal = example(&source, GOAL);
    let key = "3jzfcijpj2z2a";
    invoke(&source, "install_template", json!({"id":"planner"}))
        .await
        .unwrap();
    invoke(
        &source,
        "create_record",
        json!({"id":"planner","collection":GOAL,"rkey":key,"record":goal}),
    )
    .await
    .unwrap();
    let readonly = AccountServer::from_package(
        TemplatePackage::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("templates/planner"))
            .unwrap(),
        DID.into(),
        BTreeSet::new(),
        MemoryPds::default(),
        false,
    )
    .unwrap();
    {
        let mut repo = readonly.0.pds.0.lock().unwrap();
        repo.installed = true;
        repo.records = source.0.pds.0.lock().unwrap().records.clone();
    }
    let personal = readonly.personal("planner").unwrap();
    assert_eq!(
        personal.scope(false, None).unwrap(),
        "space:social.crate.planner.notebook?skey=self&action=read_self"
    );
    let target = json!({"id":"planner"});
    let backup = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let (peer, transport) = tokio::io::duplex(65536);
        let service = readonly.clone();
        let task = tokio::spawn(async move {
            service
                .serve(tokio::io::split(transport))
                .await
                .unwrap()
                .waiting()
                .await
                .unwrap();
        });
        let (read, write) = tokio::io::split(peer);
        let mut client = Client {
            read: BufReader::new(read),
            write,
            id: 0,
        };
        client.call("initialize", initialization()).await;
        client
            .send(json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
            .await;
        let tools = client.call("tools/list", json!({})).await;
        for name in [
            "install_template",
            "create_record",
            "update_record",
            "import_space",
        ] {
            assert!(
                !tools["tools"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|tool| tool["name"] == name)
            );
            let rejected = client.tool(name, target.clone()).await;
            assert_eq!(rejected["isError"], true);
            assert_eq!(
                rejected["content"][0]["text"],
                "this session only has consent to read the personal Space"
            );
        }
        assert_eq!(readonly.0.pds.0.lock().unwrap().calls, 0);
        let result = client.tool("export_space", target.clone()).await;
        task.abort();
        result["structuredContent"].clone()
    })
    .await
    .unwrap();

    assert_eq!(
        backup["collections"][GOAL],
        json!([{"rkey":key,"value":goal}])
    );
    let destination = server();
    invoke(&destination, "install_template", target.clone())
        .await
        .unwrap();
    let mut wrong_space = backup.clone();
    wrong_space["space"] = json!(SPACE.replace(DID, "did:plc:zyxwvutsrqponmlkjihgfedc"));
    let before = destination.0.pds.0.lock().unwrap().calls;
    assert!(
        invoke(
            &destination,
            "import_space",
            json!({"id":"planner","backup":wrong_space})
        )
        .await
        .is_err()
    );
    assert_eq!(destination.0.pds.0.lock().unwrap().calls, before);
    let restore = json!({"id":"planner","backup":backup});
    assert_eq!(
        invoke(&destination, "import_space", restore.clone())
            .await
            .unwrap(),
        json!({"created":1,"unchanged":0})
    );
    assert_eq!(
        invoke(&destination, "export_space", target).await.unwrap(),
        backup
    );
    assert_eq!(
        invoke(&destination, "import_space", restore).await.unwrap(),
        json!({"created":0,"unchanged":1})
    );
}

#[tokio::test]
#[ignore = "requires Node.js, Playwright and a local Chromium installation"]
async fn planner_today_browser_mcp_journey() {
    tokio::time::timeout(std::time::Duration::from_secs(40), async {
        let service = realign_server();
        let (peer, transport) = tokio::io::duplex(65536);
        let agent_service = service.clone();
        let agent = tokio::spawn(async move {
            agent_service
                .serve(tokio::io::split(transport))
                .await
                .unwrap()
                .waiting()
                .await
                .unwrap();
        });
        let (read, write) = tokio::io::split(peer);
        let mut client = Client {
            read: BufReader::new(read),
            write,
            id: 0,
        };
        client.call("initialize", initialization()).await;
        client.send(json!({"jsonrpc":"2.0","method":"notifications/initialized"})).await;
        assert_ne!(client.tool("install_template", json!({"id":"planner"})).await["isError"], true);
        let record = json!({"$type":planner::TASK,"title":"Task from MCP","plannedFor":"2027-01-01","status":"open"});
        let created = client.tool("planner_save_daily_change", json!({
            "collection":planner::TASK,"key":"3jzfcijpj2z2a","record":record
        })).await;
        assert_ne!(created["isError"], true, "{created}");
        let supplied = client.tool("planner_calendar_set", json!({
            "date":"2027-01-01","events":[{
                "id":"test-event","title":"Synthetic planning meeting",
                "start":"2027-01-01T09:00:00-08:00","end":"2027-01-01T09:30:00-08:00"
            }]
        })).await;
        assert_eq!(supplied["structuredContent"]["eventCount"], 1);
        let note = client.tool("create_record", json!({
            "id":"planner","collection":planner::MEETING_NOTE,
            "record":{"$type":planner::MEETING_NOTE,"date":"2027-01-01","eventId":"test-event",
                "title":"Synthetic meeting note","noteLink":"obsidian://open?vault=Fixture&file=Meeting"}
        })).await;
        assert_ne!(note["isError"], true, "{note}");
        let routine = client.tool("create_record", json!({
            "id":"planner","collection":"social.crate.planner.routine","rkey":"morning-walk",
            "record":{"$type":"social.crate.planner.routine","year":2027,
                "habit":"Morning walk","cadence":"daily","anchor":"After breakfast"}
        })).await;
        assert_ne!(routine["isError"], true);
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let router = crate::mcp_http::realign_router(service, TOKEN);
        let server = tokio::spawn(async { axum::serve(listener, router).await.unwrap() });
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/realign/today-browser.cjs");
        let chrome = tokio::task::spawn_blocking(move || {
            std::process::Command::new("node")
                .arg(script)
                .arg(origin)
                .arg(std::str::from_utf8(&TOKEN).unwrap())
                .status()
                .unwrap()
        }).await.unwrap();
        assert!(chrome.success());
        let result = client.tool("planner_daily_context", json!({"period":"2026-W53"})).await;
        let context = &result["structuredContent"];
        assert_eq!(context["days"][0]["value"]["wrapNote"], "Synthetic wrap");
        assert_eq!(context["days"][0]["value"]["priorityTasks"].as_array().unwrap().len(), 1);
        let tasks = context["tasks"].as_array().unwrap();
        assert!(tasks.iter().any(|task| task["value"]["title"] == "Task from MCP" && task["value"]["win"] == true));
        assert!(tasks.iter().any(|task| task["value"]["title"] == "Carry this task" && task["value"]["carryCount"] == 1));
        let backup = client.tool("export_space", json!({"id":"planner"})).await;
        let backup = &backup["structuredContent"];
        assert!(backup["collections"][planner::MEETING_NOTE].is_array());
        assert_eq!(backup["collections"][planner::CALENDAR_DAY][0]["value"]["events"][0]["title"], "Synthetic planning meeting");
        let result = client.tool("planner_context", json!({
            "id":"planner","ritual":"monthly-review","period":"2027-01"
        })).await;
        let review = &result["structuredContent"]["weeklyReflections"][0];
        assert_eq!(review["wins"][0]["text"], "Task from MCP");
        assert_eq!(review["stats"]["routinesKept"], 1);
        assert_eq!(context["triageEvidence"][0]["events"][0]["action"], "carry");
        assert_eq!(review["stats"]["tasksDone"], 1);
        assert_eq!(review["answers"][0]["answer"], "Synthetic weekly insight");
        server.abort();
        drop(client);
        agent.await.unwrap();
    }).await.expect("bounded Today browser journey");
}

#[tokio::test]
#[ignore = "requires Node.js, Playwright and a local Chromium installation"]
async fn realign_annual_browser_resume() {
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        use crate_projects::realign::DRAFT;
        let service = realign_server();
        let other = json!({"$type":DRAFT,"year":2026,"stateJson":"{}"});
        service
            .0
            .pds
            .0
            .lock()
            .unwrap()
            .records
            .insert((DRAFT.into(), "2026".into()), other.clone());
        let router = crate::mcp_http::realign_router(service.clone(), TOKEN);
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async { axum::serve(listener, router).await.unwrap() });
        let script =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/realign/annual-browser.cjs");
        let browser = tokio::task::spawn_blocking(move || {
            std::process::Command::new("node")
                .arg(script)
                .arg(origin)
                .arg(std::str::from_utf8(&TOKEN).unwrap())
                .status()
                .expect("run Node.js")
        })
        .await
        .unwrap();
        assert!(browser.success(), "Annual Realign journey failed");
        {
            let repo = service.0.pds.0.lock().unwrap();
            assert_eq!(repo.records[&(DRAFT.into(), "2026".into())], other);
            assert_eq!(repo.records[&(DRAFT.into(), "2027".into())]["year"], 2027);
        }
        {
            let repo = service.0.pds.0.lock().unwrap();
            assert!(
                repo.records
                    .values()
                    .any(|record| record["title"] == "Synthetic native annual goal")
            );
            let intentions =
                &repo.records[&("social.crate.planner.intentions".into(), "2027".into())];
            assert_eq!(intentions["reviewCadence"]["weeklyDay"], 5);
        }
        server.abort();
    })
    .await
    .expect("bounded Annual Realign journey");
}

#[tokio::test]
#[ignore = "requires Node.js, Playwright and a local Chromium installation"]
async fn planner_period_review_browser_rollup() {
    tokio::time::timeout(std::time::Duration::from_secs(35), async {
        let service = realign_server();
        let router = crate::mcp_http::realign_router(service.clone(), TOKEN);
        assert_eq!(
            ui(&router, "POST", "/realign/api/install", true, None)
                .await
                .0,
            StatusCode::OK
        );
        assert_eq!(
            ui(
                &router,
                "GET",
                "/planner/api/review/annual-review/2027",
                false,
                None
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
        let annual = json!({"id":"planner","collection":GOAL,"rkey":"annual-seed","record":{
            "$type":GOAL,"year":2027,"title":"Annual fixture goal","area":"growth",
            "kind":"progress","horizon":"annual","status":"active"
        }});
        service
            .account_tool("create_record", annual.as_object().cloned())
            .await
            .expect("seed annual goal");
        let areas = ["personal","recreation","workLearning","relationships",
            "health","growth","financial","environment"].into_iter().map(|area| {
            (area.to_owned(), json!({"score":4,"target":8}))
        }).collect::<serde_json::Map<_,_>>();
        let compass = json!({"id":"planner","collection":planner::COMPASS,"rkey":"opening-seed","record":{
            "$type":planner::COMPASS,"year":2027,"areas":areas,"focusAreas":[]
        }});
        service.account_tool("create_record", compass.as_object().cloned())
            .await.expect("seed opening Compass");
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async { axum::serve(listener, router).await.unwrap() });
        let script =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/realign/review-browser.cjs");
        let chrome = tokio::task::spawn_blocking(move || {
            std::process::Command::new("node")
                .arg(script)
                .arg(origin)
                .arg(std::str::from_utf8(&TOKEN).unwrap())
                .status()
                .unwrap()
        })
        .await
        .unwrap();
        assert!(chrome.success());
        service.account_tool("planner_save_period_review",
            json!({"rhythm":"monthly-review","period":"2027-02","answers":[
                {"prompt":"What worked?","answer":"Typed agent review"}
            ],"wins":[]}).as_object().cloned()).await.unwrap();
        let (status, review) = ui(&crate::mcp_http::realign_router(service.clone(), TOKEN),
            "GET", "/planner/api/review/monthly-review/2027-02", true, None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(review.to_string().contains("Typed agent review"));
        service.account_tool("planner_save_period_goal",
            json!({"rhythm":"quarterly-plan","period":"2027-Q2","title":"Typed agent goal",
                "kind":"progress","parent_goal":"annual-seed"})
                .as_object().cloned()).await.unwrap();
        let (status, plan) = ui(&crate::mcp_http::realign_router(service.clone(), TOKEN),
            "GET", "/planner/api/plan/quarterly-plan/2027-Q2", true, None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(plan.to_string().contains("Typed agent goal"));
        server.abort();
    })
    .await
    .expect("bounded period review browser journey");
}

#[tokio::test]
async fn realign_separate_annual_review_only_changes_a_new_draft() {
    let service = realign_server();
    let router = crate::mcp_http::realign_router(service.clone(), TOKEN);
    ui(&router, "POST", "/realign/api/install", true, None).await;

    for (key, year, ritual, expected) in [
        ("legacy", 2026, "yearEnd", false),
        ("unrelated", 2025, "annual", false),
        ("matching", 2026, "annual", true),
    ] {
        service.0.pds.0.lock().unwrap().records.insert(
            (planner::REFLECTION.into(), key.into()),
            json!({"$type":planner::REFLECTION,"year":year,"ritual":ritual,
                "period":year.to_string(),"answers":[{"prompt":"What worked?","answer":"Rest"}]}),
        );
        let (status, draft) = ui(&router, "GET", "/realign/api", true, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(draft["skipLookBack"], expected);
    }

    let state = json!({"look":{"wins":"Keep existing entry"}});
    let (status, _) = ui(
        &router,
        "PUT",
        "/realign/api",
        true,
        Some(json!({"state":state,"revision":null})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, draft) = ui(&router, "GET", "/realign/api", true, None).await;
    assert_eq!(draft["state"], state);
    assert!(draft.get("skipLookBack").is_none());
}

#[tokio::test]
async fn planner_account_mcp_exposes_page_actions() {
    let service = realign_server();
    invoke(&service, "install_template", json!({"id":"planner"}))
        .await
        .unwrap();
    let (peer, transport) = tokio::io::duplex(65536);
    let agent = tokio::spawn(async move {
        service
            .serve(tokio::io::split(transport))
            .await
            .unwrap()
            .waiting()
            .await
            .unwrap();
    });
    let (read, write) = tokio::io::split(peer);
    let mut client = Client {
        read: BufReader::new(read),
        write,
        id: 0,
    };
    client.call("initialize", initialization()).await;
    client
        .send(json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
        .await;
    let tools = client.call("tools/list", json!({})).await;
    for name in [
        "planner_home",
        "planner_daily_context",
        "planner_save_daily_change",
        "planner_routine_tick",
        "planner_calendar_set",
        "planner_load_plan",
        "planner_save_period_goal",
        "planner_load_review",
        "planner_save_period_review",
        "planner_list_weekly_reviews",
        "planner_save_weekly_review",
        "planner_save_review_compass",
        "planner_save_goal_outcome",
        "planner_realign_load",
        "planner_realign_save",
        "planner_realign_finish",
    ] {
        assert!(
            tools["tools"]
                .as_array()
                .unwrap()
                .iter()
                .any(|tool| tool["name"] == name),
            "{name}"
        );
    }
    let goal = client.tool("planner_save_period_goal", json!({
        "rhythm":"annual-plan","period":"2027","title":"Fixture goal","kind":"progress","area":"personal"
    })).await;
    assert_ne!(goal["isError"], true, "{goal}");
    let plan = client
        .tool(
            "planner_load_plan",
            json!({"rhythm":"annual-plan","period":"2027"}),
        )
        .await;
    assert_eq!(
        plan["structuredContent"]["annualGoals"][0]["value"]["title"], "Fixture goal",
        "{plan}"
    );
    let week = "2027-W01";
    let saved = client.tool("planner_save_weekly_review", json!({
        "period":week,"wins":"Fixture","worked":"","challenges":"","lessons":"","adjustments":""
    })).await;
    assert_ne!(saved["isError"], true, "{saved}");
    let list = client
        .tool("planner_list_weekly_reviews", json!({"period":week}))
        .await;
    assert_eq!(
        list["structuredContent"]["reflections"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let home = client
        .tool(
            "planner_home",
            json!({"day":"2027-01-05","week":week,"closed":"2026-W53"}),
        )
        .await;
    assert_eq!(
        home["structuredContent"]["yesterdayReviewed"], false,
        "{home}"
    );
    drop(client);
    agent.await.unwrap();
}
