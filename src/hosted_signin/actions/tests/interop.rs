//! The Kit's agent-delegation interop vectors (atmosphere-mcp interop60,
//! v2), run in order against the real action router with the clock pinned.
//! DID documents come from the fixture's PLC map; nothing leaves the process.

use super::*;

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/action_interop");
const NOW: i64 = 1_800_000_000;

fn fixture(name: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(format!("{FIXTURES}/{name}")).unwrap()).unwrap()
}

/// A PLC directory stand-in serving `dids.json`, parsed by the production
/// `signing_key_of`.
struct PlcDocuments(Value);

impl DidResolver for PlcDocuments {
    fn signing_key<'a>(&'a self, did: &'a str) -> KeyFuture<'a> {
        Box::pin(async move { signing_key_of(self.0.get(did).ok_or(())?, did).ok_or(()) })
    }
}

fn pinned() -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::from_timestamp(NOW, 0).unwrap()
}

/// Board `b1` at revision 7 with `i1` unclaimed; the agent is a member.
fn interop_board(space: &Value, agent: &str, guide: bool) -> Board {
    let owner = space["owner"].as_str().unwrap();
    let roster = BTreeMap::from([
        (
            owner.to_owned(),
            Profile {
                label: "owner".into(),
                role: Role::Human,
            },
        ),
        (
            agent.to_owned(),
            Profile {
                label: "agent".into(),
                role: Role::Agent,
            },
        ),
    ]);
    let projects = ProjectsSpace::new(
        owner,
        space["skey"].as_str().unwrap(),
        "https://pds.owner.interop.test",
        roster,
    )
    .unwrap();
    assert_eq!(projects.space.to_string(), space["space"]);
    let mut rows = vec![row(
        owner,
        "catalog",
        json!({"$type": COLLECTION, "catalog": {"b1": {"title": "Interop board",
            "members": [owner, agent], "revision": 1, "streams": {}}}}),
    )];
    for revision in 1..7 {
        let item = if revision == 1 {
            "i1".to_owned()
        } else {
            format!("filler-{revision}")
        };
        rows.push(row(
            owner,
            &format!("b1-{revision}"),
            json!({"$type": COLLECTION, "event": {"board": "b1", "at": "2027-01-01T00:00:00Z",
                "change": {"revision": revision, "operation": {"action": "future", "change": {
                "kind": "add", "item": item, "title": item, "note": "Interop."}}}}}),
        ));
    }
    if guide {
        rows.push(guide_row(owner));
    }
    *projects.fixture_records.lock().unwrap() = Some(rows);
    *projects.fixture_exchanges.lock().unwrap() = Some(Default::default());
    let pds_writes = Arc::new(AtomicUsize::new(0));
    let owner_calls = Arc::new(AtomicUsize::new(0));
    let (writes, calls, uri) = (
        pds_writes.clone(),
        owner_calls.clone(),
        projects.space.to_string(),
    );
    let reader: Call = Arc::new(move |nsid, _, _| {
        calls.fetch_add(1, Ordering::SeqCst);
        let value = match nsid {
            "com.atproto.space.getSpace" => json!({"space": uri, "policy": {
                "$type": "com.atproto.memberspace.policy", "publicRead": false,
                "publicWrite": false, "publishPolicy": false, "publishMembers": false}}),
            _ => {
                // Any createRecord (or other write) is recorded, never sent.
                writes.fetch_add(1, Ordering::SeqCst);
                Value::Null
            }
        };
        Box::pin(async move { Ok(value) })
    });
    assert!(
        projects
            .durable_policy
            .set(owner_policy_check(reader.clone(), projects.space.clone()))
            .is_ok()
    );
    Board {
        space: projects,
        pds_writes,
        owner_calls,
        reader,
    }
}

#[tokio::test]
async fn kit_interop_vectors() {
    let space = fixture("space.json");
    let dids = fixture("dids.json");
    let vectors = fixture("vectors.json");
    assert_eq!(space["app_aud"], AUDIENCE);
    assert_eq!(space["origin"], ORIGIN);
    assert_eq!(space["now"], NOW);
    let agent = vectors[0]["service_auth_jwt"]
        .as_str()
        .and_then(iss_of)
        .unwrap();
    let store = Arc::new(FakeStore::default());
    store.now.store(NOW, Ordering::SeqCst);
    let router_for = |board: &Board| {
        let projects = board.space.clone();
        router(ActionState {
            verifier: Arc::new(Verifier::new(
                Box::new(PlcDocuments(dids.clone())),
                store.clone(),
            )),
            spaces: Arc::new(move |uri| projects.action_space(uri)),
            clock: pinned,
        })
    };
    let enabled = interop_board(&space, &agent, true);
    let disabled = interop_board(&space, &agent, false);
    let (on, off) = (router_for(&enabled), router_for(&disabled));
    let mut failures = Vec::new();
    for vector in vectors.as_array().unwrap() {
        let name = vector["name"].as_str().unwrap();
        assert_eq!(vector["now"], NOW, "{name}");
        let request = &vector["request"];
        assert_eq!(request["method"], "POST", "{name}");
        let action = request["path"]
            .as_str()
            .unwrap()
            .strip_prefix("/api/actions/")
            .unwrap();
        let router = if name == "agents_disabled" { &off } else { &on };
        let (status, body) = post(
            router,
            action,
            vector["service_auth_jwt"].as_str(),
            vector["delegation_jwt"].as_str(),
            request["body"].clone(),
        )
        .await;
        let expect = &vector["expect"];
        let error = body.get("error").cloned().unwrap_or(Value::Null);
        let error = if status.is_success() {
            Value::Null
        } else {
            error
        };
        if status.as_u16() as u64 != expect["status"].as_u64().unwrap() || error != expect["error"]
        {
            failures.push(format!("{name}: got {status} {error}, want {expect}"));
            continue;
        }
        if let Some(records) = expect.get("records") {
            for (got, want) in body["records"]
                .as_array()
                .unwrap()
                .iter()
                .zip(records.as_array().unwrap())
            {
                for key in ["repo", "collection", "rkey"] {
                    assert_eq!(got[key], want[key], "{name} {key}");
                }
            }
            assert_eq!(
                body["records"].as_array().unwrap().len(),
                records.as_array().unwrap().len()
            );
            assert_eq!(body["basedOnRevision"], expect["basedOnRevision"], "{name}");
            let not_after =
                chrono::DateTime::parse_from_rfc3339(body["notAfter"].as_str().unwrap())
                    .unwrap()
                    .timestamp();
            let max = expect["notAfter_max_seconds"].as_i64().unwrap();
            assert!(
                not_after > NOW && not_after <= NOW + max,
                "{name} notAfter {not_after}"
            );
        }
    }
    assert!(
        failures.is_empty(),
        "interop mismatches:\n{}",
        failures.join("\n")
    );
    // Proposals only: Projects never wrote to any PDS.
    assert_eq!(enabled.pds_writes.load(Ordering::SeqCst), 0);
    assert_eq!(disabled.pds_writes.load(Ordering::SeqCst), 0);
}
