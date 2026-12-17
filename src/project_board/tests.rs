use axum::{body::Body, http::Request};
use tower::ServiceExt;

use super::*;

async fn request(
    app: &Router,
    board: &str,
    token: &str,
    change: Option<Value>,
) -> (StatusCode, Value) {
    let builder = Request::builder()
        .uri(format!("/boards/{board}"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json");
    let request = match change {
        Some(value) => builder.method("POST").body(Body::from(value.to_string())),
        None => builder.body(Body::empty()),
    };
    let response = app.clone().oneshot(request.unwrap()).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1_000_000)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn local_board_keeps_the_same_attributed_history_across_interfaces() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("private");
    Store::init(&path).unwrap();
    let data: Value =
        serde_json::from_slice(&std::fs::read(path.join("board.json")).unwrap()).unwrap();
    let token = |index: usize| data["members"][index]["token"].as_str().unwrap();
    let app = router(Store::open(&path).unwrap());
    let mcp = Mcp {
        store: Store::open(&path).unwrap(),
        token: token(1).into(),
        role: None,
        board: None,
    };
    let (status, human) = request(&app, "crate", token(0), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(human["needs_me"], json!(["crate-api"]));
    let agent = mcp.store.access(&mcp.token, "crate", None).unwrap();
    assert_ne!(agent["viewer"], human["viewer"]);
    assert_eq!(agent["needs_me"], json!([]));
    assert_eq!(
        request(&app, "crate", "", None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(&app, "crate", token(2), None).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        request(&app, "other", token(2), None).await.0,
        StatusCode::OK
    );
    assert!(matches!(
        mcp.store.access(&mcp.token, "other", None),
        Err(Error::Missing)
    ));

    let answer = |revision| {
        json!({
            "revision": revision, "workstream": "crate-api",
            "operation": {"action": "answer", "text": "Use the demo host."}
        })
    };
    assert_eq!(
        request(&app, "crate", token(1), Some(answer(1))).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(&app, "crate", token(2), Some(answer(1))).await.0,
        StatusCode::NOT_FOUND
    );
    let record = |revision, evidence| {
        serde_json::from_value(json!({
            "revision": revision, "workstream": "crate-api",
            "operation": {"action": "record", "progress": {
                "summary": "Checked the runner again.",
                "evidence": [evidence], "next_step": "Review Brittany's answer."
            }}
        }))
        .unwrap()
    };
    assert_eq!(
        mcp.store
            .access(&mcp.token, "crate", Some(record(1, "javascript:alert(1)"))),
        Err(Error::Invalid)
    );
    let updated = mcp
        .store
        .access(
            &mcp.token,
            "crate",
            Some(record(1, "https://example.com/run")),
        )
        .unwrap();
    assert_eq!(
        updated["workstreams"]["crate-api"]["milestones"][1]["author"],
        agent["viewer"]
    );
    assert_eq!(
        request(&app, "crate", token(0), Some(answer(1))).await.0,
        StatusCode::CONFLICT
    );

    let (status, answered) = request(&app, "crate", token(0), Some(answer(2))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answered["needs_me"], json!([]));
    assert_eq!(
        request(&app, "crate", token(0), Some(answer(3))).await.0,
        StatusCode::CONFLICT
    );
    drop(app);
    drop(mcp);
    let restarted = Store::open(&path).unwrap();
    let snapshot = restarted.access(token(1), "crate", None).unwrap();
    let stream = &snapshot["workstreams"]["crate-api"];
    assert_eq!(stream["milestones"][1]["author"], agent["viewer"]);
    assert_eq!(
        stream["decisions"][0]["answer"],
        answered["workstreams"]["crate-api"]["decisions"][0]["answer"]
    );
    assert_eq!(stream["decisions"][0]["answer"]["author"], human["viewer"]);

    let ask = serde_json::from_value(json!({
        "revision": 3, "workstream": "crate-api", "operation": {
            "action": "ask", "question": "Who owns the follow-up?", "addressed_to": human["viewer"]
        }
    }))
    .unwrap();
    restarted.access(token(1), "crate", Some(ask)).unwrap();
    let reopened = restarted.access(token(0), "crate", None).unwrap();
    assert_eq!(reopened["needs_me"], json!(["crate-api"]));
    assert_eq!(
        reopened["workstreams"]["crate-api"]["decisions"][0]["answer"]["text"],
        "Use the demo host."
    );
}

#[tokio::test]
async fn board_picker_and_checklists_stay_scoped_to_the_selected_board() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("private");
    Store::init(&path).unwrap();
    let data: Value =
        serde_json::from_slice(&std::fs::read(path.join("board.json")).unwrap()).unwrap();
    let token = |index: usize| data["members"][index]["token"].as_str().unwrap();
    let store = Store::open(&path).unwrap();
    let app = router(store.clone());
    let visible = |index| store.access(token(index), "", None).unwrap()["boards"].clone();
    assert_eq!(
        visible(0),
        json!([
            {"id":"crate","title":"Crate projects"},
            {"id":"sandbox","title":"Shared practice board"}
        ])
    );
    assert_eq!(visible(1), visible(0));
    assert_eq!(visible(2), json!([{"id":"other","title":"Other board"}]));

    let add = json!({
        "revision": 1, "workstream": "planner",
        "operation": {"action": "add_task", "task": "review", "title": "Review the checklist"}
    });
    let (status, added) = request(&app, "crate", token(0), Some(add)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(added["workstreams"]["planner"]["total"], 3);
    assert_eq!(
        added["workstreams"]["planner"]["checklist"]["review"]["author"],
        added["viewer"]
    );
    let apply = |value| {
        store
            .access(
                token(1),
                "crate",
                Some(serde_json::from_value(value).unwrap()),
            )
            .unwrap()
    };
    let updated = apply(json!({
        "revision": 2, "workstream": "planner",
        "operation": {"action": "set_task", "task": "review", "done": true}
    }));
    let project = &updated["workstreams"]["planner"];
    assert_eq!(project["completed"], 2);
    assert_eq!(project["checklist"]["review"]["author"], updated["viewer"]);
    assert_eq!(updated["needs_me"], json!([]));
    assert_eq!(
        store.access(token(0), "sandbox", None).unwrap()["revision"],
        1
    );
    assert_eq!(
        request(&app, "crate", token(0), None).await.1["workstreams"]["planner"],
        *project
    );
}

#[tokio::test]
async fn human_can_queue_a_self_assigned_task_once() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("private");
    Store::init(&path).unwrap();
    let data: Value =
        serde_json::from_slice(&std::fs::read(path.join("board.json")).unwrap()).unwrap();
    let token = |index: usize| data["members"][index]["token"].as_str().unwrap();
    let app = router(Store::open(&path).unwrap());
    let (_, human) = request(&app, "crate", token(0), None).await;
    let add = |owner: &Value| {
        json!({
            "revision": 1, "request_id": "back-at-desk",
            "operation": {"action": "future", "change": {
                "kind":"add", "item":"back-at-desk", "title":"Review batch", "owner":owner, "note":"Review privately."
            }}
        })
    };
    // Nobody can queue it for someone outside this board.
    assert_eq!(
        request(
            &app,
            "crate",
            token(1),
            Some(add(&data["members"][2]["did"]))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let change = add(&human["viewer"]);
    let (status, saved) = request(&app, "crate", token(0), Some(change.clone())).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(saved["future"]["back-at-desk"]["owner"], human["viewer"]);
    assert_eq!(
        saved["future"]["back-at-desk"]["updates"][0]["author"],
        human["viewer"]
    );
    let (_, repeated) = request(&app, "crate", token(0), Some(change)).await;
    assert_eq!(repeated["revision"], saved["revision"]);
    assert_eq!(repeated["future"], saved["future"]);
}

#[tokio::test]
async fn agents_queue_unassigned_items_and_claim_them_once() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("private");
    Store::init(&path).unwrap();
    let data: Value =
        serde_json::from_slice(&std::fs::read(path.join("board.json")).unwrap()).unwrap();
    let token = |index: usize| data["members"][index]["token"].as_str().unwrap();
    let store = Store::open(&path).unwrap();
    let apply = |index: usize, value: Value| {
        store.access(
            token(index),
            "crate",
            Some(serde_json::from_value(value).unwrap()),
        )
    };
    let add = json!({
        "revision": 1, "request_id": "intake-attie",
        "operation": {"action": "future", "change": {
            "kind": "add", "item": "attie-deps", "title": "Bump Attie dependencies",
            "note": "Weekly maintenance."
        }}
    });
    let added = apply(1, add.clone()).unwrap();
    assert!(added["future"]["attie-deps"]["owner"].is_null());
    assert_eq!(added["future"]["attie-deps"]["status"], "queued");
    let repeated = apply(1, add).unwrap();
    assert_eq!(repeated["revision"], added["revision"]);

    let claim = |revision: &Value, request: &str| {
        json!({
            "revision": revision, "request_id": request,
            "operation": {"action": "future", "change": {
                "kind": "claim", "item": "attie-deps", "note": "Taking this."
            }}
        })
    };
    let claimed = apply(1, claim(&added["revision"], "claim-1")).unwrap();
    let item = &claimed["future"]["attie-deps"];
    assert_eq!(item["owner"], claimed["viewer"]);
    assert_eq!(item["claimed_by"], claimed["viewer"]);
    assert_eq!(
        apply(0, claim(&claimed["revision"], "claim-2")),
        Err(Error::Conflict)
    );
    assert_eq!(
        apply(1, claim(&added["revision"], "claim-1")).unwrap()["revision"],
        claimed["revision"]
    );

    let unclaim = |index, revision: &Value| {
        apply(
            index,
            json!({
                "revision": revision,
                "operation": {"action": "future", "change": {
                    "kind": "unclaim", "item": "attie-deps", "note": "Releasing."
                }}
            }),
        )
    };
    assert_eq!(unclaim(0, &claimed["revision"]), Err(Error::Forbidden));
    let released = unclaim(1, &claimed["revision"]).unwrap();
    assert!(released["future"]["attie-deps"]["owner"].is_null());
    assert!(released["future"]["attie-deps"].get("claimed_by").is_none());
    let human_claim = apply(0, claim(&released["revision"], "claim-3")).unwrap();
    assert_eq!(
        human_claim["future"]["attie-deps"]["owner"],
        human_claim["viewer"]
    );
}

#[tokio::test]
async fn agents_queue_items_only_for_this_boards_participants() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("private");
    Store::init(&path).unwrap();
    let data: Value =
        serde_json::from_slice(&std::fs::read(path.join("board.json")).unwrap()).unwrap();
    let token = |index: usize| data["members"][index]["token"].as_str().unwrap();
    let store = Store::open(&path).unwrap();
    let change = |owner: &Value| {
        serde_json::from_value(json!({
            "revision": 1,
            "operation": {"action": "future", "change": {
                "kind": "add", "item": "for-human", "title": "Review", "owner": owner, "note": "Please."
            }}
        }))
        .unwrap()
    };
    // Another board's member is not a valid owner here.
    assert_eq!(
        store.access(token(1), "crate", Some(change(&data["members"][2]["did"]))),
        Err(Error::Forbidden)
    );
    let view = store
        .access(token(1), "crate", Some(change(&data["members"][0]["did"])))
        .unwrap();
    assert_eq!(
        view["future"]["for-human"]["owner"],
        data["members"][0]["did"]
    );
}

#[tokio::test]
async fn needs_you_groups_open_asks_and_blocked_agent_items() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("private");
    Store::init(&path).unwrap();
    let data: Value =
        serde_json::from_slice(&std::fs::read(path.join("board.json")).unwrap()).unwrap();
    let token = |index: usize| data["members"][index]["token"].as_str().unwrap();
    let store = Store::open(&path).unwrap();
    let apply = |value: Value| {
        store
            .access(
                token(1),
                "crate",
                Some(serde_json::from_value(value).unwrap()),
            )
            .unwrap()
    };
    let added = apply(json!({
        "revision": 1,
        "operation": {"action": "future", "change": {
            "kind": "add", "item": "attie-release", "title": "Cut Attie release", "note": "Queued."
        }}
    }));
    let claimed = apply(json!({
        "revision": added["revision"],
        "operation": {"action": "future", "change": {
            "kind": "claim", "item": "attie-release", "note": "Mine."
        }}
    }));
    let blocked = apply(json!({
        "revision": claimed["revision"],
        "operation": {"action": "future", "change": {
            "kind": "update", "item": "attie-release", "status": "blocked",
            "note": "Need npm publish rights."
        }}
    }));
    let agent = blocked["viewer"].as_str().unwrap();
    let human = store.access(token(0), "crate", None).unwrap();
    let entries = human["needs_you"].as_array().unwrap();
    assert!(entries.iter().any(|entry| entry["kind"] == "ask"
        && entry["workstream"] == "crate-api"
        && entry["addressed_to"] == human["viewer"]));
    assert!(entries.iter().any(|entry| entry["kind"] == "blocked"
        && entry["item"] == "attie-release"
        && entry["agent"] == agent
        && entry["note"] == "Need npm publish rights."));

    let grouped = needs_you(
        &human,
        &NeedsYouKey {
            board: "crate".into(),
            addressed_to: Some("me".into()),
        },
    );
    let group = grouped["by_agent"]
        .as_array()
        .unwrap()
        .iter()
        .find(|group| group["agent"] == agent)
        .unwrap();
    assert_eq!(group["blocked"][0]["item"], "attie-release");
    assert_eq!(grouped["by_human"][0]["human"], human["viewer"]);
    let elsewhere = needs_you(
        &human,
        &NeedsYouKey {
            board: "crate".into(),
            addressed_to: Some("did:plc:nobody".into()),
        },
    );
    assert_eq!(elsewhere["by_human"], json!([]));
}

#[tokio::test]
async fn list_items_filters_by_status_owner_and_claimer() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("private");
    Store::init(&path).unwrap();
    let data: Value =
        serde_json::from_slice(&std::fs::read(path.join("board.json")).unwrap()).unwrap();
    let token = |index: usize| data["members"][index]["token"].as_str().unwrap();
    let store = Store::open(&path).unwrap();
    let mut revision = store.access(token(1), "crate", None).unwrap()["revision"].clone();
    for change in [
        json!({"kind": "add", "item": "open-one", "title": "Open", "note": "Queued."}),
        json!({"kind": "add", "item": "taken-one", "title": "Taken", "note": "Queued."}),
        json!({"kind": "claim", "item": "taken-one", "note": "Mine."}),
    ] {
        let snapshot = store
            .access(
                token(1),
                "crate",
                Some(
                    serde_json::from_value(json!({
                        "revision": revision,
                        "operation": {"action": "future", "change": change}
                    }))
                    .unwrap(),
                ),
            )
            .unwrap();
        revision = snapshot["revision"].clone();
    }
    let board = store.access(token(1), "crate", None).unwrap();
    let ids = |filter: Value| {
        let mut filter = filter;
        filter["board"] = json!("crate");
        list_items(&board, &serde_json::from_value(filter).unwrap())["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["id"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    let unassigned = ids(json!({"owner": "unassigned", "status": ["queued"]}));
    assert!(unassigned.contains(&"open-one".into()));
    assert!(!unassigned.contains(&"taken-one".into()));
    assert_eq!(ids(json!({"claimed_by": "me"})), vec!["taken-one"]);
    assert_eq!(ids(json!({"owner": board["viewer"]})), vec!["taken-one"]);
    assert_eq!(
        ids(json!({"claimed_by": "me", "status": ["done"]})),
        Vec::<String>::new()
    );
}

async fn call(mcp: &Mcp<Store>, name: &str, input: Value) -> Result<Value, Error> {
    mcp.call(name, input).await.unwrap()
}

#[tokio::test]
async fn crafts_are_revised_idempotently_and_linked_from_board_cards() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("private");
    Store::init(&path).unwrap();
    let data: Value =
        serde_json::from_slice(&std::fs::read(path.join("board.json")).unwrap()).unwrap();
    let token = |index: usize| data["members"][index]["token"].as_str().unwrap();
    let agent = Mcp {
        store: Store::open(&path).unwrap(),
        token: token(1).into(),
        role: None,
        board: None,
    };
    let outsider = Mcp {
        store: Store::open(&path).unwrap(),
        token: token(2).into(),
        role: None,
        board: None,
    };
    let save = |revision: u64, request: &str, version: &str, body: &str| {
        json!({
            "board": "crate", "revision": revision, "request_id": request,
            "craft": {
                "name": "attie-maintenance", "description": "Keep Attie healthy.",
                "tags": ["ops", "attie", "ops"], "version": version, "body": body,
                "note": "First pass."
            }
        })
    };

    let first = call(
        &agent,
        "save_craft",
        save(1, "craft-1", "1.0.0", "# Steps\n1. Check logs."),
    )
    .await
    .unwrap();
    assert_eq!(first["revision"], 2);
    assert_eq!(
        first["crafts"]["attie-maintenance"]["tags"],
        json!(["attie", "ops"])
    );
    assert!(first["crafts"]["attie-maintenance"].get("body").is_none());
    let retried = call(
        &agent,
        "save_craft",
        save(1, "craft-1", "1.0.0", "# Steps\n1. Check logs."),
    )
    .await
    .unwrap();
    assert_eq!(retried["revision"], 2);
    assert_eq!(
        call(
            &agent,
            "save_craft",
            save(1, "craft-1", "9.9.9", "Different")
        )
        .await,
        Err(Error::Conflict)
    );
    assert_eq!(
        call(&agent, "save_craft", save(1, "craft-2", "1.0.1", "Stale")).await,
        Err(Error::Conflict)
    );
    call(
        &agent,
        "save_craft",
        save(
            2,
            "craft-2",
            "1.1.0",
            "# Steps\n1. Check logs.\n2. Restart.",
        ),
    )
    .await
    .unwrap();

    let mut bad = save(3, "craft-bad", "1.2.0", "x");
    bad["craft"]["name"] = json!("Not A Slug");
    assert_eq!(call(&agent, "save_craft", bad).await, Err(Error::Invalid));
    let mut injected = save(3, "craft-bad", "1.2.0", "x");
    injected["craft"]["action"] = json!("answer");
    assert!(agent.call("save_craft", injected).await.is_err());

    let linked = call(
        &agent,
        "link_craft",
        json!({"board":"crate","revision":3,"request_id":"link-1","craft":"attie-maintenance","kind":"workstream","id":"crate-api"}),
    )
    .await
    .unwrap();
    assert_eq!(
        linked["workstreams"]["crate-api"]["crafts"],
        json!(["attie-maintenance"])
    );
    assert_eq!(
        call(
            &agent,
            "link_craft",
            json!({"board":"crate","revision":4,"craft":"missing","kind":"workstream","id":"crate-api"}),
        )
        .await,
        Err(Error::Missing)
    );

    let read = call(
        &agent,
        "read_craft",
        json!({"board":"crate","craft":"attie-maintenance"}),
    )
    .await
    .unwrap();
    assert_eq!(read["version"], "1.1.0");
    assert_eq!(read["revisions"].as_array().unwrap().len(), 2);
    assert_eq!(read["revisions"][0]["version"], "1.0.0");
    assert_eq!(read["revisions"][1]["board_revision"], 3);
    assert_eq!(read["linked_from"][0]["id"], "crate-api");
    assert!(read["craft_md"].as_str().unwrap().starts_with(
        "---\nname: attie-maintenance\ndescription: \"Keep Attie healthy.\"\ntags: [attie, ops]\nversion: \"1.1.0\"\n---\n\n# Steps"
    ));

    let listed = call(&agent, "list_crafts", json!({"board":"crate","tag":"ops"}))
        .await
        .unwrap();
    assert_eq!(listed["crafts"][0]["name"], "attie-maintenance");
    assert_eq!(listed["crafts"][0]["revisions"], 2);
    let none = call(
        &agent,
        "list_crafts",
        json!({"board":"crate","tag":"billing"}),
    )
    .await
    .unwrap();
    assert_eq!(none["crafts"], json!([]));
    let board = call(&agent, "read_board", json!({"board":"crate"}))
        .await
        .unwrap();
    assert!(board["crafts"]["attie-maintenance"].get("body").is_none());

    assert_eq!(
        call(
            &outsider,
            "read_craft",
            json!({"board":"crate","craft":"attie-maintenance"})
        )
        .await,
        Err(Error::Missing)
    );
    // Crafts belong to the Space, so another board in it sees them, without
    // the links that live on cards of a board this member cannot read.
    let other = call(&outsider, "list_crafts", json!({"board":"other"}))
        .await
        .unwrap();
    // The demo Space's seeded agent guide crafts are pinned first.
    let unpinned = other["crafts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|craft| craft["pinned"] != true)
        .unwrap();
    assert_eq!(unpinned["name"], "attie-maintenance");
    assert_eq!(unpinned["linked_from"], json!([]));
}

#[tokio::test]
async fn crafts_are_space_wide_repo_scoped_and_soft_archived_by_any_member() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("private");
    Store::init(&path).unwrap();
    let data: Value =
        serde_json::from_slice(&std::fs::read(path.join("board.json")).unwrap()).unwrap();
    let token = |index: usize| data["members"][index]["token"].as_str().unwrap();
    let human = Mcp {
        store: Store::open(&path).unwrap(),
        token: token(0).into(),
        role: None,
        board: None,
    };
    let agent = Mcp {
        store: Store::open(&path).unwrap(),
        token: token(1).into(),
        role: None,
        board: None,
    };
    let revision = |mcp: &Mcp<Store>, board: &str| {
        mcp.store.access(&mcp.token, board, None).unwrap()["revision"]
            .as_u64()
            .unwrap()
    };
    let save = |board: &str, revision: u64, name: &str, repos: Value| {
        json!({
            "board": board, "revision": revision,
            "craft": {"name": name, "description": "How we do it.", "repos": repos,
                      "version": "1", "body": "Steps."}
        })
    };

    // Agents create and edit crafts with no human step, from any board.
    call(
        &agent,
        "save_craft",
        save(
            "crate",
            revision(&agent, "crate"),
            "shared-release",
            json!([]),
        ),
    )
    .await
    .unwrap();
    let scoped = call(
        &agent,
        "save_craft",
        save(
            "sandbox",
            revision(&agent, "sandbox"),
            "projects-deploy",
            json!([
                "BrittanyEllich/Crate-Projects",
                "brittanyellich/crate-projects"
            ]),
        ),
    )
    .await
    .unwrap();
    assert_eq!(
        scoped["crafts"]["projects-deploy"]["repos"],
        json!(["brittanyellich/crate-projects"])
    );
    assert_eq!(scoped["crafts"]["projects-deploy"]["scope"], "repos");
    assert_eq!(scoped["crafts"]["shared-release"]["scope"], "shared");
    call(
        &agent,
        "save_craft",
        save(
            "crate",
            revision(&agent, "crate"),
            "attie-only",
            json!(["brittanyellich/attie"]),
        ),
    )
    .await
    .unwrap();
    assert_eq!(
        call(
            &agent,
            "save_craft",
            save(
                "crate",
                revision(&agent, "crate"),
                "bad",
                json!(["not a repo"])
            )
        )
        .await,
        Err(Error::Invalid)
    );

    let names = |listed: Value| {
        listed["crafts"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|craft| craft["pinned"] != true)
            .map(|craft| craft["name"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    let in_repo = call(
        &human,
        "list_crafts",
        json!({"board":"crate","repo":"BrittanyEllich/crate-projects"}),
    )
    .await
    .unwrap();
    assert_eq!(names(in_repo), vec!["projects-deploy", "shared-release"]);
    let everything = call(&human, "list_crafts", json!({"board":"crate"}))
        .await
        .unwrap();
    assert_eq!(
        names(everything),
        vec!["attie-only", "projects-deploy", "shared-release"]
    );

    // Any member archives; history stays, the craft is hidden by default,
    // can be listed on request, and can be restored.
    let archive = |mcp: &Mcp<Store>, archived: bool| {
        json!({"board":"crate","revision":revision(mcp, "crate"),"craft":"shared-release",
               "archived":archived,"note":"Superseded."})
    };
    call(&agent, "archive_craft", archive(&agent, true))
        .await
        .unwrap();
    assert_eq!(
        call(&human, "archive_craft", archive(&human, true)).await,
        Err(Error::Conflict)
    );
    let hidden = call(&human, "list_crafts", json!({"board":"sandbox"}))
        .await
        .unwrap();
    assert_eq!(names(hidden), vec!["attie-only", "projects-deploy"]);
    let shown = call(
        &human,
        "list_crafts",
        json!({"board":"sandbox","include_archived":true}),
    )
    .await
    .unwrap();
    assert_eq!(shown["crafts"][5]["archived"], true);
    let read = call(
        &human,
        "read_craft",
        json!({"board":"crate","craft":"shared-release"}),
    )
    .await
    .unwrap();
    assert_eq!(read["archived"], true);
    assert_eq!(read["body"], "Steps.");
    assert_eq!(read["revisions"][1]["kind"], "archive");
    assert_eq!(read["revisions"][1]["note"], "Superseded.");
    let link = json!({"board":"crate","revision":revision(&agent, "crate"),
                      "craft":"shared-release","kind":"workstream","id":"crate-api"});
    assert_eq!(call(&agent, "link_craft", link).await, Err(Error::Missing));

    call(&human, "archive_craft", archive(&human, false))
        .await
        .unwrap();
    let restored = call(&agent, "list_crafts", json!({"board":"crate"}))
        .await
        .unwrap();
    assert_eq!(names(restored).len(), 3);
    let read = call(
        &agent,
        "read_craft",
        json!({"board":"crate","craft":"shared-release"}),
    )
    .await
    .unwrap();
    assert_eq!(read["archived"], false);
    assert_eq!(read["revisions"].as_array().unwrap().len(), 3);
    assert_eq!(
        call(
            &agent,
            "archive_craft",
            json!({"board":"crate","revision":revision(&agent, "crate"),"craft":"missing"})
        )
        .await,
        Err(Error::Missing)
    );
}

#[test]
fn future_agents_read_crafts_but_cannot_change_them() {
    use store::{Member, Role, seed};
    let human = Member::demo("Human", Role::Human);
    let future = Member::demo("Future", Role::FutureAgent);
    let outsider = Member::demo("Outsider", Role::Human);
    let (human_token, future_token) = (human.token.clone(), future.token.clone());
    let mut state = seed::state(human, future, outsider);
    let save = |revision| {
        serde_json::from_value::<Change>(json!({
            "revision": revision, "operation": {
                "action": "save_craft", "name": "release", "description": "Ship it.",
                "version": "1", "body": "Run the release checklist."
            }
        }))
        .unwrap()
    };
    let at = || "2026-12-15T00:00:00Z".to_owned();
    assert_eq!(
        state.access(&future_token, "crate", Some(save(1)), at()),
        Err(Error::Forbidden)
    );
    let saved = state
        .access(&human_token, "crate", Some(save(1)), at())
        .unwrap();
    assert_eq!(saved["can_edit_crafts"], true);
    let seen = state.access(&future_token, "crate", None, at()).unwrap();
    assert_eq!(seen["can_edit_crafts"], false);
    assert_eq!(
        seen["crafts"]["release"]["body"],
        "Run the release checklist."
    );
}

#[tokio::test]
async fn signed_out_page_wires_profile_and_handle_typeahead() {
    let response = board_page(true).into_response();
    let policy = response.headers()[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(policy.contains("connect-src 'self' https://public.api.bsky.app"));
    assert!(policy.contains("img-src 'self' https://cdn.bsky.app"));
    let bytes = axum::body::to_bytes(response.into_body(), 1_000_000)
        .await
        .unwrap();
    let page = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(page.contains(r#"<input id="signin-handle" name="account""#));
    assert!(page.contains("app.bsky.actor.searchActorsTypeahead"));
    assert!(page.contains("setAttribute('role', 'combobox')"));
    assert!(page.contains("setAttribute('aria-activedescendant'"));
    assert!(page.contains("query.length < 2"));
    assert!(page.contains("event.key === 'Escape'"));
    assert!(page.contains(r#"<span id="account-avatar""#));
    assert!(page.contains("handleTypeahead(account);"));
    assert!(!page.contains("Display name (optional)"));
    assert!(!page.contains("element('viewer').textContent = snapshot.viewer_label"));
}

#[test]
fn agents_carry_the_person_they_act_for_and_whether_that_person_is_still_here() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("private");
    Store::init(&path).unwrap();
    let file = path.join("board.json");
    let mut data: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    let human = data["members"][0]["did"].as_str().unwrap().to_owned();
    let token = data["members"][0]["token"].as_str().unwrap().to_owned();
    let participant = |snapshot: &Value, did: &str| {
        snapshot["participants"]
            .as_array()
            .unwrap()
            .iter()
            .find(|person| person["did"] == did)
            .unwrap()
            .clone()
    };
    let agent = data["members"][1]["did"].as_str().unwrap().to_owned();
    let snapshot = Store::open(&path)
        .unwrap()
        .access(&token, "crate", None)
        .unwrap();
    assert_eq!(
        participant(&snapshot, &agent)["principal"],
        json!({"did": human, "label": "Brittany (demo)", "member": true})
    );
    assert!(participant(&snapshot, &human).get("principal").is_none());

    data["members"][1]["principal"] = json!("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa");
    std::fs::write(&file, data.to_string()).unwrap();
    let snapshot = Store::open(&path)
        .unwrap()
        .access(&token, "crate", None)
        .unwrap();
    assert_eq!(
        participant(&snapshot, &agent)["principal"],
        json!({"did": "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", "label": null, "member": false})
    );

    data["members"][1]
        .as_object_mut()
        .unwrap()
        .remove("principal");
    std::fs::write(&file, data.to_string()).unwrap();
    let snapshot = Store::open(&path)
        .unwrap()
        .access(&token, "crate", None)
        .unwrap();
    assert!(participant(&snapshot, &agent).get("principal").is_none());
}

#[tokio::test]
async fn owners_link_only_an_atagents_chat_room_and_everyone_sees_it() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("private");
    Store::init(&path).unwrap();
    let data: Value =
        serde_json::from_slice(&std::fs::read(path.join("board.json")).unwrap()).unwrap();
    let token = |index: usize| data["members"][index]["token"].as_str().unwrap().to_owned();
    let app = router(Store::open(&path).unwrap());
    let set = |revision: u64, chat: Value| json!({"revision": revision, "request_id": format!("chat-{revision}-{}", chat.to_string().len()), "operation": {"action": "set_chat", "chat": chat}});
    let (_, snapshot) = request(&app, "crate", &token(0), None).await;
    assert_eq!(snapshot["chat"], Value::Null);
    let revision = snapshot["revision"].as_u64().unwrap();

    for bad in [
        json!({"url": "https://atagents.chat.evil.com/#room=x"}),
        json!({"url": "http://atagents.chat/#room=x"}),
        json!({"url": "https://atagents.chat:8443/"}),
        json!({"url": "https://user@atagents.chat/"}),
        json!({"url": "javascript:alert(1)"}),
        json!({"url": "https://atagents.chat/", "room": "did:plc:abc"}),
        // A local board has no Space, so it can't name any room.
        json!({"url": "https://atagents.chat/", "room": "at://did:plc:abc/chat.room/x"}),
        json!({"url": "https://atagents.chat/", "room": "at:space/did:plc:abc/social.crate.projects.boardSpace/projects"}),
        json!({"url": "https://atagents.chat/", "space": true}),
    ] {
        let (status, _) = request(&app, "crate", &token(0), Some(set(revision, bad.clone()))).await;
        assert!(status.is_client_error(), "{bad}");
    }

    let chat = json!({"url": "https://atagents.chat/#room=abc"});
    assert!(
        snapshot.get("space_uri").is_none(),
        "local boards have no Space"
    );
    let (status, _) = request(&app, "crate", &token(1), Some(set(revision, chat.clone()))).await;
    assert!(status.is_client_error(), "agents can't set the chat link");
    let (status, saved) =
        request(&app, "crate", &token(0), Some(set(revision, chat.clone()))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(saved["chat"], chat);
    let agent = Store::open(&path)
        .unwrap()
        .access(&token(1), "crate", None)
        .unwrap();
    assert_eq!(agent["chat"], chat);

    let revision = saved["revision"].as_u64().unwrap();
    let (_, cleared) = request(&app, "crate", &token(0), Some(set(revision, Value::Null))).await;
    assert_eq!(cleared["chat"], Value::Null);
}

#[test]
fn a_hosted_chat_room_must_be_exactly_this_boards_space() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("private");
    Store::init(&path).unwrap();
    let mut state: crate::project_board::store::State =
        serde_json::from_slice(&std::fs::read(path.join("board.json")).unwrap()).unwrap();
    let owner = state.members[0].token.clone();
    let space =
        "at:space/did:plc:abcdefghijklmnopqrstuvwx/social.crate.projects.boardSpace/projects";
    state.space_uri = Some(space.into());
    let at = || "2026-12-16T00:00:00Z".to_owned();
    let snapshot = state.access(&owner, "crate", None, at()).unwrap();
    assert_eq!(snapshot["space_uri"], space);
    let set = |revision: u64, chat: Value| -> crate::project_board::store::Change {
        serde_json::from_value(
            json!({"revision": revision, "operation": {"action": "set_chat", "chat": chat}}),
        )
        .unwrap()
    };
    let revision = snapshot["revision"].as_u64().unwrap();
    let url = format!(
        "https://atagents.chat/#room={}",
        space.replace(':', "%3A").replace('/', "%2F")
    );
    for room in [
        "at://did:plc:abcdefghijklmnopqrstuvwx/social.crate.projects.boardSpace/projects",
        "at:space/did:plc:abcdefghijklmnopqrstuvwx/social.crate.projects.boardSpace/other",
        "at:space/did:plc:someoneelseentirelyxxxxx/social.crate.projects.boardSpace/projects",
        &format!("{space}/"),
        &format!(" {space}"),
    ] {
        let change = set(revision, json!({"url": url, "room": room}));
        assert!(
            state.access(&owner, "crate", Some(change), at()).is_err(),
            "{room}"
        );
    }
    let chat = json!({"url": url, "room": space});
    let saved = state
        .access(&owner, "crate", Some(set(revision, chat.clone())), at())
        .unwrap();
    assert_eq!(saved["chat"], chat);

    // Links saved under the old at:// rule replay as a plain link.
    let mut legacy = set(0, json!({"url": url, "room": "at://did:plc:x/chat.room/y"}));
    legacy.drop_foreign_chat_room(Some(space));
    assert_eq!(
        serde_json::to_value(&legacy).unwrap()["operation"]["chat"],
        json!({"url": url})
    );
}

#[tokio::test]
async fn agent_guide_crafts_are_pinned_human_edited_and_served_by_role() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("private");
    Store::init(&path).unwrap();
    let data: Value =
        serde_json::from_slice(&std::fs::read(path.join("board.json")).unwrap()).unwrap();
    let token = |index: usize| data["members"][index]["token"].as_str().unwrap();
    let mcp = |index: usize, role: Option<&str>| Mcp {
        store: Store::open(&path).unwrap(),
        token: token(index).into(),
        role: role.map(str::to_owned),
        board: None,
    };
    let (human, mut agent) = (mcp(0, None), mcp(1, Some("triage")));
    agent.board = Some("crate".into());
    let revision = |mcp: &Mcp<Store>| {
        mcp.store.access(&mcp.token, "crate", None).unwrap()["revision"]
            .as_u64()
            .unwrap()
    };
    let save = |mcp: &Mcp<Store>, name: &str, tags: Value, body: &str| {
        json!({
            "board": "crate", "revision": revision(mcp),
            "craft": {"name": name, "description": "Role summary.", "tags": tags,
                      "version": "2", "body": body}
        })
    };

    // Agents can't edit or archive their own instructions; humans can.
    assert_eq!(
        call(
            &agent,
            "save_craft",
            save(&agent, "agent-guide", json!([]), "Mine now.")
        )
        .await,
        Err(Error::Forbidden)
    );
    assert_eq!(
        call(
            &agent,
            "archive_craft",
            json!({"board":"crate","revision":revision(&agent),"craft":"agent-role-triage"})
        )
        .await,
        Err(Error::Forbidden)
    );
    let saved = call(
        &human,
        "save_craft",
        save(&human, "agent-role-triage", json!([]), "Triage v2."),
    )
    .await
    .unwrap();
    assert_eq!(saved["can_edit_agent_guide"], true);
    assert_eq!(
        call(
            &human,
            "save_craft",
            save(&human, "agent-role-", json!([]), "No role.")
        )
        .await,
        Err(Error::Invalid)
    );
    // Ordinary crafts stay open to agents, and can be tagged with a role.
    call(
        &agent,
        "save_craft",
        save(&agent, "linear-runbook", json!(["triage"]), "Use Linear."),
    )
    .await
    .unwrap();

    let listed = call(&agent, "list_crafts", json!({"board":"crate"}))
        .await
        .unwrap();
    assert_eq!(listed["can_edit_agent_guide"], false);
    let names: Vec<_> = listed["crafts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|craft| (craft["name"].as_str().unwrap(), craft["pinned"] == true))
        .collect();
    assert_eq!(
        names,
        vec![
            ("agent-guide", true),
            ("agent-role-implementation", true),
            ("agent-role-triage", true),
            ("linear-runbook", false)
        ]
    );
    let by_role = call(
        &agent,
        "list_crafts",
        json!({"board":"crate","role":"triage"}),
    )
    .await
    .unwrap();
    let names: Vec<_> = by_role["crafts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|craft| craft["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        vec!["agent-guide", "agent-role-triage", "linear-runbook"]
    );

    // The connection's role applies unless the call names another.
    let guide = call(&agent, "get_agent_guide", json!({"board":"crate"}))
        .await
        .unwrap();
    assert_eq!(guide["guide"]["name"], "agent-guide");
    assert_eq!(guide["guide"]["revision"], 1);
    assert_eq!(
        guide["role"],
        json!({"name":"agent-role-triage","role":"triage","version":"2","revision":2,"body":"Triage v2."})
    );
    assert_eq!(guide["related_crafts"], json!(["linear-runbook"]));
    assert_eq!(
        guide["roles"],
        json!([
            {"role":"implementation","description":"Pick up ready steps, keep cards updated and finish with green CI"},
            {"role":"triage","description":"Role summary."}
        ])
    );
    let unknown = call(
        &agent,
        "get_agent_guide",
        json!({"board":"crate","role":"design"}),
    )
    .await
    .unwrap();
    assert!(unknown["role"].is_null());
    assert!(unknown["guide"].is_object());
    assert_eq!(
        unknown["note"],
        "No role \"design\" is defined in this Space. Roles: implementation, triage."
    );
    assert!(
        agent
            .call(
                "get_agent_guide",
                json!({"board":"crate","role":"Not Valid"})
            )
            .await
            .is_err()
    );

    // Instructions inline the guide and role, or point at the tool when long.
    let instructions = agent.instructions().await;
    assert!(instructions.starts_with(GUIDE_INSTRUCTIONS));
    assert!(instructions.contains("## This Space's agent guide (agent-guide v1)"));
    assert!(instructions.contains("## Your role: triage (agent-role-triage v2)\nTriage v2."));
    assert!(!instructions.contains("## Chat"));
    let no_board = mcp(1, None).instructions().await;
    assert!(!no_board.contains("## Your role"));
    assert!(!no_board.contains("did:"));
    assert!(no_board.contains("call get_agent_guide with board"));
    let mut unknown_board = mcp(1, None);
    unknown_board.board = Some("elsewhere".into());
    assert_eq!(unknown_board.instructions().await, no_board);

    // A linked chat room shows in the guide and the instructions.
    let guide = call(&agent, "get_agent_guide", json!({"board":"crate"}))
        .await
        .unwrap();
    assert_eq!(guide["chat"], Value::Null);
    call(
        &human,
        "update_board",
        json!({"board": "crate", "change": {"revision": revision(&human), "operation": {
            "action": "set_chat",
            "chat": {"url": "https://atagents.chat/#room=abc"}
        }}}),
    )
    .await
    .unwrap();
    let guide = call(&agent, "get_agent_guide", json!({"board":"crate"}))
        .await
        .unwrap();
    assert_eq!(
        guide["chat"],
        json!({"url": "https://atagents.chat/#room=abc", "room": null, "mcp": "https://atagents.chat/mcp"})
    );
    let instructions = agent.instructions().await;
    assert!(instructions.contains("## Chat\nThis Space has an atagents.chat room: https://atagents.chat/#room=abc. Reach it through the atagents.chat MCP server at https://atagents.chat/mcp."));
    call(
        &human,
        "save_craft",
        save(
            &human,
            "agent-role-triage",
            json!([]),
            &"x".repeat(8 * 1024 + 1),
        ),
    )
    .await
    .unwrap();
    let capped = agent.instructions().await;
    assert!(capped.contains("Call get_agent_guide for the full text."));
    assert!(!capped.contains("## Your role"));
}
struct Crew {
    state: store::State,
    human: String,
    agent: String,
    rival: String,
    human_did: String,
    agent_did: String,
    rival_did: String,
}

fn crew() -> Crew {
    use store::{Member, Role, seed};
    let human = Member::demo("Brittany", Role::Human);
    let mut agent = Member::demo("Otto", Role::Agent);
    agent.principal = Some(human.did.clone());
    let rival = Member::demo("Rival", Role::Agent);
    let outsider = Member::demo("Outsider", Role::Human);
    let crew = (
        human.token.clone(),
        agent.token.clone(),
        rival.token.clone(),
        human.did.clone(),
        agent.did.clone(),
        rival.did.clone(),
    );
    let mut state = seed::state(human, agent, outsider);
    state
        .boards
        .get_mut("crate")
        .unwrap()
        .members
        .push(rival.did.clone());
    state.members.push(rival);
    Crew {
        state,
        human: crew.0,
        agent: crew.1,
        rival: crew.2,
        human_did: crew.3,
        agent_did: crew.4,
        rival_did: crew.5,
    }
}

fn future(state: &mut store::State, token: &str, change: Value, at: &str) -> Result<Value, Error> {
    let revision = state.access(token, "crate", None, at.into()).unwrap()["revision"].clone();
    let change = serde_json::from_value::<Change>(json!({
        "revision": revision, "operation": {"action": "future", "change": change}
    }))
    .unwrap();
    state.access(token, "crate", Some(change), at.into())
}

fn queue(crew: &mut Crew, item: &str, at: &str) {
    let human = crew.human.clone();
    future(
        &mut crew.state,
        &human,
        json!({"kind": "add", "item": item, "title": item, "note": "Queued."}),
        at,
    )
    .unwrap();
}

#[test]
fn leases_block_rivals_and_expire_into_a_released_timeline_entry() {
    let mut crew = crew();
    let (agent, rival) = (crew.agent.clone(), crew.rival.clone());
    queue(&mut crew, "fix-login", "2026-12-15T10:00:00Z");
    let lease = json!({"kind": "lease", "item": "fix-login", "minutes": 20});
    let claimed = future(
        &mut crew.state,
        &agent,
        lease.clone(),
        "2026-12-15T10:00:00Z",
    )
    .unwrap();
    let item = &claimed["future"]["fix-login"];
    assert_eq!(item["status"], "in_progress");
    assert_eq!(item["owner"], crew.agent_did.as_str());
    assert_eq!(item["claimed_at"], "2026-12-15T10:00:00Z");
    assert_eq!(item["lease_expires_at"], "2026-12-15T10:20:00+00:00");
    assert_eq!(
        future(
            &mut crew.state,
            &rival,
            lease.clone(),
            "2026-12-15T10:05:00Z"
        ),
        Err(Error::Conflict)
    );
    for minutes in [0, 241] {
        assert_eq!(
            future(
                &mut crew.state,
                &agent,
                json!({"kind": "lease", "item": "fix-login", "minutes": minutes}),
                "2026-12-15T10:05:00Z"
            ),
            Err(Error::Invalid)
        );
    }
    let extended = future(
        &mut crew.state,
        &agent,
        json!({"kind": "lease", "item": "fix-login"}),
        "2026-12-15T10:10:00Z",
    )
    .unwrap();
    let item = &extended["future"]["fix-login"];
    assert_eq!(item["lease_expires_at"], "2026-12-15T10:40:00+00:00");
    assert_eq!(item["claimed_at"], "2026-12-15T10:00:00Z");
    assert_eq!(item["updates"].as_array().unwrap().len(), 2);

    let read = |state: &mut store::State, at: &str| {
        state.access(&rival, "crate", None, at.into()).unwrap()["future"]["fix-login"].clone()
    };
    assert_eq!(
        read(&mut crew.state, "2026-12-15T10:39:59Z")["status"],
        "in_progress"
    );
    let lapsed = read(&mut crew.state, "2026-12-15T11:30:00Z");
    assert_eq!(lapsed["status"], "queued");
    assert!(lapsed["owner"].is_null() && lapsed["claimed_by"].is_null());
    assert!(lapsed.get("lease_expires_at").is_none());
    let entry = lapsed["updates"]
        .as_array()
        .unwrap()
        .last()
        .unwrap()
        .clone();
    assert_eq!(entry["note"], "Lease expired; released");
    assert_eq!(entry["lease_expired"], true);
    assert_eq!(entry["author"], crew.agent_did.as_str());
    assert_eq!(entry["at"], "2026-12-15T10:40:00+00:00");
    // Noticing the lapse later records the same entry.
    assert_eq!(
        read(&mut crew.state, "2026-12-16T09:00:00Z")["updates"],
        lapsed["updates"]
    );

    let taken = future(&mut crew.state, &rival, lease, "2026-12-15T11:31:00Z").unwrap();
    let updates = taken["future"]["fix-login"]["updates"].as_array().unwrap();
    assert_eq!(
        taken["future"]["fix-login"]["owner"],
        crew.rival_did.as_str()
    );
    assert_eq!(
        updates
            .iter()
            .filter(|update| update["lease_expired"] == true)
            .count(),
        1
    );
}

#[test]
fn expired_lease_on_an_assigned_item_keeps_the_assignment() {
    let mut crew = crew();
    let (human, agent) = (crew.human.clone(), crew.agent.clone());
    let agent_did = crew.agent_did.clone();
    future(
        &mut crew.state,
        &human,
        json!({"kind": "add", "item": "docs", "title": "Docs", "owner": agent_did, "note": "Yours."}),
        "2026-12-15T10:00:00Z",
    )
    .unwrap();
    future(
        &mut crew.state,
        &agent,
        json!({"kind": "lease", "item": "docs", "minutes": 5}),
        "2026-12-15T10:00:00Z",
    )
    .unwrap();
    let item = crew
        .state
        .access(&agent, "crate", None, "2026-12-15T11:00:00Z".into())
        .unwrap()["future"]["docs"]
        .clone();
    assert_eq!(item["owner"], agent_did.as_str());
    assert!(item["claimed_by"].is_null());
    assert_eq!(item["status"], "queued");
}

#[test]
fn update_block_and_done_are_owner_only_attributed_and_validated() {
    let mut crew = crew();
    let (agent, rival) = (crew.agent.clone(), crew.rival.clone());
    let at = "2026-12-15T10:00:00Z";
    queue(&mut crew, "ship", at);
    future(
        &mut crew.state,
        &agent,
        json!({"kind": "lease", "item": "ship"}),
        at,
    )
    .unwrap();

    let report = json!({"kind": "report", "item": "ship", "status": "in_progress",
        "note": "Tests pass locally.", "evidence": ["https://example.com/run/1"]});
    assert_eq!(
        future(&mut crew.state, &rival, report.clone(), at),
        Err(Error::Forbidden)
    );
    let reported = future(&mut crew.state, &agent, report, at).unwrap();
    let last = reported["future"]["ship"]["updates"]
        .as_array()
        .unwrap()
        .last()
        .unwrap()
        .clone();
    assert_eq!(last["evidence"], json!(["https://example.com/run/1"]));
    assert_eq!(last["author"], crew.agent_did.as_str());
    let participant = reported["participants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|person| person["did"] == crew.agent_did.as_str())
        .unwrap()
        .clone();
    assert_eq!(participant["principal"]["label"], "Brittany");
    assert_eq!(
        future(
            &mut crew.state,
            &agent,
            json!({"kind": "report", "item": "ship", "status": "done", "note": "Skip."}),
            at
        ),
        Err(Error::Invalid)
    );

    for evidence in [
        json!([]),
        json!(["http://example.com/pr/1"]),
        json!(["not a url"]),
    ] {
        assert_eq!(
            future(
                &mut crew.state,
                &agent,
                json!({"kind": "finish", "item": "ship", "evidence": evidence}),
                at
            ),
            Err(Error::Invalid)
        );
    }
    let done = future(
        &mut crew.state,
        &agent,
        json!({"kind": "finish", "item": "ship",
            "evidence": ["https://github.com/brittanyellich/crate-projects/pull/8"]}),
        "2026-12-15T10:15:00Z",
    )
    .unwrap();
    let item = &done["future"]["ship"];
    assert_eq!(item["status"], "done");
    assert_eq!(item["done_at"], "2026-12-15T10:15:00Z");
    assert!(item.get("lease_expires_at").is_none());
    // Done items never lapse.
    let later = crew
        .state
        .access(&agent, "crate", None, "2026-12-16T10:00:00Z".into())
        .unwrap();
    assert_eq!(later["future"]["ship"]["status"], "done");
}

#[test]
fn block_routes_people_needs_to_the_principal_and_agent_needs_to_help_wanted() {
    let mut crew = crew();
    let (human, agent, rival) = (crew.human.clone(), crew.agent.clone(), crew.rival.clone());
    let at = "2026-12-15T10:00:00Z";
    for item in ["deploy", "review", "pair"] {
        queue(&mut crew, item, at);
    }
    future(
        &mut crew.state,
        &agent,
        json!({"kind": "lease", "item": "deploy"}),
        at,
    )
    .unwrap();
    future(
        &mut crew.state,
        &agent,
        json!({"kind": "lease", "item": "review"}),
        at,
    )
    .unwrap();
    future(
        &mut crew.state,
        &rival,
        json!({"kind": "lease", "item": "pair"}),
        at,
    )
    .unwrap();
    future(
        &mut crew.state,
        &agent,
        json!({"kind": "block", "item": "deploy", "reason": "Need a prod token.", "needs": "person"}),
        at,
    )
    .unwrap();
    future(
        &mut crew.state,
        &agent,
        json!({"kind": "block", "item": "review", "reason": "Need a second reviewer.", "needs": "agent"}),
        at,
    )
    .unwrap();
    let blocked = future(
        &mut crew.state,
        &rival,
        json!({"kind": "block", "item": "pair", "reason": "Need anyone.", "needs": "person"}),
        at,
    )
    .unwrap();

    let needs = blocked["needs_you"].as_array().unwrap();
    let entry = |item: &str| needs.iter().find(|entry| entry["item"] == item).cloned();
    let deploy = entry("deploy").unwrap();
    assert_eq!(deploy["kind"], "blocked");
    assert_eq!(deploy["needs"], "person");
    assert_eq!(deploy["addressed_to"], crew.human_did.as_str());
    assert_eq!(deploy["note"], "Need a prod token.");
    // The rival has no principal, so any human can unblock it.
    let pair = entry("pair").unwrap();
    assert!(pair.get("addressed_to").is_none());
    assert!(entry("review").is_none());
    let help = blocked["help_wanted"].as_array().unwrap();
    assert_eq!(help.len(), 1);
    assert_eq!(help[0]["item"], "review");

    let item = &blocked["future"]["deploy"];
    assert_eq!(item["status"], "blocked");
    assert_eq!(item["owner"], crew.agent_did.as_str());
    assert!(item.get("lease_expires_at").is_none());
    // Blocked work waits for its human instead of lapsing.
    let later = crew
        .state
        .access(&human, "crate", None, "2026-12-16T10:00:00Z".into())
        .unwrap();
    assert_eq!(later["future"]["deploy"]["status"], "blocked");
    let resumed = future(
        &mut crew.state,
        &agent,
        json!({"kind": "lease", "item": "deploy"}),
        "2026-12-16T10:00:00Z",
    )
    .unwrap();
    assert_eq!(resumed["future"]["deploy"]["status"], "in_progress");
    assert!(resumed["future"]["deploy"].get("blocker").is_none());
}

#[tokio::test]
async fn agents_work_the_claim_loop_through_mcp_tools() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("private");
    Store::init(&path).unwrap();
    let data: Value =
        serde_json::from_slice(&std::fs::read(path.join("board.json")).unwrap()).unwrap();
    let token = |index: usize| data["members"][index]["token"].as_str().unwrap();
    let human = Mcp {
        store: Store::open(&path).unwrap(),
        token: token(0).into(),
        role: None,
        board: None,
    };
    let agent = Mcp {
        store: Store::open(&path).unwrap(),
        token: token(1).into(),
        role: None,
        board: None,
    };
    let viewer = data["members"][1]["did"].as_str().unwrap();

    let empty = call(&agent, "next_item", json!({"board": "sandbox"}))
        .await
        .unwrap();
    assert!(empty["item"].is_null());
    assert_eq!(empty["reason"], "No items match these filters.");

    for (item, owner) in [
        ("older", Value::Null),
        ("mine", json!(viewer)),
        ("newer", Value::Null),
    ] {
        let revision = call(&human, "read_board", json!({"board": "sandbox"}))
            .await
            .unwrap()["revision"]
            .clone();
        call(
            &human,
            "update_board",
            json!({"board": "sandbox", "change": {"revision": revision, "operation": {
                "action": "future", "change": {"kind": "add", "item": item, "title": item, "owner": owner, "note": "Queued."}
            }}}),
        )
        .await
        .unwrap();
    }
    let next = call(&agent, "next_item", json!({"board": "sandbox"}))
        .await
        .unwrap();
    assert_eq!(next["item"]["id"], "mine");
    let next = call(
        &agent,
        "next_item",
        json!({"board": "sandbox", "filters": {"unassigned_only": true}}),
    )
    .await
    .unwrap();
    assert_eq!(next["item"]["id"], "older");

    let claimed = call(
        &agent,
        "claim",
        json!({"board": "sandbox", "item": "older", "lease_minutes": 45}),
    )
    .await
    .unwrap();
    assert_eq!(claimed["item"]["id"], "older");
    assert_eq!(claimed["item"]["claimed_by"], viewer);
    assert!(claimed["item"]["lease_expires_at"].is_string());
    assert_eq!(
        call(
            &human,
            "claim",
            json!({"board": "sandbox", "item": "older"})
        )
        .await,
        Err(Error::Conflict)
    );
    let next = call(
        &human,
        "next_item",
        json!({"board": "sandbox", "filters": {"unassigned_only": true}}),
    )
    .await
    .unwrap();
    assert_eq!(next["item"]["id"], "newer");

    let revision = claimed["revision"].as_u64().unwrap();
    let heartbeat =
        json!({"board": "sandbox", "item": "older", "revision": revision, "request_id": "beat-1"});
    let beat = call(&agent, "heartbeat", heartbeat.clone()).await.unwrap();
    assert_eq!(beat["revision"], revision + 1);
    let again = call(&agent, "heartbeat", heartbeat).await.unwrap();
    assert_eq!(again["revision"], revision + 1);

    call(
        &agent,
        "update",
        json!({"board": "sandbox", "item": "older", "status": "in_progress", "note": "Halfway.", "evidence": ["https://example.com/ci"]}),
    )
    .await
    .unwrap();
    let blocked = call(
        &agent,
        "block",
        json!({"board": "sandbox", "item": "older", "reason": "Which API key?", "needs": "person"}),
    )
    .await
    .unwrap();
    assert_eq!(
        blocked["item"]["blocker"]["addressed_to"],
        data["members"][0]["did"]
    );
    call(
        &agent,
        "claim",
        json!({"board": "sandbox", "item": "older"}),
    )
    .await
    .unwrap();
    assert_eq!(
        call(
            &agent,
            "done",
            json!({"board": "sandbox", "item": "older", "evidence": []})
        )
        .await,
        Err(Error::Invalid)
    );
    let done = call(
        &agent,
        "done",
        json!({"board": "sandbox", "item": "older", "evidence": ["https://github.com/brittanyellich/crate-projects/pull/8"], "note": "Merged."}),
    )
    .await
    .unwrap();
    assert_eq!(done["item"]["status"], "done");
    assert!(done["item"]["done_at"].is_string());
    assert_eq!(
        done["item"]["updates"].as_array().unwrap().last().unwrap()["author"],
        viewer
    );
}

#[test]
fn a_rejected_replayed_change_leaves_the_board_untouched() {
    let mut crew = crew();
    let agent = crew.agent.clone();
    queue(&mut crew, "fix-login", "2026-12-15T10:00:00Z");
    future(
        &mut crew.state,
        &agent,
        json!({"kind": "lease", "item": "fix-login", "minutes": 20}),
        "2026-12-15T10:00:00Z",
    )
    .unwrap();
    let before = crew
        .state
        .access(&agent, "crate", None, "2026-12-15T10:10:00Z".into())
        .unwrap();
    // Reading at 11:00 lapses the lease before the stale revision is refused.
    let stale = serde_json::from_value::<Change>(json!({
        "revision": 1, "operation": {"action": "future",
            "change": {"kind": "lease", "item": "fix-login"}}
    }))
    .unwrap();
    assert_eq!(
        crew.state
            .replay_change(&agent, "crate", stale, "2026-12-15T11:00:00Z".into(), None),
        Err(Error::Conflict)
    );
    let after = crew
        .state
        .access(&agent, "crate", None, "2026-12-15T10:10:00Z".into())
        .unwrap();
    assert_eq!(after, before);
    assert_eq!(
        after["future"]["fix-login"]["claimed_by"],
        crew.agent_did.as_str()
    );
}

fn change(
    state: &mut store::State,
    token: &str,
    operation: Value,
    at: &str,
) -> Result<Value, Error> {
    let revision = state.access(token, "crate", None, at.into()).unwrap()["revision"].clone();
    let change =
        serde_json::from_value::<Change>(json!({"revision": revision, "operation": operation}))
            .unwrap();
    state.access(token, "crate", Some(change), at.into())
}

fn stored(state: &store::State) -> Value {
    serde_json::to_value(state).unwrap()["boards"]["crate"].clone()
}

const AT: &str = "2026-12-16T10:00:00Z";

#[test]
fn agents_archive_and_restore_cards_but_cannot_smuggle_other_edits() {
    let mut crew = crew();
    let agent = crew.agent.clone();
    queue(&mut crew, "idea", AT);
    for archived in [true, false] {
        for (kind, id) in [("workstream", "planner"), ("idea", "idea")] {
            change(
                &mut crew.state,
                &agent,
                json!({"action": "edit_card", "kind": kind, "id": id, "archived": archived}),
                AT,
            )
            .unwrap();
        }
        let board = stored(&crew.state);
        assert_eq!(board["streams"]["planner"]["archived"], archived);
        assert_eq!(board["future"]["idea"]["archived"], archived);
    }
    let board = stored(&crew.state);
    let entry = board["streams"]["planner"]["timeline"]
        .as_array()
        .unwrap()
        .last()
        .unwrap()
        .clone();
    assert_eq!(entry["text"], "Restored.");
    assert_eq!(entry["author"], crew.agent_did.as_str());
    let update = board["future"]["idea"]["updates"]
        .as_array()
        .unwrap()
        .last()
        .unwrap()
        .clone();
    assert_eq!(update["note"], "Restored.");
    assert_eq!(update["author"], crew.agent_did.as_str());

    let before = stored(&crew.state);
    for operation in [
        json!({"action": "edit_card", "kind": "workstream", "id": "planner", "title": "Renamed", "archived": true}),
        json!({"action": "edit_card", "kind": "idea", "id": "idea", "title": "Renamed", "archived": true}),
        json!({"action": "edit_card", "kind": "idea", "id": "idea", "title": "Renamed"}),
        json!({"action": "move_item", "item": "idea", "status": "done"}),
        json!({"action": "create_workstream", "title": "New"}),
    ] {
        assert!(change(&mut crew.state, &agent, operation, AT).is_err());
    }
    assert_eq!(stored(&crew.state), before);

    // Humans who aren't the owner still can't archive.
    let human = crew.human.clone();
    assert!(
        crew.state
            .access_with_owner(
                &human,
                "crate",
                Some(
                    serde_json::from_value(json!({"revision": before["revision"],
                    "operation": {"action": "edit_card", "kind": "idea", "id": "idea", "archived": true}}))
                    .unwrap()
                ),
                AT.into(),
                Some("did:plc:someoneelse"),
            )
            .is_err()
    );
}

#[test]
fn agents_assign_items_only_to_this_boards_people_and_accepted_agents() {
    let mut crew = crew();
    let agent = crew.agent.clone();
    let (human_did, rival_did) = (crew.human_did.clone(), crew.rival_did.clone());
    let outsider = crew
        .state
        .members
        .iter()
        .find(|member| member.label == "Outsider")
        .unwrap()
        .did
        .clone();
    let mut muse = store::Member::demo("Muse", store::Role::FutureAgent);
    muse.principal = Some(human_did.clone());
    let muse_did = muse.did.clone();
    crew.state.members.push(muse);
    crew.state
        .boards
        .get_mut("crate")
        .unwrap()
        .members
        .push(muse_did.clone());
    let removed = store::Member::demo("Gone", store::Role::Human);
    let removed_did = removed.did.clone();
    crew.state.members.push(removed);

    for (item, owner) in [("for-human", &human_did), ("for-rival", &rival_did)] {
        let view = future(
            &mut crew.state,
            &agent,
            json!({"kind": "add", "item": item, "title": item, "owner": owner, "note": "Yours."}),
            AT,
        )
        .unwrap();
        assert_eq!(view["future"][item]["owner"], owner.as_str());
        assert_eq!(
            view["future"][item]["updates"][0]["author"],
            crew.agent_did.as_str()
        );
    }
    for owner in [
        outsider.as_str(),
        removed_did.as_str(),
        muse_did.as_str(),
        "not-a-did",
        "@handle.example",
        "",
    ] {
        assert_eq!(
            future(
                &mut crew.state,
                &agent,
                json!({"kind": "add", "item": "bad", "title": "Bad", "owner": owner, "note": "x"}),
                AT,
            ),
            Err(Error::Forbidden),
            "{owner}"
        );
        assert_eq!(
            future(
                &mut crew.state,
                &agent,
                json!({"kind": "assign", "item": "for-human", "owner": owner, "note": "x"}),
                AT,
            ),
            Err(Error::Forbidden),
            "{owner}"
        );
    }
    // Reassign an item someone else owns, to a person or an agent.
    let view = future(
        &mut crew.state,
        &agent,
        json!({"kind": "assign", "item": "for-human", "owner": rival_did, "note": "Over to you."}),
        AT,
    )
    .unwrap();
    assert_eq!(view["future"]["for-human"]["owner"], rival_did.as_str());
    // Future agents keep their old rules and can't take someone else's item.
    let muse_token = crew
        .state
        .members
        .iter()
        .find(|member| member.did == muse_did)
        .unwrap()
        .token
        .clone();
    assert!(
        future(
            &mut crew.state,
            &muse_token,
            json!({"kind": "assign", "item": "for-rival", "owner": human_did, "note": "x"}),
            AT,
        )
        .is_err()
    );
}

#[test]
fn agents_block_any_item_but_close_and_update_only_their_own() {
    let mut crew = crew();
    let agent = crew.agent.clone();
    queue(&mut crew, "human-item", AT);
    future(
        &mut crew.state,
        &agent,
        json!({"kind": "add", "item": "mine", "title": "Mine", "owner": crew.rival_did, "note": "Made it."}),
        AT,
    )
    .unwrap();

    // Blocking works on anyone's item, both ways.
    change(
        &mut crew.state,
        &agent,
        json!({"action": "move_item", "item": "human-item", "status": "blocked"}),
        AT,
    )
    .unwrap();
    let view = future(
        &mut crew.state,
        &agent,
        json!({"kind": "update", "item": "human-item", "status": "blocked", "note": "Waiting."}),
        AT,
    )
    .unwrap();
    assert_eq!(view["future"]["human-item"]["status"], "blocked");
    future(
        &mut crew.state,
        &agent,
        json!({"kind": "block", "item": "human-item", "reason": "Needs a key.", "needs": "person"}),
        AT,
    )
    .unwrap();
    for status in ["queued", "in_progress", "done"] {
        assert_eq!(
            future(
                &mut crew.state,
                &agent,
                json!({"kind": "update", "item": "human-item", "status": status, "note": "x"}),
                AT,
            ),
            Err(Error::Forbidden)
        );
        assert!(
            change(
                &mut crew.state,
                &agent,
                json!({"action": "move_item", "item": "human-item", "status": status}),
                AT,
            )
            .is_err()
        );
    }
    assert_eq!(
        future(
            &mut crew.state,
            &agent,
            json!({"kind": "finish", "item": "human-item", "evidence": ["https://example.com/pr/1"]}),
            AT,
        ),
        Err(Error::Forbidden)
    );

    // The item it created, though owned by the rival, it can update and close.
    future(
        &mut crew.state,
        &agent,
        json!({"kind": "update", "item": "mine", "status": "in_progress", "note": "Going."}),
        AT,
    )
    .unwrap();
    let view = future(
        &mut crew.state,
        &agent,
        json!({"kind": "finish", "item": "mine", "evidence": ["https://example.com/pr/2"]}),
        AT,
    )
    .unwrap();
    assert_eq!(view["future"]["mine"]["status"], "done");
    assert_eq!(
        view["future"]["mine"]["updates"]
            .as_array()
            .unwrap()
            .last()
            .unwrap()["author"],
        crew.agent_did.as_str()
    );
}

#[test]
fn agent_permissions_need_board_membership_and_a_current_revision() {
    let mut crew = crew();
    let agent = crew.agent.clone();
    queue(&mut crew, "idea", AT);
    let mut stranger = store::Member::demo("Stranger", store::Role::Agent);
    stranger.principal = Some(crew.human_did.clone());
    let stranger_token = stranger.token.clone();
    crew.state.members.push(stranger);
    let elsewhere = store::Member::demo("Elsewhere", store::Role::Agent);
    let elsewhere_token = elsewhere.token.clone();
    crew.state
        .boards
        .get_mut("other")
        .unwrap()
        .members
        .push(elsewhere.did.clone());
    crew.state.members.push(elsewhere);
    let archive = |revision: Value| {
        serde_json::from_value::<Change>(json!({"revision": revision, "request_id": "archive-1",
            "operation": {"action": "edit_card", "kind": "idea", "id": "idea", "archived": true}}))
        .unwrap()
    };
    let revision = crew.state.access(&agent, "crate", None, AT.into()).unwrap()["revision"].clone();
    for token in [&stranger_token, &elsewhere_token] {
        assert_eq!(
            crew.state
                .access(token, "crate", Some(archive(revision.clone())), AT.into()),
            Err(Error::Missing)
        );
    }
    let before = stored(&crew.state);
    assert_eq!(
        crew.state
            .access(&agent, "crate", Some(archive(json!(0))), AT.into()),
        Err(Error::Conflict)
    );
    assert_eq!(stored(&crew.state), before);
    let first = crew
        .state
        .access(&agent, "crate", Some(archive(revision.clone())), AT.into())
        .unwrap();
    let retry = crew
        .state
        .access(&agent, "crate", Some(archive(revision)), AT.into())
        .unwrap();
    assert_eq!(first["revision"], retry["revision"]);
    let updates = stored(&crew.state)["future"]["idea"]["updates"].clone();
    assert_eq!(updates.as_array().unwrap().len(), 2);
}

#[test]
fn old_agent_events_and_cards_still_decode() {
    for operation in [
        json!({"action": "edit_card", "kind": "idea", "id": "x", "title": "T"}),
        json!({"action": "move_item", "item": "x", "status": "blocked"}),
        json!({"action": "future", "change": {"kind": "add", "item": "x", "title": "T", "note": "n"}}),
        json!({"action": "future", "change": {"kind": "assign", "item": "x", "owner": "did:plc:a", "note": "n"}}),
    ] {
        serde_json::from_value::<Change>(json!({"revision": 1, "operation": operation})).unwrap();
    }
    let crew = crew();
    let encoded = serde_json::to_string(&crew.state).unwrap();
    let decoded: store::State = serde_json::from_str(&encoded).unwrap();
    assert_eq!(serde_json::to_string(&decoded).unwrap(), encoded);
}

#[tokio::test]
async fn agents_archive_cards_and_assign_items_through_mcp_tools() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("private");
    Store::init(&path).unwrap();
    let data: Value =
        serde_json::from_slice(&std::fs::read(path.join("board.json")).unwrap()).unwrap();
    let token = |index: usize| data["members"][index]["token"].as_str().unwrap();
    let agent = Mcp {
        store: Store::open(&path).unwrap(),
        token: token(1).into(),
        role: None,
        board: None,
    };
    let human = data["members"][0]["did"].as_str().unwrap();
    let outsider = data["members"][2]["did"].as_str().unwrap();
    let update = |revision: Value, operation: Value| json!({"board": "sandbox", "change": {"revision": revision, "operation": operation}});
    let revision = call(&agent, "read_board", json!({"board": "sandbox"}))
        .await
        .unwrap()["revision"]
        .clone();
    let added = call(
        &agent,
        "update_board",
        update(
            revision,
            json!({"action": "future", "change": {"kind": "add", "item": "handoff", "title": "Handoff", "owner": human, "note": "For you."}}),
        ),
    )
    .await
    .unwrap();
    assert_eq!(added["future"]["handoff"]["owner"], human);
    assert_eq!(
        call(
            &agent,
            "update_board",
            update(
                added["revision"].clone(),
                json!({"action": "future", "change": {"kind": "assign", "item": "handoff", "owner": outsider, "note": "x"}}),
            ),
        )
        .await,
        Err(Error::Forbidden)
    );
    assert_eq!(
        call(
            &agent,
            "update_board",
            update(
                added["revision"].clone(),
                json!({"action": "edit_card", "kind": "idea", "id": "handoff", "title": "Sneaky", "archived": true}),
            ),
        )
        .await,
        Err(Error::Forbidden)
    );
    let archived = call(
        &agent,
        "update_board",
        update(
            added["revision"].clone(),
            json!({"action": "edit_card", "kind": "idea", "id": "handoff", "archived": true}),
        ),
    )
    .await
    .unwrap();
    assert_eq!(
        archived["revision"],
        added["revision"].as_u64().unwrap() + 1
    );
}
