use super::*;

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
