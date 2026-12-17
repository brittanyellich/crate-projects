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
    write(state, token, change, at)
}

/// What the write entry points do: refuse a client epoch, stamp the board's.
fn write(
    state: &mut store::State,
    token: &str,
    mut change: Change,
    at: &str,
) -> Result<Value, Error> {
    state.stamp_agent_rights(token, "crate", &mut change)?;
    state.access(token, "crate", Some(change), at.into())
}

fn fut(state: &mut store::State, token: &str, change: Value, at: &str) -> Result<Value, Error> {
    self::change(
        state,
        token,
        json!({"action": "future", "change": change}),
        at,
    )
}

fn opted_crew() -> Crew {
    let mut crew = crew();
    let human = crew.human.clone();
    change(
        &mut crew.state,
        &human,
        json!({"action": "enable_agent_rights"}),
        AT,
    )
    .unwrap();
    crew
}

fn stored(state: &store::State) -> Value {
    serde_json::to_value(state).unwrap()["boards"]["crate"].clone()
}

const AT: &str = "2026-12-16T10:00:00Z";

#[test]
fn agents_archive_and_restore_cards_but_cannot_smuggle_other_edits() {
    let mut crew = opted_crew();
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
    let mut crew = opted_crew();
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
        let view = fut(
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
            fut(
                &mut crew.state,
                &agent,
                json!({"kind": "add", "item": "bad", "title": "Bad", "owner": owner, "note": "x"}),
                AT,
            ),
            Err(Error::Forbidden),
            "{owner}"
        );
        assert_eq!(
            fut(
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
    let view = fut(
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
        fut(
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
    let mut crew = opted_crew();
    let agent = crew.agent.clone();
    queue(&mut crew, "human-item", AT);
    fut(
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
    let view = fut(
        &mut crew.state,
        &agent,
        json!({"kind": "update", "item": "human-item", "status": "blocked", "note": "Waiting."}),
        AT,
    )
    .unwrap();
    assert_eq!(view["future"]["human-item"]["status"], "blocked");
    fut(
        &mut crew.state,
        &agent,
        json!({"kind": "block", "item": "human-item", "reason": "Needs a key.", "needs": "person"}),
        AT,
    )
    .unwrap();
    for status in ["queued", "in_progress", "done"] {
        assert_eq!(
            fut(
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
        fut(
            &mut crew.state,
            &agent,
            json!({"kind": "finish", "item": "human-item", "evidence": ["https://example.com/pr/1"]}),
            AT,
        ),
        Err(Error::Forbidden)
    );

    // The item it created, though owned by the rival, it can update and close.
    fut(
        &mut crew.state,
        &agent,
        json!({"kind": "update", "item": "mine", "status": "in_progress", "note": "Going."}),
        AT,
    )
    .unwrap();
    let view = fut(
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
    let mut crew = opted_crew();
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
            write(&mut crew.state, token, archive(revision.clone()), AT),
            Err(Error::Missing)
        );
    }
    let before = stored(&crew.state);
    assert_eq!(
        write(&mut crew.state, &agent, archive(json!(0)), AT),
        Err(Error::Conflict)
    );
    assert_eq!(stored(&crew.state), before);
    let first = write(&mut crew.state, &agent, archive(revision.clone()), AT).unwrap();
    let retry = write(&mut crew.state, &agent, archive(revision), AT).unwrap();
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
    let owner = Mcp {
        store: Store::open(&path).unwrap(),
        token: token(0).into(),
        role: None,
        board: None,
    };
    let enable = |revision: Value| {
        json!({"board": "sandbox", "change": {"revision": revision,
            "operation": {"action": "enable_agent_rights"}}})
    };
    let revision = call(&owner, "read_board", json!({"board": "sandbox"}))
        .await
        .unwrap()["revision"]
        .clone();
    // Before opt-in an agent's archive is still owner-only.
    assert_eq!(
        call(
            &agent,
            "update_board",
            json!({"board": "sandbox", "change": {"revision": revision.clone(), "operation":
                {"action": "edit_card", "kind": "workstream", "id": "planner", "archived": true}}}),
        )
        .await,
        Err(Error::Forbidden)
    );
    assert_eq!(
        call(&agent, "update_board", enable(revision.clone())).await,
        Err(Error::Forbidden)
    );
    let opted = call(&owner, "update_board", enable(revision))
        .await
        .unwrap();
    // One-way: a second opt-in is refused and the epoch is unchanged.
    let saved = || {
        serde_json::from_slice::<Value>(&std::fs::read(path.join("board.json")).unwrap()).unwrap()
            ["boards"]["sandbox"]["agent_rights"]["epoch"]
            .clone()
    };
    let epoch = saved();
    assert_eq!(epoch.as_str().unwrap().len(), 32);
    assert_eq!(
        call(&owner, "update_board", enable(opted["revision"].clone())).await,
        Err(Error::Conflict)
    );
    assert_eq!(saved(), epoch);
    // A client can't choose the epoch, even the right one.
    assert_eq!(
        call(
            &agent,
            "update_board",
            json!({"board": "sandbox", "change": {"revision": opted["revision"].clone(),
                "agent_rights_epoch": epoch, "operation":
                {"action": "edit_card", "kind": "workstream", "id": "planner", "archived": true}}}),
        )
        .await,
        Err(Error::Invalid)
    );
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

fn new_rights_operations(crew: &Crew) -> Vec<Value> {
    let future = |change: Value| json!({"action": "future", "change": change});
    vec![
        json!({"action": "edit_card", "kind": "workstream", "id": "planner", "archived": true}),
        json!({"action": "move_item", "item": "human-item", "status": "blocked"}),
        future(
            json!({"kind": "add", "item": "for-rival", "title": "T", "owner": crew.rival_did, "note": "n"}),
        ),
        future(
            json!({"kind": "assign", "item": "human-item", "owner": crew.rival_did, "note": "n"}),
        ),
        future(json!({"kind": "update", "item": "human-item", "status": "blocked", "note": "n"})),
        future(json!({"kind": "block", "item": "human-item", "reason": "r", "needs": "any"})),
    ]
}

#[test]
fn without_opt_in_agents_keep_the_legacy_rules() {
    let mut crew = crew();
    let agent = crew.agent.clone();
    queue(&mut crew, "human-item", AT);
    let before = stored(&crew.state);
    for operation in new_rights_operations(&crew) {
        assert!(
            change(&mut crew.state, &agent, operation.clone(), AT).is_err(),
            "{operation}"
        );
    }
    assert_eq!(stored(&crew.state), before);
    assert!(before.get("agent_rights").is_none());
}

#[test]
fn the_epoch_selects_rules_but_role_and_author_checks_still_apply() {
    let mut crew = opted_crew();
    let agent = crew.agent.clone();
    queue(&mut crew, "human-item", AT);
    let epoch = stored(&crew.state)["agent_rights"]["epoch"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut muse = store::Member::demo("Muse", store::Role::FutureAgent);
    muse.principal = Some(crew.human_did.clone());
    let muse_token = muse.token.clone();
    crew.state
        .boards
        .get_mut("crate")
        .unwrap()
        .members
        .push(muse.did.clone());
    crew.state.members.push(muse);
    // Replay hands the stored epoch straight to the board, so call it directly.
    let replayed = |state: &mut store::State, token: &str, epoch: &str, operation: &Value| {
        let revision = state.access(token, "crate", None, AT.into()).unwrap()["revision"].clone();
        let change = serde_json::from_value::<Change>(json!({"revision": revision,
            "agent_rights_epoch": epoch, "operation": operation}))
        .unwrap();
        state.access(token, "crate", Some(change), AT.into())
    };
    let before = stored(&crew.state);
    for operation in new_rights_operations(&crew) {
        // A guessed epoch falls back to the legacy rules.
        assert!(replayed(&mut crew.state, &agent, &"0".repeat(32), &operation).is_err());
        // The right epoch from a future agent or a human gets nothing new.
        assert!(replayed(&mut crew.state, &muse_token, &epoch, &operation).is_err());
    }
    let human = crew.human.clone();
    assert!(
        replayed(
            &mut crew.state,
            &human,
            &epoch,
            &json!({"action": "future", "change": {"kind": "assign", "item": "human-item", "owner": crew.rival_did, "note": "n"}}),
        )
        .is_ok()
    );
    let _ = before;
    // An agent can't opt in.
    let mut fresh = super::crew();
    let fresh_agent = fresh.agent.clone();
    assert_eq!(
        change(
            &mut fresh.state,
            &fresh_agent,
            json!({"action": "enable_agent_rights"}),
            AT
        ),
        Err(Error::Forbidden)
    );
}

#[test]
fn opt_in_is_one_way_and_survives_a_restart() {
    let mut crew = opted_crew();
    let human = crew.human.clone();
    let epoch = stored(&crew.state)["agent_rights"].clone();
    assert_eq!(
        change(
            &mut crew.state,
            &human,
            json!({"action": "enable_agent_rights"}),
            AT
        ),
        Err(Error::Conflict)
    );
    assert_eq!(stored(&crew.state)["agent_rights"], epoch);
    let restarted: store::State =
        serde_json::from_value(serde_json::to_value(&crew.state).unwrap()).unwrap();
    assert_eq!(stored(&restarted)["agent_rights"], epoch);
    // There is no off or rotate action.
    for action in [
        "disable_agent_rights",
        "rotate_agent_rights",
        "clear_agent_rights",
    ] {
        assert!(
            serde_json::from_value::<Change>(
                json!({"revision": 1, "operation": {"action": action}})
            )
            .is_err()
        );
    }
    assert!(
        serde_json::from_value::<Change>(
            json!({"revision": 1, "operation": {"action": "enable_agent_rights", "enabled": false}})
        )
        .is_err()
    );
}

/// Each new right leaves an entry holding the agent's DID, which the board
/// view labels with the agent's handle through `participants`.
#[test]
fn every_new_agent_action_records_the_agent_and_shows_its_handle() {
    let mut crew = opted_crew();
    let agent = crew.agent.clone();
    let agent_did = crew.agent_did.clone();
    queue(&mut crew, "human-item", AT);
    let last_author = |state: &store::State, item: &str| {
        stored(state)["future"][item]["updates"]
            .as_array()
            .unwrap()
            .last()
            .unwrap()["author"]
            .clone()
    };
    let steps = [
        (
            "human-item",
            json!({"kind": "assign", "item": "human-item", "owner": crew.rival_did, "note": "Yours."}),
        ),
        (
            "human-item",
            json!({"kind": "update", "item": "human-item", "status": "blocked", "note": "Stuck."}),
        ),
        (
            "human-item",
            json!({"kind": "block", "item": "human-item", "reason": "Waiting.", "needs": "any"}),
        ),
        (
            "for-rival",
            json!({"kind": "add", "item": "for-rival", "title": "T", "owner": crew.rival_did, "note": "n"}),
        ),
        (
            "for-rival",
            json!({"kind": "update", "item": "for-rival", "status": "in_progress", "note": "Started."}),
        ),
    ];
    for (item, step) in steps {
        let view = fut(&mut crew.state, &agent, step.clone(), AT).unwrap();
        assert_eq!(last_author(&crew.state, item), agent_did, "{step}");
        let shown = view["participants"]
            .as_array()
            .unwrap()
            .iter()
            .find(|participant| participant["did"] == agent_did)
            .unwrap()["label"]
            .clone();
        assert_eq!(shown, "Otto");
    }
}
