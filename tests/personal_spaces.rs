use std::{collections::VecDeque, path::Path, sync::Mutex};

use atrium_xrpc::{
    HttpClient, XrpcClient,
    http::{Request, Response},
};
use serde_json::{Value, json};
use crate_projects::{
    TemplatePackage,
    personal::{BatchWrite, PersonalSpace, RecordWrite, WriteAction},
};

const DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";
const COLLECTION: &str = "social.crate.planner.goal";
const OTHER: &str = "social.crate.planner.routine";

#[derive(Default)]
struct MockPds {
    requests: Mutex<Vec<Request<Vec<u8>>>>,
    responses: Mutex<VecDeque<(u16, Value)>>,
}

impl MockPds {
    fn returning(responses: impl IntoIterator<Item = (u16, Value)>) -> Self {
        Self {
            requests: Mutex::default(),
            responses: Mutex::new(responses.into_iter().collect()),
        }
    }
}

impl HttpClient for MockPds {
    async fn send_http(
        &self,
        request: Request<Vec<u8>>,
    ) -> Result<Response<Vec<u8>>, Box<dyn std::error::Error + Send + Sync>> {
        self.requests.lock().unwrap().push(request);
        let (status, value) = self
            .responses
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected PDS call");
        let response = Response::builder().status(status);
        if status == 204 {
            return Ok(response.body(Vec::new())?);
        }
        Ok(response
            .header("content-type", "application/json")
            .body(serde_json::to_vec(&value)?)?)
    }
}

impl XrpcClient for MockPds {
    fn base_uri(&self) -> String {
        "https://pds.example".into()
    }
}

fn package() -> TemplatePackage {
    TemplatePackage::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("templates/planner")).unwrap()
}

fn personal_policy(space: &PersonalSpace<'_>) -> Value {
    json!({"space": space.uri(), "policy": {"$type": "com.atproto.personalspace.policy"}})
}

fn goal() -> Value {
    json!({"$type": COLLECTION, "year": 2027, "title": "A goal", "area": "health",
        "kind": "progress", "horizon": "annual", "status": "active"})
}

#[test]
fn consent_is_bound_to_the_space_key_action_and_declared_collection() {
    let package = package();
    let space = PersonalSpace::new(&package, DID).unwrap();
    let scope = space
        .scope(false, Some((COLLECTION, WriteAction::Put)))
        .unwrap();
    assert_eq!(
        scope,
        format!(
            "space:social.crate.planner.notebook?skey=self&action=read_self&action=create&action=update&collection={COLLECTION}"
        )
    );
    assert!(space.scope(true, None).unwrap().contains("&manage=create"));
    assert!(
        space
            .scope(false, Some(("org.example.book", WriteAction::Delete)))
            .is_err()
    );
}

#[tokio::test]
async fn retrying_install_verifies_the_existing_space_and_policy() {
    let package = package();
    let space = PersonalSpace::new(&package, DID).unwrap();
    let pds = MockPds::returning([
        (400, json!({"error": "SpaceAlreadyExists"})),
        (200, personal_policy(&space)),
    ]);
    space.install(&pds).await.unwrap();
    let requests = pds.requests.lock().unwrap();
    let create: Value = serde_json::from_slice(requests[0].body()).unwrap();
    assert_eq!(create["skey"], "self");
    assert_eq!(create["spaceType"], package.manifest().space_type);
    assert_eq!(
        create["policy"]["$type"],
        "com.atproto.personalspace.policy"
    );
    assert!(requests[1].uri().path().ends_with(".getSpace"));
}

#[tokio::test]
async fn invalid_record_and_batch_stop_before_network() {
    let package = package();
    let space = PersonalSpace::new(&package, DID).unwrap();
    let pds = MockPds::default();
    let invalid = json!({"$type": OTHER});
    let error = space
        .write(
            &pds,
            RecordWrite {
                action: WriteAction::Create,
                collection: COLLECTION,
                key: None,
                value: &invalid,
            },
        )
        .await
        .unwrap_err();
    assert!(error.contains("record.$type"), "{error}");
    let error = space
        .apply_writes(
            &pds,
            COLLECTION,
            &[
                BatchWrite::Create {
                    rkey: None,
                    value: goal(),
                },
                BatchWrite::Update {
                    rkey: "an-example".into(),
                    value: json!({"$type": COLLECTION}),
                },
            ],
        )
        .await
        .unwrap_err();
    assert!(error.contains("writes[1]: record."), "{error}");
    assert!(pds.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn validated_write_uses_the_authenticated_repo_and_exact_space() {
    let package = package();
    let space = PersonalSpace::new(&package, DID).unwrap();
    let pds = MockPds::returning([
        (200, personal_policy(&space)),
        (200, json!({"results": []})),
    ]);
    space
        .write(
            &pds,
            RecordWrite {
                action: WriteAction::Update,
                collection: COLLECTION,
                key: Some("example"),
                value: &goal(),
            },
        )
        .await
        .unwrap();
    let requests = pds.requests.lock().unwrap();
    assert!(requests[1].uri().path().ends_with(".applyWrites"));
    let write: Value = serde_json::from_slice(requests[1].body()).unwrap();
    assert_eq!(write["repo"], DID);
    assert_eq!(write["space"], space.uri());
    assert_eq!(
        write["writes"][0]["$type"],
        "com.atproto.space.applyWrites#update"
    );
    assert_eq!(write["writes"][0]["value"], goal());
}

#[tokio::test]
async fn list_applies_exact_value_filter_and_retains_cursor() {
    let package = package();
    let space = PersonalSpace::new(&package, DID).unwrap();
    let pds = MockPds::returning([
        (200, personal_policy(&space)),
        (
            200,
            json!({"records": [
            {"collection": COLLECTION, "value": {"year": 2027}},
            {"collection": COLLECTION, "value": {"year": 2028}}
        ], "cursor": "next"}),
        ),
    ]);
    let page = space
        .list(&pds, COLLECTION, None, Some(("year", &json!(2027))))
        .await
        .unwrap();
    assert_eq!(page["records"].as_array().unwrap().len(), 1);
    assert_eq!(page["cursor"], "next");
    let requests = pds.requests.lock().unwrap();
    let url = url::Url::parse(&requests[1].uri().to_string()).unwrap();
    assert!(
        url.query_pairs()
            .any(|(key, value)| key == "collection" && value == COLLECTION)
    );
}

#[tokio::test]
async fn delete_requires_confirmation_for_the_exact_record() {
    let package = package();
    let space = PersonalSpace::new(&package, DID).unwrap();
    let pds = MockPds::returning([(200, personal_policy(&space)), (204, Value::Null)]);
    let confirmation = space.request_delete(COLLECTION, "example").unwrap();
    assert!(
        space
            .delete(&pds, COLLECTION, "other", &confirmation)
            .await
            .is_err()
    );
    assert!(pds.requests.lock().unwrap().is_empty());
    space
        .delete(&pds, COLLECTION, "example", &confirmation)
        .await
        .unwrap();
    assert!(
        pds.requests.lock().unwrap()[1]
            .uri()
            .path()
            .ends_with(".deleteRecord")
    );
}

#[tokio::test]
async fn legacy_alpha_address_is_selected_using_read_only_probe() {
    let package = package();
    let space = PersonalSpace::new(&package, DID).unwrap();
    let legacy = format!("at://{DID}/space/{}/self", package.manifest().space_type);
    let pds = MockPds::returning([
        (400, json!({"error": "InvalidRequest"})),
        (
            200,
            json!({"space": legacy, "policy": {"$type": "com.atproto.personalspace.policy"}}),
        ),
        (200, json!({"results": []})),
    ]);
    space
        .write(
            &pds,
            RecordWrite {
                action: WriteAction::Update,
                collection: COLLECTION,
                key: Some("example"),
                value: &goal(),
            },
        )
        .await
        .unwrap();
    let requests = pds.requests.lock().unwrap();
    assert_eq!(requests[0].method(), "GET");
    assert_eq!(requests[1].method(), "GET");
    let write: Value = serde_json::from_slice(requests[2].body()).unwrap();
    assert_eq!(write["space"], legacy);
}

#[tokio::test]
async fn install_accepts_exact_legacy_space_response_and_checks_policy() {
    let package = package();
    let space = PersonalSpace::new(&package, DID).unwrap();
    let legacy = format!("at://{DID}/space/{}/self", package.manifest().space_type);
    let pds = MockPds::returning([
        (200, json!({"space": legacy})),
        (400, json!({"error": "InvalidRequest"})),
        (
            200,
            json!({"space": legacy, "policy": {"$type": "com.atproto.personalspace.policy"}}),
        ),
    ]);
    let receipt = space.install(&pds).await.unwrap();
    assert_eq!(
        serde_json::to_value(receipt).unwrap(),
        json!({"space": legacy, "canonicalSpace": space.uri()})
    );
}

#[tokio::test]
async fn keyed_create_checks_the_exact_receipt_without_retry() {
    let package = package();
    let space = PersonalSpace::new(&package, DID).unwrap();
    let key = "3jzfcijpj2z2a";
    let modern = format!("{}/{DID}/{COLLECTION}/{key}", space.uri());
    let legacy_space = format!("at://{DID}/space/{}/self", package.manifest().space_type);
    let legacy = format!("{legacy_space}/{DID}/{COLLECTION}/{key}");
    let mut legacy_policy = personal_policy(&space);
    legacy_policy["space"] = json!(legacy_space);
    let other = "did:plc:zyxwvutsrqponmlkjihgfedc";
    let record = goal();
    let write = || RecordWrite {
        action: WriteAction::Create,
        collection: COLLECTION,
        key: Some(key),
        value: &record,
    };
    for receipt in [
        json!({}),
        json!({"uri":false}),
        json!({"uri":"malformed"}),
        json!({"uri":format!("{modern}?extra=1")}),
        json!({"uri":format!("at:space/{other}/{}/self/{DID}/{COLLECTION}/{key}", package.manifest().space_type)}),
        json!({"uri":format!("{}/{other}/{COLLECTION}/{key}", space.uri())}),
        json!({"uri":format!("{}/{DID}/{OTHER}/{key}", space.uri())}),
        json!({"uri":format!("{}/{DID}/{COLLECTION}/different", space.uri())}),
        json!({"uri":legacy}),
    ] {
        let pds = MockPds::returning([(200, personal_policy(&space)), (200, receipt)]);
        let error = space.write(&pds, write()).await.unwrap_err();
        assert!(error.contains("may have committed"), "{error}");
        assert_eq!(pds.requests.lock().unwrap().len(), 2);
    }
    let pds = MockPds::returning([(200, personal_policy(&space)), (200, json!({"uri":modern}))]);
    assert_eq!(space.write(&pds, write()).await.unwrap()["uri"], modern);

    for uri in [modern, legacy] {
        let pds = MockPds::returning([
            (400, json!({"error":"InvalidRequest"})),
            (200, legacy_policy.clone()),
            (200, json!({"uri":uri})),
        ]);
        assert_eq!(space.write(&pds, write()).await.unwrap()["uri"], uri);
        let calls = pds.requests.lock().unwrap();
        assert_eq!(calls.len(), 3);
        let input: Value = serde_json::from_slice(calls[2].body()).unwrap();
        assert_eq!(input["space"], legacy_space);
    }
}

#[tokio::test]
async fn dedicated_fresh_install_never_reuses_self_or_adopts_a_concurrent_create() {
    let package = package();
    let key = "pilot-aaaaaaaaaaaaaaa3";
    let space = PersonalSpace::with_key(&package, DID, key).unwrap();
    assert_eq!(
        space.uri(),
        format!("at:space/{DID}/{}/{key}", package.manifest().space_type)
    );
    let scope = space.scope(true, None).unwrap();
    assert_eq!(
        scope,
        format!(
            "space:{}?skey={key}&action=read_self&manage=create",
            package.manifest().space_type
        )
    );

    let pds = MockPds::returning([
        (400, json!({"error":"SpaceNotFound"})),
        (400, json!({"error":"SpaceAlreadyExists"})),
    ]);
    space.require_uninstalled(&pds).await.unwrap();
    assert!(
        space
            .install_fresh(&pds)
            .await
            .unwrap_err()
            .contains("SpaceAlreadyExists")
    );
    {
        let calls = pds.requests.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert!(calls[0].uri().query().unwrap().contains(key));
        let create: Value = serde_json::from_slice(calls[1].body()).unwrap();
        assert_eq!(create["skey"], key);
    }

    let pds = MockPds::returning([
        (400, json!({"error":"SpaceNotFound"})),
        (200, json!({"space":space.uri()})),
        (200, personal_policy(&space)),
    ]);
    space.require_uninstalled(&pds).await.unwrap();
    assert_eq!(space.install_fresh(&pds).await.unwrap().space, space.uri());

    let self_space = PersonalSpace::new(&package, DID).unwrap();
    let pds = MockPds::returning([(200, personal_policy(&self_space))]);
    assert!(space.check_installed(&pds).await.is_err());
    assert_eq!(pds.requests.lock().unwrap().len(), 1);
}
