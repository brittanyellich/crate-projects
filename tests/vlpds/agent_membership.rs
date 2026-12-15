use std::{collections::BTreeSet, sync::Arc, time::Duration};

use atproto_space_client::reqwest;
use atrium_xrpc::{
    HttpClient, XrpcClient,
    http::{Request, Response},
};
use serde_json::{Value, json};
use url::Url;

use crate::{
    TemplatePackage,
    common::{TestServer, spaces::SpaceClient, use_plc},
    oauth,
    shared::{Household, Permission, SPACE_TYPE},
};

const KEY: &str = "m8-fixture";
const MEAL: &str = "social.crate.meal.meal";
const GROCERY: &str = "social.crate.meal.grocery";

struct FixtureSession<'a>(&'a SpaceClient);

impl XrpcClient for FixtureSession<'_> {
    fn base_uri(&self) -> String {
        format!("{}/", self.0.srv.base)
    }
}

impl HttpClient for FixtureSession<'_> {
    async fn send_http(
        &self,
        request: Request<Vec<u8>>,
    ) -> Result<Response<Vec<u8>>, Box<dyn std::error::Error + Send + Sync>> {
        let base = self.base_uri();
        let uri = request.uri().to_string();
        let endpoint = uri
            .strip_prefix(&base)
            .and_then(|path| path.trim_start_matches('/').strip_prefix("xrpc/"))
            .ok_or("fixture request left its loopback PDS")?;
        let body = if request.body().is_empty() {
            None
        } else {
            Some(serde_json::from_slice(request.body())?)
        };
        let response = oauth::xrpc_dpop(
            &self.0.srv,
            &self.0.key,
            &self.0.access,
            request.method().as_str(),
            endpoint,
            body,
        )
        .await;
        let mut result = Response::builder().status(response.status);
        *result.headers_mut().unwrap() = response.headers;
        // The upstream helper represents an empty response as JSON null.
        let bytes = if response.body.is_null()
            && !result.headers_ref().unwrap().contains_key("content-type")
        {
            Vec::new()
        } else {
            serde_json::to_vec(&response.body)?
        };
        Ok(result.body(bytes)?)
    }
}

fn grocery(name: &str) -> Value {
    json!({"$type": GROCERY, "name": name, "checked": false})
}

fn scope_parts(scope: &str) -> BTreeSet<(String, String)> {
    let mut parts = BTreeSet::new();
    for item in scope.split_ascii_whitespace() {
        if let Some((resource, query)) = item.split_once('?') {
            parts.insert((resource.into(), String::new()));
            parts.extend(url::form_urlencoded::parse(query.as_bytes()).into_owned());
        } else {
            parts.insert((item.into(), String::new()));
        }
    }
    parts
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn planner_real_vlpds_agent_membership() {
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
    let package = TemplatePackage::load(
        std::path::Path::new(env!("M8_PLANNER_ROOT"))
            .join("templates/meal-planner")
            .as_path(),
    )
    .unwrap();
    let owner = SpaceClient::new(
        &pds,
        "m8-owner",
        &format!(
            "space:{SPACE_TYPE}?skey={KEY}&action=read&action=read_self&manage=create&manage=update"
        ),
    )
    .await;
    let owner_space = Household::new(&package, &owner.did, &owner.did, KEY).unwrap();
    let owner_rpc = FixtureSession(&owner);
    owner_space.install(&owner_rpc, true).await.unwrap();

    let scope = owner_space
        .scope(Permission::Create(GROCERY))
        .unwrap()
        .replace("&action=read_self", "");
    let agent = SpaceClient::new(&pds, "m8-agent", &scope).await;
    let sibling = SpaceClient::new(&pds, "m8-sibling", &scope).await;
    for issued in [&agent.scope, &sibling.scope] {
        assert_eq!(
            scope_parts(issued),
            scope_parts(&format!("atproto {scope}"))
        );
    }
    assert_ne!(agent.did, sibling.did);
    for did in [&agent.did, &sibling.did] {
        owner_space.add_member(&owner_rpc, did).await.unwrap();
    }
    let agent_space = Household::new(&package, &agent.did, &owner.did, KEY).unwrap();
    let sibling_space = Household::new(&package, &sibling.did, &owner.did, KEY).unwrap();
    assert_eq!(
        scope,
        agent_space.scope(Permission::Create(GROCERY)).unwrap()
    );
    let agent_rpc = FixtureSession(&agent);
    let sibling_rpc = FixtureSession(&sibling);
    let origin = Url::parse(&pds.url).unwrap();
    let sync = super::SharedSync {
        http: reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap(),
        projects_snapshot_http: None,
        plc_directory: Url::parse(&plc.url).unwrap(),
        origins: BTreeSet::from([origin.clone()]),
        authority_origin: origin,
    };

    let other_owner = SpaceClient::for_account(
        &pds,
        &owner.did,
        &owner.handle,
        &owner.session_jwt,
        &format!(
            "space:{SPACE_TYPE}?skey=outside-grant&action=read_self&manage=create&manage=update"
        ),
    )
    .await;
    let other = Household::new(&package, &owner.did, &owner.did, "outside-grant").unwrap();
    let other_rpc = FixtureSession(&other_owner);
    other.install(&other_rpc, true).await.unwrap();
    other.add_member(&other_rpc, &agent.did).await.unwrap();
    let denied = agent.post("com.atproto.space.createRecord", json!({
        "space": other.uri(), "repo": agent.did, "collection": GROCERY, "record": grocery("outside")
    })).await;
    denied.err(403, "ScopeMissingError");

    agent
        .post(
            "com.atproto.space.createRecord",
            json!({
                "space": owner_space.uri(), "repo": agent.did, "collection": MEAL,
                "record": {"$type": MEAL, "name": "Synthetic meal", "date": "2027-01-12"}
            }),
        )
        .await
        .err(403, "ScopeMissingError");

    let value = grocery("Synthetic fixture beans");
    let receipt = sync
        .create_record(&agent_rpc, &owner_rpc, &agent_space, GROCERY, value.clone())
        .await
        .unwrap();
    let uri = receipt["uri"].as_str().unwrap();
    let rkey = uri.rsplit('/').next().unwrap();
    assert_eq!(
        uri,
        format!("{}/{}/{GROCERY}/{rkey}", owner_space.uri(), agent.did)
    );

    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let snapshot = sync
                .pull(&owner_rpc, &owner_rpc, &owner_space)
                .await
                .unwrap();
            if snapshot["records"]
                == json!([{
                    "repo": agent.did, "collection": GROCERY, "rkey": rkey, "value": value
                }])
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("owner received the exact agent record through signed sync");

    let (status, sessions) = agent
        .srv
        .bearer(&agent.session_jwt, "vlpds.oauth.listSessions", false, None)
        .await;
    assert_eq!(status, 200);
    assert_eq!(sessions["sessions"].as_array().unwrap().len(), 1);
    let client_id = oauth::Flow::loopback(&format!("atproto {scope}"), &agent.key).client_id;
    assert_eq!(sessions["sessions"][0]["clientId"], client_id);
    let (status, _) = agent
        .srv
        .bearer(
            &agent.session_jwt,
            "vlpds.oauth.revokeSession",
            true,
            Some(json!({"id": sessions["sessions"][0]["id"]})),
        )
        .await;
    assert_eq!(status, 200);
    let members = owner_space.list_members(&owner_rpc).await.unwrap();
    assert!(
        members["members"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["did"] == agent.did)
    );
    assert!(agent_space.delegation(&agent_rpc).await.is_err());
    assert!(
        sync.create_record(
            &agent_rpc,
            &owner_rpc,
            &agent_space,
            GROCERY,
            grocery("revoked")
        )
        .await
        .is_err()
    );
    agent.post("com.atproto.space.createRecord", json!({
        "space": owner_space.uri(), "repo": agent.did, "collection": GROCERY, "record": grocery("revoked")
    })).await.err_status(401);
    sync.create_record(
        &sibling_rpc,
        &owner_rpc,
        &sibling_space,
        GROCERY,
        grocery("Sibling still active"),
    )
    .await
    .unwrap();

    // Prove removal with an independently valid OAuth grant.
    let agent =
        SpaceClient::for_account(&pds, &agent.did, &agent.handle, &agent.session_jwt, &scope).await;
    let fresh_rpc = FixtureSession(&agent);
    agent_space.delegation(&fresh_rpc).await.unwrap();
    owner_space
        .remove_member(
            &owner_rpc,
            &agent.did,
            &owner_space.removal_target(&agent.did).unwrap(),
        )
        .await
        .unwrap();
    let error = sync
        .pull(&fresh_rpc, &owner_rpc, &agent_space)
        .await
        .unwrap_err();
    assert_eq!(error, "Space authority denied fresh access");
    assert!(sibling_space.delegation(&sibling_rpc).await.is_ok());
}
