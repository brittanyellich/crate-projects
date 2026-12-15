//! Two PDSes on one PLC directory: the Space owner on one, a member on the
//! other. The member writes into its own repo on its own PDS and the owner
//! reads that record through signed sync.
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

const KEY: &str = "cross-pds-fixture";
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn planner_cross_pds_membership() {
    let plc = vlpds::plc::mock::MockPlc::start().await;
    let spawn = || {
        let plc = plc.url.clone();
        TestServer::spawn_with(move |config| {
            use_plc(config, plc, Arc::new(vlatproto::crypto::Keypair::generate()));
            config.spaces = true;
        })
    };
    // `home` stands in for pds.crate.social; `away` is a member's own PDS.
    let home = spawn().await;
    let away = spawn().await;
    assert_ne!(home.url, away.url);

    let package = TemplatePackage::load(
        std::path::Path::new(env!("M8_PLANNER_ROOT"))
            .join("templates/meal-planner")
            .as_path(),
    )
    .unwrap();
    let owner = SpaceClient::new(
        &home,
        "cross-owner",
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
    let member = SpaceClient::new(&away, "cross-member", &scope).await;
    owner_space.add_member(&owner_rpc, &member.did).await.unwrap();
    let member_space = Household::new(&package, &member.did, &owner.did, KEY).unwrap();
    let member_rpc = FixtureSession(&member);

    let home_origin = Url::parse(&home.url).unwrap();
    let away_origin = Url::parse(&away.url).unwrap();
    let sync = super::SharedSync {
        http: reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap(),
        projects_snapshot_http: None,
        open_members: None,
        plc_directory: Url::parse(&plc.url).unwrap(),
        origins: BTreeSet::from([home_origin.clone(), away_origin]),
        authority_origin: home_origin,
    };

    // The member's PDS must obtain a delegation from the owner's PDS.
    member_space
        .delegation(&member_rpc)
        .await
        .expect("member PDS obtained Space access from the authority PDS");

    let value = grocery("Cross-PDS beans");
    let receipt = sync
        .create_record(&member_rpc, &owner_rpc, &member_space, GROCERY, value.clone())
        .await
        .expect("member wrote into its own repo on its own PDS");
    let uri = receipt["uri"].as_str().unwrap();
    let rkey = uri.rsplit('/').next().unwrap();
    assert_eq!(
        uri,
        format!("{}/{}/{GROCERY}/{rkey}", owner_space.uri(), member.did)
    );

    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let snapshot = sync
                .pull(&owner_rpc, &owner_rpc, &owner_space)
                .await
                .unwrap();
            if snapshot["records"]
                == json!([{
                    "repo": member.did, "collection": GROCERY, "rkey": rkey, "value": value
                }])
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("owner read the member's record from the other PDS");

    // Removal at the authority ends the member's access from its own PDS.
    owner_space
        .remove_member(
            &owner_rpc,
            &member.did,
            &owner_space.removal_target(&member.did).unwrap(),
        )
        .await
        .unwrap();
    let error = sync
        .pull(&member_rpc, &owner_rpc, &member_space)
        .await
        .unwrap_err();
    assert_eq!(error, "Space authority denied fresh access");
}
