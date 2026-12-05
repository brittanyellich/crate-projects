use super::*;
use crate_projects::{
    TemplatePackage,
    personal::{PersonalSpace, WriteAction},
    planner::GOAL,
};

const PRIVATE_HOST: &str = "private-planner-fixture.example";
const PRIVATE_ISSUER: &str = "https://private-planner-fixture.example";
const PRIVATE_RESOURCE: &str = "https://private-planner-fixture.example/mcp";
const SPACE_KEY: &str = "pilot-aaaaaaaaaaaaaaa3";
const GOAL_KEY: &str = "3jzfcijpj2z2a";

#[tokio::test]
async fn separately_consented_private_goal_grant_creates_reads_and_revokes() {
    goal_round_trip(true).await;
}

#[tokio::test]
async fn private_goal_release_withholds_edit_without_conditional_writes() {
    goal_round_trip(false).await;
}

async fn goal_round_trip(editing: bool) {
    let package =
        TemplatePackage::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("templates/planner"))
            .unwrap();
    let space = PersonalSpace::with_key(&package, DID, SPACE_KEY).unwrap();
    let scope = space
        .scope(
            false,
            Some((
                GOAL,
                if editing {
                    WriteAction::Put
                } else {
                    WriteAction::Create
                },
            )),
        )
        .unwrap();
    let pds = SyntheticPds::default();
    let record = json!(package.manifest().collections[GOAL].examples[0]);
    {
        let mut fixture = pds.0.lock().unwrap();
        fixture.approved_apps.insert(
            format!("{PRIVATE_ISSUER}{AT_CLIENT}"),
            format!("atproto {scope}"),
        );
        fixture.repo.set_space_key(SPACE_KEY);
        fixture.normalize_space_scope = true;
        fixture
            .repo
            .seed_synthetic_backup(GOAL, GOAL_KEY, record.clone());
        fixture.repo.clear_synthetic_backup();
    }
    let key = fixture_key();
    let upstream = pds::PdsLogin::new(PRIVATE_ISSUER, DID, PDS, key.path().to_str().unwrap())
        .unwrap()
        .with_goal_access(package, SPACE_KEY, editing)
        .unwrap()
        .with_transport(pds.clone());
    let broker = Arc::new(Broker {
        resource: Url::parse(PRIVATE_RESOURCE).unwrap(),
        issuer: PRIVATE_ISSUER.into(),
        operator: DID.into(),
        scope: private::SCOPE,
        goal_editing: editing,
        goal_space_key: Some(SPACE_KEY.into()),
        clients: ["connector-a", "connector-b"]
            .into_iter()
            .map(|id| {
                (
                    id.into(),
                    Client {
                        secret: fingerprint(&fixture_secret(id)),
                    },
                )
            })
            .collect(),
        upstream: Box::new(upstream),
        store: Default::default(),
        starts: tokio::sync::Semaphore::new(4),
    });
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, router(Catalog::default(), broker))
            .await
            .unwrap()
    });
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let metadata: Value = serde_json::from_slice(
        &http
            .get(format!("{base}{AT_CLIENT}"))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(metadata["scope"], format!("atproto {scope}"));
    let authorize = |app| {
        authorize_client(
            &http,
            &base,
            &pds,
            app,
            false,
            (PRIVATE_RESOURCE, private::SCOPE),
        )
    };
    pds.0.lock().unwrap().wrong_subject = true;
    assert!(authorize("connector-a").await.is_empty());
    pds.0.lock().unwrap().wrong_subject = false;
    let first = authorize("connector-a").await;
    let sibling = authorize("connector-b").await;

    let ask = |token: &str, rpc: Value| {
        http.post(format!("{base}{MCP_PATH}"))
            .header(header::HOST, PRIVATE_HOST)
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header(header::CONTENT_TYPE, "application/json")
            .header("MCP-Protocol-Version", "2025-06-18")
            .bearer_auth(token)
            .body(rpc.to_string())
    };
    let list = json!({"jsonrpc":"2.0","id":1,"method":"tools/list"});
    assert_eq!(
        ask("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", list.clone())
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let rpc = |name, arguments: Value| json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":name,"arguments":arguments}});
    let create = rpc("create_goal", json!({"rkey":GOAL_KEY,"record":record}));
    let get = rpc("get_goal", json!({"rkey":GOAL_KEY}));
    let result = async |token: &str, request| {
        let response = ask(token, request).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(!response.headers().contains_key("mcp-session-id"));
        serde_json::from_slice::<Value>(&response.bytes().await.unwrap()).unwrap()
    };
    let tools = result(&first, list).await;
    assert_eq!(
        tools["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|tool| tool["name"].as_str().unwrap())
            .collect::<Vec<_>>(),
        if editing {
            vec!["create_goal", "get_goal", "edit_goal_title"]
        } else {
            vec!["create_goal", "get_goal"]
        }
    );
    let invalid = result(
        &first,
        rpc(
            "get_goal",
            json!({"rkey":GOAL_KEY,"collection":"other.example.records"}),
        ),
    )
    .await;
    assert!(invalid.get("error").is_some());
    let export = result(&first, rpc("export_space", json!({"id":"planner"}))).await;
    assert!(export.get("error").is_some());
    let create_schema = &tools["result"]["tools"][0]["inputSchema"]["properties"]["record"];
    assert_eq!(
        create_schema["required"],
        json!([
            "$type", "year", "title", "area", "kind", "horizon", "status"
        ])
    );
    let repo = pds.0.lock().unwrap().repo.clone();
    let before_validation = repo.call_count();
    let reported_key = "private-planner-smoke-test";
    for invalid in [
        json!({"title":"Synthetic fixture"}),
        json!({"title":"Synthetic fixture","createdAt":"2026-11-28T17:47:00.000Z"}),
    ] {
        let response = result(
            &first,
            rpc("create_goal", json!({"rkey":reported_key,"record":invalid})),
        )
        .await;
        assert_eq!(response["result"]["isError"], true);
        let message = response["result"]["content"][0]["text"].as_str().unwrap();
        assert!(message.contains("No write was attempted."));
        assert!(!message.contains("uncertain"));
    }
    let invalid_key = result(
        &first,
        rpc("create_goal", json!({"rkey":reported_key,"record":record})),
    )
    .await;
    assert!(
        invalid_key["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("TID record key")
    );
    assert_eq!(repo.call_count(), before_validation);
    let missing = result(&first, rpc("get_goal", json!({"rkey":reported_key}))).await;
    assert_eq!(missing["result"]["isError"], true);
    let message = missing["result"]["content"][0]["text"].as_str().unwrap();
    assert!(message.contains("No goal was found at that exact key"));
    assert!(!message.contains("uncertain"));
    let child_key = "3jzfcijpj2z2d";
    let mut child = record.clone();
    child["horizon"] = json!("monthly");
    child["period"] = json!("2027-01");
    child["parentGoal"] = json!("3jzfcijpj2z2e");
    let attempts = repo.create_attempts();
    let missing_parent = result(
        &first,
        rpc("create_goal", json!({"rkey":child_key,"record":child})),
    )
    .await;
    let message = missing_parent["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    assert!(message.contains("parent goal was not found"));
    assert!(message.contains("No write was attempted"));
    assert_eq!(repo.create_attempts(), attempts);
    let missing_child = result(&first, rpc("get_goal", json!({"rkey":child_key}))).await;
    assert!(
        missing_child["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("No goal was found")
    );
    let uncertain_key = "3jzfcijpj2z2c";
    pds.0
        .lock()
        .unwrap()
        .repo
        .set_create_receipt(json!({"uri":"unexpected"}));
    let uncertain = result(
        &first,
        rpc("create_goal", json!({"rkey":uncertain_key,"record":record})),
    )
    .await;
    assert_eq!(uncertain["result"]["isError"], true);
    assert!(uncertain["result"].get("structuredContent").is_none());
    assert!(
        uncertain["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("check its key before retrying")
    );
    let recovered = result(&first, rpc("get_goal", json!({"rkey":uncertain_key}))).await;
    assert_eq!(recovered["result"]["structuredContent"]["value"], record);
    let created = result(&first, create.clone()).await;
    assert!(
        created["result"]["structuredContent"]["uri"]
            .as_str()
            .unwrap()
            .ends_with(GOAL_KEY)
    );
    assert_eq!(result(&first, create).await["result"]["isError"], true);
    assert_eq!(
        result(&first, get.clone()).await["result"]["structuredContent"]["value"],
        record
    );

    let link = created["result"]["structuredContent"]["url"]
        .as_str()
        .unwrap();
    assert_eq!(
        link,
        format!("{PRIVATE_ISSUER}/goals/{DID}/{SPACE_KEY}/{GOAL_KEY}")
    );
    let path = Url::parse(link).unwrap().path().to_owned();
    let page_url = format!("{base}{path}");
    let field = |html: &str, name: &str| {
        html.split_once(&format!("name=\"{name}\" value=\""))
            .unwrap()
            .1
            .split_once('"')
            .unwrap()
            .0
            .to_owned()
    };
    assert_eq!(
        http.get(&page_url)
            .header(header::COOKIE, format!("__Host-planner-goals={first}"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let anonymous = http.get(&page_url).send().await.unwrap();
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(anonymous.headers()[header::REFERRER_POLICY], "same-origin");
    assert!(
        !anonymous
            .text()
            .await
            .unwrap()
            .contains(record["title"].as_str().unwrap())
    );
    assert_eq!(
        http.get(format!("{base}/goals/{OTHER_DID}/{SPACE_KEY}/{GOAL_KEY}"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );

    for wrong_key in ["self", "pilot-abcdef0123456789"] {
        assert_eq!(
            http.get(format!("{base}/goals/{DID}/{wrong_key}/{GOAL_KEY}"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
    }
    let begin_browser = || {
        http.post(format!("{page_url}/sign-in"))
            .header(header::ORIGIN, PRIVATE_ISSUER)
    };
    assert_eq!(
        http.post(format!("{page_url}/sign-in"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    for origin in ["null", "https://unrelated.example"] {
        let rejected = http
            .post(format!("{page_url}/sign-in"))
            .header(header::ORIGIN, origin)
            .send()
            .await
            .unwrap();
        assert_eq!(rejected.status(), StatusCode::FORBIDDEN);
        assert!(!rejected.headers().contains_key(header::LOCATION));
    }
    let browser_callback = async || {
        let begin = begin_browser().send().await.unwrap();
        assert_eq!(begin.status(), StatusCode::OK);
        assert!(!begin.headers().contains_key(header::LOCATION));
        assert_eq!(begin.headers()[header::REFERRER_POLICY], "no-referrer");
        assert!(
            begin.headers()[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap()
                .contains("form-action 'self'")
        );
        assert!(
            begin.headers()[header::SET_COOKIE]
                .to_str()
                .unwrap()
                .contains("Secure; HttpOnly; SameSite=Lax")
        );
        let cookie = begin.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let html = begin.text().await.unwrap();
        assert!(html.contains(&format!("href=\"{PDS}/authorize?")));
        assert!(html.contains("rel=\"noreferrer\">Continue to sign in"));
        let state = pds.0.lock().unwrap().state.clone();
        let callback = http
            .get(format!("{base}{CALLBACK}"))
            .header(header::COOKIE, &cookie)
            .query(&[
                ("state", state.as_str()),
                ("iss", PDS),
                ("code", "synthetic-pds-code"),
            ])
            .send()
            .await
            .unwrap();
        (callback, cookie)
    };
    pds.0.lock().unwrap().wrong_subject = true;
    assert_eq!(browser_callback().await.0.status(), StatusCode::BAD_REQUEST);
    pds.0.lock().unwrap().wrong_subject = false;
    let (callback, pending_cookie) = browser_callback().await;
    assert_eq!(callback.status(), StatusCode::OK);
    let consent_html = callback.text().await.unwrap();
    assert!(consent_html.contains("Open planner goal"));
    let approval = http
        .post(format!("{base}/oauth/consent"))
        .header(header::COOKIE, pending_cookie)
        .form(&[
            ("csrf", field(&consent_html, "csrf")),
            ("decision", "allow".into()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(approval.status(), StatusCode::SEE_OTHER);
    assert_eq!(approval.headers()[header::LOCATION], link);
    let browser_cookie = approval
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.starts_with("__Host-planner-goals="))
        .unwrap();
    assert!(browser_cookie.contains("Secure; HttpOnly; SameSite=Lax"));
    let cookie = browser_cookie.split(';').next().unwrap();
    assert_eq!(
        http.get(format!("{base}/goals/{DID}/{SPACE_KEY}/3jzfcijpj2z2b"))
            .header(header::COOKIE, cookie)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let browser_token = cookie.split_once('=').unwrap().1;
    assert_eq!(
        ask(browser_token, get.clone())
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let view = || http.get(&page_url).header(header::COOKIE, cookie);
    let page = view().send().await.unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    assert_eq!(page.headers()[header::REFERRER_POLICY], "no-referrer");
    let html = page.text().await.unwrap();
    let csrf = field(&html, "csrf");
    if !editing {
        assert!(!html.contains("Save title"));
        let rejected = http
            .post(&page_url)
            .header(header::COOKIE, cookie)
            .form(&[
                ("version", "synthetic"),
                ("title", "Rejected"),
                ("csrf", &csrf),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(rejected.status(), StatusCode::METHOD_NOT_ALLOWED);
        let edit = rpc(
            "edit_goal_title",
            json!({"rkey":GOAL_KEY,"version":"synthetic","title":"Rejected"}),
        );
        assert_eq!(result(&first, edit).await["result"]["isError"], true);
        assert_eq!(
            result(&first, get).await["result"]["structuredContent"]["value"],
            record
        );
        server.abort();
        return;
    }
    let initial_version = field(&html, "version");
    let save = |version: &str, title: &str, csrf: &str| {
        http.post(&page_url).header(header::COOKIE, cookie).form(&[
            ("version", version),
            ("title", title),
            ("csrf", csrf),
        ])
    };
    assert_eq!(
        save(&initial_version, "Ignored", "wrong")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        save(&initial_version, "Browser goal & plan", &csrf)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::SEE_OTHER
    );
    let from_browser = result(&first, get.clone()).await;
    let from_browser = &from_browser["result"]["structuredContent"];
    assert_eq!(from_browser["value"]["title"], "Browser goal & plan");
    let edit = rpc(
        "edit_goal_title",
        json!({"rkey":GOAL_KEY,"version":from_browser["version"],"title":"MCP goal & plan"}),
    );
    assert_eq!(
        result(&first, edit).await["result"]["structuredContent"]["value"]["title"],
        "MCP goal & plan"
    );
    assert_eq!(
        save(&initial_version, "Stale overwrite", &csrf)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CONFLICT
    );
    let stale = rpc(
        "edit_goal_title",
        json!({"rkey":GOAL_KEY,"version":from_browser["version"],"title":"Stale MCP overwrite"}),
    );
    assert_eq!(result(&first, stale).await["result"]["isError"], true);
    assert!(
        view()
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap()
            .contains("MCP goal &amp; plan")
    );
    assert_eq!(
        http.post(format!("{page_url}/sign-out"))
            .header(header::COOKIE, cookie)
            .form(&[("csrf", &csrf)])
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        view().send().await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    let mut updated = record.clone();
    updated["title"] = json!("MCP goal & plan");

    for app in ["connector-b", "connector-a"] {
        let response = http
            .post(format!("{base}/oauth/revoke"))
            .basic_auth(app, Some(fixture_secret(app)))
            .form(&[("token", &first)])
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let status = ask(&first, get.clone()).send().await.unwrap().status();
        assert_eq!(
            status,
            if app == "connector-b" {
                StatusCode::OK
            } else {
                StatusCode::UNAUTHORIZED
            }
        );
    }
    assert_eq!(
        result(&sibling, get.clone()).await["result"]["structuredContent"]["value"],
        updated
    );
    pds.0.lock().unwrap().grants.clear();
    let denied = result(&sibling, get).await;
    assert_eq!(denied["result"]["isError"], true);
    assert!(
        denied["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("PDS denied access")
    );
    server.abort();
}
