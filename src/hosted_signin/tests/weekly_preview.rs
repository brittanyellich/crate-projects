use super::*;
use crate_projects::{
    TemplatePackage,
    personal::{PersonalSpace, WriteAction},
    planner::REFLECTION,
};

const PILOT: &str = "pilot-aaaaaaaaaaaaaaa2";
const PERIOD: &str = "2027-W02";
const CLIENT: &str = "connector-a";
const COOKIE: &str = "__Host-planner-weekly";

fn field(html: &str, name: &str) -> String {
    html.split_once(&format!("name=\"{name}\" value=\""))
        .unwrap()
        .1
        .split_once('"')
        .unwrap()
        .0
        .into()
}

fn reflection(period: &str, answer: &str) -> Value {
    json!({"$type":REFLECTION, "year":2027, "period":period, "ritual":"weekly",
        "answers":[{"prompt":"What went well?","answer":answer}]})
}

#[tokio::test]
async fn hosted_weekly_browser_and_agent_rehearsal() {
    tokio::time::timeout(Duration::from_secs(20), rehearsal(false))
        .await
        .expect("bounded weekly rehearsal");
}

#[tokio::test]
#[ignore = "requires Node.js, OpenSSL, Playwright and local Chromium"]
async fn hosted_weekly_native_chrome_forms() {
    tokio::time::timeout(Duration::from_secs(45), rehearsal(true))
        .await
        .expect("bounded hosted Chrome rehearsal");
}

async fn rehearsal(chrome: bool) {
    let origin = if chrome {
        let reservation = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        format!("https://{}", reservation.local_addr().unwrap())
    } else {
        "https://weekly-planner-fixture.example".into()
    };
    let origin = origin.as_str();
    let host = origin.strip_prefix("https://").unwrap();
    let resource = format!("{origin}/mcp");
    let resource = resource.as_str();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("templates/planner");
    let package = TemplatePackage::load(&root).unwrap();
    let space = PersonalSpace::with_key(&package, DID, PILOT).unwrap();
    let write_scope = space
        .scope(false, Some((REFLECTION, WriteAction::Create)))
        .unwrap();
    let pds = SyntheticPds::default();
    let repo = {
        let mut fixture = pds.0.lock().unwrap();
        fixture.approved_apps.insert(
            format!("{origin}{AT_CLIENT}"),
            format!("atproto {write_scope}"),
        );
        fixture.normalize_space_scope = true;
        fixture.repo.set_space_key(PILOT);
        fixture.repo.seed_synthetic_backup(
            REFLECTION,
            "3jzfcijpj2z2a",
            reflection("2027-W03", "Other week marker"),
        );
        fixture.repo.clone()
    };
    let key = fixture_key();
    let login = |origin| {
        pds::PdsLogin::new(origin, DID, PDS, key.path().to_str().unwrap())
            .unwrap()
            .with_transport(pds.clone())
    };
    let upstream = login(origin)
        .with_weekly_access(TemplatePackage::load(&root).unwrap(), PILOT)
        .unwrap();
    let broker = Arc::new(Broker {
        resource: Url::parse(resource).unwrap(),
        issuer: origin.into(),
        operator: DID.into(),
        scope: weekly::SCOPE,
        goal_editing: false,
        goal_space_key: None,
        clients: [CLIENT, "connector-b"]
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
    let mut app = router(Catalog::default(), broker.clone());
    if chrome {
        let fixture = pds.clone();
        let fixture_broker = broker.clone();
        app = app
            .route(
                "/__fixture/pds-state",
                get(move || async move { fixture.0.lock().unwrap().state.clone() }),
            )
            .route(
                "/__fixture/expire-browser",
                post(move |headers: HeaderMap| async move {
                    let token = cookie_value(&headers, COOKIE).expect("test browser cookie");
                    fixture_broker
                        .store
                        .lock()
                        .await
                        .grants
                        .get_mut(&fingerprint(token))
                        .expect("test browser grant")
                        .expires = Instant::now();
                    StatusCode::NO_CONTENT
                }),
            );
    }
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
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
    assert_eq!(metadata["scope"], format!("atproto {write_scope}"));
    for path in ["/realign", "/goals/unused/unused/unused"] {
        assert_eq!(
            http.get(format!("{base}{path}"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
    }
    let browser = async || {
        let response = http
            .post(format!("{base}/weekly/sign-in"))
            .header(header::ORIGIN, origin)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let pending = response.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        assert!(
            response.headers()[header::LOCATION]
                .to_str()
                .unwrap()
                .starts_with(&format!("{PDS}/authorize?"))
        );
        let state = pds.0.lock().unwrap().state.clone();
        let callback = http
            .get(format!("{base}{CALLBACK}"))
            .header(header::COOKIE, &pending)
            .query(&[
                ("state", state.as_str()),
                ("iss", PDS),
                ("code", "synthetic-pds-code"),
            ])
            .send()
            .await
            .unwrap();
        (callback, pending)
    };
    let sign_in = async || {
        let (callback, pending) = browser().await;
        assert_eq!(callback.status(), StatusCode::OK);
        let html = callback.text().await.unwrap();
        assert!(html.contains("Open weekly review"));
        let approval = http
            .post(format!("{base}/oauth/consent"))
            .header(header::COOKIE, pending)
            .form(&[("csrf", field(&html, "csrf")), ("decision", "allow".into())])
            .send()
            .await
            .unwrap();
        assert_eq!(approval.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            approval.headers()[header::LOCATION],
            format!("{origin}/weekly")
        );
        let cookie = approval
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find(|v| v.starts_with(COOKIE))
            .unwrap();
        assert!(cookie.contains("Secure; HttpOnly; SameSite=Lax"));
        cookie.split(';').next().unwrap().to_owned()
    };
    pds.0.lock().unwrap().wrong_subject = true;
    assert_eq!(browser().await.0.status(), StatusCode::BAD_REQUEST);
    pds.0.lock().unwrap().wrong_subject = false;
    pds.0.lock().unwrap().scope_override =
        Some(format!("atproto {}", write_scope.replace(PILOT, "self")));
    assert_eq!(browser().await.0.status(), StatusCode::BAD_REQUEST);
    pds.0.lock().unwrap().scope_override = None;
    let cookie = sign_in().await;
    let token =
        authorize_client(&http, &base, &pds, CLIENT, false, (resource, weekly::SCOPE)).await;
    let list = json!({"jsonrpc":"2.0","id":1,"method":"tools/list"});
    let rpc = |name, arguments: Value| json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":name,"arguments":arguments}});
    let ask = |access: &str, call: Value| {
        http.post(format!("{base}{MCP_PATH}"))
            .header(header::HOST, host)
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header("MCP-Protocol-Version", "2025-06-18")
            .bearer_auth(access)
            .header(header::CONTENT_TYPE, "application/json")
            .body(call.to_string())
    };
    let result = async |call| {
        let response = ask(&token, call).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        serde_json::from_slice::<Value>(&response.bytes().await.unwrap()).unwrap()
    };
    let tools = result(list.clone()).await;
    let names = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(names, ["list_weekly_reflections", "save_weekly_reflection"]);
    assert_eq!(
        ask(cookie.split_once('=').unwrap().1, list.clone())
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let page = async |cookie: &str| {
        let response = http
            .get(format!("{base}/weekly?period={PERIOD}"))
            .header(header::COOKIE, cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        response.text().await.unwrap()
    };
    assert!(
        page(&format!("{COOKIE}={token}"))
            .await
            .contains("Sign in with Atmosphere")
    );
    let html = page(&cookie).await;
    assert!(html.contains("No saved reflections"));
    assert!(!html.contains("Other week marker"));
    assert!(
        result(rpc("export_space", json!({"id":"planner"})))
            .await
            .get("error")
            .is_some()
    );
    assert!(
        result(rpc(
            "list_weekly_reflections",
            json!({"period":PERIOD,"space":"self"})
        ))
        .await
        .get("error")
        .is_some()
    );

    let csrf = field(&html, "csrf");
    let browser_answer = "Browser: <fixture> & retry";
    let agent_answer = "MCP weekly fixture";
    let browser_key = crate_projects::planner::stable_record_key(
        format!(
            "browser-weekly-review/v1/{}",
            reflection(PERIOD, browser_answer)
        )
        .as_bytes(),
    );
    let save = |supplied_origin: &str, csrf: &str| {
        http.post(format!("{base}/weekly"))
            .header(header::ORIGIN, supplied_origin)
            .header(header::COOKIE, &cookie)
            .form(&[
                ("csrf", csrf),
                ("period", PERIOD),
                ("wins", browser_answer),
                ("worked", ""),
                ("challenges", ""),
                ("lessons", ""),
                ("adjustments", ""),
            ])
    };
    let initial_writes = repo.create_attempts();
    for (origin, proof) in [
        ("https://other.example", csrf.as_str()),
        (origin, "invalid"),
    ] {
        assert_eq!(
            save(origin, proof).send().await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(repo.create_attempts(), initial_writes);
    repo.set_create_receipt(json!({"uri":"unexpected"}));
    let uncertain = save(origin, &csrf).send().await.unwrap();
    assert_eq!(uncertain.status(), StatusCode::BAD_GATEWAY);
    let failed_html = uncertain.text().await.unwrap();
    assert!(failed_html.contains("Retry with the same answers"));
    assert!(failed_html.contains("Browser: &lt;fixture&gt; &amp; retry"));
    let retried = save(origin, &field(&failed_html, "csrf"))
        .send()
        .await
        .unwrap();
    assert_eq!(retried.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        retried.headers()[header::LOCATION],
        format!("/weekly?period={PERIOD}#saved-reflections")
    );

    let read = rpc("list_weekly_reflections", json!({"period":PERIOD}));
    let saved = result(read.clone()).await;
    assert_eq!(
        saved["result"]["structuredContent"]["reflections"],
        json!([[{"prompt":"What went well?","answer":browser_answer}]])
    );
    let saved = result(rpc(
        "save_weekly_reflection",
        json!({"period":PERIOD,"wins":agent_answer,
        "worked":"","challenges":"","lessons":"","adjustments":""}),
    ))
    .await;
    let agent_key = saved["result"]["structuredContent"]["rkey"]
        .as_str()
        .unwrap();
    let reload = page(&cookie).await;
    assert_eq!(reload.matches(r#"<dl class="card">"#).count(), 2);
    assert!(reload.contains("Browser: &lt;fixture&gt; &amp; retry"));
    assert!(reload.contains(agent_answer));

    let sign_out = http
        .post(format!("{base}/weekly/sign-out"))
        .header(header::ORIGIN, origin)
        .header(header::COOKIE, &cookie)
        .form(&[("csrf", &csrf)])
        .send()
        .await
        .unwrap();
    assert_eq!(sign_out.status(), StatusCode::SEE_OTHER);
    assert!(page(&cookie).await.contains("Sign in with Atmosphere"));
    assert_eq!(
        result(read.clone()).await["result"]["structuredContent"]["reflections"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let new_cookie = sign_in().await;
    let revoked = http
        .post(format!("{base}/oauth/revoke"))
        .basic_auth(CLIENT, Some(fixture_secret(CLIENT)))
        .form(&[("token", &token)])
        .send()
        .await
        .unwrap();
    assert_eq!(revoked.status(), StatusCode::OK);
    assert_eq!(
        ask(&token, read).send().await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    assert!(page(&new_cookie).await.contains(agent_answer));

    let cleanup_origin = "https://weekly-cleanup-fixture.example";
    let cleanup_scope = space
        .scope(false, Some((REFLECTION, WriteAction::Delete)))
        .unwrap();
    pds.0.lock().unwrap().approved_apps.insert(
        format!("{cleanup_origin}{AT_CLIENT}"),
        format!("atproto {cleanup_scope}"),
    );
    let cleanup = login(cleanup_origin)
        .with_private_scope(cleanup_scope)
        .begin_session()
        .await
        .unwrap();
    let (_, cleanup) = (cleanup.finish)(atrium_oauth::CallbackParams {
        code: "synthetic-pds-code".into(),
        state: Some(cleanup.state),
        iss: Some(cleanup.issuer),
    })
    .await
    .unwrap();
    if chrome {
        let exact = space.request_delete(REFLECTION, &browser_key).unwrap();
        space
            .delete(&cleanup, REFLECTION, &browser_key, &exact)
            .await
            .unwrap();
        repo.set_create_receipt(json!({"uri":"unexpected"}));
        let script = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/realign/hosted-weekly-browser.cjs");
        let origin = origin.to_owned();
        let base = base.clone();
        let result = tokio::task::spawn_blocking(move || {
            std::process::Command::new("node")
                .args([
                    script.as_os_str(),
                    origin.as_ref(),
                    base.as_ref(),
                    PDS.as_ref(),
                    browser_answer.as_ref(),
                ])
                .status()
                .expect("run the hosted Chrome fixture")
        })
        .await
        .unwrap();
        assert!(result.success(), "native Chrome hosted journey failed");
    }
    for key in [browser_key.as_str(), agent_key] {
        let exact = space.request_delete(REFLECTION, key).unwrap();
        assert!(
            space
                .delete(&cleanup, REFLECTION, key, "wrong-confirmation")
                .await
                .is_err()
        );
        space.get(&cleanup, REFLECTION, key).await.unwrap();
        space
            .delete(&cleanup, REFLECTION, key, &exact)
            .await
            .unwrap();
        assert!(
            space
                .get(&cleanup, REFLECTION, key)
                .await
                .unwrap_err()
                .ends_with("(RecordNotFound)")
        );
    }
    assert!(page(&new_cookie).await.contains("No saved reflections"));
    assert_eq!(
        space
            .get(&cleanup, REFLECTION, "3jzfcijpj2z2a")
            .await
            .unwrap()["value"],
        reflection("2027-W03", "Other week marker")
    );
    let expiry_key = fingerprint(new_cookie.split_once('=').unwrap().1);
    broker
        .store
        .lock()
        .await
        .grants
        .get_mut(&expiry_key)
        .unwrap()
        .expires = Instant::now();
    assert!(page(&new_cookie).await.contains("Sign in with Atmosphere"));
    let writes = repo.create_attempts();
    let expired = http
        .post(format!("{base}/weekly"))
        .header(header::ORIGIN, origin)
        .header(header::COOKIE, &new_cookie)
        .form(&[
            ("csrf", "expired"),
            ("period", PERIOD),
            ("wins", "Keep <this> draft"),
            ("worked", ""),
            ("challenges", ""),
            ("lessons", ""),
            ("adjustments", ""),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(expired.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(expired.headers()[header::CACHE_CONTROL], "no-store");
    let expired_html = expired.text().await.unwrap();
    assert!(expired_html.contains("Your session expired."));
    assert!(expired_html.contains("Keep &lt;this&gt; draft"));
    assert_eq!(repo.create_attempts(), writes);
    server.abort();
}

#[tokio::test]
async fn weekly_release_onboards_a_missing_space_under_separate_consent() {
    let origin = "https://weekly-release-fixture.example";
    let resource = format!("{origin}/mcp");
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("templates/planner");
    let package = TemplatePackage::load(&root).unwrap();
    let space = PersonalSpace::with_key(&package, DID, "weekly").unwrap();
    let write_scope = space
        .scope(false, Some((REFLECTION, WriteAction::Create)))
        .unwrap();
    let setup_scope = space.scope(true, None).unwrap();
    let pds = SyntheticPds::default();
    let repo = {
        let mut fixture = pds.0.lock().unwrap();
        fixture.repo.set_space_key("weekly");
        fixture.approved_apps.insert(
            format!("{origin}{AT_CLIENT}"),
            format!("atproto {write_scope}"),
        );
        fixture.approved_apps.insert(
            format!("{origin}{}", weekly::BROWSER_METADATA),
            format!("atproto {write_scope}"),
        );
        fixture.approved_apps.insert(
            format!("{origin}{}", weekly::SETUP_METADATA),
            format!("atproto {setup_scope}"),
        );
        fixture.normalize_space_scope = true;
        fixture.repo.clone()
    };
    let key = fixture_key();
    use std::{io::Write as _, os::unix::fs::PermissionsExt as _};
    let browser_dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let mut browser_key = tempfile::NamedTempFile::new().unwrap();
    browser_key.write_all(&[9; 32]).unwrap();
    let clock = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let launch = async || {
        let upstream = pds::PdsLogin::new(origin, DID, PDS, key.path().to_str().unwrap())
            .unwrap()
            .with_weekly_release(TemplatePackage::load(&root).unwrap(), "weekly")
            .unwrap()
            .with_browser_store(browser_dir.path(), browser_key.path())
            .unwrap()
            .with_browser_clock(clock.clone())
            .with_transport(pds.clone());
        let broker = Arc::new(Broker {
            resource: Url::parse(&resource).unwrap(),
            issuer: origin.into(),
            operator: DID.into(),
            scope: weekly::SCOPE,
            goal_editing: false,
            goal_space_key: None,
            clients: HashMap::new(),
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
        (base, server)
    };
    let (base, server) = launch().await;
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let get = async |route: &str| http.get(format!("{base}{route}")).send().await.unwrap();
    let public = get("/weekly").await.text().await.unwrap();
    let legacy_manifest: Value = serde_json::from_str(
        &get("/weekly/manifest.webmanifest")
            .await
            .text()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(legacy_manifest["id"], "/weekly");
    assert_eq!(legacy_manifest["start_url"], "/weekly");
    assert!(!public.contains("Set up Planner Space"));
    assert!(public.contains("<title>Planner</title>"));
    assert!(public.contains(r#"<h1 id="landing-title">A planner for you and your agent</h1>"#));
    assert!(public.contains(r#"href="https://claude.ai/">Claude"#));
    assert!(public.contains(r#"href="https://muse.ai/">Muse"#));
    assert!(public.contains(r#"href="https://learn.chatgpt.com/docs/dots">ChatGPT dots"#));
    assert!(public.contains("https://crate.social/"));
    for (path, scope) in [
        (AT_CLIENT, write_scope),
        (weekly::SETUP_METADATA, setup_scope),
    ] {
        let metadata: Value =
            serde_json::from_slice(&get(path).await.bytes().await.unwrap()).unwrap();
        assert_eq!(metadata["scope"], format!("atproto {scope}"));
        assert_eq!(metadata["client_id"], format!("{origin}{path}"));
    }
    let metadata: Value = serde_json::from_str(
        &http
            .get(format!("{base}{}", weekly::BROWSER_METADATA))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        metadata["grant_types"],
        json!(["authorization_code", "refresh_token"])
    );
    let agent_metadata: Value = serde_json::from_str(
        &http
            .get(format!("{base}{AT_CLIENT}"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(agent_metadata["grant_types"], json!(["authorization_code"]));
    let cross_origin = http
        .post(format!("{base}/weekly/setup"))
        .header(header::ORIGIN, "https://different.example")
        .send()
        .await
        .unwrap();
    assert_eq!(cross_origin.status(), StatusCode::FORBIDDEN);

    let begin = async |path: &str| {
        let start = http
            .post(format!("{base}{path}"))
            .header(header::ORIGIN, origin)
            .send()
            .await
            .unwrap();
        assert_eq!(start.status(), StatusCode::SEE_OTHER);
        start.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned()
    };
    let finish = async |cookie: &str| {
        let state = pds.0.lock().unwrap().state.clone();
        http.get(format!("{base}{CALLBACK}"))
            .header(header::COOKIE, cookie)
            .query(&[
                ("state", state.as_str()),
                ("iss", PDS),
                ("code", "synthetic-pds-code"),
            ])
            .send()
            .await
            .unwrap()
    };
    let callback = async |path: &str| {
        let cookie = begin(path).await;
        (finish(&cookie).await, cookie)
    };
    let approve = async |cookie: &str, csrf: &str, decision: &str| {
        http.post(format!("{base}/oauth/consent"))
            .header(header::COOKIE, cookie)
            .form(&[("csrf", csrf), ("decision", decision)])
            .send()
            .await
            .unwrap()
    };
    let (handoff, sign_in_cookie) = callback("/weekly/sign-in").await;
    assert_eq!(handoff.status(), StatusCode::SEE_OTHER);
    let cookie = handoff.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    assert_ne!(cookie, sign_in_cookie);
    assert_eq!(repo.space_create_attempts(), 0);
    let response = finish(&cookie).await;
    let html = response.text().await.unwrap();
    let replay = finish(&cookie).await;
    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
    assert!(
        replay
            .text()
            .await
            .unwrap()
            .contains("Back to Weekly Review")
    );
    assert!(html.contains("Create Planner Space"));
    assert!(html.contains(r#"href="/weekly/assets/weekly.css""#));
    assert!(html.contains(r#"class="card signed-out""#));
    assert_eq!(repo.space_create_attempts(), 0);
    assert_eq!(
        approve(&cookie, &field(&html, "csrf"), "deny")
            .await
            .status(),
        StatusCode::SEE_OTHER
    );
    assert_eq!(repo.space_create_attempts(), 0);
    pds.0.lock().unwrap().scope_override = Some(
        "atproto space:social.crate.planner.notebook?skey=self&action=read_self&manage=create"
            .into(),
    );
    assert_eq!(
        callback("/weekly/setup").await.0.status(),
        StatusCode::BAD_GATEWAY
    );
    assert_eq!(repo.space_create_attempts(), 0);
    pds.0.lock().unwrap().scope_override = None;
    for expected in [1, 1] {
        let (response, cookie) = callback("/weekly/setup").await;
        let csrf = field(&response.text().await.unwrap(), "csrf");
        let result = approve(&cookie, &csrf, "allow").await;
        assert_eq!(result.status(), StatusCode::OK);
        assert!(
            result
                .headers()
                .get_all(header::SET_COOKIE)
                .iter()
                .all(|value| !value.to_str().unwrap().starts_with(COOKIE))
        );
        assert!(
            result
                .text()
                .await
                .unwrap()
                .contains("Your private Planner Space is ready.")
        );
        assert_eq!(repo.space_create_attempts(), expected);
        assert_eq!(
            approve(&cookie, &csrf, "allow").await.status(),
            StatusCode::BAD_REQUEST
        );
    }
    pds.0.lock().unwrap().browser_access_ttl = Some(2);
    let login = async || {
        let (response, cookie) = callback("/weekly/sign-in").await;
        let csrf = field(&response.text().await.unwrap(), "csrf");
        let result = approve(&cookie, &csrf, "allow").await;
        assert_eq!(result.status(), StatusCode::SEE_OTHER);
        let session = result
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find(|value| value.starts_with(COOKIE))
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        assert!(
            result
                .headers()
                .get_all(header::SET_COOKIE)
                .iter()
                .any(|value| value.to_str().unwrap().contains("Max-Age=34560000"))
        );
        session
    };
    let session = login().await;
    let revoked_session = login().await;
    server.abort();
    let _ = server.await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    clock.store(2 * 86400, std::sync::atomic::Ordering::Relaxed);
    pds.0
        .lock()
        .unwrap()
        .grants
        .retain(|_, (client, _, _)| !client.ends_with(weekly::BROWSER_METADATA));
    let (base, server) = launch().await;
    let open = async |cookie: &str| {
        http.get(format!("{base}/weekly?period={PERIOD}"))
            .header(header::COOKIE, cookie)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap()
    };
    let (opened, concurrent) = tokio::join!(open(&session), open(&session));
    assert!(opened.contains("No saved reflections for this week."));
    assert!(concurrent.contains("No saved reflections for this week."));
    assert_eq!(pds.0.lock().unwrap().browser_rotations, 1);
    pds.0.lock().unwrap().browser_refresh.clear();
    assert!(
        open(&revoked_session)
            .await
            .contains("Sign in with Atmosphere")
    );
    let token = revoked_session.split_once('=').unwrap().1;
    let slot = URL_SAFE_NO_PAD.encode(fingerprint(token));
    assert!(!browser_dir.path().join(&slot).join("session.enc").exists());
    clock.store(729 * 86400, std::sync::atomic::Ordering::Relaxed);
    let renewed = http
        .get(format!("{base}/weekly"))
        .header(header::COOKIE, &session)
        .send()
        .await
        .unwrap();
    let renewal = renewed
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .find_map(|value| {
            value
                .to_str()
                .ok()
                .filter(|value| value.starts_with(COOKIE))
        })
        .unwrap();
    let remaining: u64 = renewal.split("Max-Age=").nth(1).unwrap().parse().unwrap();
    assert!((86300..=86400).contains(&remaining));
    clock.store(731 * 86400, std::sync::atomic::Ordering::Relaxed);
    assert!(
        open(&revoked_session)
            .await
            .contains("Sign in with Atmosphere")
    );
    assert!(!browser_dir.path().join(slot).exists());
    clock.store(729 * 86400, std::sync::atomic::Ordering::Relaxed);
    let sign_out = http
        .post(format!("{base}/weekly/sign-out"))
        .header(header::ORIGIN, origin)
        .header(header::COOKIE, &session)
        .form(&[("csrf", field(&opened, "csrf"))])
        .send()
        .await
        .unwrap();
    assert_eq!(sign_out.status(), StatusCode::SEE_OTHER);
    let after = http
        .get(format!("{base}/weekly"))
        .header(header::COOKIE, &session)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(after.contains("Sign in with Atmosphere"));
    assert_eq!(repo.create_attempts(), 0);
    server.abort();
}

#[tokio::test]
async fn weekly_space_and_setup_grant_cannot_be_rebound_to_another_account() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("templates/planner");
    let profile = |did| {
        weekly::WeeklyConfig::release(TemplatePackage::load(&root).unwrap(), did, "weekly")
            .unwrap()
            .0
    };
    let first = profile(DID);
    let second = profile(OTHER_DID);
    assert_eq!(
        first.space_uri().unwrap(),
        format!("at:space/{DID}/social.crate.planner.notebook/weekly")
    );
    assert_eq!(
        second.space_uri().unwrap(),
        format!("at:space/{OTHER_DID}/social.crate.planner.notebook/weekly")
    );
    let repo = MemoryPds::default();
    let error = first
        .bind(OTHER_DID, repo)
        .await
        .err()
        .expect("cross-account access rejected");
    assert_eq!(error, "weekly Planner Space belongs to a different account");
    let error = second
        .setup_grant(DID.into(), MemoryPds::default())
        .err()
        .expect("cross-account setup rejected");
    assert_eq!(error, "weekly Planner Space belongs to a different account");
}

#[tokio::test]
async fn weekly_open_signup_isolates_two_browser_and_agent_accounts() {
    let origin = "https://weekly-shared-fixture.example";
    let resource = format!("{origin}/mcp");
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("templates/planner");
    let package = TemplatePackage::load(&root).unwrap();
    let space = PersonalSpace::with_key(&package, DID, "weekly").unwrap();
    let (scope, setup_scope) = (
        space
            .scope(false, Some((REFLECTION, WriteAction::Create)))
            .unwrap(),
        space.scope(true, None).unwrap(),
    );
    let pds = SyntheticPds::default();
    {
        let mut fixture = pds.0.lock().unwrap();
        for (path, scope) in [
            (weekly::BROWSER_METADATA, scope.clone()),
            (AT_CLIENT, scope),
            (weekly::SETUP_METADATA, setup_scope),
        ] {
            fixture
                .approved_apps
                .insert(format!("{origin}{path}"), format!("atproto {scope}"));
        }
        for did in [DID, OTHER_DID] {
            fixture
                .owners
                .insert(did.into(), Arc::new(MemoryPds::for_owner(did, "weekly")));
        }
        fixture.normalize_space_scope = true;
    }
    let signing = fixture_key();
    let upstream = pds::PdsLogin::new(origin, DID, PDS, signing.path().to_str().unwrap())
        .unwrap()
        .with_weekly_release(package, "weekly")
        .unwrap()
        .with_open_signup()
        .unwrap()
        .with_transport(pds.clone());
    let broker = Arc::new(Broker {
        resource: Url::parse(&resource).unwrap(),
        issuer: origin.into(),
        operator: DID.into(),
        scope: weekly::SCOPE,
        goal_editing: false,
        goal_space_key: None,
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
    let start = |path: &str, account: &str| {
        http.post(format!("{base}{path}"))
            .header(header::ORIGIN, origin)
            .form(&[("account", account)])
    };
    assert_eq!(
        start("/weekly/setup", "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_GATEWAY
    );
    let browser_grant = async |path: &str, account: &str, did: &str| {
        let started = start(path, account).send().await.unwrap();
        assert_eq!(started.status(), StatusCode::SEE_OTHER);
        let pending = started.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap();
        let state = pds.0.lock().unwrap().state.clone();
        let callback = http
            .get(format!("{base}{CALLBACK}"))
            .header(header::COOKIE, pending)
            .query(&[
                ("state", state.as_str()),
                ("iss", PDS),
                ("code", "synthetic-pds-code"),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(callback.status(), StatusCode::OK);
        let html = callback.text().await.unwrap();
        assert!(html.contains(did));
        let csrf = field(&html, "csrf");
        let choose = || {
            http.post(format!("{base}/oauth/consent"))
                .header(header::COOKIE, pending)
                .form(&[("csrf", csrf.as_str()), ("decision", "allow")])
        };
        let response = choose().send().await.unwrap();
        if path == "/weekly/setup" {
            let repeat = choose().send().await.unwrap();
            assert_eq!(repeat.status(), StatusCode::BAD_REQUEST);
            assert!(
                repeat
                    .text()
                    .await
                    .unwrap()
                    .contains("Back to Weekly Review")
            );
        }
        response
    };
    let browser = async |account: &str, did: &str| {
        let setup = browser_grant("/weekly/setup", account, did).await;
        assert_eq!(setup.status(), StatusCode::OK);
        let opened = browser_grant("/weekly/sign-in", account, did).await;
        assert_eq!(opened.status(), StatusCode::SEE_OTHER);
        opened
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find(|v| v.starts_with(COOKIE))
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned()
    };
    let first = browser("first.fixture.example", DID).await;
    let second = browser(OTHER_DID, OTHER_DID).await;
    let read = async |cookie: &str| {
        http.get(format!("{base}/weekly?period={PERIOD}"))
            .header(header::COOKIE, cookie)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap()
    };
    let first_form = read(&first).await;
    let second_form = read(&second).await;
    let save = |cookie: &str, form_html: &str, owner: &str, answer: &str| {
        http.post(format!("{base}/weekly"))
            .header(header::COOKIE, cookie)
            .header(header::ORIGIN, origin)
            .form(&[
                ("owner", owner),
                ("csrf", field(form_html, "csrf").as_str()),
                ("period", PERIOD),
                ("wins", answer),
                ("worked", ""),
                ("lessons", ""),
                ("adjustments", ""),
                ("challenges", ""),
            ])
    };
    assert_eq!(
        save(&first, &first_form, OTHER_DID, "Should not save")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        save(&first, &first_form, DID, "First browser answer")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        save(&second, &second_form, OTHER_DID, "Second browser answer")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::SEE_OTHER
    );
    let metadata = http
        .get(format!("{base}/.well-known/oauth-authorization-server"))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let metadata: Value = serde_json::from_slice(&metadata).unwrap();
    assert_eq!(metadata["client_id_metadata_document_supported"], true);
    assert!(
        metadata["token_endpoint_auth_methods_supported"]
            .as_array()
            .unwrap()
            .contains(&json!("none"))
    );
    let muse_metadata = http
        .get(format!("{base}{MUSE_METADATA}"))
        .send()
        .await
        .unwrap();
    assert_eq!(muse_metadata.status(), StatusCode::OK);
    let muse_metadata: Value =
        serde_json::from_slice(&muse_metadata.bytes().await.unwrap()).unwrap();
    assert_eq!(muse_metadata["client_id"], MUSE_PUBLIC_CLIENT);
    assert_eq!(muse_metadata["redirect_uris"], json!([MUSE_REDIRECT]));
    for (client, redirect) in [
        (MUSE_REDIRECT, MUSE_REDIRECT),
        (MUSE_PUBLIC_CLIENT, CLAUDE_REDIRECT),
        (CLAUDE_PUBLIC_CLIENT, MUSE_REDIRECT),
    ] {
        let response = http
            .get(format!("{base}/oauth/authorize"))
            .query(&[
                ("response_type", "code"),
                ("client_id", client),
                ("redirect_uri", redirect),
                ("resource", resource.as_str()),
                ("scope", weekly::SCOPE),
                ("state", "connector-state"),
                ("code_challenge_method", "S256"),
                ("code_challenge", &nonce()),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
    let muse_token = authorize_selected_client(
        &http,
        &base,
        &pds,
        (MUSE_PUBLIC_CLIENT, false, Some(DID)),
        (&resource, weekly::SCOPE),
    )
    .await;
    let first_token = authorize_selected_client(
        &http,
        &base,
        &pds,
        (CLIENT, false, Some(DID)),
        (&resource, weekly::SCOPE),
    )
    .await;
    let second_token = authorize_selected_client(
        &http,
        &base,
        &pds,
        (CLIENT, false, Some("second.fixture.example")),
        (&resource, weekly::SCOPE),
    )
    .await;
    let rpc = |token: &str, method, arguments| {
        http.post(format!("{base}/mcp"))
        .header(header::HOST,"weekly-shared-fixture.example").header(header::ACCEPT,"application/json, text/event-stream")
        .header(header::CONTENT_TYPE,"application/json").header("MCP-Protocol-Version","2025-06-18")
        .bearer_auth(token).body(json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":method,"arguments":arguments}}).to_string())
    };
    let list = async |token: &str| {
        let response = rpc(token, "list_weekly_reflections", json!({"period":PERIOD}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        serde_json::from_slice::<Value>(&response.bytes().await.unwrap()).unwrap()["result"]["structuredContent"]["reflections"].clone()
    };
    for (token, expected) in [
        (&first_token, "First browser answer"),
        (&second_token, "Second browser answer"),
    ] {
        assert_eq!(
            list(token).await,
            json!([[{"prompt":"What went well?","answer":expected}]])
        );
    }
    assert_eq!(list(&muse_token).await, list(&first_token).await);
    let revoked = http
        .post(format!("{base}/oauth/revoke"))
        .form(&[("client_id", MUSE_PUBLIC_CLIENT), ("token", &muse_token)])
        .send()
        .await
        .unwrap();
    assert_eq!(revoked.status(), StatusCode::OK);
    assert_eq!(
        rpc(
            &muse_token,
            "list_weekly_reflections",
            json!({"period":PERIOD})
        )
        .send()
        .await
        .unwrap()
        .status(),
        StatusCode::UNAUTHORIZED
    );
    assert!(read(&first).await.contains("First browser answer"));
    let answer = "Second agent answer";
    let saved = rpc(
        &second_token,
        "save_weekly_reflection",
        json!({"period":PERIOD,"wins":answer,
        "worked":"","lessons":"","adjustments":"","challenges":""}),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(saved.status(), StatusCode::OK);
    let data: Value = serde_json::from_slice(&saved.bytes().await.unwrap()).unwrap();
    assert!(data["result"]["structuredContent"]["rkey"].is_string());
    assert!(read(&second).await.contains(answer));
    assert!(!read(&first).await.contains(answer));
    assert_eq!(
        http.post(format!("{base}/oauth/revoke"))
            .basic_auth(CLIENT, Some(fixture_secret(CLIENT)))
            .form(&[("token", &second_token)])
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        rpc(
            &second_token,
            "list_weekly_reflections",
            json!({"period":PERIOD})
        )
        .send()
        .await
        .unwrap()
        .status(),
        StatusCode::UNAUTHORIZED
    );
    assert!(read(&second).await.contains(answer));
    assert_eq!(
        list(&first_token).await,
        json!([[{"prompt":"What went well?","answer":"First browser answer"}]])
    );
    server.abort();
}

#[tokio::test]
async fn hosted_rhythms_has_separate_owner_bound_browser_grants() {
    rhythms_rehearsal(false, false).await;
}

#[tokio::test]
#[ignore = "requires Node.js, OpenSSL, Playwright and local Chrome"]
async fn hosted_rhythms_native_chrome() {
    tokio::time::timeout(Duration::from_secs(40), rhythms_rehearsal(true, false))
        .await
        .unwrap();
}

#[tokio::test]
async fn hosted_agent_rhythms_round_trip_uses_separate_consent() {
    tokio::time::timeout(Duration::from_secs(20), rhythms_rehearsal(false, true))
        .await
        .unwrap();
}

async fn rhythms_rehearsal(chrome: bool, agent_rhythms: bool) {
    let origin = if chrome {
        let port = std::net::TcpListener::bind(("127.0.0.1", 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        format!("https://127.0.0.1:{port}")
    } else {
        "https://planner-workspace-fixture.example".into()
    };
    let origin = origin.as_str();
    let resource = format!("{origin}/mcp");
    let package =
        TemplatePackage::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("templates/planner"))
            .unwrap();
    let (config, reflection, _) = weekly::WeeklyConfig::release(
        TemplatePackage::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("templates/planner"))
            .unwrap(),
        DID,
        "weekly",
    )
    .unwrap();
    let scope = if agent_rhythms {
        rhythm_agent::SCOPE
    } else {
        weekly::SCOPE
    };
    let agent_pds_scope = if agent_rhythms {
        config.rhythm_agent_scopes().unwrap().join(" ")
    } else {
        reflection
    };
    let workspace_scopes = config.rhythms_scopes().unwrap();
    assert_eq!(workspace_scopes.len(), rhythms::WRITES.len());
    assert!(
        workspace_scopes
            .iter()
            .all(|scope| scope.contains("skey=weekly")
                && !scope.contains("manage=")
                && !scope.contains("action=delete"))
    );
    let pds = SyntheticPds::default();
    for did in [DID, OTHER_DID] {
        let repo = Arc::new(MemoryPds::for_owner(did, "weekly"));
        PersonalSpace::with_key(&package, did, "weekly")
            .unwrap()
            .install(repo.as_ref())
            .await
            .unwrap();
        pds.0.lock().unwrap().owners.insert(did.into(), repo);
    }
    {
        let mut fixture = pds.0.lock().unwrap();
        fixture.normalize_space_scope = true;
        fixture.approved_apps.insert(
            format!("{origin}{AT_CLIENT}"),
            format!("atproto {agent_pds_scope}"),
        );
        fixture.approved_apps.insert(
            format!("{origin}{}", rhythms::METADATA),
            format!("atproto {}", workspace_scopes.join(" ")),
        );
    }
    let signing = fixture_key();
    let upstream = pds::PdsLogin::new(origin, DID, PDS, signing.path().to_str().unwrap())
        .unwrap()
        .with_transport(pds.clone())
        .with_weekly_release(package, "weekly")
        .unwrap()
        .with_weekly_accounts(&format!("{DID},{OTHER_DID}"))
        .unwrap();
    let upstream = if agent_rhythms {
        upstream.with_rhythm_agent()
    } else {
        upstream.with_hosted_rhythms()
    }
    .unwrap();

    let broker = Arc::new(Broker {
        resource: Url::parse(&resource).unwrap(),
        issuer: origin.into(),
        operator: DID.into(),
        scope,
        goal_editing: false,
        goal_space_key: None,
        clients: [CLIENT, "connector-b"]
            .into_iter()
            .map(|client| {
                (
                    client.into(),
                    Client {
                        secret: fingerprint(&fixture_secret(client)),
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
    let mut app = router(Catalog::default(), broker);
    if chrome {
        let fixture_pds = pds.clone();
        app = app.route(
            "/__fixture/pds-state",
            get(move || async move { fixture_pds.0.lock().unwrap().state.clone() }),
        );
    }
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let get = |path: &str| http.get(format!("{base}{path}"));
    assert_eq!(
        get("/home").send().await.unwrap().status(),
        StatusCode::SEE_OTHER
    );
    let landing = get("/planner").send().await.unwrap().text().await.unwrap();
    assert!(landing.contains(r#"rel="manifest" href="/weekly/manifest.webmanifest""#));
    let manifest: Value = serde_json::from_str(
        &get("/weekly/manifest.webmanifest")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .text()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(manifest["id"], "/weekly");
    assert_eq!(manifest["scope"], "/");
    assert_eq!(manifest["start_url"], "/planner");
    assert!(landing.contains("Sign in with Atmosphere"));
    assert!(landing.contains(r#"action="/planner/sign-in""#));
    assert!(landing.contains("This app uses AT Protocol for your data."));
    assert!(!landing.contains("Set up Planner Space"));
    let log_in = async |did: &str| {
        let start = http
            .post(format!("{base}/planner/sign-in"))
            .header(header::ORIGIN, origin)
            .form(&[("account", did)])
            .send()
            .await
            .unwrap();
        assert_eq!(start.status(), StatusCode::OK);
        let pending = start.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap();
        let state = pds.0.lock().unwrap().state.clone();
        let consent = get(CALLBACK)
            .header(header::COOKIE, pending)
            .query(&[
                ("state", state.as_str()),
                ("iss", PDS),
                ("code", "synthetic-pds-code"),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(consent.status(), StatusCode::OK);
        let csrf = field(&consent.text().await.unwrap(), "csrf");
        let consent = http
            .post(format!("{base}/oauth/consent"))
            .header(header::COOKIE, pending)
            .form(&[("csrf", csrf.as_str()), ("decision", "allow")])
            .send()
            .await
            .unwrap();
        assert_eq!(consent.status(), StatusCode::SEE_OTHER);
        assert_eq!(consent.headers()[header::LOCATION], "/home");
        consent
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|value| value.to_str().unwrap())
            .find(|cookie| cookie.starts_with("__Host-planner-workspace="))
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned()
    };
    let first = log_in(DID).await;
    let second = log_in(OTHER_DID).await;
    let installed_launch = get(manifest["start_url"].as_str().unwrap())
        .header(header::COOKIE, &first)
        .send()
        .await
        .unwrap();
    assert_eq!(installed_launch.status(), StatusCode::SEE_OTHER);
    assert_eq!(installed_launch.headers()[header::LOCATION], "/home");

    let html = get("/home")
        .header(header::COOKIE, &first)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(html.contains(&format!(
        r#"data-planner-did="{DID}" data-planner-account="{DID}""#
    )));
    assert!(html.contains("Connect your agent"));
    assert!(html.contains(r#"rel="manifest" href="/weekly/manifest.webmanifest""#));
    assert!(!html.contains(">Demo account</strong>"));
    let css = get("/planner/assets/header.css")
        .header(header::COOKIE, &first)
        .send()
        .await
        .unwrap();
    assert_eq!(css.status(), StatusCode::OK);
    let body = json!({"collection":"social.crate.planner.day","key":"2027-01-05","record":{
        "$type":"social.crate.planner.day","date":"2027-01-05","focus":"First owner only"
    }});
    let write = |origin| {
        http.post(format!("{base}/planner/api/daily"))
            .header(header::ORIGIN, origin)
            .header(header::COOKIE, &first)
            .header(header::CONTENT_TYPE, "application/json")
            .body(body.to_string())
    };
    assert_eq!(
        write("https://wrong-origin.example")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(write(origin).send().await.unwrap().status(), StatusCode::OK);
    let read = |cookie: &str| get("/planner/api/daily/2027-01-05").header(header::COOKIE, cookie);
    assert!(
        read(&first)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap()
            .contains("First owner only")
    );
    assert!(
        !read(&second)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap()
            .contains("First owner only")
    );
    assert_eq!(
        get("/realign/api/install")
            .header(header::COOKIE, &first)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    if agent_rhythms {
        for (path, prohibited) in [
            (weekly::SETUP_METADATA, "action=update"),
            (weekly::BROWSER_METADATA, "social.crate.planner.task"),
            (rhythms::METADATA, "action=delete"),
        ] {
            let response = get(path).send().await.unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{path}");
            let metadata: Value = serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
            assert!(
                !metadata["scope"].as_str().unwrap().contains(prohibited),
                "{metadata}"
            );
        }
    }
    let muse_id = format!("{origin}{MUSE_METADATA}");
    let connector_client = if agent_rhythms {
        let bytes = get(MUSE_METADATA)
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        let metadata: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(metadata["client_id"], muse_id);
        assert_eq!(metadata["scope"], rhythm_agent::SCOPE);
        assert_eq!(metadata["redirect_uris"], json!([MUSE_REDIRECT]));
        &muse_id
    } else {
        CLIENT
    };
    let agent = authorize_selected_client(
        &http,
        &base,
        &pds,
        (connector_client, false, Some(DID)),
        (&resource, scope),
    )
    .await;
    let mcp = async |method: &str, params: Value| {
        let response = http
            .post(format!("{base}/mcp"))
            .header(header::HOST, origin.strip_prefix("https://").unwrap())
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header(header::CONTENT_TYPE, "application/json")
            .header("MCP-Protocol-Version", "2025-06-18")
            .bearer_auth(&agent)
            .body(json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}).to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        serde_json::from_slice::<Value>(&response.bytes().await.unwrap()).unwrap()
    };
    let tools = mcp("tools/list", json!({})).await;
    let names: Vec<_> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    if agent_rhythms {
        assert_eq!(names.len(), 17);
        for name in [
            "planner_home",
            "planner_context",
            "planner_daily_context",
            "planner_save_daily_change",
            "planner_calendar_set",
            "planner_routine_tick",
            "planner_list_weekly_reviews",
            "planner_save_weekly_review",
            "planner_load_review",
            "planner_save_period_review",
            "planner_save_review_compass",
            "planner_save_goal_outcome",
            "planner_load_plan",
            "planner_save_period_goal",
            "planner_realign_load",
            "planner_realign_save",
            "planner_realign_finish",
        ] {
            assert!(names.contains(&name), "{name}");
        }
        assert!(!names.contains(&"export_space"));
        let daily = mcp(
            "tools/call",
            json!({"name":"planner_daily_context","arguments":{"period":"2027-01-05"}}),
        )
        .await;
        assert!(daily.to_string().contains("First owner only"), "{daily}");
        for day in ["2027-01-05", "2027-01-06"] {
            let saved = mcp("tools/call", json!({"name":"planner_calendar_set","arguments":{
                "date":day,"events":[{
                    "id":day,"title":format!("Agent calendar for {day}"),
                    "start":format!("{day}T10:00:00-08:00"),"end":format!("{day}T10:30:00-08:00"),
                    "link":"https://example.com/join"
                }]
            }})).await;
            assert_eq!(
                saved["result"]["structuredContent"]["eventCount"], 1,
                "{saved}"
            );
        }
        let week = mcp(
            "tools/call",
            json!({"name":"planner_daily_context","arguments":{"period":"2027-W01"}}),
        )
        .await;
        assert_eq!(
            week["result"]["structuredContent"]["calendarEvents"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        let cleared = mcp(
            "tools/call",
            json!({"name":"planner_calendar_set","arguments":{
                "date":"2027-01-05","events":[]
            }}),
        )
        .await;
        assert_eq!(cleared["result"]["structuredContent"]["eventCount"], 0);
        let browser_calendar = get("/planner/api/daily/2027-01-06")
            .header(header::COOKIE, &first)
            .send()
            .await
            .unwrap();
        assert_eq!(browser_calendar.status(), StatusCode::OK);
        let browser_calendar: Value =
            serde_json::from_slice(&browser_calendar.bytes().await.unwrap()).unwrap();
        assert_eq!(
            browser_calendar["calendarEvents"][0]["title"],
            "Agent calendar for 2027-01-06"
        );
        assert_eq!(
            browser_calendar["calendarEvents"][0]["link"],
            "https://example.com/join"
        );

        let saved = mcp("tools/call", json!({"name":"planner_save_period_review","arguments":{
            "rhythm":"monthly-review","period":"2027-01","answers":[{"prompt":"What worked?","answer":"Hosted agent review"}],"wins":[]
        }})).await;
        assert!(
            saved["result"]["structuredContent"]["rkey"].is_string(),
            "{saved}"
        );
        let browser = get("/planner/api/review/monthly-review/2027-01")
            .header(header::COOKIE, &first)
            .send()
            .await
            .unwrap();
        assert_eq!(browser.status(), StatusCode::OK);
        assert!(
            browser
                .text()
                .await
                .unwrap()
                .contains("Hosted agent review")
        );
        let daily_write = mcp("tools/call", json!({"name":"planner_save_daily_change","arguments":{
            "collection":"social.crate.planner.day","key":"2027-01-06","record":{
                "$type":"social.crate.planner.day","date":"2027-01-06","focus":"Hosted agent day"
            }
        }})).await;
        assert!(
            daily_write["result"]["structuredContent"]["rkey"].is_string(),
            "{daily_write}"
        );
        let browser_day = get("/planner/api/daily/2027-01-06")
            .header(header::COOKIE, &first)
            .send()
            .await
            .unwrap();
        assert!(
            browser_day
                .text()
                .await
                .unwrap()
                .contains("Hosted agent day")
        );
        pds.0.lock().unwrap().owners[DID].seed_synthetic_backup(
            crate_projects::planner::GOAL,"annual-agent-fixture",
            json!({"$type":crate_projects::planner::GOAL,"year":2027,"title":"Annual parent fixture",
                "area":"growth","kind":"progress","horizon":"annual","status":"active"}),
        );
        let goal = mcp(
            "tools/call",
            json!({"name":"planner_save_period_goal","arguments":{
                "rhythm":"quarterly-plan","period":"2027-Q1","title":"Hosted quarter goal",
                "kind":"progress","parent_goal":"annual-agent-fixture"
            }}),
        )
        .await;
        assert!(
            goal["result"]["structuredContent"]["rkey"].is_string(),
            "{goal}"
        );
        let browser_plan = get("/planner/api/plan/quarterly-plan/2027-Q1")
            .header(header::COOKIE, &first)
            .send()
            .await
            .unwrap();
        assert!(
            browser_plan
                .text()
                .await
                .unwrap()
                .contains("Hosted quarter goal")
        );
        let quarter = mcp("tools/call", json!({"name":"planner_save_period_review","arguments":{
            "rhythm":"quarterly-review","period":"2027-Q1","answers":[{"prompt":"What still matters?","answer":"Hosted quarter marker"}],"wins":[]
        }})).await;
        assert!(
            quarter["result"]["structuredContent"]["rkey"].is_string(),
            "{quarter}"
        );
        let quarter_context = mcp(
            "tools/call",
            json!({"name":"planner_context","arguments":{
                "id":"planner","ritual":"quarterly-review","period":"2027-Q1"
            }}),
        )
        .await;
        assert!(
            quarter_context.to_string().contains("Hosted agent review"),
            "{quarter_context}"
        );
        let annual = mcp(
            "tools/call",
            json!({"name":"planner_context","arguments":{
                "id":"planner","ritual":"annual-review","period":"2027"
            }}),
        )
        .await;
        assert!(
            annual["result"]["structuredContent"].is_object(),
            "{annual}"
        );
        let draft = mcp(
            "tools/call",
            json!({"name":"planner_realign_save","arguments":{
                "state":{"intent":{"word":"Steady"}},"revision":null
            }}),
        )
        .await;
        let revision = draft["result"]["structuredContent"]["revision"]
            .as_str()
            .unwrap_or_else(|| panic!("{draft}"));
        let finished = mcp(
            "tools/call",
            json!({"name":"planner_realign_finish","arguments":{
                "revision":revision
            }}),
        )
        .await;
        assert!(
            finished["result"]["structuredContent"]["created"] == 1,
            "{finished}"
        );
        let rejected = mcp(
            "tools/call",
            json!({"name":"export_space","arguments":{"id":"planner"}}),
        )
        .await;
        assert!(rejected["error"].is_object());
    } else {
        assert_eq!(names, ["list_weekly_reflections", "save_weekly_reflection"]);
        let rejected = mcp(
            "tools/call",
            json!({"name":"planner_daily_context","arguments":{"period":"2027-01-05"}}),
        )
        .await;
        assert!(rejected["error"].is_object());
    }
    assert_eq!(
        get("/planner/api/daily/2027-01-05")
            .bearer_auth(&agent)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        http.post(format!("{base}/planner/sign-out"))
            .header(header::ORIGIN, origin)
            .header(header::COOKIE, &first)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        read(&first).send().await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(read(&second).send().await.unwrap().status(), StatusCode::OK);
    if chrome {
        let script = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/realign/hosted-workspace-browser.cjs");
        let origin = origin.to_owned();
        let chrome = tokio::task::spawn_blocking(move || {
            std::process::Command::new("node")
                .arg(script)
                .arg(origin)
                .arg(base)
                .arg(PDS)
                .arg(DID)
                .status()
                .expect("run Node")
        })
        .await
        .unwrap();
        assert!(chrome.success());
    }
    server.abort();
}

#[derive(serde::Serialize, serde::Deserialize)]
struct FixtureWire {
    target: String,
    method: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct FixtureReply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn fixture_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_str().unwrap().to_owned()))
        .collect()
}

#[derive(Clone)]
struct ProcessIssuer(String);

impl HttpClient for ProcessIssuer {
    async fn send_http(
        &self,
        request: PdsRequest<Vec<u8>>,
    ) -> Result<PdsResponse<Vec<u8>>, Box<dyn std::error::Error + Send + Sync>> {
        let wire = FixtureWire {
            target: request.uri().to_string(),
            method: request.method().to_string(),
            headers: fixture_headers(request.headers()),
            body: request.into_body(),
        };
        let response = reqwest::Client::new()
            .post(format!("{}/issuer", self.0))
            .header("content-type", "application/json")
            .body(serde_json::to_vec(&wire)?)
            .send()
            .await?
            .error_for_status()?;
        let reply: FixtureReply = serde_json::from_slice(&response.bytes().await?)?;
        let mut builder = PdsResponse::builder().status(reply.status);
        for (name, value) in reply.headers {
            builder = builder.header(name, value);
        }
        Ok(builder.body(reply.body)?)
    }
}

#[tokio::test]
async fn durable_weekly_app_process() {
    let Ok(directory) = std::env::var("PLANNER_DURABLE_FIXTURE_DIR") else {
        return;
    };
    let directory = Path::new(&directory);
    let origin = std::env::var("PLANNER_DURABLE_FIXTURE_ORIGIN").unwrap();
    let issuer = std::env::var("PLANNER_DURABLE_FIXTURE_ISSUER").unwrap();
    let package =
        TemplatePackage::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("templates/planner"))
            .unwrap();
    let upstream = pds::PdsLogin::new(
        &origin,
        DID,
        PDS,
        directory.join("signing.jwk").to_str().unwrap(),
    )
    .unwrap()
    .with_weekly_release(package, "weekly")
    .unwrap()
    .with_browser_store(&directory.join("grants"), &directory.join("store.key"))
    .unwrap()
    .with_transport(ProcessIssuer(issuer));
    let broker = Arc::new(Broker {
        resource: Url::parse(&format!("{origin}/mcp")).unwrap(),
        issuer: origin,
        operator: DID.into(),
        scope: weekly::SCOPE,
        goal_editing: false,
        goal_space_key: None,
        clients: HashMap::new(),
        upstream: Box::new(upstream),
        store: Default::default(),
        starts: tokio::sync::Semaphore::new(4),
    });
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    std::fs::write(
        directory.join("backend"),
        format!("http://{}", listener.local_addr().unwrap()),
    )
    .unwrap();
    axum::serve(listener, router(Catalog::default(), broker))
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires Node.js, OpenSSL, Playwright and local Chrome"]
async fn durable_weekly_restarts_app_and_chromium() {
    use std::{io::Write as _, os::unix::fs::PermissionsExt as _};
    let directory = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let reservation = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let origin = format!("https://{}", reservation.local_addr().unwrap());
    drop(reservation);
    let signing = fixture_key();
    std::fs::copy(signing.path(), directory.path().join("signing.jwk")).unwrap();
    let mut key = tempfile::NamedTempFile::new_in(directory.path()).unwrap();
    key.write_all(&[11; 32]).unwrap();
    key.persist(directory.path().join("store.key")).unwrap();
    std::fs::create_dir(directory.path().join("grants")).unwrap();
    std::fs::set_permissions(
        directory.path().join("grants"),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    let pds = SyntheticPds::default();
    let package =
        TemplatePackage::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("templates/planner"))
            .unwrap();
    let scope = PersonalSpace::with_key(&package, DID, "weekly")
        .unwrap()
        .scope(false, Some((REFLECTION, WriteAction::Create)))
        .unwrap();
    {
        let mut fixture = pds.0.lock().unwrap();
        fixture.repo.set_space_key("weekly");
        fixture.repo.seed_synthetic_backup(
            REFLECTION,
            "3jzfcijpj2z2a",
            reflection(PERIOD, "Restart fixture marker"),
        );
        fixture.approved_apps.insert(
            format!("{origin}{}", weekly::BROWSER_METADATA),
            format!("atproto {scope}"),
        );
        fixture.browser_access_ttl = Some(5);
    }
    let bridge = Router::new()
        .route(
            "/issuer",
            post({
                let pds = pds.clone();
                async move |axum::Json(wire): axum::Json<FixtureWire>| {
                    let mut builder = PdsRequest::builder()
                        .uri(wire.target)
                        .method(wire.method.as_str());
                    for (name, value) in wire.headers {
                        builder = builder.header(name, value);
                    }
                    let response = pds
                        .send_http(builder.body(wire.body).unwrap())
                        .await
                        .unwrap();
                    axum::Json(FixtureReply {
                        status: response.status().as_u16(),
                        headers: fixture_headers(response.headers()),
                        body: response.into_body(),
                    })
                }
            }),
        )
        .route(
            "/state",
            get({
                let pds = pds.clone();
                async move || pds.0.lock().unwrap().state.clone()
            }),
        )
        .route(
            "/expire",
            post({
                let pds = pds.clone();
                async move || {
                    pds.0.lock().unwrap().grants.clear();
                    StatusCode::NO_CONTENT
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let proxy = tokio::spawn(async move { axum::serve(listener, bridge).await.unwrap() });
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/realign/durable-weekly-process.cjs");
    let test = std::env::current_exe().unwrap();
    let directory = directory.path().to_owned();
    let result = tokio::task::spawn_blocking(move || {
        std::process::Command::new("node")
            .arg(script)
            .arg(test)
            .arg(directory)
            .arg(origin)
            .arg(issuer)
            .arg(PDS)
            .status()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(result.success());
    assert_eq!(pds.0.lock().unwrap().browser_rotations, 1);
    proxy.abort();
}
