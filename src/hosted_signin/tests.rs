use super::*;

type ScopeParameters<'a> = [(std::borrow::Cow<'a, str>, std::borrow::Cow<'a, str>)];
use atrium_xrpc::{
    HttpClient,
    http::{Request as PdsRequest, Response as PdsResponse},
};
use std::sync::Mutex;

mod private_goals;
mod projects_browser;
mod recovery;
mod weekly_preview;

use crate::mcp_account::tests::MemoryPds;

const RESOURCE: &str = "https://planner-preview.crate.social/mcp";
const ISSUER: &str = "https://planner-preview.crate.social";
const PDS: &str = "https://fixture-pds.example";
const DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";
const OTHER_DID: &str = "did:plc:zyxwvutsrqponmlkjihgfedc";
fn fixture_secret(client: &str) -> String {
    format!("synthetic-secret-for-{client}-never-used-externally")
}

#[derive(Default)]
struct Consent {
    state: String,
    handle_aliases: Vec<String>,
    returning_projects: bool,
    /// Issue refresh tokens to the plain agent client too.
    refresh_agent: bool,
    /// Fail upstream refreshes: `Some(0)` drops the connection, any other
    /// value is the HTTP status returned.
    token_outage: Option<u16>,
    /// The scope the PDS reports granting the plain agent client, when it
    /// differs from the request.
    agent_granted_scope: Option<String>,
    projects_member_writes: Vec<String>,
    projects_agent_revoked: bool,
    refreshes: usize,
    reject_refresh: bool,
    space_unauthorized: bool,
    projects_created_records: usize,
    browser_tokens: HashMap<String, (String, String, String)>,
    expire_browser_access: bool,
    expired_tokens: std::collections::HashSet<String>,
    wrong_subject: bool,
    scope_override: Option<String>,
    authorization_server: Option<&'static str>,
    /// The PDS the personal account's DID document names, if not `PDS`.
    personal_pds: Option<&'static str>,
    /// Origins of every XRPC call, in order.
    xrpc_hosts: Vec<String>,
    normalize_space_scope: bool,
    pending_apps: HashMap<String, (String, String, String)>,
    approved_apps: HashMap<String, String>,
    grants: HashMap<String, (String, String, String)>,
    browser_refresh: HashMap<String, (String, String, String)>,
    browser_access_ttl: Option<u64>,
    browser_rotations: usize,
    owners: HashMap<String, Arc<MemoryPds>>,
    repo: Arc<MemoryPds>,
}

#[derive(Clone, Default)]
struct SyntheticPds(Arc<Mutex<Consent>>);

impl HttpClient for SyntheticPds {
    async fn send_http(
        &self,
        request: PdsRequest<Vec<u8>>,
    ) -> Result<PdsResponse<Vec<u8>>, Box<dyn std::error::Error + Send + Sync>> {
        let url = Url::parse(&request.uri().to_string())?;
        if url.path().starts_with("/xrpc/") {
            self.0.lock().unwrap().xrpc_hosts.push(format!(
                "{}{}",
                url.origin().ascii_serialization(),
                url.path()
            ));
        }
        let value = match url.path() {
            path if url.host_str() == Some("plc.directory") => {
                let did = path.trim_start_matches('/');
                assert!(did == DID || did == OTHER_DID || did == projects_browser::PERSONAL_DID);
                let consent = self.0.lock().unwrap();
                let pds = consent
                    .personal_pds
                    .filter(|_| did == projects_browser::PERSONAL_DID)
                    .unwrap_or(PDS);
                json!({"id":did, "alsoKnownAs":consent.handle_aliases, "service":[{"id":"#atproto_pds","type":"AtprotoPersonalDataServer","serviceEndpoint":pds}]})
            }
            "/xrpc/com.atproto.identity.resolveHandle" => {
                assert_eq!(url.host_str(), Some("fixture-pds.example"));
                let (_, handle) = url.query_pairs().find(|(key, _)| key == "handle").unwrap();
                let did = match handle.as_ref() {
                    "first.fixture.example" => DID,
                    "second.fixture.example" => OTHER_DID,
                    "personal.fixture.example" => projects_browser::PERSONAL_DID,
                    _ => panic!("unexpected fixture handle"),
                };
                json!({"did":did})
            }
            "/.well-known/oauth-protected-resource" => {
                let server = self.0.lock().unwrap().authorization_server.unwrap_or(PDS);
                json!({"resource":url.origin().ascii_serialization(),"authorization_servers":[server],"scopes_supported":["atproto"]})
            }
            "/.well-known/oauth-authorization-server" => {
                let server = self.0.lock().unwrap().authorization_server.unwrap_or(PDS);
                json!({
                "issuer":server,"authorization_endpoint":format!("{server}/authorize"),
                "token_endpoint":format!("{server}/token"),"pushed_authorization_request_endpoint":format!("{server}/par"),
                "require_pushed_authorization_requests":true,"authorization_response_iss_parameter_supported":true,
                "dpop_signing_alg_values_supported":["ES256"],"scopes_supported":["atproto"],
                "response_types_supported":["code"],"token_endpoint_auth_methods_supported":["private_key_jwt"],
                "token_endpoint_auth_signing_alg_values_supported":["ES256"]
                })
            }
            route @ ("/par" | "/token") => {
                let form: std::collections::BTreeMap<_, _> =
                    url::form_urlencoded::parse(request.body()).collect();
                let client = form["client_id"].as_ref();
                let issuer = client
                    .strip_suffix(AT_CLIENT)
                    .or_else(|| client.strip_suffix(weekly::SETUP_METADATA))
                    .or_else(|| client.strip_suffix(projects::BROWSER_METADATA))
                    .or_else(|| client.strip_suffix(projects::POLICY_METADATA))
                    .or_else(|| {
                        client
                            .split_once("/oauth/atproto/projects-owned-policy/")
                            .map(|(origin, _)| origin)
                    })
                    .or_else(|| client.strip_suffix(projects::MEMBERS_METADATA))
                    .or_else(|| client.strip_suffix(projects::PERSONAL_METADATA))
                    .or_else(|| client.strip_suffix(projects::SPACES_METADATA))
                    .or_else(|| client.strip_suffix(projects::CREATE_SPACE_METADATA))
                    .or_else(|| client.strip_suffix(projects::PERSONAL_SETUP_METADATA))
                    .or_else(|| client.strip_suffix(weekly::BROWSER_METADATA))
                    .or_else(|| client.strip_suffix(rhythms::METADATA))
                    .expect("fixture client metadata path");
                if form
                    .get("grant_type")
                    .is_some_and(|value| value == "refresh_token")
                    && client.ends_with(weekly::BROWSER_METADATA)
                {
                    assert!(client.ends_with(weekly::BROWSER_METADATA));
                    assert!(request.headers().contains_key("dpop"));
                    let mut fixture = self.0.lock().unwrap();
                    let Some((approved_client, scope, owner)) = fixture
                        .browser_refresh
                        .remove(form["refresh_token"].as_ref())
                    else {
                        return Ok(PdsResponse::builder()
                            .status(400)
                            .header("content-type", "application/json")
                            .body(serde_json::to_vec(&json!({"error":"invalid_grant"}))?)?);
                    };
                    assert_eq!(client, approved_client);
                    let token = nonce();
                    let refresh = nonce();
                    let binding = (approved_client, scope.clone(), owner.clone());
                    fixture.grants.insert(token.clone(), binding.clone());
                    fixture.browser_refresh.insert(refresh.clone(), binding);
                    fixture.browser_rotations += 1;
                    return Ok(PdsResponse::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(serde_json::to_vec(&json!({"sub":owner,"scope":scope,
                            "access_token":token,"refresh_token":refresh,
                            "expires_in":300,"token_type":"DPoP"}))?)?);
                }
                if form
                    .get("grant_type")
                    .is_none_or(|grant| grant != "refresh_token")
                {
                    assert_eq!(form["redirect_uri"], format!("{issuer}{CALLBACK}"));
                }
                assert!(request.headers().contains_key("dpop"));
                assert_eq!(
                    form["client_assertion_type"],
                    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
                );
                assert_eq!(form["client_assertion"].split('.').count(), 3);
                let mut consent = self.0.lock().unwrap();
                if route == "/par" {
                    let scope = consent.approved_apps.get(client).map_or_else(
                        || {
                            assert_eq!(client, format!("{ISSUER}{AT_CLIENT}"));
                            "atproto"
                        },
                        String::as_str,
                    );
                    assert_eq!(form["scope"], scope);
                    assert_eq!(form["code_challenge_method"], "S256");
                    consent.state = form["state"].to_string();
                    consent.pending_apps.insert(
                        client.to_owned(),
                        (
                            form["scope"].to_string(),
                            form["code_challenge"].to_string(),
                            form.get("login_hint")
                                .map_or(DID, |value| value.as_ref())
                                .to_owned(),
                        ),
                    );
                    json!({"request_uri":"urn:ietf:params:oauth:request_uri:fixture","expires_in":120})
                } else {
                    if form["grant_type"] == "refresh_token"
                        && let Some(status) = consent.token_outage
                    {
                        if status == 0 {
                            return Err(std::io::Error::other("synthetic connection reset").into());
                        }
                        return Ok(PdsResponse::builder()
                            .status(status)
                            .body(b"upstream unavailable".to_vec())?);
                    }
                    if form["grant_type"] == "refresh_token" {
                        let response = if !consent.reject_refresh
                            && let Some((client, subject, scope)) = consent
                                .browser_tokens
                                .remove(form["refresh_token"].as_ref())
                        {
                            assert_eq!(form["client_id"], client);
                            consent.refreshes += 1;
                            let token = nonce();
                            let refresh = nonce();
                            consent.browser_tokens.insert(
                                refresh.clone(),
                                (client.clone(), subject.clone(), scope.clone()),
                            );
                            consent
                                .grants
                                .insert(token.clone(), (client, scope.clone(), subject.clone()));
                            (
                                200,
                                json!({"sub":subject,"scope":scope,"access_token":token,
                                "refresh_token":refresh,"expires_in":300,"token_type":"DPoP"}),
                            )
                        } else {
                            (400, json!({"error":"invalid_grant"}))
                        };
                        return Ok(PdsResponse::builder()
                            .status(response.0)
                            .header("content-type", "application/json")
                            .body(serde_json::to_vec(&response.1)?)?);
                    }
                    assert_eq!(form["grant_type"], "authorization_code");
                    assert_eq!(form["code"], "synthetic-pds-code");
                    let (scope, challenge, owner) = consent
                        .pending_apps
                        .remove(client)
                        .expect("fixture consent");
                    assert_eq!(
                        challenge,
                        URL_SAFE_NO_PAD.encode(fingerprint(&form["code_verifier"]))
                    );
                    let token = if scope == "atproto" {
                        "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx".to_owned()
                    } else {
                        nonce()
                    };
                    let subject = if consent.wrong_subject {
                        OTHER_DID.to_owned()
                    } else {
                        owner
                    };
                    consent.grants.insert(
                        token.clone(),
                        (client.to_owned(), scope.clone(), subject.clone()),
                    );
                    let scope = if consent.normalize_space_scope {
                        scope
                            .split_ascii_whitespace()
                            .map(|entry| {
                                let Some((kind, params)) = entry.split_once('?') else {
                                    return entry.to_owned();
                                };
                                let params: Vec<_> =
                                    url::form_urlencoded::parse(params.as_bytes()).collect();
                                let mut issued = format!("{kind}?authority={subject}");
                                for key in ["skey", "collection", "action", "manage"] {
                                    for (name, value) in &params {
                                        if name == key {
                                            issued.push_str(&format!("&{name}={value}"));
                                        }
                                    }
                                }
                                issued
                            })
                            .collect::<Vec<_>>()
                            .join(" ")
                    } else {
                        scope
                    };
                    if consent.returning_projects
                        && (client.ends_with(projects::BROWSER_METADATA)
                            || (consent.refresh_agent && client.ends_with(AT_CLIENT))
                            || client.ends_with(projects::SPACES_METADATA)
                            || client.ends_with(projects::POLICY_METADATA)
                            || client.contains("/oauth/atproto/projects-owned-policy/"))
                    {
                        let scope = consent
                            .agent_granted_scope
                            .clone()
                            .filter(|_| client.ends_with(AT_CLIENT))
                            .unwrap_or(scope);
                        let refresh = nonce();
                        consent.browser_tokens.insert(
                            refresh.clone(),
                            (client.to_owned(), subject.clone(), scope.clone()),
                        );
                        consent.expired_tokens.insert(token.clone());
                        return Ok(PdsResponse::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(serde_json::to_vec(
                                &json!({"sub":subject,"scope":scope,"access_token":token,
                                "refresh_token":refresh,"expires_in":0,"token_type":"DPoP"}),
                            )?)?);
                    }
                    let scope = consent.scope_override.clone().unwrap_or(scope);
                    let mut tokens = json!({"sub":subject,"scope":scope,
                        "access_token":token,"expires_in":300,"token_type":"DPoP"});
                    if client.ends_with(weekly::BROWSER_METADATA) {
                        let refresh = nonce();
                        consent.browser_refresh.insert(
                            refresh.clone(),
                            (client.to_owned(), scope.to_owned(), subject.clone()),
                        );
                        tokens["refresh_token"] = json!(refresh);
                        if let Some(ttl) = consent.browser_access_ttl {
                            tokens["expires_in"] = json!(ttl);
                        }
                    }
                    tokens
                }
            }
            path if path.starts_with("/xrpc/com.atproto.space.")
                || path == "/xrpc/com.atproto.memberspace.putMembers" =>
            {
                // An actor on its own PDS reaches the Space through that PDS.
                let actor_pds = self.0.lock().unwrap().personal_pds;
                assert!(
                    url.host_str() == Some("fixture-pds.example")
                        || actor_pds.is_some_and(|pds| pds == url.origin().ascii_serialization())
                );
                assert!(request.headers().contains_key("dpop"));
                let method = path.rsplit('.').next().unwrap();
                if self.0.lock().unwrap().space_unauthorized {
                    return Ok(PdsResponse::builder()
                        .status(401)
                        .header("content-type", "application/json")
                        .body(br#"{"error":"AuthMissing"}"#.to_vec())?);
                }
                {
                    let mut consent = self.0.lock().unwrap();
                    if consent.returning_projects {
                        let token = request
                            .headers()
                            .get(header::AUTHORIZATION)
                            .and_then(|value| value.to_str().ok())
                            .and_then(|value| value.strip_prefix("DPoP "));
                        if token.is_some_and(|token| consent.expired_tokens.contains(token)) {
                            // The first callback reads with the just-issued token so
                            // consent can install it; tests expire it explicitly below.
                            if consent.reject_refresh || consent.expire_browser_access {
                                return Ok(PdsResponse::builder()
                                    .status(401)
                                    .header("www-authenticate", "DPoP error=\"invalid_token\"")
                                    .body(Vec::new())?);
                            }
                        }
                        if let Some((_, scope, subject)) =
                            token.and_then(|token| consent.grants.get(token))
                            && scope.contains("social.crate.projects.boardSpace")
                        {
                            let space =
                                format!("at:space/{DID}/social.crate.projects.boardSpace/projects");
                            let value = match method {
                                "getSpace" if subject == DID => {
                                    let space = url
                                        .query_pairs()
                                        .find(|(key, _)| key == "space")
                                        .map(|(_, value)| value.into_owned())
                                        .unwrap_or(space);
                                    assert!(
                                        scope.contains("skey=*&")
                                            || scope.contains(&format!(
                                                "skey={}&",
                                                space.rsplit('/').next().unwrap()
                                            ))
                                    );
                                    json!({"space":space,"policy":{"$type":"com.atproto.memberspace.policy","publicRead":false,"publicWrite":false,"publishPolicy":false,"publishMembers":false}})
                                }
                                "getDelegationToken"
                                    if subject == OTHER_DID && consent.projects_agent_revoked =>
                                {
                                    return Ok(PdsResponse::builder()
                                        .status(403)
                                        .header("content-type", "application/json")
                                        .body(br#"{"error":"Forbidden"}"#.to_vec())?);
                                }
                                "getDelegationToken" => json!({"token":subject}),
                                "createRecord"
                                    if subject == DID && scope.contains("manage=create") =>
                                {
                                    consent.projects_created_records += 1;
                                    let body: Value = serde_json::from_slice(request.body())?;
                                    json!({
                                        "uri": format!(
                                            "{}/{}/{}/{}",
                                            body["space"].as_str().unwrap_or_default(),
                                            body["repo"].as_str().unwrap_or_default(),
                                            body["collection"].as_str().unwrap_or_default(),
                                            body["rkey"].as_str().unwrap_or_default()
                                        ),
                                        "cid": "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm"
                                    })
                                }
                                "putMembers"
                                    if subject == DID && scope.contains("manage=update") =>
                                {
                                    assert_eq!(request.method(), axum::http::Method::POST);
                                    let body: Value = serde_json::from_slice(request.body())?;
                                    assert_eq!(
                                        body,
                                        json!({"space":space, "members":[{"did":OTHER_DID,"read":true,"write":true}]})
                                    );
                                    consent.projects_member_writes.push(OTHER_DID.into());
                                    return Ok(PdsResponse::builder()
                                        .status(200)
                                        .body(Vec::new())?);
                                }
                                _ => panic!("unexpected Projects fixture operation"),
                            };
                            return Ok(PdsResponse::builder()
                                .status(200)
                                .header("content-type", "application/json")
                                .body(serde_json::to_vec(&value)?)?);
                        }
                    }
                }
                let (allowed, repo) = {
                    let consent = self.0.lock().unwrap();
                    let grant = request
                        .headers()
                        .get(header::AUTHORIZATION)
                        .and_then(|header| header.to_str().ok())
                        .and_then(|header| header.strip_prefix("DPoP "))
                        .and_then(|token| consent.grants.get(token));
                    if grant.is_none() && consent.browser_access_ttl.is_some() {
                        return Ok(PdsResponse::builder()
                            .status(401)
                            .header("WWW-Authenticate", "DPoP error=\"invalid_token\"")
                            .header("content-type", "application/json")
                            .body(serde_json::to_vec(&json!({"error":"ExpiredToken"}))?)?);
                    }
                    let allowed = grant.is_some_and(|(_, scope, _)| {
                        let permission = |check: &dyn Fn(&ScopeParameters<'_>) -> bool| {
                            scope.split_ascii_whitespace().any(|entry| {
                                entry.split_once('?').is_some_and(|(_, query)| {
                                    check(&url::form_urlencoded::parse(query.as_bytes()).collect::<Vec<_>>())
                                })
                            })
                        };
                        let write_allowed = |collection: &str, action: &str| {
                            permission(&|params| params.iter().any(|(key,value)| key == "action" && value == action)
                                && params.iter().any(|(key,value)| key == "collection" && value == collection))
                        };
                        match method {
                            "getSpace" | "listRecords" | "getRecord" => scope.contains("action=read_self"),
                            "createSpace" => {
                                let body: Value = serde_json::from_slice(request.body()).unwrap();
                                permission(&|params| params.iter().any(|(key,value)| key == "manage" && value == "create")
                                    && params.iter().any(|(key,value)| key == "skey" && body["skey"].as_str() == Some(value)))
                            }
                            "createRecord" | "deleteRecord" => {
                                let body: Value = serde_json::from_slice(request.body()).unwrap();
                                let action = if method == "createRecord" { "create" } else { "delete" };
                                body["collection"].as_str().is_some_and(|collection| write_allowed(collection, action))
                            }
                            "applyWrites" => serde_json::from_slice::<Value>(request.body()).unwrap()["writes"]
                                .as_array()
                                .is_some_and(|writes| !writes.is_empty() && writes.iter().all(|write| {
                                    let action = write["$type"].as_str().and_then(|kind| kind.strip_prefix("com.atproto.space.applyWrites#"));
                                    let collection = write["collection"].as_str();
                                    matches!((collection,action), (Some(collection),Some(action)) if write_allowed(collection,action))
                                })),
                            _ => false,
                        }
                    });
                    let repo = grant
                        .and_then(|(_, _, subject)| consent.owners.get(subject))
                        .unwrap_or(&consent.repo);
                    (allowed, repo.clone())
                };
                if !allowed {
                    return Ok(PdsResponse::builder()
                        .status(403)
                        .header("content-type", "application/json")
                        .body(serde_json::to_vec(&json!({"error":"ScopeMissingError"}))?)?);
                }
                return repo.send_http(request).await;
            }
            _ => panic!("unexpected synthetic PDS endpoint {url}"),
        };
        Ok(PdsResponse::builder()
            .status(if url.path() == "/par" { 201 } else { 200 })
            .header("content-type", "application/json")
            .body(serde_json::to_vec(&value)?)?)
    }
}

async fn authorize_client(
    http: &reqwest::Client,
    base: &str,
    pds: &SyntheticPds,
    client: &str,
    cancel: bool,
    (resource, scope): (&str, &str),
) -> String {
    authorize_selected_client(http, base, pds, (client, cancel, None), (resource, scope)).await
}

async fn authorize_selected_client(
    http: &reqwest::Client,
    base: &str,
    pds: &SyntheticPds,
    (client, cancel, account): (&str, bool, Option<&str>),
    (resource, scope): (&str, &str),
) -> String {
    let verifier = nonce();
    let redirect = if client == CODEX_PUBLIC_CLIENT {
        "http://127.0.0.1:49152/callback"
    } else if client == OPENCODE_PUBLIC_CLIENT {
        "http://127.0.0.1:51234/callback"
    } else if client == CHATGPT_PUBLIC_CLIENT {
        CHATGPT_REDIRECT
    } else if client.ends_with(MUSE_METADATA) {
        MUSE_REDIRECT
    } else {
        CLAUDE_REDIRECT
    };
    let params = [
        ("response_type", "code"),
        ("client_id", client),
        ("redirect_uri", redirect),
        ("resource", resource),
        ("scope", scope),
        ("state", "connector-state"),
        ("code_challenge_method", "S256"),
    ];
    let start = || {
        http.get(format!("{base}/oauth/authorize"))
            .query(&params)
            .query(&[(
                "code_challenge",
                URL_SAFE_NO_PAD.encode(fingerprint(&verifier)),
            )])
    };
    let response = if let Some(account) = account {
        let chooser = start().send().await.unwrap();
        assert_eq!(chooser.status(), StatusCode::OK);
        let chooser = chooser.text().await.unwrap();
        assert!(chooser.contains("handle or DID") || chooser.contains("Agent handle"));
        start().query(&[("account", account)]).send().await.unwrap()
    } else {
        start().send().await.unwrap()
    };
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(
        response.headers()[header::LOCATION]
            .to_str()
            .unwrap()
            .starts_with(PDS)
    );
    let cookie = response.headers()[header::SET_COOKIE].to_str().unwrap();
    assert!(cookie.contains("Secure; HttpOnly; SameSite=Lax"));
    let binding = cookie.split(';').next().unwrap();
    let state = pds.0.lock().unwrap().state.clone();
    let callback = || {
        http.get(format!("{base}{CALLBACK}")).query(&[
            ("code", "synthetic-pds-code"),
            ("state", &state),
            ("iss", PDS),
        ])
    };
    assert_eq!(
        callback().send().await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
    let denial = |state: &str, issuer: &str| {
        http.get(format!("{base}{CALLBACK}"))
            .query(&[
                ("error", "access_denied"),
                ("state", state),
                ("iss", issuer),
                ("error_description", "synthetic detail stays upstream"),
            ])
            .header(header::COOKIE, binding)
    };
    for (wrong_state, wrong_issuer) in [
        ("wrong-upstream-state", PDS),
        (state.as_str(), "https://wrong-issuer.example"),
    ] {
        let reject = denial(wrong_state, wrong_issuer).send().await.unwrap();
        assert_eq!(reject.status(), StatusCode::BAD_REQUEST);
        assert!(!reject.headers().contains_key(header::LOCATION));
    }
    if cancel {
        let response = denial(&state, PDS).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert!(
            response.headers()[header::SET_COOKIE]
                .to_str()
                .unwrap()
                .contains("Max-Age=0")
        );
        let target = Url::parse(response.headers()[header::LOCATION].to_str().unwrap()).unwrap();
        assert_eq!(target.origin(), Url::parse(redirect).unwrap().origin());
        assert_eq!(target.path(), Url::parse(redirect).unwrap().path());
        let query: HashMap<_, _> = target.query_pairs().collect();
        assert_eq!(query.len(), if scope == projects::SCOPE { 3 } else { 2 });
        if scope == projects::SCOPE {
            assert_eq!(
                query["iss"],
                Url::parse(resource).unwrap().origin().ascii_serialization()
            );
        }
        assert_eq!(query["state"], "connector-state");
        assert_eq!(query["error"], "access_denied");
        assert_eq!(
            denial(&state, PDS).send().await.unwrap().status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            callback()
                .header(header::COOKIE, binding)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );
        return String::new();
    }
    let answer = callback()
        .header(header::COOKIE, binding)
        .send()
        .await
        .unwrap();
    if pds.0.lock().unwrap().wrong_subject {
        assert_eq!(answer.status(), StatusCode::BAD_REQUEST);
        return String::new();
    }
    let status = answer.status();
    let html = answer.text().await.unwrap();
    assert_eq!(status, StatusCode::OK, "{html}");
    let csrf = html
        .split_once("name=\"csrf\" value=\"")
        .unwrap()
        .1
        .split_once('"')
        .unwrap()
        .0;
    let approve = |csrf| {
        http.post(format!("{base}/oauth/consent"))
            .header(header::COOKIE, binding)
            .form(&[("csrf", csrf), ("decision", "allow")])
    };
    let invalid_csrf = nonce();
    assert_eq!(
        approve(&invalid_csrf).send().await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
    let answer = approve(csrf).send().await.unwrap();
    assert_eq!(answer.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        approve(csrf).send().await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
    let target = Url::parse(answer.headers()[header::LOCATION].to_str().unwrap()).unwrap();
    assert_eq!(
        &target[..url::Position::BeforeQuery].trim_end_matches('?'),
        &redirect
    );
    let pairs: HashMap<_, _> = target.query_pairs().collect();
    assert_eq!(pairs["state"], "connector-state");
    if scope == projects::SCOPE {
        assert_eq!(
            pairs["iss"],
            Url::parse(resource).unwrap().origin().ascii_serialization()
        );
    }
    assert_eq!(
        callback()
            .header(header::COOKIE, binding)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    let exchange = |app: &str, resource, verifier| {
        let request = http.post(format!("{base}/oauth/token"));
        let mut fields = vec![
            ("grant_type", "authorization_code"),
            ("redirect_uri", redirect),
            ("code", pairs["code"].as_ref()),
            ("resource", resource),
            ("code_verifier", verifier),
        ];
        if matches!(
            app,
            CLAUDE_PUBLIC_CLIENT
                | CODEX_PUBLIC_CLIENT
                | CHATGPT_PUBLIC_CLIENT
                | OPENCODE_PUBLIC_CLIENT
        ) || app.ends_with(MUSE_METADATA)
        {
            fields.push(("client_id", app));
            request.form(&fields)
        } else {
            request
                .basic_auth(app, Some(fixture_secret(app)))
                .form(&fields)
        }
    };
    assert_eq!(
        exchange(client, "https://mcp-preview.crate.social/mcp", &verifier)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    let wrong_verifier = nonce();
    assert_eq!(
        exchange(client, resource, &wrong_verifier)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    let sibling = if client == "connector-a" {
        "connector-b"
    } else {
        "connector-a"
    };
    assert_eq!(
        exchange(sibling, resource, &verifier)
            .send()
            .await
            .unwrap()
            .status(),
        if scope == projects::SCOPE {
            StatusCode::UNAUTHORIZED
        } else {
            StatusCode::BAD_REQUEST
        }
    );
    let response = exchange(client, resource, &verifier).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let grant: Value = serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
    assert_eq!(grant["scope"], scope);
    assert!(grant.get("refresh_token").is_none());
    assert_eq!(
        exchange(client, resource, &verifier)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    grant["access_token"].as_str().unwrap().to_owned()
}

fn fixture_key() -> tempfile::NamedTempFile {
    // Fixed fixture public fields and private scalar are used only by the synthetic provider.
    let mut key = tempfile::NamedTempFile::new().unwrap();
    use std::io::Write;
    write!(
        key,
        "{}",
        json!({
            "kty":"EC","crv":"P-256","kid":"fixture-p256",
            "x":"axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY",
            "y":"T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU",
            "d":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE"
        })
    )
    .unwrap();
    key
}

#[test]
fn projects_members_may_use_only_public_https_pdses() {
    let key = fixture_key();
    let pinned = pds::PdsLogin::new(ISSUER, DID, PDS, key.path().to_str().unwrap())
        .unwrap()
        .with_transport(SyntheticPds::default());
    assert!(pinned.accepts_member_pds(&format!("{PDS}/")));
    assert!(!pinned.accepts_member_pds("https://other-pds.example.com/"));
    let open = pinned.open_members_for_test();
    assert!(open.accepts_member_pds("https://other-pds.example.com/"));
    for bad in [
        "http://other-pds.example.com/",
        "https://127.0.0.1/",
        "https://10.0.0.8/",
        "https://pds.internal/",
        "https://other-pds.example.com/xrpc",
    ] {
        assert!(!open.accepts_member_pds(bad), "{bad}");
    }
}

#[tokio::test]
async fn projects_pds_prefills_only_a_handle_that_resolves_to_the_selected_did() {
    let key = fixture_key();
    let pds = SyntheticPds::default();
    let upstream = pds::PdsLogin::new(ISSUER, DID, PDS, key.path().to_str().unwrap())
        .unwrap()
        .with_transport(pds.clone());
    let client_id = format!("{ISSUER}{AT_CLIENT}");

    for (aliases, expected) in [
        (vec!["at://second.fixture.example"], DID),
        (
            vec!["at://second.fixture.example", "at://first.fixture.example"],
            "first.fixture.example",
        ),
    ] {
        pds.0.lock().unwrap().handle_aliases = aliases.into_iter().map(str::to_owned).collect();
        upstream.clone().begin_projects_session().await.unwrap();
        assert_eq!(pds.0.lock().unwrap().pending_apps[&client_id].2, expected);
    }
}

#[tokio::test]
async fn projects_sign_in_starts_at_the_entryway_a_pds_names() {
    // bsky.network PDSes name the bsky.social entryway as their authorization server.
    let key = fixture_key();
    let pds = SyntheticPds::default();
    let upstream = pds::PdsLogin::new(ISSUER, DID, PDS, key.path().to_str().unwrap())
        .unwrap()
        .with_transport(pds.clone());
    pds.0.lock().unwrap().authorization_server = Some("https://entryway.example.com");
    let txn = upstream.clone().begin_projects_session().await.unwrap();
    assert!(
        txn.authorize
            .starts_with("https://entryway.example.com/authorize?")
    );
    assert_eq!(txn.issuer, "https://entryway.example.com");

    for unsafe_server in [
        "http://entryway.example.com",
        "https://127.0.0.1",
        "https://pds.internal",
    ] {
        pds.0.lock().unwrap().authorization_server = Some(unsafe_server);
        assert!(
            upstream.clone().begin_projects_session().await.is_err(),
            "{unsafe_server}"
        );
    }
}

#[tokio::test]
async fn atproto_login_issues_only_catalog_access_and_revokes_per_client() {
    let key = fixture_key();
    let pds = SyntheticPds::default();
    let upstream = pds::PdsLogin::new(ISSUER, DID, PDS, key.path().to_str().unwrap())
        .unwrap()
        .with_transport(pds.clone());
    let broker = Arc::new(Broker {
        resource: Url::parse(RESOURCE).unwrap(),
        issuer: ISSUER.into(),
        operator: DID.into(),
        scope: SCOPE,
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
    let catalog =
        Catalog::load(&[Path::new(env!("CARGO_MANIFEST_DIR")).join("templates/planner")]).unwrap();
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, router(catalog, broker))
            .await
            .unwrap()
    });
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    for (path, field, expected) in [
        (METADATA_PATH, "resource", RESOURCE),
        ("/.well-known/oauth-authorization-server", "issuer", ISSUER),
        (AT_CLIENT, "scope", "atproto"),
    ] {
        let response = http.get(format!("{base}{path}")).send().await.unwrap();
        let body: Value = serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
        assert_eq!(body[field], expected);
        if path == AT_CLIENT {
            assert!(body["jwks"]["keys"][0].get("d").is_none());
        }
    }
    assert!(
        authorize_client(&http, &base, &pds, "connector-a", true, (RESOURCE, SCOPE))
            .await
            .is_empty()
    );
    let first = authorize_client(&http, &base, &pds, "connector-a", false, (RESOURCE, SCOPE)).await;
    let second =
        authorize_client(&http, &base, &pds, "connector-b", false, (RESOURCE, SCOPE)).await;
    let ask = |token: &str, request: Value| {
        http.post(format!("{base}{MCP_PATH}"))
            .header(header::HOST, "planner-preview.crate.social")
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header(header::CONTENT_TYPE, "application/json")
            .header("MCP-Protocol-Version", "2025-06-18")
            .bearer_auth(token)
            .body(request.to_string())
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
    let response = ask(&first, list.clone()).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
    assert_eq!(
        body["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|tool| tool["name"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["list_templates", "describe_template"]
    );
    let describe = json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"describe_template","arguments":{"id":"planner"}}});
    let response = ask(&first, describe).send().await.unwrap();
    let body: Value = serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
    assert_eq!(
        body["result"]["structuredContent"]["manifest"]["id"],
        "planner"
    );

    let wrong_secret = http
        .post(format!("{base}/oauth/revoke"))
        .basic_auth("connector-a", Some(fixture_secret("connector-b")))
        .form(&[("token", &first)])
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_secret.status(), StatusCode::UNAUTHORIZED);
    for app in ["connector-b", "connector-a"] {
        let response = http
            .post(format!("{base}/oauth/revoke"))
            .basic_auth(app, Some(fixture_secret(app)))
            .form(&[("token", &first)])
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let expected = if app == "connector-b" {
            StatusCode::OK
        } else {
            StatusCode::UNAUTHORIZED
        };
        assert_eq!(
            ask(&first, list.clone()).send().await.unwrap().status(),
            expected
        );
    }
    assert_eq!(
        ask(&second, list).send().await.unwrap().status(),
        StatusCode::OK
    );
    pds.0.lock().unwrap().wrong_subject = true;
    assert!(
        authorize_client(&http, &base, &pds, "connector-a", false, (RESOURCE, SCOPE))
            .await
            .is_empty()
    );
    server.abort();
}

#[test]
fn start_budget_recovers_after_window_and_expired_pending_entries() {
    let now = Instant::now();
    let mut store = FlowStore::default();
    for _ in 0..STARTS_PER_WINDOW {
        assert!(store.admit_start(None, now));
    }
    assert!(!store.admit_start(None, now + START_WINDOW - Duration::from_secs(1)));
    assert!(store.admit_start(None, now + START_WINDOW));
    assert_eq!(store.sign_in_starts.len(), 1);

    let mut store = FlowStore::default();
    for index in 0..LIMIT {
        store.pending.insert(
            index.to_string(),
            Pending {
                draft: None,
                workspace: None,
                expires: now,
                request: Authorize {
                    response_type: "code".into(),
                    client_id: "fixture".into(),
                    redirect_uri: CLAUDE_REDIRECT.into(),
                    resource: RESOURCE.into(),
                    scope: Some(SCOPE.into()),
                    state: "connector-state".into(),
                    code_challenge: nonce(),
                    code_challenge_method: "S256".into(),
                    account: None,
                    project_invitation: None,
                    browser_goal: None,
                    connector: false,
                },
                upstream_did: DID.into(),
                upstream_state: "synthetic".into(),
                upstream_issuer: PDS.into(),
                finish: Box::new(|_| Box::pin(async { Err(()) })),
            },
        );
    }
    assert!(!store.admit_start(None, now));
    assert!(store.sign_in_starts.is_empty());
    store.prune();
    assert!(store.pending.is_empty());
    assert!(store.admit_start(None, now));
}

#[test]
fn private_preview_keys_cannot_name_the_existing_self_space() {
    for key in ["", "self", "*", "pilot-short", "pilot-0123456789abcde/"] {
        assert!(validate_pilot_key(key).is_err(), "{key}");
    }
    assert!(validate_pilot_key("pilot-aaaaaaaaaaaaaaa3").is_ok());
}

#[test]
fn at_client_metadata_advertises_refresh_only_with_the_connector_key() {
    let base = json!({
        "client_id": "https://projects.example/oauth/atproto/client-metadata.json",
        "scope": "atproto",
        "grant_types": ["authorization_code"],
        "token_endpoint_auth_method": "private_key_jwt",
    });
    assert_eq!(super::at_client_metadata(base.clone(), false), base);
    let warmed = super::at_client_metadata(base.clone(), true);
    assert_eq!(
        warmed["grant_types"],
        json!(["authorization_code", "refresh_token"])
    );
    let mut rest = warmed.clone();
    rest["grant_types"] = base["grant_types"].clone();
    assert_eq!(rest, base, "only grant_types changes");
}

#[test]
fn sign_in_starts_are_limited_per_client_address() {
    let now = Instant::now();
    let mut store = FlowStore::default();
    let first = Some("203.0.113.1");
    for _ in 0..STARTS_PER_WINDOW {
        assert!(store.admit_start(first, now));
    }
    // The ninth start in the window from the same address is refused...
    assert!(!store.admit_start(first, now + Duration::from_secs(30)));
    // ...while another address is unaffected.
    assert!(store.admit_start(Some("198.51.100.2"), now + Duration::from_secs(30)));
    // The address recovers once its starts leave the window.
    assert!(store.admit_start(first, now + START_WINDOW));
}

#[test]
fn starts_without_an_address_share_one_strict_bucket() {
    let now = Instant::now();
    let mut store = FlowStore::default();
    for _ in 0..STARTS_PER_WINDOW {
        assert!(store.admit_start(None, now));
    }
    assert!(!store.admit_start(None, now));
    assert!(store.admit_start(Some("203.0.113.1"), now));
}

#[test]
fn client_buckets_are_pruned_and_capped() {
    let now = Instant::now();
    let mut store = FlowStore::default();
    // The global backstop would refuse long before the cap, so fill the
    // table directly the way many distinct addresses would.
    for index in 0..START_CLIENTS {
        store.starts_by_client.insert(
            Some(format!("10.0.{}.{}", index / 256, index % 256)),
            [now].into(),
        );
    }
    // A new address past the cap is counted in the shared bucket.
    for _ in 0..STARTS_PER_WINDOW {
        assert!(store.admit_start(Some("203.0.113.9"), now));
    }
    assert!(!store.admit_start(Some("203.0.113.10"), now));
    assert_eq!(store.starts_by_client.len(), START_CLIENTS + 1);
    assert!(
        !store
            .starts_by_client
            .contains_key(&Some("203.0.113.9".into()))
    );
    // Once the window passes, every idle bucket is dropped.
    assert!(store.admit_start(Some("203.0.113.9"), now + START_WINDOW));
    assert_eq!(store.starts_by_client.len(), 1);
}

#[test]
fn the_global_backstop_and_pending_cap_stay_independent() {
    let now = Instant::now();
    let mut store = FlowStore::default();
    for index in 0..GLOBAL_STARTS_PER_WINDOW {
        assert!(store.admit_start(Some(&format!("10.1.0.{index}")), now));
    }
    assert!(!store.admit_start(Some("203.0.113.1"), now));
    assert!(store.admit_start(Some("203.0.113.1"), now + START_WINDOW));
}

#[test]
fn only_cf_connecting_ip_names_the_client() {
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("x-forwarded-for", "198.51.100.1".parse().unwrap());
    headers.insert("true-client-ip", "198.51.100.2".parse().unwrap());
    assert_eq!(client_address(&headers), None);
    headers.insert("cf-connecting-ip", "203.0.113.5".parse().unwrap());
    assert_eq!(client_address(&headers).as_deref(), Some("203.0.113.5"));
    headers.insert("cf-connecting-ip", "x".repeat(65).parse().unwrap());
    assert_eq!(client_address(&headers), None);
}
