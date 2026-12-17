use axum::body::Body;
use crate_projects::{
    personal::WriteAction,
    planner::{COMPASS, DAY, GOAL, REFLECTION, TASK},
    realign::DRAFT,
};
use tower::ServiceExt;

use super::*;

pub(super) const TARGET: &str = "planner-workspace";
pub(super) const METADATA: &str = "/oauth/atproto/planner-client-metadata.json";
const COOKIE: &str = "__Host-planner-workspace";
const WORKSPACE_TTL: Duration = Duration::from_secs(30 * 60);
const PAGES: [&str; 5] = ["/home", "/today", "/plan", "/review", "/realign"];

pub(super) const WRITES: &[(&str, WriteAction)] = &[
    (DAY, WriteAction::Put),
    (crate_projects::planner::CALENDAR_DAY, WriteAction::Put),
    (TASK, WriteAction::Put),
    (crate_projects::planner::MEETING_NOTE, WriteAction::Put),
    ("social.crate.planner.routineLog", WriteAction::Put),
    (REFLECTION, WriteAction::Create),
    (GOAL, WriteAction::Put),
    (COMPASS, WriteAction::Create),
    (DRAFT, WriteAction::Put),
    ("social.crate.planner.checkin", WriteAction::Create),
    ("social.crate.planner.intentions", WriteAction::Create),
    ("social.crate.planner.routine", WriteAction::Create),
    ("social.crate.planner.letter", WriteAction::Create),
];

#[derive(Clone)]
pub(super) struct BrowserGrant {
    router: Router,
    internal_authorization: header::HeaderValue,
    did: String,
    account_label: String,
}

impl BrowserGrant {
    pub(super) fn new<X>(
        account: crate::mcp_account::AccountServer<X>,
        did: &str,
        account_label: String,
    ) -> Self
    where
        X: atrium_xrpc::XrpcClient + Send + Sync + 'static,
    {
        use std::fmt::Write;

        let mut token = String::with_capacity(64);
        for byte in rand::random::<[u8; 32]>() {
            write!(token, "{byte:02x}").expect("encoding token in memory");
        }
        let internal_authorization = header::HeaderValue::from_str(&format!("Bearer {token}"))
            .expect("generated internal token");
        let token = token.into_bytes().try_into().expect("64 hexadecimal bytes");
        Self {
            router: crate::mcp_http::realign_router(account, token),
            internal_authorization,
            did: did.into(),
            account_label,
        }
    }

    async fn call(self, mut request: Request) -> Response {
        let is_page = PAGES.contains(&request.uri().path());
        request.extensions_mut().clear();
        let headers = request.headers_mut();
        headers.insert(header::AUTHORIZATION, self.internal_authorization);
        headers.insert(
            header::HOST,
            header::HeaderValue::from_static("127.0.0.1:3000"),
        );
        headers.remove(header::ORIGIN);
        headers.remove(header::COOKIE);
        let response = self
            .router
            .oneshot(request)
            .await
            .expect("infallible router");
        if !is_page || response.status() != StatusCode::OK {
            return response;
        }
        let (mut parts, body) = response.into_parts();
        parts.headers.remove(header::CONTENT_LENGTH);
        parts.headers.insert(
            header::REFERRER_POLICY,
            header::HeaderValue::from_static("same-origin"),
        );
        let Ok(bytes) = axum::body::to_bytes(body, 512 * 1024).await else {
            return error(StatusCode::BAD_GATEWAY, "temporarily_unavailable");
        };
        let Ok(page) = std::str::from_utf8(&bytes) else {
            return error(StatusCode::BAD_GATEWAY, "temporarily_unavailable");
        };
        if let Some(policy) = parts.headers.get(header::CONTENT_SECURITY_POLICY) {
            let policy = policy
                .to_str()
                .expect("static Planner policy")
                .replace(
                    "connect-src 'self';",
                    "connect-src 'self' https://public.api.bsky.app; manifest-src 'self';",
                )
                .replace("img-src 'self';", "img-src 'self' https://cdn.bsky.app;");
            parts.headers.insert(
                header::CONTENT_SECURITY_POLICY,
                header::HeaderValue::from_str(&policy).expect("static Planner profile origins"),
            );
        }
        let root = format!(
            r#"<html lang="en" data-planner-hosted data-planner-did="{}" data-planner-account="{}">"#,
            goal_page::escape(&self.did),
            goal_page::escape(&self.account_label),
        );
        Response::from_parts(
            parts,
            Body::from(page.replacen("<html lang=\"en\">", &root, 1).replacen(
                "</head>",
                r#"<link rel="manifest" href="/weekly/manifest.webmanifest"><link rel="apple-touch-icon" href="/weekly/assets/icon-192.png"></head>"#,
                1,
            ).replacen(
                ">Demo account</strong>",
                &format!(
                    ">{}{}</strong>",
                    if self.account_label.starts_with("did:") {
                        ""
                    } else {
                        "@"
                    },
                    goal_page::escape(&self.account_label)
                ),
                1,
            )),
        )
    }
}

fn workspace_cookie(token: &str, max_age: u64) -> String {
    format!("{COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={max_age}")
}

pub(super) fn cancel(broker: &Broker) -> Response {
    redirect(&format!("{}/planner", broker.issuer), cookie("", 0))
}

pub(super) fn complete(
    broker: &Broker,
    store: &mut FlowStore,
    login: VerifiedLogin,
    allow: bool,
) -> Response {
    if !allow {
        return cancel(broker);
    }
    if login.rhythms.is_none() || store.grants.len() >= LIMIT {
        return error(StatusCode::TOO_MANY_REQUESTS, "temporarily_unavailable");
    }
    let token = nonce();
    store.grants.insert(
        fingerprint(&token),
        Grant {
            expires: Instant::now() + WORKSPACE_TTL,
            client: goal_page::BROWSER_CLIENT.into(),
            browser_goal: Some(TARGET.into()),
            connector_family: None,
            login,
        },
    );
    let mut response = redirect("/home", cookie("", 0));
    response.headers_mut().append(
        header::SET_COOKIE,
        header::HeaderValue::from_str(&workspace_cookie(&token, WORKSPACE_TTL.as_secs()))
            .expect("generated workspace cookie"),
    );
    response
}

fn workspace_session(broker: &Broker, grant: &Grant) -> bool {
    grant.client == goal_page::BROWSER_CLIENT
        && grant.browser_goal.as_deref() == Some(TARGET)
        && broker.permits_account(&grant.login.did)
        && grant.login.rhythms.is_some()
}

async fn session(broker: &Broker, headers: &HeaderMap) -> Option<BrowserGrant> {
    let token = cookie_value(headers, COOKIE)?;
    let mut store = broker.store.lock().await;
    store.prune();
    let grant = store.grants.get(&fingerprint(token))?;
    workspace_session(broker, grant)
        .then(|| grant.login.rhythms.clone())
        .flatten()
}

async fn landing(State(broker): State<Arc<Broker>>, headers: HeaderMap) -> Response {
    if session(&broker, &headers).await.is_some() {
        return no_store((StatusCode::SEE_OTHER, [(header::LOCATION, "/home")]).into_response());
    }
    weekly::signed_out(&broker, true, "/planner/sign-in", None, None)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignIn {
    account: String,
}

async fn sign_in(State(broker): State<Arc<Broker>>, headers: HeaderMap, body: Bytes) -> Response {
    if !weekly::same_origin(&broker, &headers) {
        return error(StatusCode::FORBIDDEN, "access_denied");
    }
    let Some(input) = form::<SignIn>(&headers, &body) else {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let account = input.account.trim();
    if account.is_empty() || account.len() > 253 {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    }
    start_authorization(
        &broker,
        Authorize {
            response_type: String::new(),
            client_id: goal_page::BROWSER_CLIENT.into(),
            redirect_uri: String::new(),
            resource: broker.resource.to_string(),
            scope: Some(broker.scope.into()),
            state: String::new(),
            code_challenge: String::new(),
            code_challenge_method: String::new(),
            account: Some(account.into()),
            project_invitation: None,
            browser_goal: Some(TARGET.into()),
            connector: false,
        },
    )
    .await
}

async fn sign_out(State(broker): State<Arc<Broker>>, headers: HeaderMap) -> Response {
    if !weekly::same_origin(&broker, &headers) {
        return error(StatusCode::FORBIDDEN, "access_denied");
    }
    if let Some(token) = cookie_value(&headers, COOKIE) {
        let key = fingerprint(token);
        let mut store = broker.store.lock().await;
        if store
            .grants
            .get(&key)
            .is_some_and(|grant| workspace_session(&broker, grant))
        {
            store.grants.remove(&key);
        }
    }
    redirect("/planner", workspace_cookie("", 0))
}

async fn workspace(State(broker): State<Arc<Broker>>, request: Request) -> Response {
    if request.method() != axum::http::Method::GET
        && request.method() != axum::http::Method::HEAD
        && !weekly::same_origin(&broker, request.headers())
    {
        return error(StatusCode::FORBIDDEN, "access_denied");
    }
    let Some(grant) = session(&broker, request.headers()).await else {
        return if PAGES.contains(&request.uri().path()) {
            no_store((StatusCode::SEE_OTHER, [(header::LOCATION, "/planner")]).into_response())
        } else {
            error(StatusCode::UNAUTHORIZED, "invalid_session")
        };
    };
    grant.call(request).await
}

pub(super) fn router(broker: Arc<Broker>, metadata: Value) -> Router {
    let mut router = Router::new()
        .route("/planner", get(landing))
        .route("/planner/sign-in", post(sign_in))
        .route("/planner/sign-out", post(sign_out))
        .route(
            METADATA,
            get(move || async move { json_response(metadata) }),
        )
        .route("/planner/assets/{asset}", get(workspace))
        .route("/planner/api/home/{day}/{week}/{closed}", get(workspace))
        .route("/planner/api/daily/{period}", get(workspace))
        .route("/planner/api/daily", post(workspace))
        .route("/planner/api/routine", post(workspace))
        .route("/planner/api/plan/{rhythm}/{period}", get(workspace))
        .route("/planner/api/plan", post(workspace))
        .route("/planner/api/review/{rhythm}/{period}", get(workspace))
        .route("/planner/api/review", post(workspace))
        .route("/planner/api/review/compass", post(workspace))
        .route("/planner/api/review/goal", post(workspace))
        .route("/realign/api", get(workspace).put(workspace))
        .route("/realign/api/finish", post(workspace))
        .route("/realign/api/weekly-review/{period}", get(workspace))
        .route("/realign/api/weekly-review", post(workspace));
    for path in PAGES {
        router = router.route(path, get(workspace));
    }
    router.with_state(broker)
}
