use axum::{extract::Path as RoutePath, routing::get};

use super::private::{GoalError, GoalGrant};
use super::*;

const COOKIE: &str = "__Host-planner-goals";
pub(super) const BROWSER_CLIENT: &str = "planner-browser-session";

fn goal_url(broker: &Broker, key: &str) -> String {
    format!(
        "{}/goals/{}/{}/{key}",
        broker.issuer,
        broker.operator,
        broker
            .goal_space_key
            .as_deref()
            .expect("private goal router has a Space key")
    )
}

fn valid_path(broker: &Broker, did: &str, space_key: &str, key: &str) -> bool {
    did == broker.operator
        && broker.goal_space_key.as_deref() == Some(space_key)
        && !key.is_empty()
        && key.len() <= 512
        && !matches!(key, "." | "..")
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._~:-".contains(&byte))
}

fn session_token(headers: &HeaderMap) -> Option<&str> {
    let mut tokens = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|header| header.to_str().ok())
        .flat_map(|header| header.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .filter(|(name, _)| *name == COOKIE)
        .map(|(_, value)| value);
    let token = tokens.next().filter(|token| opaque(token))?;
    tokens.next().is_none().then_some(token)
}

async fn session(broker: &Broker, headers: &HeaderMap, key: &str) -> Option<(GoalGrant, String)> {
    let token = session_token(headers)?;
    let mut store = broker.store.lock().await;
    store.prune();
    let grant = store.grants.get(&fingerprint(token))?;
    if grant.client != BROWSER_CLIENT
        || grant.login.did != broker.operator
        || grant.browser_goal.as_deref() != Some(key)
    {
        return None;
    }
    let csrf = URL_SAFE_NO_PAD.encode(fingerprint(&format!("goal-edit:{token}")));
    Some((grant.login.goals.clone()?, csrf))
}

pub(super) fn cancel(broker: &Broker, key: &str) -> Response {
    redirect(&goal_url(broker, key), cookie("", 0))
}

pub(super) fn complete(
    broker: &Broker,
    store: &mut FlowStore,
    login: VerifiedLogin,
    key: &str,
    allow: bool,
) -> Response {
    if !allow {
        return cancel(broker, key);
    }
    if store.grants.len() >= LIMIT {
        return error(StatusCode::TOO_MANY_REQUESTS, "temporarily_unavailable");
    }
    let token = nonce();
    store.grants.insert(
        fingerprint(&token),
        Grant {
            expires: Instant::now() + TOKEN_TTL,
            client: BROWSER_CLIENT.into(),
            browser_goal: Some(key.into()),
            connector_family: None,
            login,
        },
    );
    let mut response = redirect(&goal_url(broker, key), cookie("", 0));
    response.headers_mut().append(
        header::SET_COOKIE,
        header::HeaderValue::from_str(&format!(
            "{COOKIE}={token}; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age={}",
            TOKEN_TTL.as_secs()
        ))
        .expect("generated session cookie"),
    );
    response
}

fn page(status: StatusCode, body: String) -> Response {
    titled_page(status, "Private planner goal", body)
}

fn titled_page(status: StatusCode, title: &str, body: String) -> Response {
    no_store((status, [
        (header::CONTENT_SECURITY_POLICY, "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
    ], Html(format!(r#"<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>{title}</title><style>body{{font:1rem system-ui;background:#f4f3ed;color:#252c27;margin:0}}main{{max-width:34rem;margin:12vh auto;padding:2rem;background:white;border-radius:1rem}}input{{box-sizing:border-box;width:100%;padding:.6rem;margin:1rem 0}}button{{padding:.6rem 1rem}}small{{color:#435449}}</style><main>{body}</main></html>"#))).into_response())
}

// End the same-origin form navigation before opening the pinned PDS.
/// The Projects version of the hand-off page, using the board's opening loader.
pub(super) fn continue_to_projects_pds(location: &str, cookie: String) -> Response {
    let location = escape(location);
    let body = format!(
        r#"<meta http-equiv="refresh" content="0;url={location}"><style>main{{background:none}}{css}</style><div class="opening" role="status">{svg}<p>Opening your board…</p><small>Signing in with your AT Protocol account. If nothing happens, <a href="{location}" rel="noreferrer">continue to sign in</a>.</small></div>"#,
        css = include_str!("../../web/projects-opening.css"),
        svg = include_str!("../../web/projects-opening.svg"),
    );
    let mut response = titled_page(StatusCode::OK, "Opening your board", body);
    response.headers_mut().insert(
        header::SET_COOKIE,
        header::HeaderValue::from_str(&cookie).expect("generated OAuth cookie"),
    );
    response
}

pub(super) fn continue_to_pds(location: &str, cookie: String, automatic: bool) -> Response {
    let location = escape(location);
    // A new document can navigate independently of the sign-in form's CSP.
    let body = if automatic {
        format!(
            r#"<meta http-equiv="refresh" content="0;url={location}">
            <style>
            .loading {{ display: inline-block; width: 1.25rem; height: 1.25rem; border: .2rem solid #d0dad0; border-top-color: #245643; border-radius: 50%; }}
            @media (prefers-reduced-motion: no-preference) {{ .loading {{ animation: spin .85s linear infinite; }} }}
            @keyframes spin {{ to {{ transform: rotate(1turn); }} }}
            </style>
            <span class="loading" aria-hidden="true"></span>
            <h1>Opening AT Protocol sign-in…</h1>
            <p>If the sign-in page doesn’t open, <a href="{location}" rel="noreferrer">open it manually</a>.</p>"#
        )
    } else {
        format!(
            r#"<h1>Continue to your AT Protocol account</h1><p><a href="{location}" rel="noreferrer">Continue to sign in</a></p>"#
        )
    };
    let mut response = titled_page(StatusCode::OK, "AT Protocol sign-in", body);
    response.headers_mut().insert(
        header::SET_COOKIE,
        header::HeaderValue::from_str(&cookie).expect("generated OAuth cookie"),
    );
    response
}

pub(super) fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

async fn view(
    State(broker): State<Arc<Broker>>,
    RoutePath((did, space_key, key)): RoutePath<(String, String, String)>,
    headers: HeaderMap,
) -> Response {
    if !valid_path(&broker, &did, &space_key, &key) {
        return page(StatusCode::NOT_FOUND, "<h1>Goal unavailable</h1>".into());
    }
    let Some((grant, csrf)) = session(&broker, &headers, &key).await else {
        let mut response = page(
            StatusCode::UNAUTHORIZED,
            format!(
                r#"<h1>Private planner goal</h1><p>Sign in with your AT Protocol account to open this goal.</p><form method="post" action="/goals/{did}/{space_key}/{key}/sign-in"><button>Sign in with AT Protocol</button></form>"#
            ),
        );
        // A no-referrer document sends Origin: null on its navigation POST.
        // Keep the exact-origin guard while withholding referrers across origins.
        response.headers_mut().insert(
            header::REFERRER_POLICY,
            header::HeaderValue::from_static("same-origin"),
        );
        return response;
    };
    let Ok(goal) = grant.get(&key).await else {
        return page(StatusCode::NOT_FOUND, "<h1>Goal unavailable</h1><p>Check the link or sign in again if your authorization expired.</p>".into());
    };
    let title = escape(goal["value"]["title"].as_str().unwrap_or_default());
    let version = escape(goal["version"].as_str().unwrap_or_default());
    let edit_form = if grant.can_edit() {
        format!(
            r#"<form method="post"><input type="hidden" name="version" value="{version}"><input type="hidden" name="csrf" value="{csrf}"><label for="title">Goal title</label><input id="title" name="title" value="{title}" required><button>Save title</button></form>"#
        )
    } else {
        String::new()
    };
    page(
        StatusCode::OK,
        format!(
            r#"<small>Private planner</small><h1>{title}</h1>{edit_form}<form method="post" action="/goals/{did}/{space_key}/{key}/sign-out"><input type="hidden" name="csrf" value="{csrf}"><button>Sign out</button></form>"#
        ),
    )
}

async fn sign_in(
    State(broker): State<Arc<Broker>>,
    RoutePath((did, space_key, key)): RoutePath<(String, String, String)>,
    headers: HeaderMap,
) -> Response {
    if !valid_path(&broker, &did, &space_key, &key) {
        return page(StatusCode::NOT_FOUND, "<h1>Goal unavailable</h1>".into());
    }
    if headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        != Some(&broker.issuer)
    {
        return page(
            StatusCode::FORBIDDEN,
            "<h1>Sign-in request rejected</h1>".into(),
        );
    }
    start_authorization(
        &broker,
        Authorize {
            response_type: String::new(),
            client_id: BROWSER_CLIENT.into(),
            redirect_uri: String::new(),
            resource: broker.resource.to_string(),
            scope: Some(private::SCOPE.into()),
            state: String::new(),
            code_challenge: String::new(),
            code_challenge_method: String::new(),
            account: None,
            project_invitation: None,
            browser_goal: Some(key),
            connector: false,
        },
    )
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Edit {
    version: String,
    title: String,
    csrf: String,
}

async fn edit(
    State(broker): State<Arc<Broker>>,
    RoutePath((did, space_key, key)): RoutePath<(String, String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !valid_path(&broker, &did, &space_key, &key) {
        return page(StatusCode::NOT_FOUND, "<h1>Goal unavailable</h1>".into());
    }
    let Some((grant, csrf)) = session(&broker, &headers, &key).await else {
        return page(
            StatusCode::UNAUTHORIZED,
            "<h1>Sign in again to edit this goal</h1>".into(),
        );
    };
    let Some(input) = form::<Edit>(&headers, &body) else {
        return page(StatusCode::BAD_REQUEST, "<h1>Invalid goal edit</h1>".into());
    };
    if !bool::from(csrf.as_bytes().ct_eq(input.csrf.as_bytes())) {
        return page(StatusCode::FORBIDDEN, "<h1>Invalid goal edit</h1>".into());
    }
    match grant.edit(&key, &input.version, input.title).await {
        Ok(_) => no_store(
            (
                StatusCode::SEE_OTHER,
                [(header::LOCATION, goal_url(&broker, &key))],
            )
                .into_response(),
        ),
        Err(GoalError::EditingUnavailable) => page(
            StatusCode::METHOD_NOT_ALLOWED,
            "<h1>Goal editing unavailable</h1>".into(),
        ),
        Err(GoalError::Stale) => page(
            StatusCode::CONFLICT,
            format!(
                r#"<h1>This goal changed</h1><p><a href="/goals/{did}/{space_key}/{key}">Reload the goal</a> before editing again.</p>"#
            ),
        ),
        Err(_) => page(
            StatusCode::BAD_GATEWAY,
            "<h1>Could not confirm the edit</h1><p>Reload the goal before retrying.</p>".into(),
        ),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignOut {
    csrf: String,
}

async fn sign_out(
    State(broker): State<Arc<Broker>>,
    RoutePath((did, space_key, key)): RoutePath<(String, String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !valid_path(&broker, &did, &space_key, &key) {
        return page(StatusCode::NOT_FOUND, "<h1>Goal unavailable</h1>".into());
    }
    let Some(token) = session_token(&headers) else {
        return cancel(&broker, &key);
    };
    let (Some((_, csrf)), Some(input)) = (
        session(&broker, &headers, &key).await,
        form::<SignOut>(&headers, &body),
    ) else {
        return page(
            StatusCode::FORBIDDEN,
            "<h1>Invalid sign-out request</h1>".into(),
        );
    };
    if !bool::from(csrf.as_bytes().ct_eq(input.csrf.as_bytes())) {
        return page(
            StatusCode::FORBIDDEN,
            "<h1>Invalid sign-out request</h1>".into(),
        );
    }
    broker.store.lock().await.grants.remove(&fingerprint(token));
    redirect(
        &goal_url(&broker, &key),
        format!("{COOKIE}=; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"),
    )
}

pub(super) fn router(broker: Arc<Broker>) -> Router {
    Router::new()
        .route("/goals/{did}/{space_key}/{key}", get(view).post(edit))
        .route("/goals/{did}/{space_key}/{key}/sign-in", post(sign_in))
        .route("/goals/{did}/{space_key}/{key}/sign-out", post(sign_out))
        .layer(DefaultBodyLimit::max(4096))
        .with_state(broker)
}
