use std::{collections::BTreeSet, time::SystemTime};

use atrium_xrpc::XrpcClient;
use axum::{body::Body, http::request::Parts};
use chrono::{DateTime, Datelike, Utc};
use crate_projects::{
    TemplatePackage,
    personal::{PersonalSpace, WriteAction},
    planner::{REFLECTION, SPACE_TYPE},
};
use rmcp::{
    ErrorData as McpError, RoleServer, ServerHandler,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ListToolsResult,
        PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool, ToolAnnotations,
    },
    service::RequestContext,
    transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService, session::never::NeverSessionManager,
    },
};

use super::{goal_page::escape, *};
use crate::mcp_account::{AccountServer, WeeklyReview};

pub(super) const SCOPE: &str = "planner:weekly";
pub(super) const TARGET: &str = "weekly";
pub(super) const BROWSER_METADATA: &str = "/oauth/atproto/weekly-browser-metadata.json";
pub(super) const SETUP_TARGET: &str = "weekly-setup";
pub(super) const SETUP_METADATA: &str = "/oauth/atproto/weekly-setup-metadata.json";

pub(super) fn validate_release_key(key: &str) -> Result<(), String> {
    if key == "weekly" {
        Ok(())
    } else {
        Err("the Weekly Review release requires the dedicated weekly Space key".into())
    }
}
const COOKIE: &str = "__Host-planner-weekly";
const READ: &str = "list_weekly_reflections";
const CREATE: &str = "save_weekly_reflection";
const DEADLINE: Duration = Duration::from_secs(15);

#[derive(Clone)]
pub(super) struct WeeklyConfig {
    package: Arc<TemplatePackage>,
    owner_did: String,
    space_key: String,
}

impl WeeklyConfig {
    pub(super) fn new(
        package: TemplatePackage,
        did: &str,
        space_key: &str,
    ) -> Result<(Self, String), String> {
        validate_pilot_key(space_key)?;
        Self::reflection_config(package, did, space_key)
    }

    pub(super) fn release(
        package: TemplatePackage,
        did: &str,
        space_key: &str,
    ) -> Result<(Self, String, String), String> {
        validate_release_key(space_key)?;
        let (config, reflection) = Self::reflection_config(package, did, space_key)?;
        let space = PersonalSpace::with_key(&config.package, did, space_key)?;
        let setup = space.scope(true, None)?;
        Ok((config, reflection, setup))
    }

    fn reflection_config(
        package: TemplatePackage,
        did: &str,
        space_key: &str,
    ) -> Result<(Self, String), String> {
        if package.manifest().id != "planner" || package.manifest().space_type != SPACE_TYPE {
            return Err("weekly preview requires the planner package".into());
        }
        let space = PersonalSpace::with_key(&package, did, space_key)?;
        let scope = space.scope(false, Some((REFLECTION, WriteAction::Create)))?;
        Ok((
            Self {
                package: Arc::new(package),
                owner_did: did.into(),
                space_key: space_key.into(),
            },
            scope,
        ))
    }

    pub(super) fn for_owner(mut self, did: &str) -> Result<Self, String> {
        PersonalSpace::with_key(&self.package, did, &self.space_key)?;
        self.owner_did = did.into();
        Ok(self)
    }

    pub(super) fn reflection_scope(&self) -> Result<String, String> {
        self.space_for(&self.owner_did)?
            .scope(false, Some((REFLECTION, WriteAction::Create)))
    }

    pub(super) fn space_uri(&self) -> Result<String, String> {
        Ok(self.space_for(&self.owner_did)?.uri().into())
    }

    pub(super) fn space_for<'a>(&'a self, verified_did: &str) -> Result<PersonalSpace<'a>, String> {
        if verified_did != self.owner_did {
            return Err("weekly Planner Space belongs to a different account".into());
        }
        PersonalSpace::with_key(&self.package, &self.owner_did, &self.space_key)
    }

    pub(super) fn setup_grant(
        self,
        did: String,
        pds: impl XrpcClient + Sync + 'static,
    ) -> Result<SetupGrant, String> {
        self.space_for(&did)?;
        Ok(SetupGrant(Box::new(move || {
            Box::pin(async move {
                let space = self.space_for(&did)?;
                if space.is_installed(&pds).await? {
                    return Ok(());
                }
                space.install_fresh(&pds).await?;
                Ok(())
            })
        })))
    }

    pub(super) fn rhythm_agent_scopes(&self) -> Result<Vec<String>, String> {
        let space = self.space_for(&self.owner_did)?;
        super::rhythms::WRITES
            .iter()
            .copied()
            .map(|(collection, action)| space.scope(false, Some((collection, action))))
            .collect()
    }

    pub(super) async fn bind_rhythm_agent(
        &self,
        did: &str,
        pds: impl XrpcClient + Sync + 'static,
    ) -> Result<Option<super::rhythm_agent::AgentGrant>, String> {
        if !self.space_for(did)?.is_installed(&pds).await? {
            return Ok(None);
        }
        let account = AccountServer::from_package_at(
            self.package.clone(),
            did.to_owned(),
            self.space_key.clone(),
            super::rhythms::WRITES
                .iter()
                .copied()
                .map(|(collection, _)| collection.into())
                .collect(),
            pds,
            false,
        )?;
        Ok(Some(super::rhythm_agent::AgentGrant::new(account)))
    }

    pub(super) fn rhythms_scopes(&self) -> Result<Vec<String>, String> {
        let space = self.space_for(&self.owner_did)?;
        super::rhythms::WRITES
            .iter()
            .map(|(collection, action)| space.scope(false, Some((collection, *action))))
            .collect()
    }

    pub(super) async fn bind_rhythms(
        &self,
        did: &str,
        account_label: String,
        pds: impl XrpcClient + Sync + 'static,
    ) -> Result<Option<super::rhythms::BrowserGrant>, String> {
        if !self.space_for(did)?.is_installed(&pds).await? {
            return Ok(None);
        }
        let account = AccountServer::from_package_at(
            self.package.clone(),
            self.owner_did.clone(),
            self.space_key.clone(),
            super::rhythms::WRITES
                .iter()
                .map(|(collection, _)| (*collection).into())
                .collect(),
            pds,
            false,
        )?;
        Ok(Some(super::rhythms::BrowserGrant::new(
            account,
            did,
            account_label,
        )))
    }

    pub(super) async fn bind(
        &self,
        did: &str,
        pds: impl XrpcClient + Sync + 'static,
    ) -> Result<Option<WeeklyGrant>, String> {
        if !self.space_for(did)?.is_installed(&pds).await? {
            return Ok(None);
        }
        let account = AccountServer::from_package_at(
            self.package.clone(),
            self.owner_did.clone(),
            self.space_key.clone(),
            BTreeSet::from([REFLECTION.into()]),
            pds,
            false,
        )?;
        Ok(Some(WeeklyGrant(Arc::new(move |operation| {
            let account = account.clone();
            Box::pin(async move {
                match operation {
                    Operation::Read(period) => account.load_weekly_reviews(&period).await,
                    Operation::Save(review) => account.save_weekly_review(review).await,
                }
                .map(|axum::Json(value)| value)
                .map_err(|(status, axum::Json(body))| {
                    (
                        status,
                        body["error"]
                            .as_str()
                            .unwrap_or("Weekly reflection unavailable.")
                            .to_owned(),
                    )
                })
            })
        }))))
    }
}

type SetupResult = Pin<Box<dyn Future<Output = Result<(), String>> + Send>>;
pub(super) struct SetupGrant(Box<dyn FnOnce() -> SetupResult + Send>);

pub(super) fn setup_error(message: &str) -> Response {
    page(
        StatusCode::BAD_GATEWAY,
        format!(
            r#"<main><section class="card signed-out"><h1>Planner Space setup</h1><p>{}</p><p><a href="/weekly">Back to Weekly Review</a></p></section></main>"#,
            escape(message)
        ),
    )
}

pub(super) fn expired_setup() -> Response {
    page(
        StatusCode::BAD_REQUEST,
        r#"<main><section class="card signed-out"><h1>Start sign-in again</h1><p>This confirmation has expired or was already used. Sign in to check your Planner Space.</p><p><a href="/weekly">Back to Weekly Review</a></p></section></main>"#.into(),
    )
}

pub(super) async fn finish_setup(broker: &Broker, login: VerifiedLogin, allow: bool) -> Response {
    if !allow {
        return cancel(broker);
    }
    let Some(SetupGrant(install)) = login.weekly_setup else {
        return setup_error("Setup authorization is missing. Please start again.");
    };
    match tokio::time::timeout(DEADLINE, install()).await {
        Ok(Ok(())) => {
            let mut response = signed_out(
                broker,
                broker.upstream.selects_account(),
                if broker.upstream.rhythms_metadata().is_some() {
                    "/planner/sign-in"
                } else {
                    "/weekly/sign-in"
                },
                Some(&login.did),
                Some("Your private Planner Space is ready. Sign in to open it."),
            );
            response.headers_mut().insert(
                header::SET_COOKIE,
                header::HeaderValue::from_str(&cookie("", 0)).expect("clear cookie"),
            );
            response
        }
        _ => setup_error(
            "We couldn’t confirm setup. Try signing in to open the Space before retrying setup.",
        ),
    }
}

type WeeklyError = (StatusCode, String);
type WeeklyOperation = Pin<Box<dyn Future<Output = Result<Value, WeeklyError>> + Send>>;

#[derive(Clone)]
pub(super) struct WeeklyGrant(Arc<dyn Fn(Operation) -> WeeklyOperation + Send + Sync>);

enum Operation {
    Read(String),
    Save(WeeklyReview),
}

impl WeeklyGrant {
    async fn call(&self, operation: Operation) -> Result<Value, WeeklyError> {
        let message = match &operation {
            Operation::Read(_) => "Could not load reflections. Try again.",
            Operation::Save(_) => "Could not confirm the save. Retry with the same answers.",
        };
        tokio::time::timeout(DEADLINE, (self.0)(operation))
            .await
            .map_err(|_| (StatusCode::BAD_GATEWAY, message.into()))?
    }
}

#[derive(Clone)]
struct WeeklyTools;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Week {
    period: String,
}

impl ServerHandler for WeeklyTools {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_instructions("Read or save weekly reflections in the private Planner Space selected during sign-in. A week uses ISO format such as 2027-W02. If a save is uncertain, retry with the same answers.")
    }

    async fn list_tools(
        &self,
        _: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let tool = |name, description, properties, required, read_only| {
            let schema = json!({"type":"object","properties":properties,"required":required,"additionalProperties":false});
            Tool::new(
                name,
                description,
                Arc::new(schema.as_object().unwrap().clone()),
            )
            .with_annotations(ToolAnnotations::new().read_only(read_only))
        };
        let period = json!({"type":"string","description":"ISO week, for example 2027-W02"});
        let answer = json!({"type":"string","maxLength":2048});
        Ok(ListToolsResult::with_all_items(vec![
            tool(
                READ,
                "Read saved weekly reflections for one week.",
                json!({"period":period}),
                json!(["period"]),
                true,
            ),
            tool(
                CREATE,
                "Save one weekly reflection. Supply empty strings for skipped answers.",
                json!({
                    "period":period, "wins":answer, "worked":answer, "challenges":answer,
                    "lessons":answer, "adjustments":answer,
                }),
                json!([
                    "period",
                    "wins",
                    "worked",
                    "challenges",
                    "lessons",
                    "adjustments"
                ]),
                false,
            ),
        ]))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let grant = context
            .extensions
            .get::<Parts>()
            .and_then(|parts| parts.extensions.get::<WeeklyGrant>())
            .ok_or_else(|| McpError::invalid_request("weekly reflection consent required", None))?;
        let arguments = Value::Object(request.arguments.unwrap_or_default());
        let operation = match request.name.as_ref() {
            READ => Operation::Read(
                serde_json::from_value::<Week>(arguments)
                    .map_err(|_| McpError::invalid_params("expected exactly one ISO week", None))?
                    .period,
            ),
            CREATE => Operation::Save(serde_json::from_value(arguments).map_err(|_| {
                McpError::invalid_params("expected a week and the five reflection fields", None)
            })?),
            _ => {
                return Err(McpError::invalid_params(
                    "unknown weekly reflection tool",
                    None,
                ));
            }
        };
        Ok(match grant.call(operation).await {
            Ok(value) => CallToolResult::structured(value),
            Err((_, message)) => CallToolResult::error(vec![ContentBlock::text(message)]),
        }
        .into())
    }
}

pub(super) fn mcp_router(resource: &Url) -> Router {
    let host = resource[url::Position::BeforeHost..url::Position::AfterPort].to_owned();
    let config = StreamableHttpServerConfig::default()
        .with_allowed_hosts([host])
        .enforce_origin_validation()
        .with_legacy_session_mode(false)
        .with_json_response(true);
    Router::new().route_service(
        MCP_PATH,
        StreamableHttpService::new(
            || Ok(WeeklyTools),
            Arc::new(NeverSessionManager::default()),
            config,
        ),
    )
}

fn browser_cookie(value: &str, seconds: u64) -> String {
    format!("{COOKIE}={value}; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age={seconds}")
}

pub(super) fn cancel(broker: &Broker) -> Response {
    redirect(&format!("{}/weekly", broker.issuer), cookie("", 0))
}

// vlpds confidential-client absolute session lifetime. The issuer can end
// access earlier, including after its refresh inactivity window.
pub(super) const BROWSER_TTL_SECONDS: u64 = 730 * 86400;
const BROWSER_COOKIE_MAX_SECONDS: u64 = 400 * 86400;

pub(super) async fn complete(broker: &Broker, login: VerifiedLogin, allow: bool) -> Response {
    if !allow {
        return cancel(broker);
    }
    let token = nonce();
    let ttl = if broker.upstream.durable_weekly() {
        if broker.upstream.persist_weekly(&token, login).await.is_err() {
            return setup_error("Could not keep this sign-in. Try signing in again.");
        }
        BROWSER_COOKIE_MAX_SECONDS
    } else {
        let mut store = broker.store.lock().await;
        store.prune();
        if store.grants.len() >= LIMIT {
            return error(StatusCode::TOO_MANY_REQUESTS, "temporarily_unavailable");
        }
        store.grants.insert(
            fingerprint(&token),
            Grant {
                expires: Instant::now() + TOKEN_TTL,
                client: goal_page::BROWSER_CLIENT.into(),
                browser_goal: Some(TARGET.into()),
                connector_family: None,
                login,
            },
        );
        TOKEN_TTL.as_secs()
    };
    let mut response = cancel(broker);
    response.headers_mut().append(
        header::SET_COOKIE,
        header::HeaderValue::from_str(&browser_cookie(&token, ttl))
            .expect("weekly cookie contains only generated values"),
    );
    response
}

struct BrowserSession {
    grant: WeeklyGrant,
    did: String,
    key: [u8; 32],
    csrf: String,
    cookie_lifetime: Option<u64>,
}

async fn session(broker: &Broker, headers: &HeaderMap) -> Option<BrowserSession> {
    let token = super::cookie_value(headers, COOKIE)?;
    let key = fingerprint(token);
    if broker.upstream.durable_weekly() {
        let (login, remaining) = broker.upstream.restore_weekly(token).await.ok()?;
        return Some(BrowserSession {
            grant: login.weekly?,
            did: login.did,
            key,
            csrf: URL_SAFE_NO_PAD.encode(fingerprint(&format!("weekly-write:{token}"))),
            cookie_lifetime: Some(remaining.min(BROWSER_COOKIE_MAX_SECONDS)),
        });
    }
    let mut store = broker.store.lock().await;
    store.prune();
    let grant = store.grants.get(&key)?;
    if grant.client != goal_page::BROWSER_CLIENT
        || !broker.permits_account(&grant.login.did)
        || grant.browser_goal.as_deref() != Some(TARGET)
    {
        return None;
    }
    Some(BrowserSession {
        grant: grant.login.weekly.clone()?,
        did: grant.login.did.clone(),
        key,
        cookie_lifetime: None,
        csrf: URL_SAFE_NO_PAD.encode(fingerprint(&format!("weekly-write:{token}"))),
    })
}

pub(super) fn same_origin(broker: &Broker, headers: &HeaderMap) -> bool {
    let mut origin = headers.get_all(header::ORIGIN).iter();
    origin
        .next()
        .is_some_and(|v| v.as_bytes() == broker.issuer.as_bytes())
        && origin.next().is_none()
}

fn page(status: StatusCode, content: String) -> Response {
    titled_page(status, "Weekly Review · Planner", content)
}

fn titled_page(status: StatusCode, title: &str, content: String) -> Response {
    no_store((status, [
        (header::CONTENT_SECURITY_POLICY, "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; font-src 'self'; manifest-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
    ], Html(format!(r##"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><meta name="theme-color" content="#F4F5FB"><title>{title}</title><link rel="stylesheet" href="/weekly/assets/weekly.css"><link rel="manifest" href="/weekly/manifest.webmanifest"><link rel="icon" href="/weekly/assets/logo.svg" type="image/svg+xml"><link rel="apple-touch-icon" href="/weekly/assets/icon-192.png"><script src="/weekly/assets/weekly.js" defer></script></head><body>{content}</body></html>"##))).into_response())
}

fn form_page(status: StatusCode, content: String) -> Response {
    same_origin_referrer(page(status, content))
}

fn same_origin_referrer(mut response: Response) -> Response {
    // Preserve the same-origin Origin header on native form navigation.
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        header::HeaderValue::from_static("same-origin"),
    );
    response
}

const LOGO: &str = r#"<img src="/weekly/assets/logo.svg" alt="" width="100" height="108">"#;

fn header(actions: &str) -> String {
    format!(
        r#"<header><div class="bar"><a class="brand" href="/weekly">{LOGO}Planner</a><nav aria-label="Planner sections"><a class="pill" aria-current="page" href="/weekly">Weekly Review</a></nav><div class="actions">{actions}</div></div></header>"#
    )
}

pub(super) fn consent_page(
    title: &str,
    description: &str,
    account: &str,
    csrf: &str,
    button: &str,
) -> Response {
    let header = header("");
    page(
        StatusCode::OK,
        format!(
            r#"{header}<main><section class="card signed-out">{LOGO}<h1>{title}</h1><p>{description}</p>{account}<form action="/oauth/consent" method="post"><input type="hidden" name="csrf" value="{csrf}"><button class="button primary" name="decision" value="allow">{button}</button> <button class="button outline" name="decision" value="deny">Cancel</button></form></section></main>"#
        ),
    )
}

fn account_field(preferred: Option<&str>, label: &str) -> String {
    let value = escape(preferred.unwrap_or_default());
    format!(
        r#"<div class="field"><label for="account">{label}</label><input id="account" name="account" value="{value}" autocomplete="username" maxlength="253" required></div>"#
    )
}

pub(super) fn signed_out(
    broker: &Broker,
    select_account: bool,
    action: &str,
    preferred: Option<&str>,
    message: Option<&str>,
) -> Response {
    let message = message.map(escape).filter(|message| !message.is_empty());
    let notice = message
        .map(|message| format!(r#"<p role="status">{message}</p>"#))
        .unwrap_or_default();
    let account = if select_account {
        account_field(preferred, "Your Atmosphere handle")
    } else {
        String::new()
    };
    let mut response = same_origin_referrer(titled_page(
        StatusCode::OK,
        "Planner",
        format!(
            r#"
<header><div class="bar landing-bar"><a class="brand" href="/">{LOGO}Planner</a><a href="https://crate.social/">Explore apps on crate.social</a></div></header>
<main class="landing">
  <section class="landing-hero" aria-labelledby="landing-title">
    <div class="landing-intro">
      {LOGO}
      <h1 id="landing-title">A planner for you and your agent</h1>
      <p class="landing-lede">An app to plan your daily and weekly workflow.</p>
      <p class="muted">Make time for what matters, carry work forward, and reflect on your week with an agent you connect.</p>
    </div>
    <div class="card landing-sign-in">
      <h2>Open your planner</h2>
      {notice}
      <form method="post" action="{action}">{account}<button class="button primary">Sign in with Atmosphere</button></form>
    </div>
  </section>
  <section class="landing-previews" aria-label="What’s inside Planner">
    <article class="card"><h2>Plan your day</h2><p class="muted">Set a focus, schedule time, and track your to-dos.</p><div class="landing-example"><strong>Today’s focus</strong><span>Make progress on the first draft</span><span>10:00 AM · Focus block</span></div></article>
    <article class="card"><h2>Review your week</h2><p class="muted">Capture wins, reflect on what worked, and decide what to adjust.</p><div class="landing-example"><strong>Weekly Review</strong><span>What went well?</span><span>What will you adjust next week?</span></div></article>
  </section>
  <section class="card landing-connectors" aria-labelledby="landing-connectors-title">
    <h2 id="landing-connectors-title">Connect your agent</h2>
    <p class="muted">Connect your agent to your private Planner Space after you approve access.</p>
    <ul>
      <li><a href="https://claude.ai/">Claude</a><span class="muted">Weekly connector tested</span></li>
      <li><a href="https://muse.ai/">Muse</a><span class="muted">Live connection check pending</span></li>
      <li><a href="https://learn.chatgpt.com/docs/dots">ChatGPT dots</a><span class="muted">Connection under investigation</span></li>
    </ul>
  </section>
  <footer class="landing-footer"><p>This app uses AT Protocol for your data. <a href="https://crate.social/">Learn what AT Protocol is and why it’s useful for your agent.</a></p></footer>
</main>"#
        ),
    ));
    if let Some(origin) = broker.upstream.browser_pds_origin() {
        let name = header::CONTENT_SECURITY_POLICY;
        let policy = response.headers()[&name].to_str().expect("static policy");
        let policy = policy.replace(
            "form-action 'self';",
            &format!("form-action 'self' {origin};"),
        );
        response.headers_mut().insert(
            name,
            header::HeaderValue::from_str(&policy).expect("validated PDS origin"),
        );
    }
    response
}

pub(super) fn agent_account_page(request: &Authorize, scope: &str) -> Response {
    let fields = [
        ("response_type", request.response_type.as_str()),
        ("client_id", request.client_id.as_str()),
        ("redirect_uri", request.redirect_uri.as_str()),
        ("resource", request.resource.as_str()),
        ("state", request.state.as_str()),
        ("code_challenge", request.code_challenge.as_str()),
        (
            "code_challenge_method",
            request.code_challenge_method.as_str(),
        ),
        ("scope", scope),
    ]
    .into_iter()
    .map(|(name, value)| {
        format!(
            r#"<input type="hidden" name="{name}" value="{}">"#,
            escape(value)
        )
    })
    .collect::<String>();
    let account = account_field(None, "AT Protocol handle or DID");
    page(
        StatusCode::OK,
        format!(
            r#"<main><section class="card signed-out">{LOGO}<h1>Connect your agent</h1><p>Choose the AT Protocol account whose private Weekly Review Space you want to connect.</p><form method="get" action="/oauth/authorize">{fields}{account}<button class="button primary">Continue</button></form></section></main>"#
        ),
    )
}

fn reflection_form(
    input: &WeeklyReview,
    csrf: &str,
    owner: &str,
    message: &str,
    expired: bool,
) -> String {
    let period = escape(&input.period);
    let fields: String = [
        ("wins", "What went well?", "☀", &input.wins),
        ("worked", "What worked?", "✓", &input.worked),
        ("challenges", "What did not work?", "☁", &input.challenges),
        ("lessons", "What did you learn?", "✦", &input.lessons),
        ("adjustments", "What will you adjust next week?", "↗", &input.adjustments),
    ].iter().map(|(name, label, icon, value)| {
        format!(r#"<div class="field"><label for="{name}"><span class="badge" aria-hidden="true">{icon}</span>{label}</label><textarea name="{name}" id="{name}" maxlength="2048">{}</textarea></div>"#, escape(value))
    }).collect();
    let recovery = if expired {
        r#"<div class="notice"><strong>Your session expired.</strong><p>Your answers are still on this page. Sign in in a new tab, then return here and resume your review.</p><p><a href="/weekly" target="_blank" rel="noopener">Sign in again</a> · <button id="resume-review" type="button" class="button outline">Resume review</button></p></div>"#
    } else {
        ""
    };
    let disabled = if expired { " disabled" } else { "" };
    let status = escape(message);
    let owner = escape(owner);
    format!(
        r#"<section class="card" aria-labelledby="form-heading"><h2 id="form-heading">How did this week go?</h2><p class="muted">Skip any prompt you like. You need at least one answer to save.</p>{recovery}<form id="reflection-form" method="post" action="/weekly"><input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="owner" value="{owner}"><input type="hidden" name="period" value="{period}">{fields}<div class="footer"><button id="save-reflection" class="button primary"{disabled}>Save reflection</button><p id="save-status" role="status">{status}</p></div></form></section>"#
    )
}

fn week_control(period: &str) -> String {
    let jump = format!(
        r#"<details class="jump"><summary>Jump to a week</summary><form method="get" action="/weekly"><label for="period">Week (YYYY-Www)</label><input name="period" id="period" value="{escaped}" pattern="[0-9]{{4}}-W[0-9]{{2}}" required><button class="button outline">Open week</button></form></details>"#,
        escaped = escape(period)
    );
    let Ok((start, end)) = crate_projects::planner::period_range("weekly-review", period) else {
        return jump.replace(
            r#"<details class="jump">"#,
            r#"<details class="jump" open>"#,
        );
    };
    let label = if start.year() != end.year() {
        format!(
            "{}–{}",
            start.format("%b %-d, %Y"),
            end.format("%b %-d, %Y")
        )
    } else if start.month() != end.month() {
        format!("{}–{}", start.format("%b %-d"), end.format("%b %-d, %Y"))
    } else {
        format!("{}–{}", start.format("%B %-d"), end.format("%-d, %Y"))
    };
    let link = |days, title, symbol| {
        let date = start + chrono::Duration::days(days);
        let week = date.iso_week();
        if (1..=9999).contains(&week.year()) {
            format!(
                r#"<a class="button outline" href="/weekly?period={:04}-W{:02}" aria-label="{title}">{symbol}</a>"#,
                week.year(),
                week.week()
            )
        } else {
            String::new()
        }
    };
    format!(
        r#"<div><div class="week" aria-label="Choose week">{previous}<div class="week-label"><strong>{label}</strong><span class="muted">{period}</span></div>{next}</div>{jump}</div>"#,
        previous = link(-7, "Previous week", "‹"),
        next = link(7, "Next week", "›")
    )
}

fn saved_reflections(period: &str, history: &Value) -> String {
    let mut saved = String::new();
    if let Some(reflections) = history["reflections"].as_array() {
        if reflections.is_empty() {
            saved.push_str(&format!(
                r#"<div class="card empty">{LOGO}<p>No saved reflections for this week.</p></div>"#
            ));
        }
        for reflection in reflections.iter().filter_map(Value::as_array) {
            saved.push_str(r#"<dl class="card">"#);
            for answer in reflection {
                let prompt = escape(answer["prompt"].as_str().unwrap_or_default());
                let answer = escape(answer["answer"].as_str().unwrap_or_default());
                saved.push_str(&format!("<dt>{prompt}</dt><dd>{answer}</dd>"));
            }
            saved.push_str("</dl>");
        }
    }
    let period = escape(period);
    format!(
        r#"<aside class="saved" aria-labelledby="saved-reflections"><div class="saved-head"><h2 id="saved-reflections">Saved reflections</h2><form method="get" action="/weekly#saved-reflections"><input type="hidden" name="period" value="{period}"><button class="button subtle">Refresh</button></form></div><p class="hint">Reflections saved through your agent appear here too.</p>{saved}</aside>"#
    )
}

fn signed_in(
    status: StatusCode,
    session: &BrowserSession,
    input: &WeeklyReview,
    message: &str,
    history: &Value,
    resource: &Url,
) -> Response {
    let csrf = &session.csrf;
    let header = header(&format!(
        r#"<button id="connect-agent" class="button" type="button">Connect your agent</button><form method="post" action="/weekly/sign-out"><input type="hidden" name="csrf" value="{csrf}"><button class="button subtle">Sign out</button></form>"#
    ));
    let week = week_control(&input.period);
    let form = reflection_form(input, csrf, &session.did, message, false);
    let saved = saved_reflections(&input.period, history);
    let endpoint = escape(resource.as_str());
    form_page(
        status,
        format!(
            r#"{header}<main><div class="hero"><div class="hero-title">{LOGO}<div><h1>Weekly Review</h1><p class="muted">Five prompts, a few minutes, then the week is wrapped up.</p></div></div>{week}</div><div class="columns">{form}{saved}</div><dialog id="agent-dialog" class="card" aria-labelledby="agent-heading"><h2 id="agent-heading">Connect your agent</h2><p>Your agent can work with Planner after separate authorization.</p><div class="agent-url"><label for="agent-url">MCP endpoint</label><input id="agent-url" value="{endpoint}" readonly><button id="copy-agent-url" class="button" type="button">Copy URL</button></div><p id="copy-status" role="status"></p><p>In your agent, add a custom connector with this URL and choose Use your own OAuth client. Enter the Planner client ID and secret provided for this deployment. You can disconnect it in your agent’s connector settings.</p><form method="dialog"><button class="button outline">Close</button></form></dialog></main>"#
        ),
    )
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct BrowserWeek {
    period: Option<String>,
}

async fn view(
    State(broker): State<Arc<Broker>>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let Some(session) = session(&broker, &headers).await else {
        return signed_out(
            &broker,
            broker.upstream.selects_account(),
            "/weekly/sign-in",
            None,
            None,
        );
    };
    let query = match query {
        None => Some(BrowserWeek::default()),
        Some(query) if query.len() <= 128 => serde_html_form::from_str(&query).ok(),
        Some(_) => None,
    };
    let Some(query) = query else {
        return page(
            StatusCode::BAD_REQUEST,
            r#"<p>Invalid week. <a href="/weekly">Return to weekly review</a>.</p>"#.into(),
        );
    };
    let period = query.period.unwrap_or_else(|| {
        let week = DateTime::<Utc>::from(SystemTime::now()).iso_week();
        format!("{:04}-W{:02}", week.year(), week.week())
    });
    let input = WeeklyReview {
        period: period.clone(),
        ..Default::default()
    };
    match session.grant.call(Operation::Read(period)).await {
        Ok(history) => {
            let mut response = signed_in(
                StatusCode::OK,
                &session,
                &input,
                "",
                &history,
                &broker.resource,
            );
            if let (Some(seconds), Some(token)) = (
                session.cookie_lifetime,
                super::cookie_value(&headers, COOKIE),
            ) {
                response.headers_mut().append(
                    header::SET_COOKIE,
                    header::HeaderValue::from_str(&browser_cookie(token, seconds))
                        .expect("validated browser cookie"),
                );
            }
            response
        }
        Err((status, message)) => signed_in(
            status,
            &session,
            &input,
            &message,
            &Value::Null,
            &broker.resource,
        ),
    }
}

async fn sign_in(State(broker): State<Arc<Broker>>, headers: HeaderMap, body: Bytes) -> Response {
    start_browser_flow(&broker, &headers, &body, TARGET).await
}

async fn setup(State(broker): State<Arc<Broker>>, headers: HeaderMap, body: Bytes) -> Response {
    if broker.upstream.setup_metadata().is_none() {
        return StatusCode::NOT_FOUND.into_response();
    }
    start_browser_flow(&broker, &headers, &body, SETUP_TARGET).await
}

async fn browser_metadata(State(broker): State<Arc<Broker>>) -> Response {
    match broker.upstream.weekly_browser_metadata() {
        Some(metadata) => json_response(metadata),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn setup_metadata(State(broker): State<Arc<Broker>>) -> Response {
    match broker.upstream.setup_metadata() {
        Some(metadata) => json_response(metadata),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountSelection {
    account: String,
}

async fn start_browser_flow(
    broker: &Broker,
    headers: &HeaderMap,
    body: &Bytes,
    target: &str,
) -> Response {
    if !same_origin(broker, headers) {
        return page(
            StatusCode::FORBIDDEN,
            "<p>Sign-in request rejected.</p>".into(),
        );
    }
    let account = if broker.upstream.selects_account() {
        let Some(input) = form::<AccountSelection>(headers, body) else {
            return page(
                StatusCode::BAD_REQUEST,
                "<p>Enter your AT Protocol handle or DID.</p>".into(),
            );
        };
        let account = input.account.trim();
        if account.is_empty() || account.len() > 253 {
            return page(
                StatusCode::BAD_REQUEST,
                "<p>Enter a valid AT Protocol handle or DID.</p>".into(),
            );
        }
        Some(account.to_owned())
    } else {
        None
    };
    start_authorization(
        broker,
        Authorize {
            response_type: String::new(),
            client_id: goal_page::BROWSER_CLIENT.into(),
            redirect_uri: String::new(),
            resource: broker.resource.to_string(),
            scope: Some(SCOPE.into()),
            state: String::new(),
            code_challenge: String::new(),
            code_challenge_method: String::new(),
            account,
            project_invitation: None,
            browser_goal: Some(target.into()),
            connector: false,
        },
    )
    .await
}

#[derive(Deserialize)]
struct Submission {
    csrf: String,
    owner: Option<String>,
    #[serde(flatten)]
    review: WeeklyReview,
}

async fn save(State(broker): State<Arc<Broker>>, headers: HeaderMap, body: Bytes) -> Response {
    if !same_origin(&broker, &headers) {
        return page(
            StatusCode::FORBIDDEN,
            "<p>Save request rejected.</p>".into(),
        );
    }
    let Some(input) = form::<Submission>(&headers, &body) else {
        return page(StatusCode::BAD_REQUEST, "<p>Invalid reflection.</p>".into());
    };
    let owner = input.owner.as_deref().unwrap_or_default();
    if broker.upstream.selects_account() && !broker.permits_account(owner) {
        return page(
            StatusCode::BAD_REQUEST,
            "<p>Reflection owner could not be verified.</p>".into(),
        );
    }
    let Some(session) = session(&broker, &headers).await else {
        let header = header("");
        let draft = reflection_form(&input.review, "", owner, "", true);
        return form_page(
            StatusCode::UNAUTHORIZED,
            format!("{header}<main>{draft}</main>"),
        );
    };
    if !owner.is_empty() && owner != session.did {
        let header = header("");
        let draft = reflection_form(
            &input.review,
            "",
            owner,
            "Sign in with the account that started this reflection.",
            true,
        );
        return form_page(
            StatusCode::FORBIDDEN,
            format!("{header}<main>{draft}</main>"),
        );
    }
    if !bool::from(session.csrf.as_bytes().ct_eq(input.csrf.as_bytes())) {
        return page(
            StatusCode::FORBIDDEN,
            "<p>Save request rejected.</p>".into(),
        );
    }
    match session
        .grant
        .call(Operation::Save(input.review.clone()))
        .await
    {
        Ok(_) => no_store(
            (
                StatusCode::SEE_OTHER,
                [(
                    header::LOCATION,
                    format!("/weekly?period={}#saved-reflections", input.review.period),
                )],
            )
                .into_response(),
        ),
        Err((status, message)) => signed_in(
            status,
            &session,
            &input.review,
            &message,
            &Value::Null,
            &broker.resource,
        ),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignOut {
    csrf: String,
}

async fn sign_out(State(broker): State<Arc<Broker>>, headers: HeaderMap, body: Bytes) -> Response {
    let (Some(session), Some(input)) = (
        session(&broker, &headers).await,
        form::<SignOut>(&headers, &body),
    ) else {
        return page(
            StatusCode::FORBIDDEN,
            "<p>Sign-out request rejected.</p>".into(),
        );
    };
    if !same_origin(&broker, &headers)
        || !bool::from(session.csrf.as_bytes().ct_eq(input.csrf.as_bytes()))
    {
        return page(
            StatusCode::FORBIDDEN,
            "<p>Sign-out request rejected.</p>".into(),
        );
    }
    if broker.upstream.durable_weekly() {
        let token = super::cookie_value(&headers, COOKIE).expect("session has a browser cookie");
        if broker.upstream.remove_weekly(token).is_err() {
            return setup_error("Could not sign out. Please retry.");
        }
    }
    broker.store.lock().await.grants.remove(&session.key);
    redirect("/weekly", browser_cookie("", 0))
}

fn asset(content_type: &'static str, bytes: &'static [u8]) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        bytes,
    )
        .into_response()
}

pub(super) fn browser_router(broker: Arc<Broker>) -> Router {
    Router::new()
        .route(BROWSER_METADATA, get(browser_metadata))
        .route(
            "/",
            get(|State(broker): State<Arc<Broker>>| async move {
                let path = if broker.upstream.rhythms_metadata().is_some() {
                    "/planner"
                } else {
                    "/weekly"
                };
                no_store((StatusCode::SEE_OTHER, [(header::LOCATION, path)]).into_response())
            }),
        )
        .route("/weekly", get(view).post(save))
        .route("/weekly/setup", post(setup))
        .route(SETUP_METADATA, get(setup_metadata))
        .route("/weekly/sign-in", post(sign_in))
        .route("/weekly/sign-out", post(sign_out))
        .route(
            "/weekly/manifest.webmanifest",
            get(|State(broker): State<Arc<Broker>>| async move {
                const MANIFEST: &str = include_str!("../../web/weekly/manifest.webmanifest");
                let body = if broker.upstream.rhythms_metadata().is_some() {
                    Body::from(MANIFEST)
                } else {
                    Body::from(
                        MANIFEST.replace(r#""start_url": "/planner""#, r#""start_url": "/weekly""#),
                    )
                };
                (
                    [
                        (header::CONTENT_TYPE, "application/manifest+json"),
                        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                        (header::CACHE_CONTROL, "no-cache"),
                    ],
                    body,
                )
                    .into_response()
            }),
        )
        .route(
            "/weekly/assets/weekly.css",
            get(|| async {
                asset(
                    "text/css; charset=utf-8",
                    include_bytes!("../../web/weekly/weekly.css"),
                )
            }),
        )
        .route(
            "/weekly/assets/weekly.js",
            get(|| async {
                asset(
                    "text/javascript; charset=utf-8",
                    include_bytes!("../../web/weekly/weekly.js"),
                )
            }),
        )
        .route(
            "/weekly/assets/logo.svg",
            get(|| async { asset("image/svg+xml", include_bytes!("../../web/weekly/logo.svg")) }),
        )
        .route(
            "/weekly/assets/icon-192.png",
            get(|| async { asset("image/png", include_bytes!("../../web/weekly/icon-192.png")) }),
        )
        .route(
            "/weekly/assets/icon-512.png",
            get(|| async { asset("image/png", include_bytes!("../../web/weekly/icon-512.png")) }),
        )
        .route(
            "/weekly/assets/plus-jakarta-sans.woff2",
            get(|| async {
                asset(
                    "font/woff2",
                    include_bytes!("../../web/weekly/plus-jakarta-sans.woff2"),
                )
            }),
        )
        .route(
            "/weekly/assets/fraunces.woff2",
            get(|| async {
                asset(
                    "font/woff2",
                    include_bytes!("../../web/weekly/fraunces.woff2"),
                )
            }),
        )
        .layer(DefaultBodyLimit::max(131_072))
        .with_state(broker)
}

#[cfg(test)]
mod owner_tests {
    use super::*;
    use crate::mcp_account::tests::MemoryPds;

    #[derive(Clone)]
    struct OwnerPds(Arc<MemoryPds>);

    impl atrium_xrpc::HttpClient for OwnerPds {
        async fn send_http(
            &self,
            request: atrium_xrpc::http::Request<Vec<u8>>,
        ) -> Result<atrium_xrpc::http::Response<Vec<u8>>, Box<dyn std::error::Error + Send + Sync>>
        {
            self.0.send_http(request).await
        }
    }

    impl XrpcClient for OwnerPds {
        fn base_uri(&self) -> String {
            self.0.base_uri()
        }
    }

    #[tokio::test]
    async fn distinct_weekly_owners_provision_and_read_their_own_reflections() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("templates/planner");
        let first = "did:plc:abcdefghijklmnopqrstuvwx";
        let second = "did:plc:zyxwvutsrqponmlkjihgfedc";
        let period = "2027-W02";
        let answer = "Both people chose the same answer.";
        for did in [first, second] {
            let pds = OwnerPds(Arc::new(MemoryPds::for_owner(did, "weekly")));
            let (owner, _, _) =
                WeeklyConfig::release(TemplatePackage::load(&root).unwrap(), did, "weekly")
                    .unwrap();
            let SetupGrant(create) = owner.clone().setup_grant(did.into(), pds.clone()).unwrap();
            create().await.unwrap();
            let grant = owner.bind(did, pds.clone()).await.unwrap().unwrap();
            let empty = grant.call(Operation::Read(period.into())).await.unwrap();
            assert_eq!(empty["reflections"], json!([]));
            let created = grant
                .call(Operation::Save(WeeklyReview {
                    period: period.into(),
                    wins: answer.into(),
                    ..Default::default()
                }))
                .await
                .unwrap();
            let read = grant.call(Operation::Read(period.into())).await.unwrap();
            assert_eq!(
                read["reflections"],
                json!([[{"prompt":"What went well?", "answer":answer}]])
            );
            let uri = PersonalSpace::with_key(&owner.package, did, "weekly")
                .unwrap()
                .get(&pds, REFLECTION, created["rkey"].as_str().unwrap())
                .await
                .unwrap();
            assert!(
                uri["uri"]
                    .as_str()
                    .unwrap()
                    .starts_with(&format!("at:space/{did}/"))
            );
        }
    }
}
