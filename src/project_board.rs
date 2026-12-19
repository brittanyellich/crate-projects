#[cfg(test)]
mod tests;

mod planning;
pub(crate) mod store;

use std::{ffi::OsString, path::Path, sync::Arc};

use axum::{
    Json, Router,
    extract::{Path as RoutePath, State},
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse},
    routing::get,
};
use rmcp::{
    ErrorData, RoleServer, ServerHandler, ServiceExt,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, InitializeRequestParams,
        InitializeResult, ListToolsResult, PaginatedRequestParams, ServerCapabilities,
        ServerConfig, Tool,
    },
    service::RequestContext,
};
use serde::Deserialize;
use serde_json::{Value, json};

use store::{Change, Error, Store};

#[async_trait::async_trait]
pub(crate) trait BoardAccess: Clone + Send + Sync + 'static {
    async fn access(
        &self,
        token: &str,
        board: &str,
        change: Option<Change>,
    ) -> Result<Value, Error>;
}

#[async_trait::async_trait]
impl BoardAccess for Store {
    async fn access(
        &self,
        token: &str,
        board: &str,
        change: Option<Change>,
    ) -> Result<Value, Error> {
        let store = self.clone();
        let token = token.to_owned();
        let board = board.to_owned();
        tokio::task::spawn_blocking(move || Store::access(&store, &token, &board, change))
            .await
            .map_err(crate::stage_error!(LocalStore))?
    }
}

pub(crate) async fn run(args: &[OsString]) -> anyhow::Result<()> {
    match args {
        [command, path] if command == "init" => Store::init(Path::new(path)),
        [command, path, source] if command == "init-daily" => {
            Store::init_daily(Path::new(path), Path::new(source))
        }
        [command, source, owner, members @ ..] if command == "catalog" => {
            let owner = owner
                .to_str()
                .ok_or_else(|| anyhow::anyhow!("invalid authority DID"))?;
            let members = members
                .iter()
                .map(|did| {
                    did.to_str()
                        .map(str::to_owned)
                        .ok_or_else(|| anyhow::anyhow!("invalid participant DID"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let catalog = Store::projects_catalog(Path::new(source), owner, &members)?;
            println!("{}", serde_json::to_string_pretty(&catalog)?);
            Ok(())
        }
        [command, path, port] if command == "web" => {
            let port: u16 = port.to_str().unwrap_or_default().parse()?;
            let store = Store::open(Path::new(path))?;
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
            eprintln!("Project Board at http://{}", listener.local_addr()?);
            axum::serve(listener, router(store)).await?;
            Ok(())
        }
        [command, path] if command == "mcp" => {
            let role = std::env::var("CRATE_BOARD_ROLE")
                .ok()
                .filter(|role| !role.is_empty());
            if role
                .as_deref()
                .is_some_and(|role| !store::valid_agent_role(role))
            {
                anyhow::bail!("CRATE_BOARD_ROLE must match ^[a-z0-9-]{{1,32}}$");
            }
            let server = Mcp {
                store: Store::open(Path::new(path))?,
                token: std::env::var("CRATE_BOARD_TOKEN")?,
                role,
                board: std::env::var("CRATE_BOARD_BOARD")
                    .ok()
                    .filter(|board| !board.is_empty()),
            };
            server
                .serve(rmcp::transport::stdio())
                .await?
                .waiting()
                .await?;
            Ok(())
        }
        _ => anyhow::bail!(
            "usage: project-board init <new-data-dir> | init-daily <new-data-dir> <snapshot.json> | catalog <snapshot.json> <owner-did> [member-did ...] | web <data-dir> <port> | mcp <data-dir>"
        ),
    }
}

fn router<B: BoardAccess>(store: B) -> Router {
    Router::new()
        .route("/", get(page))
        .route("/projects-icon.png", get(projects_icon))
        .route("/projects-agent-prompt.txt", get(agent_prompt))
        .route("/boards", get(list::<B>))
        .route("/boards/{board}", get(read::<B>).post(write::<B>))
        .with_state(store)
}

async fn page() -> impl IntoResponse {
    board_page(false)
}

pub(crate) async fn agent_prompt() -> &'static str {
    include_str!("../web/project-agent-prompt.txt")
}

pub(crate) async fn projects_icon() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        include_bytes!("../web/projects-icon.png").as_slice(),
    )
}

pub(crate) fn board_page(oauth: bool) -> impl IntoResponse {
    board_page_for(oauth, false, None)
}

/// Starter text for the agent guide and the default roles: craft name,
/// description and markdown body. Offered as templates in the Crafts sheet
/// and seeded into the local demo board.
pub(crate) const GUIDE_TEMPLATES: [(&str, &str, &str); 4] = [
    (
        store::AGENT_GUIDE_CRAFT,
        "How agents work in this Space",
        include_str!("../web/agent-guide-templates/agent-guide.md"),
    ),
    (
        "agent-role-triage",
        "Pull new issues in, dedupe them against Ideas and groom the backlog",
        include_str!("../web/agent-guide-templates/triage.md"),
    ),
    (
        "agent-role-implementation",
        "Pick up ready steps, keep cards updated and finish with green CI",
        include_str!("../web/agent-guide-templates/implementation.md"),
    ),
    (
        "agent-role-chief-of-staff",
        "Keep people informed: chase open asks and summarise progress",
        include_str!("../web/agent-guide-templates/chief-of-staff.md"),
    ),
];

const GUIDE_TEMPLATES_SLOT: &str =
    r#"<script type="application/json" id="guide-templates"></script>"#;

fn with_guide_templates(page: &str) -> String {
    let templates: Vec<_> = GUIDE_TEMPLATES
        .iter()
        .map(|(name, description, body)| {
            json!({"name": name, "description": description, "body": body})
        })
        .collect();
    let encoded = serde_json::to_string(&templates)
        .expect("templates serialize")
        .replace('<', "\\u003c");
    page.replacen(
        GUIDE_TEMPLATES_SLOT,
        &format!(r#"<script type="application/json" id="guide-templates">{encoded}</script>"#),
        1,
    )
}

/// With `signed_in`, the page opens on a loading state rather than the
/// signed-out landing page, so a returning member never sees it flash.
/// `agents` is the rendered For agents block for the signed-out landing.
pub(crate) fn board_page_for(
    oauth: bool,
    signed_in: bool,
    agents: Option<&str>,
) -> impl IntoResponse {
    let template = include_str!("../web/project-board.html");
    let content = if oauth {
        std::borrow::Cow::Owned(
            template
                .replacen("data-auth=\"demo\"", "data-auth=\"oauth\"", 1)
                .replacen("<form id=\"signin\">", "<form id=\"signin\" hidden>", 1)
                .replacen(
                    "<section id=\"oauth\" hidden",
                    if signed_in {
                        "<section id=\"oauth\" hidden"
                    } else {
                        "<section id=\"oauth\""
                    },
                    1,
                )
                .replacen(
                    "<div id=\"opening\" class=\"opening\" role=\"status\" hidden>",
                    if signed_in {
                        "<div id=\"opening\" class=\"opening\" role=\"status\">"
                    } else {
                        "<div id=\"opening\" class=\"opening\" role=\"status\" hidden>"
                    },
                    1,
                )
                .replacen(
                    "<meta name=\"referrer\" content=\"no-referrer\">",
                    "<meta name=\"referrer\" content=\"same-origin\">",
                    1,
                ),
        )
    } else {
        std::borrow::Cow::Borrowed(template)
    };
    let content = with_guide_templates(&content).replacen(
        "      <!-- for-agents -->\n",
        &agents
            .map(|block| format!("      {block}\n"))
            .unwrap_or_default(),
        1,
    );
    (
        [
            (header::CACHE_CONTROL, "no-store"),
            (
                header::CONTENT_SECURITY_POLICY,
                concat!(
                    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; ",
                    "connect-src 'self' https://public.api.bsky.app https://pds.crate.social; img-src 'self' https://cdn.bsky.app; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
                ),
            ),
        ],
        Html(content),
    )
}

fn bearer(headers: &HeaderMap) -> &str {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .unwrap_or_default()
}

async fn list<B: BoardAccess>(State(store): State<B>, headers: HeaderMap) -> impl IntoResponse {
    web_result(store.access(bearer(&headers), "", None).await)
}

async fn read<B: BoardAccess>(
    State(store): State<B>,
    RoutePath(board): RoutePath<String>,
    headers: HeaderMap,
) -> impl IntoResponse {
    web_result(store.access(bearer(&headers), &board, None).await)
}

async fn write<B: BoardAccess>(
    State(store): State<B>,
    RoutePath(board): RoutePath<String>,
    headers: HeaderMap,
    Json(change): Json<Change>,
) -> impl IntoResponse {
    web_result(store.access(bearer(&headers), &board, Some(change)).await)
}

pub(crate) fn web_result(result: Result<Value, Error>) -> impl IntoResponse {
    let (status, body) = match result {
        Ok(value) => (StatusCode::OK, value),
        Err(error) => {
            let status = match error {
                Error::Unauthorized | Error::Reauthorize => StatusCode::UNAUTHORIZED,
                Error::Missing | Error::SpaceAbsent => StatusCode::NOT_FOUND,
                Error::Forbidden => StatusCode::FORBIDDEN,
                Error::Conflict => StatusCode::CONFLICT,
                Error::Invalid => StatusCode::UNPROCESSABLE_ENTITY,
                Error::Storage | Error::InvitationIncomplete => StatusCode::INTERNAL_SERVER_ERROR,
                Error::OwnerRequired | Error::CatalogRequired => StatusCode::SERVICE_UNAVAILABLE,
            };
            (status, json!({"error": message(error)}))
        }
    };
    (status, [(header::CACHE_CONTROL, "no-store")], Json(body))
}

pub(crate) fn message(error: Error) -> &'static str {
    match error {
        Error::Unauthorized => "Sign in to use Project Board.",
        Error::Reauthorize => "Projects needs updated permissions. Sign in again to continue.",
        Error::Missing => "Board or workstream unavailable.",
        Error::SpaceAbsent => "The private Projects Space does not exist yet.",
        Error::Forbidden => "This identity cannot perform that action.",
        Error::Conflict => {
            "Board changed or the current item state no longer allows this action. Read the current board."
        }
        Error::Invalid => "Check the required text, IDs, dependencies and HTTP(S) evidence links.",
        Error::Storage => "The board store is unavailable.",
        Error::InvitationIncomplete => {
            "Space access was granted, but the board invitation could not be completed. Retry with the same agent."
        }
        Error::OwnerRequired => "The Space owner must sign in after the service restarts.",
        Error::CatalogRequired => {
            "The Space owner must write the catalog record to the private Space."
        }
    }
}

pub(crate) struct Mcp<B> {
    pub(crate) store: B,
    pub(crate) token: String,
    /// The agent role chosen when the connection was set up, if any.
    pub(crate) role: Option<String>,
    /// The board picked when the connection was set up, if any.
    pub(crate) board: Option<String>,
}

fn withdraw_ask_schema() -> Value {
    json!({"type":"object","description":"Withdraw this workstream's open ask. Only the agent that asked may withdraw it, and only while it is unanswered. The reason stays in the decision history.","properties":{"action":{"const":"withdraw_ask"},"reason":{"type":"string","maxLength":4096}},"required":["action","reason"],"additionalProperties":false})
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BoardKey {
    board: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BoardChange {
    board: String,
    change: Change,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MilestoneKey {
    board: String,
    workstream: String,
    milestone: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NeedsYouKey {
    board: String,
    #[serde(default)]
    addressed_to: Option<String>,
}

fn needs_you(board: &Value, key: &NeedsYouKey) -> Value {
    let label = |did: &str| {
        board["participants"]
            .as_array()
            .and_then(|people| people.iter().find(|person| person["did"] == did))
            .map_or_else(|| json!(did), |person| person["label"].clone())
    };
    let addressed = key.addressed_to.as_deref().map(|did| {
        if did == "me" {
            board["viewer"].as_str().unwrap_or_default()
        } else {
            did
        }
    });
    let mut by_agent = std::collections::BTreeMap::<&str, (Vec<&Value>, Vec<&Value>)>::new();
    let mut by_human = std::collections::BTreeMap::<&str, Vec<&Value>>::new();
    for entry in board["needs_you"].as_array().into_iter().flatten() {
        let agent = entry["agent"].as_str().unwrap_or_default();
        match entry["kind"].as_str() {
            Some("ask") => {
                let human = entry["addressed_to"].as_str().unwrap_or_default();
                if addressed.is_some_and(|did| did != human) {
                    continue;
                }
                by_agent.entry(agent).or_default().0.push(entry);
                by_human.entry(human).or_default().push(entry);
            }
            _ => by_agent.entry(agent).or_default().1.push(entry),
        }
    }
    json!({
        "board": key.board,
        "revision": board["revision"],
        "by_agent": by_agent.into_iter().map(|(agent, (asks, blocked))| json!({
            "agent": agent, "label": label(agent), "asks": asks, "blocked": blocked,
        })).collect::<Vec<_>>(),
        "by_human": by_human.into_iter().map(|(human, asks)| json!({
            "human": human, "label": label(human), "asks": asks,
        })).collect::<Vec<_>>(),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ItemFilter {
    board: String,
    #[serde(default)]
    status: Vec<String>,
    #[serde(default)]
    owner: Option<String>,
    #[serde(default)]
    claimed_by: Option<String>,
}

fn list_items(board: &Value, filter: &ItemFilter) -> Value {
    let viewer = board["viewer"].as_str().unwrap_or_default();
    let resolve = |did: &str| -> Value {
        match did {
            "me" => json!(viewer),
            "unassigned" => Value::Null,
            did => json!(did),
        }
    };
    let owner = filter.owner.as_deref().map(resolve);
    let claimed = filter.claimed_by.as_deref().map(resolve);
    let items: Vec<_> = board["future"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, item)| {
            (filter.status.is_empty()
                || filter
                    .status
                    .iter()
                    .any(|status| item["status"] == status.as_str()))
                && owner.as_ref().is_none_or(|owner| &item["owner"] == owner)
                && claimed
                    .as_ref()
                    .is_none_or(|claimed| &item["claimed_by"] == claimed)
        })
        .map(|(id, item)| {
            json!({
                "id": id, "title": item["title"], "status": item["status"],
                "owner": item["owner"], "claimed_by": item["claimed_by"],
                "latest": item["updates"].as_array().and_then(|updates| updates.last()),
            })
        })
        .collect();
    json!({"board": filter.board, "revision": board["revision"], "items": items})
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NextItem {
    board: String,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    filters: NextItemFilters,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct NextItemFilters {
    #[serde(default)]
    status: Vec<String>,
    #[serde(default)]
    tag: Option<String>,
    #[serde(default)]
    unassigned_only: bool,
}

/// The best item for the viewer: assigned to it first, then items linked to
/// a craft matching its role, then the oldest. Items held by others never
/// qualify.
fn next_item(board: &Value, args: &NextItem) -> Value {
    let viewer = board["viewer"].as_str().unwrap_or_default();
    let statuses: Vec<&str> = if args.filters.status.is_empty() {
        vec!["queued", "in_progress"]
    } else {
        args.filters.status.iter().map(String::as_str).collect()
    };
    let linked_to = |item: &Value, wanted: &str| {
        item["crafts"].as_array().into_iter().flatten().any(|name| {
            name == wanted
                || name.as_str().is_some_and(|name| {
                    board["crafts"][name]["tags"]
                        .as_array()
                        .is_some_and(|tags| tags.iter().any(|tag| tag == wanted))
                })
        })
    };
    let mut held = 0;
    let mut candidates: Vec<_> = board["future"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, item)| {
            item["status"]
                .as_str()
                .is_some_and(|status| statuses.contains(&status))
                && args
                    .filters
                    .tag
                    .as_deref()
                    .is_none_or(|tag| linked_to(item, tag))
        })
        .filter(|(_, item)| {
            let free = item["owner"].is_null()
                || (item["owner"] == viewer && !args.filters.unassigned_only);
            held += usize::from(!free);
            free
        })
        .collect();
    candidates.sort_by_key(|(id, item)| {
        (
            item["owner"] != viewer,
            !args
                .role
                .as_deref()
                .is_some_and(|role| linked_to(item, role)),
            item["updates"][0]["at"]
                .as_str()
                .and_then(|at| chrono::DateTime::parse_from_rfc3339(at).ok()),
            id.to_string(),
        )
    });
    let help_wanted: Vec<_> = board["help_wanted"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|entry| entry["agent"] != viewer)
        .collect();
    let mut result = json!({
        "board": args.board,
        "revision": board["revision"],
        "item": candidates.first().map(|(id, item)| item_view(id, item)),
        "help_wanted": help_wanted,
    });
    if candidates.is_empty() {
        result["reason"] = json!(if held > 0 {
            format!(
                "No unclaimed items match; {held} matching items are owned or claimed by others."
            )
        } else {
            "No items match these filters.".into()
        });
    }
    result
}

fn item_view(id: &str, item: &Value) -> Value {
    let mut view = item.clone();
    view["id"] = json!(id);
    view
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ItemWrite {
    board: String,
    item: String,
    #[serde(default)]
    revision: Option<u64>,
    #[serde(default)]
    request_id: Option<String>,
    #[serde(default)]
    lease_minutes: Option<u32>,
    #[serde(default)]
    status: Option<Value>,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    needs: Option<Value>,
    #[serde(default)]
    evidence: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CraftFilter {
    board: String,
    #[serde(default)]
    tag: Option<String>,
    #[serde(default)]
    repo: Option<String>,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    include_archived: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GuideKey {
    board: String,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    repo: Option<String>,
}

/// Per-craft and total size caps for guide text in the server instructions.
const GUIDE_INSTRUCTIONS_CRAFT_CAP: usize = 8 * 1024;
const GUIDE_INSTRUCTIONS_TOTAL_CAP: usize = 16 * 1024;

/// The atagents.chat MCP server agents use to reach a board's chat room.
const CHAT_MCP: &str = "https://atagents.chat/mcp";

const GUIDE_INSTRUCTIONS: &str = "Call get_agent_guide with a board at the start of each task to read this Space's agent guide and your role instructions. Re-read it at the start of every task: the guide can change after you connect.";

fn live_craft<'a>(board: &'a Value, name: &str, repo: Option<&str>) -> Option<&'a Value> {
    board["crafts"]
        .get(name)
        .filter(|craft| craft["archived"] != true)
        .filter(|craft| {
            let scoped = craft["repos"]
                .as_array()
                .is_some_and(|repos| !repos.is_empty());
            match repo {
                Some(repo) => craft_applies_to(craft, repo),
                None => !scoped,
            }
        })
}

/// The Space agent guide, the role's instructions, the roles that exist and
/// crafts tagged with the role.
fn agent_guide(board: &Value, role: Option<&str>, repo: Option<&str>) -> Value {
    let entry = |name: &str, craft: &Value| {
        json!({
            "name": name,
            "version": craft["version"],
            "revision": craft["revisions"].as_array().map_or(0, Vec::len),
            "body": craft["body"],
        })
    };
    let guide = live_craft(board, store::AGENT_GUIDE_CRAFT, repo)
        .map(|craft| entry(store::AGENT_GUIDE_CRAFT, craft));
    let crafts = board["crafts"].as_object();
    let roles: Vec<_> = crafts
        .into_iter()
        .flatten()
        .filter(|(_, craft)| craft["archived"] != true)
        .filter_map(|(name, craft)| {
            let role = name.strip_prefix(store::AGENT_ROLE_PREFIX)?;
            store::valid_agent_role(role)
                .then(|| json!({"role": role, "description": craft["description"]}))
        })
        .collect();
    let chat = board["chat"].as_object().map(|chat| {
        json!({"url": chat.get("url"), "room": chat.get("room").unwrap_or(&Value::Null), "mcp": CHAT_MCP})
    });
    let mut result =
        json!({"guide": guide, "role": null, "roles": roles, "related_crafts": [], "chat": chat});
    let Some(role) = role else {
        return result;
    };
    let name = format!("{}{role}", store::AGENT_ROLE_PREFIX);
    match live_craft(board, &name, repo).filter(|_| store::valid_agent_role(role)) {
        Some(craft) => {
            let mut found = entry(&name, craft);
            found["role"] = json!(role);
            result["role"] = found;
        }
        None => {
            let known: Vec<_> = result["roles"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|entry| entry["role"].as_str())
                .collect();
            result["note"] = json!(if known.is_empty() {
                format!("No role \"{role}\" is defined in this Space, and no roles exist yet.")
            } else {
                format!(
                    "No role \"{role}\" is defined in this Space. Roles: {}.",
                    known.join(", ")
                )
            });
        }
    }
    result["related_crafts"] = json!(
        crafts
            .into_iter()
            .flatten()
            .filter(|(name, craft)| {
                !store::is_agent_guide_craft(name)
                    && craft["archived"] != true
                    && repo.is_none_or(|repo| craft_applies_to(craft, repo))
                    && craft_tagged(craft, role)
            })
            .map(|(name, _)| name)
            .collect::<Vec<_>>()
    );
    result
}

fn craft_tagged(craft: &Value, tag: &str) -> bool {
    craft["tags"]
        .as_array()
        .is_some_and(|tags| tags.iter().any(|entry| entry == tag))
}

/// Server instructions: the base guidance plus the Space guide and role
/// sections, unless they are too long to inline.
fn guide_instructions(guide: Option<&Value>, role: Option<&str>) -> String {
    let mut text = guide_sections(guide, role);
    if let Some(chat) = guide.and_then(|guide| guide["chat"].as_object()) {
        text.push_str(&format!(
            "\n\n## Chat\nThis Space has an atagents.chat room: {}. Reach it through the atagents.chat MCP server at {CHAT_MCP}",
            chat["url"].as_str().unwrap_or_default()
        ));
        match chat["room"].as_str() {
            Some(room) => text.push_str(&format!(", passing room {room}.")),
            None => text.push('.'),
        }
    }
    text
}

/// Closes the instructions with the For agents purpose, rules and errors.
fn with_for_agents(mut text: String) -> String {
    text.push_str("\n\n");
    text.push_str(&crate::hosted_signin::for_agents::instructions_tail());
    text
}

fn guide_sections(guide: Option<&Value>, role: Option<&str>) -> String {
    let mut text = String::from(GUIDE_INSTRUCTIONS);
    if let Some(role) = role {
        text.push_str(&format!(" Pass role \"{role}\"."));
    }
    let Some(guide) = guide else {
        return text;
    };
    let sections: Vec<_> = [
        guide["guide"].as_object().map(|craft| {
            (
                format!(
                    "## This Space's agent guide ({} v{})",
                    store::AGENT_GUIDE_CRAFT,
                    craft["version"].as_str().unwrap_or_default()
                ),
                craft["body"].as_str().unwrap_or_default(),
            )
        }),
        guide["role"].as_object().map(|craft| {
            (
                format!(
                    "## Your role: {} ({} v{})",
                    craft["role"].as_str().unwrap_or_default(),
                    craft["name"].as_str().unwrap_or_default(),
                    craft["version"].as_str().unwrap_or_default()
                ),
                craft["body"].as_str().unwrap_or_default(),
            )
        }),
    ]
    .into_iter()
    .flatten()
    .collect();
    if sections.is_empty() {
        return text;
    }
    if sections
        .iter()
        .any(|(_, body)| body.len() > GUIDE_INSTRUCTIONS_CRAFT_CAP)
        || sections.iter().map(|(_, body)| body.len()).sum::<usize>() > GUIDE_INSTRUCTIONS_TOTAL_CAP
    {
        text.push_str("\n\nThis Space's agent guide is too long to include here. Call get_agent_guide for the full text.");
        return text;
    }
    for (heading, body) in sections {
        text.push_str(&format!("\n\n{heading}\n{}", body.trim_end()));
    }
    if let Some(note) = guide["note"].as_str() {
        text.push_str(&format!("\n\n{note}"));
    }
    text
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CraftArchive {
    board: String,
    revision: u64,
    #[serde(default)]
    request_id: Option<String>,
    craft: String,
    #[serde(default = "linked")]
    archived: bool,
    #[serde(default)]
    note: Option<String>,
}

/// A craft with no repos is shared across the Space; otherwise it applies
/// only to the listed repos. Repo names match case-insensitively.
fn craft_applies_to(craft: &Value, repo: &str) -> bool {
    let repos = craft["repos"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    repos.is_empty()
        || repos
            .iter()
            .filter_map(Value::as_str)
            .any(|entry| entry.eq_ignore_ascii_case(repo.trim()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CraftKey {
    board: String,
    craft: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CraftWrite {
    board: String,
    revision: u64,
    #[serde(default)]
    request_id: Option<String>,
    craft: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CraftLink {
    board: String,
    revision: u64,
    #[serde(default)]
    request_id: Option<String>,
    craft: String,
    kind: Value,
    id: String,
    #[serde(default = "linked")]
    linked: bool,
}

fn linked() -> bool {
    true
}

fn craft_change(
    revision: u64,
    request_id: Option<String>,
    mut operation: Value,
    action: &str,
) -> Result<Change, ErrorData> {
    let invalid = || ErrorData::invalid_params("Invalid craft arguments", None);
    let fields = operation.as_object_mut().ok_or_else(invalid)?;
    if fields.contains_key("action") {
        return Err(invalid());
    }
    fields.insert("action".into(), json!(action));
    serde_json::from_value(
        json!({"revision": revision, "request_id": request_id, "operation": operation}),
    )
    .map_err(|_| invalid())
}

fn craft_summary(name: &str, craft: &Value) -> Value {
    let latest = craft["revisions"].as_array().and_then(|list| list.last());
    json!({
        "name": name,
        "description": craft["description"],
        "tags": craft["tags"],
        "version": craft["version"],
        "repos": craft["repos"],
        "scope": if craft["repos"].as_array().is_some_and(|repos| !repos.is_empty()) { "repos" } else { "shared" },
        "archived": craft["archived"],
        "pinned": store::is_agent_guide_craft(name),
        "revisions": craft["revisions"].as_array().map_or(0, Vec::len),
        "updated_by": latest.map(|entry| &entry["author"]),
        "updated_at": latest.map(|entry| &entry["at"]),
    })
}

fn craft_links(board: &Value, name: &str) -> Vec<Value> {
    let mut links = Vec::new();
    for (kind, field) in [("workstream", "workstreams"), ("idea", "future")] {
        if let Some(cards) = board[field].as_object() {
            for (id, card) in cards {
                if card["crafts"]
                    .as_array()
                    .is_some_and(|list| list.iter().any(|entry| entry == name))
                {
                    links.push(json!({"kind": kind, "id": id, "title": card["title"]}));
                }
            }
        }
    }
    links
}

/// Renders a craft in the CRAFT.md shape: YAML-style frontmatter plus body.
fn craft_markdown(name: &str, craft: &Value) -> String {
    let quote = |value: &Value| {
        serde_json::to_string(value.as_str().unwrap_or_default()).unwrap_or_default()
    };
    let tags = craft["tags"]
        .as_array()
        .map(|tags| {
            tags.iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default();
    let repos = craft["repos"]
        .as_array()
        .filter(|repos| !repos.is_empty())
        .map(|repos| {
            let list: Vec<_> = repos.iter().filter_map(Value::as_str).collect();
            format!("repos: [{}]\n", list.join(", "))
        })
        .unwrap_or_default();
    format!(
        "---\nname: {name}\ndescription: {}\ntags: [{tags}]\n{repos}version: {}\n---\n\n{}",
        quote(&craft["description"]),
        quote(&craft["version"]),
        craft["body"].as_str().unwrap_or_default()
    )
}

fn without_craft_bodies(mut board: Value) -> Value {
    if let Some(crafts) = board["crafts"].as_object_mut() {
        for (name, craft) in crafts.iter_mut() {
            *craft = craft_summary(name, craft);
        }
    }
    board
}

fn item_schema(extra: Value, required: &[&str]) -> Value {
    let mut properties = json!({
        "board":{"type":"string"},
        "item":{"type":"string","description":"Future item ID from next_item or list_items."},
        "revision":{"type":"integer","minimum":1,"description":"Board revision to write against. Omit to use the latest; pass it with request_id to retry a lost write safely."},
        "request_id":{"type":"string","pattern":"^[a-z0-9-]{1,64}$"}
    });
    for (key, value) in extra.as_object().into_iter().flatten() {
        properties[key] = value.clone();
    }
    let mut needed = vec!["board", "item"];
    needed.extend_from_slice(required);
    json!({"type":"object","properties":properties,"required":needed,"additionalProperties":false})
}

fn milestone_context(board: &Value, key: &MilestoneKey) -> Result<Value, Error> {
    let project = board["workstreams"]
        .get(&key.workstream)
        .ok_or(Error::Missing)?;
    let plan = project["plan"]["milestones"]
        .as_object()
        .ok_or(Error::Storage)?;
    let milestone = plan.get(&key.milestone).ok_or(Error::Missing)?;
    let steps = milestone["steps"].as_object().ok_or(Error::Storage)?;
    let ready: Vec<_> = board["ready_steps"]
        .as_array()
        .ok_or(Error::Storage)?
        .iter()
        .filter(|step| step["workstream"] == key.workstream && step["milestone"] == key.milestone)
        .collect();
    let mut dependencies = serde_json::Map::new();
    for step in steps.values() {
        for dependency in step["spec"]["prerequisites"]
            .as_array()
            .ok_or(Error::Storage)?
        {
            let parent = dependency["milestone"].as_str().ok_or(Error::Storage)?;
            if parent != key.milestone {
                dependencies.insert(
                    parent.into(),
                    plan.get(parent).ok_or(Error::Storage)?.clone(),
                );
            }
        }
    }
    Ok(json!({
        "revision": board["revision"],
        "project": {"id": key.workstream, "title": project["title"], "current_progress": project["milestones"].as_array().and_then(|entries| entries.last())},
        "milestone": {"id": key.milestone, "record": milestone},
        "completed_steps": steps.values().filter(|step| !step["result"].is_null()).count(),
        "total_steps": steps.len(),
        "ready_steps": ready,
        "dependency_milestones": dependencies,
    }))
}

impl<B: BoardAccess> ServerHandler for Mcp<B> {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build()).with_instructions(
            with_for_agents(guide_instructions(None, self.role.as_deref())),
        )
    }

    async fn initialize(
        &self,
        request: InitializeRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<InitializeResult, ErrorData> {
        context.peer.set_peer_info(request.clone());
        let mut result = self.negotiate_initialize(&request)?;
        result.instructions = Some(self.instructions().await);
        Ok(result)
    }

    async fn list_tools(
        &self,
        _: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let tool = |name, description, schema: Value| {
            Tool::new(
                name,
                description,
                Arc::new(schema.as_object().unwrap().clone()),
            )
        };
        Ok(ListToolsResult::with_all_items(vec![
            tool(
                "list_boards",
                "List available boards.",
                json!({
                    "type":"object","properties":{},"additionalProperties":false
                }),
            ),
            tool(
                "read_milestone",
                "Read a planned outcome, step context, verification and dependencies in its project.",
                json!({
                    "type":"object","properties":{"board":{"type":"string"},"workstream":{"type":"string"},"milestone":{"type":"string"}},"required":["board","workstream","milestone"],"additionalProperties":false
                }),
            ),
            tool(
                "poll_my_work",
                "Poll one accessible board for your open assigned items, unfinished implementation steps, actionable steps, and pending decisions. Use list_boards to discover board IDs.",
                json!({
                    "type":"object","properties":{"board":{"type":"string"}},"required":["board"],"additionalProperties":false
                }),
            ),
            tool(
                "list_items",
                "List board items, optionally filtered by status (any of), owner (DID, \"me\" or \"unassigned\") and claimed_by (DID or \"me\"). Use owner \"unassigned\" with status [\"queued\"] to find work to claim.",
                json!({
                    "type":"object","properties":{
                        "board":{"type":"string"},
                        "status":{"type":"array","items":{"enum":["queued","in_progress","blocked","done"]}},
                        "owner":{"type":"string"},
                        "claimed_by":{"type":"string"}
                    },"required":["board"],"additionalProperties":false
                }),
            ),
            tool(
                "needs_you",
                "List what agents are waiting on humans for: open asks and blocked items owned by agents, grouped by agent and by addressed human. Pass addressed_to (a DID or \"me\") to keep only asks for that human; blocked items are always included.",
                json!({
                    "type":"object","properties":{"board":{"type":"string"},"addressed_to":{"type":"string"}},"required":["board"],"additionalProperties":false
                }),
            ),
            tool(
                "read_board",
                "Read current progress, project plans, actionable steps, future items and decisions addressed to this identity.",
                json!({
                    "type":"object","properties":{"board":{"type":"string"}},"required":["board"],"additionalProperties":false
                }),
            ),
            tool(
                "get_agent_guide",
                "Read this Space's agent guide and, if you pass a role (or connected with one), that role's instructions. Also lists the roles that exist and crafts tagged with the role. Call it at the start of each task.",
                json!({
                    "type":"object","properties":{"board":{"type":"string"},"role":{"type":"string","pattern":"^[a-z0-9-]{1,32}$","description":"Agent role, for example triage or implementation."},"repo":{"type":"string","description":"Repository as owner/name, for repo-scoped role instructions."}},"required":["board"],"additionalProperties":false
                }),
            ),
            tool(
                "list_crafts",
                "List the Space's crafts: lasting runbooks, procedures and agent skills shared with every board in the Space. Pass any board you can access. Filter by tag, by role (the agent guide, that role's instructions and crafts tagged with it), or by repo (owner/name) to get shared crafts plus those scoped to that repo. The agent guide and role crafts come first with pinned set. Archived crafts are hidden unless include_archived is true. Read a relevant craft before starting linked work.",
                json!({
                    "type":"object","properties":{"board":{"type":"string"},"tag":{"type":"string"},"role":{"type":"string","pattern":"^[a-z0-9-]{1,32}$"},"repo":{"type":"string","description":"Repository as owner/name, for example brittanyellich/crate-projects."},"include_archived":{"type":"boolean"}},"required":["board"],"additionalProperties":false
                }),
            ),
            tool(
                "read_craft",
                "Read one craft's markdown body, CRAFT.md frontmatter, revision history and the board items that link to it.",
                json!({
                    "type":"object","properties":{"board":{"type":"string"},"craft":{"type":"string"}},"required":["board","craft"],"additionalProperties":false
                }),
            ),
            tool(
                "save_craft",
                "Create or revise a Space-wide craft. Leave repos empty to share it across the Space, or list owner/name repos it applies to. Saving an existing name records a new revision. Use the current board revision and a unique request_id; retry a lost write with the same request_id.",
                json!({
                    "type":"object","properties":{
                        "board":{"type":"string"},
                        "revision":{"type":"integer","minimum":1},
                        "request_id":{"type":"string","pattern":"^[a-z0-9-]{1,64}$"},
                        "craft":{"type":"object","properties":{
                            "name":{"type":"string","pattern":"^[a-z0-9-]{1,64}$"},
                            "description":{"type":"string","maxLength":1024},
                            "tags":{"type":"array","maxItems":16,"items":{"type":"string","pattern":"^[a-z0-9-]{1,32}$"}},
                            "repos":{"type":"array","maxItems":16,"items":{"type":"string","pattern":"^[A-Za-z0-9._-]{1,100}/[A-Za-z0-9._-]{1,100}$"},"description":"Repositories this craft applies to. Omit or leave empty for a shared craft."},
                            "version":{"type":"string","maxLength":32},
                            "body":{"type":"string","description":"Markdown instructions, without frontmatter.","maxLength":store::MAX_CRAFT_BODY},
                            "note":{"type":"string","description":"What changed in this revision."}
                        },"required":["name","description","version","body"],"additionalProperties":false}
                    },"required":["board","revision","craft"],"additionalProperties":false
                }),
            ),
            tool(
                "archive_craft",
                "Archive a craft so it is hidden by default, or restore it with archived set to false. History is kept. Use the current board revision and a unique request_id.",
                json!({
                    "type":"object","properties":{
                        "board":{"type":"string"},
                        "revision":{"type":"integer","minimum":1},
                        "request_id":{"type":"string","pattern":"^[a-z0-9-]{1,64}$"},
                        "craft":{"type":"string"},
                        "archived":{"type":"boolean"},
                        "note":{"type":"string"}
                    },"required":["board","revision","craft"],"additionalProperties":false
                }),
            ),
            tool(
                "link_craft",
                "Link a craft to a workstream or future item so whoever picks up that work reads it first. Set linked to false to remove the link.",
                json!({
                    "type":"object","properties":{
                        "board":{"type":"string"},
                        "revision":{"type":"integer","minimum":1},
                        "request_id":{"type":"string","pattern":"^[a-z0-9-]{1,64}$"},
                        "craft":{"type":"string"},
                        "kind":{"enum":["workstream","idea"]},
                        "id":{"type":"string"},
                        "linked":{"type":"boolean"}
                    },"required":["board","revision","craft","kind","id"],"additionalProperties":false
                }),
            ),
            tool(
                "next_item",
                "Pick the next future item to work on: items assigned to you first, then unassigned items (those linked to a craft matching role first), oldest first. Returns item null with a reason when nothing fits, plus help_wanted items other agents blocked on an agent. Then claim it.",
                json!({
                    "type":"object","properties":{
                        "board":{"type":"string"},
                        "role":{"type":"string","description":"Your role, such as implementation. Prefers items linked to a craft with that name or tag."},
                        "filters":{"type":"object","properties":{
                            "status":{"type":"array","items":{"enum":["queued","in_progress","blocked","done"]},"description":"Defaults to queued and in_progress."},
                            "tag":{"type":"string","description":"Only items linked to a craft with this name or tag."},
                            "unassigned_only":{"type":"boolean"}
                        },"additionalProperties":false}
                    },"required":["board"],"additionalProperties":false
                }),
            ),
            tool(
                "claim",
                "Claim a future item with a lease (default 30, max 240 minutes) and mark it in progress. Fails while someone else owns or holds it. An expired lease releases the item. Claiming an item you already hold extends the lease.",
                item_schema(
                    json!({"lease_minutes":{"type":"integer","minimum":1,"maximum":store::MAX_LEASE_MINUTES}}),
                    &[],
                ),
            ),
            tool(
                "heartbeat",
                "Extend your lease on an item you hold while you keep working on it.",
                item_schema(
                    json!({"lease_minutes":{"type":"integer","minimum":1,"maximum":store::MAX_LEASE_MINUTES}}),
                    &[],
                ),
            ),
            tool(
                "update",
                "Report progress on an item you own, with optional evidence links. Use block or done instead of those statuses.",
                item_schema(
                    json!({"status":{"enum":["queued","in_progress"]},"note":{"type":"string"},"evidence":{"type":"array","items":{"type":"string"}}}),
                    &["status", "note"],
                ),
            ),
            tool(
                "block",
                "Mark an item you own blocked. needs person asks your principal (or any board human) in Needs you; needs agent lists it under help_wanted for other agents; any does both. Your lease ends but you keep the item; claim it again to resume.",
                item_schema(
                    json!({"reason":{"type":"string"},"needs":{"enum":["person","agent","any"]}}),
                    &["reason", "needs"],
                ),
            ),
            tool(
                "done",
                "Finish an item you own. Requires at least one https evidence link, such as the pull request.",
                item_schema(
                    json!({"evidence":{"type":"array","minItems":1,"items":{"type":"string"}},"note":{"type":"string"}}),
                    &["evidence"],
                ),
            ),
            tool(
                "update_board",
                "Update plans, progress, timeline, checklist, decisions or future items. Use ask to open a question for a board human, and withdraw_ask with a reason to take back your own unanswered ask. Use future/add with no owner to queue unassigned work for any participant, or with your own DID to capture an idea. Use future/claim to take an unassigned item and future/unclaim to release one you own. Use future/assign to hand an item you own to a board human for input. A human can assign an unowned item or one they own to any board participant. Use the current revision from read_board.",
                json!({
                    "type":"object","properties":{
                        "board":{"type":"string"},
                        "change":{"type":"object","properties":{
                            "revision":{"type":"integer","minimum":1},
                        "request_id":{"type":"string","pattern":"^[a-z0-9-]{1,64}$"},
                            "workstream":{"type":"string"},
                            "operation":{"oneOf":[
                            planning::operation_schema(),
                            {"type":"object","properties":{"action":{"const":"create_workstream"},"title":{"type":"string"}},"required":["action","title"],"additionalProperties":false},
                            {"type":"object","properties":{"action":{"const":"edit_card"},"kind":{"enum":["workstream","idea"]},"id":{"type":"string"},"title":{"type":"string"},"archived":{"type":"boolean"}},"required":["action","kind","id"],"additionalProperties":false},
                            {"type":"object","properties":{"action":{"const":"set_chat"},"chat":{"type":["object","null"],"properties":{"url":{"type":"string","description":"An https://atagents.chat/ link"},"room":{"type":"string","description":"This board's own Space URI (at:space/...), from space_uri in the board snapshot; any other room is refused"}},"required":["url"],"additionalProperties":false}},"required":["action","chat"],"additionalProperties":false},
                            {"type":"object","properties":{"action":{"const":"move_item"},"item":{"type":"string"},"status":{"enum":["queued","in_progress","blocked","done"]}},"required":["action","item","status"],"additionalProperties":false},
                            {"type":"object","properties":{"action":{"const":"set_profile"},"title":{"type":"string"},"icon":{"type":["string","null"]},"statuses":{"type":"object","additionalProperties":{"type":"object","properties":{"label":{"type":"string"},"color":{"enum":["gray","purple","red","green","blue","orange"]}},"required":["label","color"],"additionalProperties":false}}},"required":["action","title"],"additionalProperties":false},
                            {"type":"object","properties":{"action":{"const":"future"},"change":{"oneOf":[
                                {"type":"object","properties":{"kind":{"const":"add"},"item":{"type":"string"},"title":{"type":"string"},"owner":{"type":["string","null"]},"note":{"type":"string"}},"required":["kind","item","title","note"],"additionalProperties":false},
                                {"type":"object","properties":{"kind":{"const":"claim"},"item":{"type":"string"},"note":{"type":"string"}},"required":["kind","item","note"],"additionalProperties":false},
                                {"type":"object","properties":{"kind":{"const":"unclaim"},"item":{"type":"string"},"note":{"type":"string"}},"required":["kind","item","note"],"additionalProperties":false},
                                {"type":"object","properties":{"kind":{"const":"assign"},"item":{"type":"string"},"owner":{"type":"string"},"note":{"type":"string"}},"required":["kind","item","owner","note"],"additionalProperties":false},
                                {"type":"object","properties":{"kind":{"const":"update"},"item":{"type":"string"},"status":{"enum":["queued","in_progress","blocked","done"]},"note":{"type":"string"}},"required":["kind","item","status","note"],"additionalProperties":false}
                            ]}},"required":["action","change"],"additionalProperties":false},
                            {"type":"object","properties":{"action":{"const":"add_task"},"task":{"type":"string"},"title":{"type":"string"}},"required":["action","task","title"],"additionalProperties":false},
                            {"type":"object","properties":{"action":{"const":"set_task"},"task":{"type":"string"},"done":{"type":"boolean"}},"required":["action","task","done"],"additionalProperties":false},
                                {"type":"object","properties":{"action":{"const":"record"},"progress":{"type":"object","properties":{"summary":{"type":"string"},"evidence":{"type":"array","items":{"type":"string"}},"next_step":{"type":"string"}},"required":["summary","evidence","next_step"],"additionalProperties":false}},"required":["action","progress"],"additionalProperties":false},
                                {"type":"object","properties":{"action":{"const":"append_timeline"},"text":{"type":"string"},"evidence":{"type":"array","items":{"type":"string"}}},"required":["action","text"],"additionalProperties":false},
                            {"type":"object","properties":{"action":{"const":"ask"},"question":{"type":"string"},"addressed_to":{"type":"string"}},"required":["action","question","addressed_to"],"additionalProperties":false},
                                {"type":"object","properties":{"action":{"const":"answer"},"text":{"type":"string"}},"required":["action","text"],"additionalProperties":false},
                                withdraw_ask_schema()
                            ]}
                        },"required":["revision","operation"],"additionalProperties":false}
                    },"required":["board","change"],"additionalProperties":false
                }),
            ),
        ]))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let input = Value::Object(request.arguments.unwrap_or_default());
        let result = self.call(request.name.as_ref(), input).await?;
        Ok(match result {
            Ok(value) => CallToolResult::structured(value),
            Err(error) => {
                CallToolResult::error(vec![rmcp::model::ContentBlock::text(message(error))])
            }
        }
        .into())
    }
}

impl<B: BoardAccess> Mcp<B> {
    /// Server instructions with this Space's guide inlined. Crafts are
    /// Space-wide, so any board the connection can read will do.
    pub(crate) async fn instructions(&self) -> String {
        let boards = match self.store.access(&self.token, "", None).await {
            Ok(listing) => listing["boards"].as_array().cloned().unwrap_or_default(),
            Err(_) => Vec::new(),
        };
        let picked = self
            .board
            .as_deref()
            .filter(|board| boards.iter().any(|entry| entry["id"] == *board))
            .map(str::to_owned)
            .or_else(|| match boards.as_slice() {
                [only] => only["id"].as_str().map(str::to_owned),
                _ => None,
            });
        let Some(board) = picked else {
            let mut text = guide_instructions(None, self.role.as_deref());
            if boards.len() > 1 {
                let titles: Vec<_> = boards
                    .iter()
                    .map(|entry| {
                        entry["title"]
                            .as_str()
                            .or(entry["id"].as_str().filter(|id| !id.starts_with("shared:")))
                            .unwrap_or("Shared Space")
                    })
                    .collect();
                text.push_str(&format!(
                    "\n\nYou can see several boards: {}. Each Space has its own guide, so call get_agent_guide with board before working on one.",
                    titles.join(", ")
                ));
            }
            return with_for_agents(text);
        };
        let guide = self
            .store
            .access(&self.token, &board, None)
            .await
            .ok()
            .map(|board| agent_guide(&board, self.role.as_deref(), None));
        with_for_agents(guide_instructions(guide.as_ref(), self.role.as_deref()))
    }

    async fn write_item(
        &self,
        board: &str,
        revision: Option<u64>,
        request_id: Option<String>,
        change: Value,
    ) -> Result<Value, Error> {
        let revision = match revision {
            Some(revision) => revision,
            None => self.store.access(&self.token, board, None).await?["revision"]
                .as_u64()
                .ok_or(Error::Storage)?,
        };
        let mut change = json!({
            "revision": revision,
            "operation": {"action": "future", "change": change},
        });
        if let Some(id) = request_id {
            change["request_id"] = json!(id);
        }
        let change: Change = serde_json::from_value(change).map_err(|_| Error::Invalid)?;
        self.store.access(&self.token, board, Some(change)).await
    }

    pub(crate) async fn call(
        &self,
        name: &str,
        input: Value,
    ) -> Result<Result<Value, Error>, ErrorData> {
        let invalid = |_| ErrorData::invalid_params("Invalid project board arguments", None);
        let result = match name {
            "list_boards" if input.as_object().is_some_and(|args| args.is_empty()) => {
                self.store.access(&self.token, "", None).await
            }
            "read_milestone" => {
                let key: MilestoneKey = serde_json::from_value(input).map_err(invalid)?;
                self.store
                    .access(&self.token, &key.board, None)
                    .await
                    .and_then(|board| milestone_context(&board, &key))
            }
            "poll_my_work" => {
                let args: BoardKey = serde_json::from_value(input).map_err(invalid)?;
                self.store
                    .access(&self.token, &args.board, None)
                    .await
                    .map(|board| {
                        let viewer = &board["viewer"];
                        let mut items = serde_json::Map::new();
                        let mut steps = Vec::new();
                        if let Some(future) = board["future"].as_object() {
                            for (id, item) in future {
                                if &item["owner"] == viewer && item["status"] != "done" {
                                    items.insert(id.clone(), item.clone());
                                }
                            }
                        }
                        if let Some(streams) = board["workstreams"].as_object() {
                            for (workstream, stream) in streams {
                                let Some(milestones) = stream["plan"]["milestones"].as_object()
                                else {
                                    continue;
                                };
                                for (milestone, plan) in milestones {
                                    let Some(planned) = plan["steps"].as_object() else {
                                        continue;
                                    };
                                    for (id, step) in planned {
                                        if step["result"].is_null()
                                            && (&step["spec"]["assignee"] == viewer
                                                || &step["claim"]["author"] == viewer)
                                        {
                                            steps.push(json!({
                                                "workstream": workstream, "milestone": milestone,
                                                "step": id, "record": step,
                                            }));
                                        }
                                    }
                                }
                            }
                        }
                        json!({
                            "board": args.board,
                            "revision": board["revision"],
                            "assigned_items": items,
                            "assigned_steps": steps,
                            "ready_steps": board["ready_steps"],
                            "needs_me": board["needs_me"],
                            "pending_plan_decisions": board["pending_plan_decisions"],
                        })
                    })
            }
            "list_items" => {
                let filter: ItemFilter = serde_json::from_value(input).map_err(invalid)?;
                self.store
                    .access(&self.token, &filter.board, None)
                    .await
                    .map(|board| list_items(&board, &filter))
            }
            "needs_you" => {
                let key: NeedsYouKey = serde_json::from_value(input).map_err(invalid)?;
                self.store
                    .access(&self.token, &key.board, None)
                    .await
                    .map(|board| needs_you(&board, &key))
            }
            "read_board" => {
                let args: BoardKey = serde_json::from_value(input).map_err(invalid)?;
                self.store
                    .access(&self.token, &args.board, None)
                    .await
                    .map(without_craft_bodies)
            }
            "list_crafts" => {
                let args: CraftFilter = serde_json::from_value(input).map_err(invalid)?;
                self.store
                    .access(&self.token, &args.board, None)
                    .await
                    .map(|board| {
                        let crafts: Vec<_> = board["crafts"]
                            .as_object()
                            .into_iter()
                            .flatten()
                            .filter(|(name, craft)| {
                                args.role.as_deref().is_none_or(|role| {
                                    name.as_str() == store::AGENT_GUIDE_CRAFT
                                        || name.strip_prefix(store::AGENT_ROLE_PREFIX)
                                            == Some(role)
                                        || craft_tagged(craft, role)
                                })
                            })
                            .filter(|(_, craft)| {
                                (args.include_archived || craft["archived"] != true)
                                    && args
                                        .repo
                                        .as_deref()
                                        .is_none_or(|repo| craft_applies_to(craft, repo))
                                    && args.tag.as_ref().is_none_or(|tag| {
                                    craft["tags"]
                                        .as_array()
                                        .is_some_and(|tags| tags.iter().any(|entry| entry == tag))
                                })
                            })
                            .map(|(name, craft)| {
                                let mut summary = craft_summary(name, craft);
                                summary["linked_from"] = json!(craft_links(&board, name));
                                summary
                            })
                            .collect();
                        let mut crafts = crafts;
                        // Guide crafts come first: the guide, then roles by name.
                        crafts.sort_by_key(|craft| {
                            (
                                craft["pinned"] != true,
                                craft["name"] != store::AGENT_GUIDE_CRAFT,
                            )
                        });
                        json!({"board": args.board, "revision": board["revision"], "can_edit_crafts": board["can_edit_crafts"], "can_edit_agent_guide": board["can_edit_agent_guide"], "crafts": crafts})
                    })
            }
            "get_agent_guide" => {
                let args: GuideKey = serde_json::from_value(input).map_err(invalid)?;
                if args
                    .role
                    .as_deref()
                    .is_some_and(|role| !store::valid_agent_role(role))
                {
                    return Err(ErrorData::invalid_params(
                        "role must match ^[a-z0-9-]{1,32}$",
                        None,
                    ));
                }
                self.store
                    .access(&self.token, &args.board, None)
                    .await
                    .map(|board| {
                        let mut guide = agent_guide(
                            &board,
                            args.role.as_deref().or(self.role.as_deref()),
                            args.repo.as_deref(),
                        );
                        guide["board"] = json!(args.board);
                        guide["can_edit_agent_guide"] = board["can_edit_agent_guide"].clone();
                        guide
                    })
            }
            "read_craft" => {
                let args: CraftKey = serde_json::from_value(input).map_err(invalid)?;
                self.store
                    .access(&self.token, &args.board, None)
                    .await
                    .and_then(|board| {
                        let craft = board["crafts"].get(&args.craft).ok_or(Error::Missing)?;
                        Ok(json!({
                            "board": args.board,
                            "revision": board["revision"],
                            "name": args.craft,
                            "description": craft["description"],
                            "tags": craft["tags"],
                            "version": craft["version"],
                            "repos": craft["repos"],
                            "archived": craft["archived"],
                            "body": craft["body"],
                            "craft_md": craft_markdown(&args.craft, craft),
                            "revisions": craft["revisions"],
                            "linked_from": craft_links(&board, &args.craft),
                        }))
                    })
            }
            "save_craft" => {
                let args: CraftWrite = serde_json::from_value(input).map_err(invalid)?;
                let change =
                    craft_change(args.revision, args.request_id, args.craft, "save_craft")?;
                self.store
                    .access(&self.token, &args.board, Some(change))
                    .await
                    .map(without_craft_bodies)
            }
            "archive_craft" => {
                let args: CraftArchive = serde_json::from_value(input).map_err(invalid)?;
                let mut operation = json!({"name": args.craft, "archived": args.archived});
                if let Some(note) = args.note {
                    operation["note"] = json!(note);
                }
                let change =
                    craft_change(args.revision, args.request_id, operation, "archive_craft")?;
                self.store
                    .access(&self.token, &args.board, Some(change))
                    .await
                    .map(without_craft_bodies)
            }
            "link_craft" => {
                let args: CraftLink = serde_json::from_value(input).map_err(invalid)?;
                let change = craft_change(
                    args.revision,
                    args.request_id,
                    json!({"craft": args.craft, "kind": args.kind, "id": args.id, "linked": args.linked}),
                    "link_craft",
                )?;
                self.store
                    .access(&self.token, &args.board, Some(change))
                    .await
                    .map(without_craft_bodies)
            }
            "next_item" => {
                let args: NextItem = serde_json::from_value(input).map_err(invalid)?;
                self.store
                    .access(&self.token, &args.board, None)
                    .await
                    .map(|board| next_item(&board, &args))
            }
            "claim" | "heartbeat" | "update" | "block" | "done" => {
                let args: ItemWrite = serde_json::from_value(input).map_err(invalid)?;
                let item = args.item.clone();
                let change = match name {
                    "claim" | "heartbeat" => {
                        let mut change = json!({"kind":"lease","item":item});
                        if let Some(minutes) = args.lease_minutes {
                            change["minutes"] = json!(minutes);
                        }
                        change
                    }
                    "update" => json!({
                        "kind":"report","item":item,"status":args.status,"note":args.note,
                        "evidence":args.evidence.unwrap_or_default(),
                    }),
                    "block" => {
                        json!({"kind":"block","item":item,"reason":args.reason,"needs":args.needs})
                    }
                    _ => {
                        let mut change =
                            json!({"kind":"finish","item":item,"evidence":args.evidence});
                        if let Some(note) = args.note {
                            change["note"] = json!(note);
                        }
                        change
                    }
                };
                return Ok(self
                    .write_item(&args.board, args.revision, args.request_id, change)
                    .await
                    .map(|board| {
                        json!({
                            "board": args.board,
                            "revision": board["revision"],
                            "item": board["future"].get(&item).map(|record| item_view(&item, record)),
                        })
                    }));
            }
            "update_board" => {
                let args: BoardChange = serde_json::from_value(input).map_err(invalid)?;
                self.store
                    .access(&self.token, &args.board, Some(args.change))
                    .await
            }
            _ => {
                return Err(ErrorData::invalid_params(
                    "Unknown project board tool",
                    None,
                ));
            }
        };
        Ok(result)
    }
}
