use std::sync::atomic::{AtomicBool, Ordering};
use std::{collections::BTreeSet, future::Future, pin::Pin, sync::Arc, time::Duration};

use super::{URL_SAFE_NO_PAD, fingerprint};
use atrium_xrpc::XrpcClient;
use axum::{Router, http::request::Parts};
use base64::Engine;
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
use serde::Deserialize;
use serde_json::{Value, json};
use crate_projects::{TemplatePackage, personal::PersonalSpace, planner::GOAL};
use tokio::sync::Mutex;
use url::Url;

use crate::{hosted::MCP_PATH, mcp_account::AccountServer};

pub(super) const SCOPE: &str = "planner:goals";
const CREATE: &str = "create_goal";
const GET: &str = "get_goal";
const EDIT: &str = "edit_goal_title";
type GoalCallResult = Pin<Box<dyn Future<Output = Result<Value, String>> + Send>>;
type GoalCall = dyn Fn(&'static str, serde_json::Map<String, Value>, Arc<AtomicBool>) -> GoalCallResult
    + Send
    + Sync;

#[derive(Clone)]
pub(super) struct GoalConfig {
    package: Arc<TemplatePackage>,
    writes: Arc<Mutex<()>>,
    origin: Arc<str>,
    space_key: Arc<str>,
    editing: bool,
}

impl GoalConfig {
    pub(super) fn new(
        package: TemplatePackage,
        origin: &str,
        space_key: &str,
        editing: bool,
    ) -> Self {
        Self {
            package: Arc::new(package),
            writes: Arc::default(),
            origin: origin.into(),
            space_key: space_key.into(),
            editing,
        }
    }
    pub(super) async fn verify_space(
        &self,
        did: &str,
        pds: &(impl XrpcClient + Sync),
    ) -> Result<(), String> {
        PersonalSpace::with_key(&self.package, did, &self.space_key)?
            .check_installed(pds)
            .await?;
        Ok(())
    }
}

#[derive(Clone)]
pub(super) struct GoalGrant {
    call: Arc<GoalCall>,
    package: Arc<TemplatePackage>,
    writes: Arc<Mutex<()>>,
    did: String,
    origin: Arc<str>,
    space_key: Arc<str>,
    editing: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum GoalError {
    Unavailable,
    CreatePreflight,
    ParentMissing,
    CreateRejected,
    CreateUncertain,
    InvalidGoal,
    InvalidCreateKey,
    NotFound,
    AlreadyExists,
    ScopeDenied,
    Stale,
    EditingUnavailable,
}

impl GoalGrant {
    pub(super) fn new(
        config: GoalConfig,
        did: String,
        session: impl XrpcClient + Sync + 'static,
    ) -> Result<Self, String> {
        let account = AccountServer::from_package_at(
            config.package.clone(),
            did.clone(),
            config.space_key.to_string(),
            BTreeSet::from([GOAL.into()]),
            session,
            false,
        )?;
        Ok(Self {
            call: Arc::new(move |tool, args, dispatched| {
                let account = account.clone();
                Box::pin(async move {
                    if tool == "create_record" {
                        account
                            .create_record(Some(args), || dispatched.store(true, Ordering::Relaxed))
                            .await
                    } else {
                        account.account_tool(tool, Some(args)).await
                    }
                })
            }),
            package: config.package,
            writes: config.writes,
            did,
            origin: config.origin,
            space_key: config.space_key,
            editing: config.editing,
        })
    }

    async fn invoke(
        &self,
        tool: &'static str,
        rkey: &str,
        record: Option<Value>,
    ) -> Result<Value, GoalError> {
        let mut args = serde_json::Map::from_iter([
            ("id".into(), json!("planner")),
            ("collection".into(), json!(GOAL)),
            ("rkey".into(), json!(rkey)),
        ]);
        if let Some(record) = record {
            args.insert("record".into(), record);
        }
        let dispatched = Arc::new(AtomicBool::new(false));
        let fallback = || match (tool, dispatched.load(Ordering::Relaxed)) {
            ("create_record", true) => GoalError::CreateUncertain,
            ("create_record", false) => GoalError::CreatePreflight,
            _ => GoalError::Unavailable,
        };
        tokio::time::timeout(
            Duration::from_secs(15),
            (self.call)(tool, args, dispatched.clone()),
        )
        .await
        .map_err(|_| fallback())?
        .map_err(|error| {
            if tool == "create_record" && error == "parent goal was not found" {
                return GoalError::ParentMissing;
            }
            if error == "getRecord failed with HTTP 400 (RecordNotFound)"
                || error == "getRecord failed with HTTP 404 (RecordNotFound)"
            {
                GoalError::NotFound
            } else if error == "createRecord failed with HTTP 400 (RecordAlreadyExists)"
                || error == "createRecord failed with HTTP 409 (RecordAlreadyExists)"
            {
                GoalError::AlreadyExists
            } else if matches!(
                error.as_str(),
                "getSpace failed with HTTP 403 (ScopeMissingError)"
                    | "getRecord failed with HTTP 403 (ScopeMissingError)"
                    | "createRecord failed with HTTP 403 (ScopeMissingError)"
            ) {
                GoalError::ScopeDenied
            } else if dispatched.load(Ordering::Relaxed)
                && error
                    .strip_prefix("createRecord failed with HTTP ")
                    .and_then(|status| status.split_ascii_whitespace().next())
                    .is_some_and(|status| {
                        matches!(
                            status,
                            "400" | "401" | "403" | "404" | "409" | "422" | "429"
                        )
                    })
            {
                GoalError::CreateRejected
            } else {
                fallback()
            }
        })
    }

    fn link(&self, rkey: &str) -> String {
        format!(
            "{}/goals/{}/{}/{rkey}",
            self.origin, self.did, self.space_key
        )
    }

    pub(super) async fn get(&self, rkey: &str) -> Result<Value, GoalError> {
        let mut result = self.invoke("get_record", rkey, None).await?;
        let record = result
            .get("value")
            .filter(|value| value.is_object())
            .ok_or(GoalError::Unavailable)?;
        let version = URL_SAFE_NO_PAD.encode(fingerprint(&record.to_string()));
        result["version"] = json!(version);
        result["url"] = json!(self.link(rkey));
        Ok(result)
    }

    async fn create(&self, rkey: &str, record: Value) -> Result<Value, GoalError> {
        self.package
            .validate_record(GOAL, &record)
            .map_err(|_| GoalError::InvalidGoal)?;
        atrium_api::types::string::Tid::new(rkey.to_owned())
            .map_err(|_| GoalError::InvalidCreateKey)?;
        let _writes = self.writes.lock().await;
        let mut receipt = self.invoke("create_record", rkey, Some(record)).await?;
        receipt["url"] = json!(self.link(rkey));
        Ok(receipt)
    }

    pub(super) fn can_edit(&self) -> bool {
        self.editing
    }

    pub(super) async fn edit(
        &self,
        rkey: &str,
        version: &str,
        title: String,
    ) -> Result<Value, GoalError> {
        if !self.editing {
            return Err(GoalError::EditingUnavailable);
        }
        let _writes = self.writes.lock().await;
        let mut current = self.get(rkey).await?;
        if current["version"] != version {
            return Err(GoalError::Stale);
        }
        current["value"]["title"] = json!(title);
        self.invoke("update_record", rkey, Some(current["value"].take()))
            .await?;
        self.get(rkey).await
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GoalKey {
    rkey: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateGoal {
    rkey: String,
    record: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EditGoal {
    rkey: String,
    version: String,
    title: String,
}

#[derive(Clone)]
struct Goals {
    editing: bool,
}

impl ServerHandler for Goals {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_instructions("Use this private planner connector to create a goal or read it by exact key in the Space selected during sign-in.")
    }

    async fn list_tools(
        &self,
        _: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let tool = |name, description, input: Value, read_only| {
            Tool::new(
                name,
                description,
                Arc::new(input.as_object().unwrap().clone()),
            )
            .with_annotations(ToolAnnotations::new().read_only(read_only))
        };
        let mut tools = vec![
            tool(
                CREATE,
                "Validate and create one goal in the consented planner Space.",
                json!({
                    "type":"object","properties":{
                    "rkey":{"type":"string","description":"AT Protocol timestamp identifier (TID)"},
                    "record":{"type":"object",
                        "required":["$type","year","title","area","kind","horizon","status"],
                        "properties":{
                            "$type":{"const":GOAL},
                            "year":{"type":"integer","minimum":1,"maximum":9999},
                            "title":{"type":"string","maxLength":256},
                            "area":{"enum":["personal","recreation","workLearning","relationships","health","growth","financial","environment"]},
                            "kind":{"enum":["stretch","progress","maintain"]},
                            "horizon":{"enum":["annual","monthly","weekly"]},
                            "status":{"enum":["active","completed","paused","released"]},
                            "parentGoal":{"type":"string","maxLength":512},
                            "period":{"type":"string","maxLength":24}
                        }}
                },
                    "required":["rkey","record"],"additionalProperties":false
                }),
                false,
            ),
            tool(
                GET,
                "Read one goal by its exact key from the consented planner Space.",
                json!({
                    "type":"object","properties":{"rkey":{"type":"string"}},"required":["rkey"],"additionalProperties":false
                }),
                true,
            ),
        ];
        if self.editing {
            tools.push(tool(
                EDIT,
                "Edit only a goal title using the current version returned by get_goal.",
                json!({
                    "type":"object","properties":{"rkey":{"type":"string"},"version":{"type":"string"},"title":{"type":"string"}},
                    "required":["rkey","version","title"],"additionalProperties":false
                }),
                false,
            ));
        }
        Ok(ListToolsResult::with_all_items(tools))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let grant = context
            .extensions
            .get::<Parts>()
            .and_then(|parts| parts.extensions.get::<GoalGrant>())
            .ok_or_else(|| McpError::invalid_request("private goal consent required", None))?;
        let input = Value::Object(request.arguments.unwrap_or_default());
        let result = match request.name.as_ref() {
            CREATE => {
                let args: CreateGoal = serde_json::from_value(input).map_err(|_| {
                    McpError::invalid_params("expected a goal key and record", None)
                })?;
                grant.create(&args.rkey, args.record).await
            }
            GET => {
                let args: GoalKey = serde_json::from_value(input)
                    .map_err(|_| McpError::invalid_params("expected a goal key", None))?;
                grant.get(&args.rkey).await
            }
            EDIT => {
                let args: EditGoal = serde_json::from_value(input).map_err(|_| {
                    McpError::invalid_params("expected a goal key, current version and title", None)
                })?;
                grant.edit(&args.rkey, &args.version, args.title).await
            }
            _ => return Err(McpError::invalid_params("unknown private goal tool", None)),
        };
        let message = match result {
            Ok(value) => return Ok(CallToolResult::structured(value).into()),
            Err(GoalError::EditingUnavailable) => {
                "Title editing requires conditional Space writes."
            }
            Err(GoalError::Stale) => {
                "The goal changed. Read its current version before editing again."
            }
            Err(GoalError::InvalidGoal) => {
                "Invalid goal. Supply the planner $type, year, title, area, kind, horizon, and status from the tool schema. No write was attempted."
            }
            Err(GoalError::InvalidCreateKey) => {
                "New goals require an AT Protocol TID record key. No write was attempted."
            }
            Err(GoalError::NotFound) => {
                "No goal was found at that exact key in the consented Space."
            }
            Err(GoalError::AlreadyExists) => {
                "A record already exists at that key. Read the exact key before considering another write."
            }
            Err(GoalError::ScopeDenied) => {
                "The PDS denied access under this connector’s grant. Check the disposable Space permission before proceeding."
            }
            Err(GoalError::CreatePreflight) => {
                "Goal creation failed a parent or Space preflight check. No write was attempted."
            }
            Err(GoalError::ParentMissing) => {
                "The parent goal was not found in the consented Space. No write was attempted."
            }
            Err(GoalError::CreateRejected) => "The PDS rejected the goal create.",
            Err(GoalError::CreateUncertain) => {
                "The goal operation failed. After an uncertain create, check its key before retrying."
            }
            Err(GoalError::Unavailable) => {
                "The goal operation failed. The goal’s current state could not be verified."
            }
        };
        Ok(CallToolResult::error(vec![ContentBlock::text(message)]).into())
    }
}

pub(super) fn router(resource: &Url, editing: bool) -> Router {
    let host = resource[url::Position::BeforeHost..url::Position::AfterPort].to_owned();
    let config = StreamableHttpServerConfig::default()
        .with_allowed_hosts([host])
        .enforce_origin_validation()
        .with_legacy_session_mode(false)
        .with_json_response(true);
    let transport = StreamableHttpService::new(
        move || Ok(Goals { editing }),
        Arc::new(NeverSessionManager::default()),
        config,
    );
    Router::new().route_service(MCP_PATH, transport)
}
