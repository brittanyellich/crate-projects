//! Dedicated connector grant. The account server is an implementation detail.
use super::*;

use axum::http::request::Parts;
use rmcp::{
    ErrorData as McpError, RoleServer, ServerHandler,
    model::{
        CallToolRequestParams, CallToolResponse, ListToolsResult, PaginatedRequestParams,
        ServerCapabilities, ServerConfig,
    },
    service::RequestContext,
    transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService, session::never::NeverSessionManager,
    },
};

pub(super) const SCOPE: &str = "planner:rhythms";
const TOOLS: &[&str] = &[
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
];

type ToolResult<T> = Pin<Box<dyn Future<Output = Result<T, McpError>> + Send>>;
type List = Arc<dyn Fn(RequestContext<RoleServer>) -> ToolResult<ListToolsResult> + Send + Sync>;
type Call = Arc<
    dyn Fn(CallToolRequestParams, RequestContext<RoleServer>) -> ToolResult<CallToolResponse>
        + Send
        + Sync,
>;

#[derive(Clone)]
pub(super) struct AgentGrant {
    list: List,
    call: Call,
}

impl AgentGrant {
    pub(super) fn new<X>(account: crate::mcp_account::AccountServer<X>) -> Self
    where
        X: atrium_xrpc::XrpcClient + Send + Sync + 'static,
    {
        let listing = account.clone();
        Self {
            list: Arc::new(move |context| {
                let account = listing.clone();
                Box::pin(async move {
                    let mut result = account.list_tools(None, context).await?;
                    result
                        .tools
                        .retain(|tool| TOOLS.contains(&tool.name.as_ref()));
                    Ok(result)
                })
            }),
            call: Arc::new(move |request, context| {
                let account = account.clone();
                Box::pin(async move { account.call_tool(request, context).await })
            }),
        }
    }
}

fn grant(context: &RequestContext<RoleServer>) -> Result<&AgentGrant, McpError> {
    context
        .extensions
        .get::<Parts>()
        .and_then(|parts| parts.extensions.get::<AgentGrant>())
        .ok_or_else(|| McpError::invalid_request("Planner rhythms consent required", None))
}

#[derive(Clone)]
struct RhythmTools;

impl ServerHandler for RhythmTools {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
    }

    async fn list_tools(
        &self,
        _: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let list = grant(&context)?.list.clone();
        list(context).await
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        if !TOOLS.contains(&request.name.as_ref()) {
            return Err(McpError::invalid_params(
                "unknown Planner rhythms tool",
                None,
            ));
        }
        let dispatch = grant(&context)?.call.clone();
        dispatch(request, context).await
    }
}

pub(super) fn router(resource: &Url) -> Router {
    let host = resource[url::Position::BeforeHost..url::Position::AfterPort].to_owned();
    let config = StreamableHttpServerConfig::default()
        .with_allowed_hosts([host])
        .enforce_origin_validation()
        .with_legacy_session_mode(false)
        .with_json_response(true);
    Router::new().route_service(
        MCP_PATH,
        StreamableHttpService::new(
            || Ok(RhythmTools),
            Arc::new(NeverSessionManager::default()),
            config,
        ),
    )
}
