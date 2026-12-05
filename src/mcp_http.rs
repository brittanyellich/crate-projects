use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, Request, State},
    http::{StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use rmcp::{
    ServerHandler,
    transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
    },
};
use subtle::ConstantTimeEq;

pub(crate) fn configured_token() -> Result<[u8; 64], String> {
    let token = std::env::var("SPACE_TEMPLATES_MCP_TOKEN")
        .map_err(|_| "set SPACE_TEMPLATES_MCP_TOKEN to a fresh 64-character hex token")?;
    let token: [u8; 64] = token
        .into_bytes()
        .try_into()
        .map_err(|_| "SPACE_TEMPLATES_MCP_TOKEN must have 64 hex characters")?;
    if !token.iter().all(u8::is_ascii_hexdigit) {
        return Err("SPACE_TEMPLATES_MCP_TOKEN must have 64 hex characters".into());
    }
    Ok(token)
}

pub(crate) fn router(server: impl ServerHandler + Clone, token: [u8; 64]) -> Router {
    let config = StreamableHttpServerConfig::default()
        .with_allowed_hosts(["127.0.0.1"])
        .enforce_origin_validation();
    let transport = StreamableHttpService::new(
        move || Ok(server.clone()),
        Arc::new(LocalSessionManager::default()),
        config,
    );
    Router::new()
        .route_service("/mcp", transport)
        .layer(middleware::from_fn_with_state(token, authorize))
}

async fn authorize(State(token): State<[u8; 64]>, request: Request, next: Next) -> Response {
    let mut auth = request.headers().get_all(header::AUTHORIZATION).iter();
    let candidate = auth
        .next()
        .and_then(|value| value.as_bytes().strip_prefix(b"Bearer "));
    if auth.next().is_some() || !candidate.is_some_and(|value| bool::from(token.ct_eq(value))) {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
        )
            .into_response();
    }
    next.run(request).await
}

pub(crate) fn realign_router<X>(
    server: crate::mcp_account::AccountServer<X>,
    token: [u8; 64],
) -> Router
where
    X: atrium_xrpc::XrpcClient + Send + Sync + 'static,
{
    let api = Router::new()
        .route(
            "/realign/api",
            get(
                |State(server): State<crate::mcp_account::AccountServer<X>>| async move {
                    server.realign_load().await
                },
            )
            .put(
                |State(server): State<crate::mcp_account::AccountServer<X>>,
                 Json(input): Json<crate::mcp_account::SaveDraft>| async move {
                    server.realign_save(input).await
                },
            ),
        )
        .route(
            "/realign/api/install",
            post(
                |State(server): State<crate::mcp_account::AccountServer<X>>| async move {
                    server.realign_install().await
                },
            ),
        )
        .route(
            "/realign/api/import",
            post(
                |State(server): State<crate::mcp_account::AccountServer<X>>,
                 Json(state): Json<serde_json::Value>| async move {
                    server.realign_import(state).await
                },
            ),
        )
        .route(
            "/realign/api/weekly-review",
            post(
                |State(server): State<crate::mcp_account::AccountServer<X>>,
                 Json(input): Json<crate::mcp_account::WeeklyReview>| async move {
                    server.save_weekly_review(input).await
                },
            ),
        )
        .route(
            "/realign/api/weekly-review/{period}",
            get(
                |State(server): State<crate::mcp_account::AccountServer<X>>,
                 Path(period): Path<String>| async move {
                    server.load_weekly_reviews(&period).await
                },
            ),
        )
        .route(
            "/planner/api/daily/{period}",
            get(
                |State(server): State<crate::mcp_account::AccountServer<X>>,
                 Path(period): Path<String>| async move {
                    server.load_daily_context(&period).await
                },
            ),
        )
        .route(
            "/planner/api/daily",
            post(
                |State(server): State<crate::mcp_account::AccountServer<X>>,
                 Json(change): Json<crate::mcp_account::DailyChange>| async move {
                    server.save_daily_change(change).await
                },
            ),
        )
        .route(
            "/planner/api/home/{day}/{week}/{closed}",
            get(
                |State(server): State<crate::mcp_account::AccountServer<X>>,
                 Path((day, week, closed)): Path<(String, String, String)>| async move {
                    server.load_home(&day, &week, &closed).await
                },
            ),
        )
        .route(
            "/planner/api/review/{rhythm}/{period}",
            get(
                |State(server): State<crate::mcp_account::AccountServer<X>>,
                 Path((rhythm, period)): Path<(String, String)>| async move {
                    server.load_period_review(&rhythm, &period).await
                },
            ),
        )
        .route(
            "/planner/api/review",
            post(
                |State(server): State<crate::mcp_account::AccountServer<X>>,
                 Json(input): Json<crate::mcp_account::PeriodReview>| async move {
                    server.save_period_review(input).await
                },
            ),
        )
        .route(
            "/planner/api/plan/{rhythm}/{period}",
            get(
                |State(server): State<crate::mcp_account::AccountServer<X>>,
                 Path((rhythm, period)): Path<(String, String)>| async move {
                    server.load_period_plan(&rhythm, &period).await
                },
            ),
        )
        .route(
            "/planner/api/plan",
            post(
                |State(server): State<crate::mcp_account::AccountServer<X>>,
                 Json(input): Json<crate::mcp_account::PeriodGoal>| async move {
                    server.save_period_goal(input).await
                },
            ),
        )
        .route(
            "/planner/api/review/compass",
            post(
                |State(server): State<crate::mcp_account::AccountServer<X>>,
                 Json(input): Json<crate::mcp_account::CompassReview>| async move {
                    server.save_review_compass(input).await
                },
            ),
        )
        .route(
            "/planner/api/review/goal",
            post(
                |State(server): State<crate::mcp_account::AccountServer<X>>,
                 Json(input): Json<crate::mcp_account::GoalOutcome>| async move {
                    server.save_goal_outcome(input).await
                },
            ),
        )
        .route(
            "/planner/api/routine",
            post(
                |State(server): State<crate::mcp_account::AccountServer<X>>,
                 Json(input): Json<crate::mcp_account::RoutineTick>| async move {
                    server.save_routine_tick(input).await
                },
            ),
        )
        .route(
            "/realign/api/finish",
            post(
                |State(server): State<crate::mcp_account::AccountServer<X>>,
                 Json(input): Json<crate::mcp_account::FinishRealign>| async move {
                    server.finish_realign(input).await
                },
            ),
        )
        .with_state(server)
        .layer(middleware::from_fn_with_state(token, authorize))
        .layer(middleware::from_fn(realign_request));
    Router::new().route("/home", get(|| async {
        ([
            (header::CACHE_CONTROL, "no-store"),
            (header::CONTENT_SECURITY_POLICY, "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"),
        ], Html(include_str!("../web/planner-home.html")))
    })).route("/planner/assets/{file}", get(|Path(file): Path<String>| async move {
        let (kind, bytes): (&str, &[u8]) = match file.as_str() {
            "header.js" => ("text/javascript; charset=utf-8", include_bytes!("../web/planner-header.js")),
            "header.css" => ("text/css; charset=utf-8", include_bytes!("../web/planner-header.css")),
            "tasks.js" => ("text/javascript; charset=utf-8", include_bytes!("../web/planner-tasks.js")),
            "calendar.js" => ("text/javascript; charset=utf-8", include_bytes!("../web/planner-calendar.js")),
            "calendar.css" => ("text/css; charset=utf-8", include_bytes!("../web/planner-calendar.css")),
            "logo.svg" => ("image/svg+xml", include_bytes!("../web/weekly/logo.svg")),
            "fraunces.woff2" => ("font/woff2", include_bytes!("../web/weekly/fraunces.woff2")),
            "plus-jakarta-sans.woff2" => ("font/woff2", include_bytes!("../web/weekly/plus-jakarta-sans.woff2")),
            _ => return StatusCode::NOT_FOUND.into_response(),
        };
        ([(header::CONTENT_TYPE, kind)], bytes).into_response()
    })).route("/today", get(|| async {
        ([
            (header::CACHE_CONTROL, "no-store"),
            (header::CONTENT_SECURITY_POLICY, "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"),
        ], Html(include_str!("../web/today.html")))
    })).route("/plan", get(|| async {
        ([
            (header::CACHE_CONTROL, "no-store"),
            (header::CONTENT_SECURITY_POLICY, "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"),
        ], Html(include_str!("../web/planner-plan.html")))
    })).route("/review", get(|| async {
        ([
            (header::CACHE_CONTROL, "no-store"),
            (header::CONTENT_SECURITY_POLICY, "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"),
        ], Html(include_str!("../web/planner-review.html")))
    })).route("/realign", get(|| async {
        ([
            (header::CACHE_CONTROL, "no-store"),
            (header::CONTENT_SECURITY_POLICY, "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"),
        ], Html(include_str!("../web/realign.html")))
    })).merge(api)
}

async fn realign_request(request: Request, next: Next) -> Response {
    let host = request
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok());
    let Some(host) = host.filter(|host| {
        host.strip_prefix("127.0.0.1:")
            .is_some_and(|port| port.parse::<u16>().is_ok())
    }) else {
        return StatusCode::FORBIDDEN.into_response();
    };
    if request
        .headers()
        .get(header::ORIGIN)
        .is_some_and(|origin| origin.as_bytes() != format!("http://{host}").as_bytes())
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let mut response = next.run(request).await;
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}

pub(crate) async fn run<X>(
    server: crate::mcp_account::AccountServer<X>,
    token: [u8; 64],
) -> Result<(), String>
where
    X: atrium_xrpc::XrpcClient + Send + Sync + 'static,
{
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|error| error.to_string())?;
    eprintln!(
        "MCP endpoint http://{}/mcp",
        listener.local_addr().map_err(|error| error.to_string())?
    );
    eprintln!(
        "Planner Home http://{}/home",
        listener.local_addr().map_err(|error| error.to_string())?
    );
    eprintln!(
        "Realign page http://{}/realign",
        listener.local_addr().map_err(|error| error.to_string())?
    );
    axum::serve(
        listener,
        router(server.clone(), token).merge(realign_router(server, token)),
    )
    .await
    .map_err(|error| error.to_string())
}
