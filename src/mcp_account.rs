use std::{collections::BTreeSet, path::Path, sync::Arc};

use atrium_xrpc::XrpcClient;
use rmcp::{
    ErrorData as McpError, RoleServer, ServerHandler, ServiceExt,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, GetPromptRequestParams,
        GetPromptResponse, ListPromptsResult, ListResourcesResult, ListToolsResult,
        PaginatedRequestParams, ReadResourceRequestParams, ReadResourceResponse, ServerConfig,
        Tool, ToolAnnotations,
    },
    service::RequestContext,
};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use crate_projects::{
    TemplatePackage,
    personal::{PersonalSpace, RecordWrite, WriteAction},
    planner::{self, Backup},
};

use crate::{dev_cli, mcp::Catalog};

mod calendar;
mod daily_ui;

mod planner_tools;
mod realign_ui;
pub(crate) use daily_ui::{DailyChange, RoutineTick};
pub(crate) use realign_ui::{
    CompassReview, FinishRealign, GoalOutcome, PeriodGoal, PeriodReview, SaveDraft, WeeklyReview,
};

const MAX_EXPORT_BYTES: usize = 8 * 1024 * 1024;
const MAX_EXPORT_PAGES: usize = 100;

#[derive(Clone, Copy, PartialEq, Eq)]
enum FreshInstall {
    Pending,
    Installed,
    Failed,
}

struct Account<X> {
    catalog: Catalog,
    package: Arc<TemplatePackage>,
    did: String,
    space_key: String,
    write_collections: BTreeSet<String>,
    pds: X,
    fresh_install: Option<tokio::sync::Mutex<FreshInstall>>,
    realign_writes: tokio::sync::Mutex<()>,
}

pub(crate) struct AccountServer<X>(Arc<Account<X>>);

impl<X> Clone for AccountServer<X> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<X: XrpcClient + Send + Sync + 'static> AccountServer<X> {
    pub(crate) fn from_package(
        package: impl Into<Arc<TemplatePackage>>,
        did: String,
        write_collections: BTreeSet<String>,
        pds: X,
        fresh: bool,
    ) -> Result<Self, String> {
        Self::from_package_at(package, did, "self".into(), write_collections, pds, fresh)
    }

    pub(crate) fn from_package_at(
        package: impl Into<Arc<TemplatePackage>>,
        did: String,
        space_key: String,
        write_collections: BTreeSet<String>,
        pds: X,
        fresh: bool,
    ) -> Result<Self, String> {
        let package = package.into();
        PersonalSpace::with_key(&package, &did, &space_key)?;
        let mut catalog = Catalog::default();
        catalog.add_package(&package)?;
        Ok(Self(Arc::new(Account {
            catalog,
            package,
            did,
            space_key,
            write_collections,
            pds,
            fresh_install: fresh.then(|| tokio::sync::Mutex::new(FreshInstall::Pending)),
            realign_writes: tokio::sync::Mutex::new(()),
        })))
    }

    fn personal(&self, id: &str) -> Result<PersonalSpace<'_>, String> {
        if id != self.0.package.manifest().id {
            return Err("template is outside this account session".into());
        }
        PersonalSpace::with_key(&self.0.package, &self.0.did, &self.0.space_key)
    }

    async fn export(&self, space: &PersonalSpace<'_>) -> Result<Value, String> {
        space.check_installed(&self.0.pds).await?;
        let mut collections = serde_json::Map::new();
        let mut bytes = 0usize;
        for collection in self.0.package.manifest().collections.keys() {
            let rows = self
                .export_collection(space, collection, None, &mut bytes)
                .await?;
            collections.insert(collection.clone(), Value::Array(rows));
        }
        Ok(
            json!({"formatVersion": 1, "space": space.uri(), "template": self.0.package.manifest().id, "collections": collections}),
        )
    }

    async fn export_collection(
        &self,
        space: &PersonalSpace<'_>,
        collection: &str,
        filter: Option<(&str, &Value)>,
        bytes: &mut usize,
    ) -> Result<Vec<Value>, String> {
        let mut rows = Vec::new();
        let mut seen = BTreeSet::new();
        let mut cursor = None;
        loop {
            let page = match space
                .list(&self.0.pds, collection, cursor.as_deref(), filter)
                .await
            {
                Ok(page) => page,
                Err(error) if cursor.is_none() && error.ends_with("(RepoNotFound)") => break,
                Err(error) => return Err(error),
            };
            let next_cursor = match page.get("cursor") {
                None | Some(Value::Null) => None,
                Some(Value::String(cursor)) if !cursor.is_empty() => Some(cursor.clone()),
                _ => return Err("PDS returned an invalid export cursor".into()),
            };
            let Some(records) = page["records"].as_array() else {
                return Err("PDS returned an invalid export page".into());
            };
            for record in records {
                let key = record["rkey"]
                    .as_str()
                    .ok_or("PDS omitted an export record key")?;
                let value = record
                    .get("value")
                    .ok_or("PDS omitted an export record value")?;
                if value["$type"].as_str() != Some(collection) {
                    return Err("PDS returned an export record outside its collection".into());
                }
                let row = json!({"rkey": key, "value": value});
                *bytes += serde_json::to_vec(&row)
                    .map_err(|_| "could not encode export record")?
                    .len()
                    + 1;
                if *bytes > MAX_EXPORT_BYTES {
                    return Err("export exceeds the 8 MiB record limit".into());
                }
                rows.push(row);
            }
            let Some(next) = next_cursor else {
                break;
            };
            if seen.len() + 1 >= MAX_EXPORT_PAGES || !seen.insert(next.clone()) {
                return Err("export could not finish within pagination limits".into());
            }
            cursor = Some(next);
        }
        Ok(rows)
    }

    fn require_write(&self, collection: &str) -> Result<(), String> {
        if !self.0.write_collections.contains(collection) {
            return Err("collection is outside this session's write consent".into());
        }
        Ok(())
    }

    async fn existing(
        &self,
        space: &PersonalSpace<'_>,
        collection: &str,
        key: &str,
    ) -> Result<Option<Value>, String> {
        match space.get(&self.0.pds, collection, key).await {
            Ok(record) => record
                .get("value")
                .cloned()
                .map(Some)
                .ok_or("PDS omitted a record value".into()),
            Err(error)
                if error.ends_with("(RecordNotFound)") || error.ends_with("(RepoNotFound)") =>
            {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    async fn require_record_access(&self) -> Result<(), String> {
        if let Some(state) = &self.0.fresh_install
            && *state.lock().await != FreshInstall::Installed
        {
            return Err(
                "fresh-space mode requires a successful new install before accessing records"
                    .into(),
            );
        }
        Ok(())
    }

    pub(crate) async fn create_record(
        &self,
        arguments: Option<serde_json::Map<String, Value>>,
        on_dispatch: impl FnOnce(),
    ) -> Result<Value, String> {
        self.require_record_access().await?;
        let args: CreateArgs = parse(arguments)?;
        let space = self.personal(&args.id)?;
        self.require_write(&args.collection)?;
        self.validate_planner_record(&space, &args.collection, args.rkey.as_deref(), &args.record)
            .await?;
        space
            .write_with_dispatch(
                &self.0.pds,
                RecordWrite {
                    action: WriteAction::Create,
                    collection: &args.collection,
                    key: args.rkey.as_deref(),
                    value: &args.record,
                },
                on_dispatch,
            )
            .await
    }

    async fn planner_context(
        &self,
        id: &str,
        rhythm: &str,
        period: &str,
        fresh_compass: Option<&str>,
    ) -> Result<Value, String> {
        let space = self.personal(id)?;
        if self.0.package.manifest().space_type != planner::SPACE_TYPE {
            return Err("ritual contexts require the planner template".into());
        }
        let backup = Backup::parse(self.export(&space).await?, &self.0.package)?;
        backup.context(rhythm, period, fresh_compass)
    }

    pub(crate) async fn account_tool(
        &self,
        name: &str,
        arguments: Option<serde_json::Map<String, Value>>,
    ) -> Result<Value, String> {
        if self.0.write_collections.is_empty()
            && matches!(
                name,
                "install_template" | "create_record" | "update_record" | "import_space"
            )
        {
            return Err("this session only has consent to read the personal Space".into());
        }
        if !matches!(name, "install_template" | "create_record") {
            self.require_record_access().await?;
        }
        match name {
            "install_template" => {
                let args: TemplateArgs = parse(arguments)?;
                let space = self.personal(&args.id)?;
                let receipt = if let Some(state) = &self.0.fresh_install {
                    let mut state = state.lock().await;
                    if *state != FreshInstall::Pending {
                        return Err("fresh-space installation has already been attempted".into());
                    }
                    *state = FreshInstall::Failed;
                    let receipt = space.install_fresh(&self.0.pds).await?;
                    *state = FreshInstall::Installed;
                    receipt
                } else {
                    space.install(&self.0.pds).await?
                };
                serde_json::to_value(receipt)
                    .map_err(|_| "could not encode the verified install receipt".into())
            }
            "create_record" => self.create_record(arguments, || {}).await,
            "get_record" => {
                let args: GetArgs = parse(arguments)?;
                let space = self.personal(&args.id)?;
                space.get(&self.0.pds, &args.collection, &args.rkey).await
            }
            "update_record" => {
                let args: CreateArgs = parse(arguments)?;
                let space = self.personal(&args.id)?;
                self.require_write(&args.collection)?;
                if args.collection != planner::GOAL {
                    return Err("only planner goals can be updated through this tool".into());
                }
                let key = args.rkey.as_deref().ok_or("update requires a record key")?;
                self.validate_planner_record(&space, &args.collection, Some(key), &args.record)
                    .await?;
                let old = self
                    .existing(&space, &args.collection, key)
                    .await?
                    .ok_or("goal was not found")?;
                for field in ["year", "period", "horizon", "area", "parentGoal"] {
                    if old[field] != args.record[field] {
                        return Err(format!("goal update cannot change {field}"));
                    }
                }
                space
                    .write(
                        &self.0.pds,
                        RecordWrite {
                            action: WriteAction::Update,
                            collection: &args.collection,
                            key: Some(key),
                            value: &args.record,
                        },
                    )
                    .await
            }
            "export_space" => {
                let args: ExportArgs = parse(arguments)?;
                let space = self.personal(&args.id)?;
                let backup = self.export(&space).await?;
                match args.format.as_deref() {
                    None | Some("json") => Ok(backup),
                    Some("markdown") => {
                        Ok(json!({"markdown":Backup::parse(backup, &self.0.package)?.markdown()}))
                    }
                    _ => Err("export format must be json or markdown".into()),
                }
            }
            "import_space" => {
                let args: ImportArgs = parse(arguments)?;
                let space = self.personal(&args.id)?;
                self.import(&space, args.backup).await
            }
            "planner_load_plan" | "planner_load_review" => {
                let input: PeriodContextArgs = parse(arguments)?;
                let result = if name == "planner_load_plan" {
                    self.load_period_plan(&input.rhythm, &input.period).await
                } else {
                    self.load_period_review(&input.rhythm, &input.period).await
                };
                planner_ui_result(result)
            }
            "planner_home" => {
                let input: HomeContextArgs = parse(arguments)?;
                planner_ui_result(self.load_home(&input.day, &input.week, &input.closed).await)
            }
            "planner_list_weekly_reviews" => {
                let input: DailyContextArgs = parse(arguments)?;
                planner_ui_result(self.load_weekly_reviews(&input.period).await)
            }
            "planner_save_weekly_review" => {
                let input = parse(arguments)?;
                planner_ui_result(self.save_weekly_review(input).await)
            }
            "planner_save_review_compass" => {
                let input = parse(arguments)?;
                planner_ui_result(self.save_review_compass(input).await)
            }
            "planner_save_goal_outcome" => {
                let input = parse(arguments)?;
                planner_ui_result(self.save_goal_outcome(input).await)
            }
            "planner_realign_load" => planner_ui_result(self.realign_load().await),
            "planner_realign_save" => {
                let input = parse(arguments)?;
                planner_ui_result(self.realign_save(input).await)
            }
            "planner_realign_finish" => {
                let input = parse(arguments)?;
                planner_ui_result(self.finish_realign(input).await)
            }
            "planner_routine_tick" => {
                let args = parse(arguments)?;
                self.save_routine_tick(args)
                    .await
                    .map(|axum::Json(value)| value)
                    .map_err(|(_, axum::Json(error))| {
                        error["error"]
                            .as_str()
                            .unwrap_or("Could not save the routine check.")
                            .to_owned()
                    })
            }
            "planner_calendar_set" => {
                let args = parse(arguments)?;
                self.set_calendar(args).await
            }
            "planner_save_daily_change" => {
                let input = parse(arguments)?;
                self.save_daily_change(input)
                    .await
                    .map(|axum::Json(value)| value)
                    .map_err(|(_, axum::Json(error))| {
                        error["error"]
                            .as_str()
                            .unwrap_or("Could not save the daily change.")
                            .to_owned()
                    })
            }
            "planner_save_period_goal" => {
                let input = parse(arguments)?;
                self.save_period_goal(input)
                    .await
                    .map(|axum::Json(value)| value)
                    .map_err(|(_, axum::Json(error))| {
                        error["error"]
                            .as_str()
                            .unwrap_or("Could not save the plan goal.")
                            .to_owned()
                    })
            }
            "planner_save_period_review" => {
                let input = parse(arguments)?;
                self.save_period_review(input)
                    .await
                    .map(|axum::Json(value)| value)
                    .map_err(|(_, axum::Json(error))| {
                        error["error"]
                            .as_str()
                            .unwrap_or("Could not save the period review.")
                            .to_owned()
                    })
            }
            "planner_daily_context" => {
                let args: DailyContextArgs = parse(arguments)?;
                self.load_daily_context(&args.period)
                    .await
                    .map(|axum::Json(value)| value)
                    .map_err(|(_, axum::Json(error))| {
                        error["error"]
                            .as_str()
                            .unwrap_or("Could not load context.")
                            .to_owned()
                    })
            }
            "planner_context" => {
                let args: ContextArgs = parse(arguments)?;
                self.planner_context(
                    &args.id,
                    &args.ritual,
                    &args.period,
                    args.fresh_compass.as_deref(),
                )
                .await
            }
            _ => Err("unknown account tool".into()),
        }
    }
}

fn planner_ui_result(
    result: Result<axum::Json<Value>, (axum::http::StatusCode, axum::Json<Value>)>,
) -> Result<Value, String> {
    result
        .map(|axum::Json(value)| value)
        .map_err(|(_, axum::Json(error))| {
            error["error"]
                .as_str()
                .unwrap_or("Planner request failed.")
                .to_owned()
        })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PeriodContextArgs {
    rhythm: String,
    period: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HomeContextArgs {
    day: String,
    week: String,
    closed: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TemplateArgs {
    id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateArgs {
    id: String,
    collection: String,
    rkey: Option<String>,
    record: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GetArgs {
    id: String,
    collection: String,
    rkey: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportArgs {
    id: String,
    format: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportArgs {
    id: String,
    backup: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DailyContextArgs {
    period: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ContextArgs {
    id: String,
    ritual: String,
    period: String,
    fresh_compass: Option<String>,
}

fn parse<T: DeserializeOwned>(
    arguments: Option<serde_json::Map<String, Value>>,
) -> Result<T, String> {
    serde_json::from_value(Value::Object(arguments.unwrap_or_default()))
        .map_err(|_| "invalid tool arguments".into())
}

impl<X: XrpcClient + Send + Sync + 'static> ServerHandler for AccountServer<X> {
    fn get_info(&self) -> ServerConfig {
        self.0
            .catalog
            .get_info()
            .with_instructions(include_str!("../docs/mcp-account-guide.md"))
    }

    async fn list_tools(
        &self,
        request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let mut result = self.0.catalog.list_tools(request, context).await?;
        let template = json!({"type":"object","properties":{"id":{"type":"string"}},"required":["id"],"additionalProperties":false});
        let record = json!({"type":"object","properties":{"id":{"type":"string"},"collection":{"type":"string"},"rkey":{"type":"string"},"record":{"type":"object"}},"required":["id","collection","record"],"additionalProperties":false});
        let keyed = json!({"type":"object","properties":{"id":{"type":"string"},"collection":{"type":"string"},"rkey":{"type":"string"}},"required":["id","collection","rkey"],"additionalProperties":false});
        let mut updated = record.clone();
        updated["required"]
            .as_array_mut()
            .expect("required array")
            .push(json!("rkey"));
        let export = json!({"type":"object","properties":{"id":{"type":"string"},"format":{"enum":["json","markdown"]}},"required":["id"],"additionalProperties":false});
        let import = json!({"type":"object","properties":{"id":{"type":"string"},"backup":{"type":"object"}},"required":["id","backup"],"additionalProperties":false});
        let context = json!({"type":"object","properties":{"id":{"type":"string"},"ritual":{"enum":["annual-realign","annual-review","weekly-review","weekly-plan","monthly-goals","monthly-review","monthly-plan","quarterly-compass","quarterly-review","quarterly-plan"]},"period":{"type":"string"},"freshCompass":{"type":"string"}},"required":["id","ritual","period"],"additionalProperties":false});
        let tool = |name, description, schema: &Value, read_only| {
            Tool::new(
                name,
                description,
                Arc::new(schema.as_object().expect("object schema").clone()),
            )
            .with_annotations(ToolAnnotations::new().read_only(read_only))
        };
        let account_tools = [
            tool(
                "install_template",
                "Install or reuse the consented personal template space.",
                &template,
                false,
            ),
            tool(
                "create_record",
                "Validate and create a record in the consented collection.",
                &record,
                false,
            ),
            tool(
                "get_record",
                "Read a record by declared collection and key.",
                &keyed,
                true,
            ),
            tool(
                "update_record",
                "Update a consented planner goal without changing its links.",
                &updated,
                false,
            ),
            tool(
                "export_space",
                "Return a scoped JSON or Markdown backup.",
                &export,
                true,
            ),
            tool(
                "import_space",
                "Restore same-space JSON record keys without overwriting records.",
                &import,
                false,
            ),
            tool(
                "planner_context",
                "Read the selected planner ritual context and any annual progress.",
                &context,
                true,
            ),
        ];
        if self.0.package.manifest().space_type == planner::SPACE_TYPE {
            if self.0.write_collections.contains(planner::CALENDAR_DAY) {
                result.tools.push(tool(
                    "planner_calendar_set",
                    "Save the agent-supplied calendar for one local date in the Planner Space. Call once per date to populate a week. Replaces the supplied events for that date; an empty list clears them. Manual schedule items and focus blocks are preserved.",
                    &calendar::input_schema(),
                    false,
                ));
            }
            if self
                .0
                .write_collections
                .contains("social.crate.planner.routineLog")
            {
                result.tools.push(tool(
                    "planner_routine_tick",
                    "Mark a routine done or undone for a local date. Include the previous value when updating.",
                    &json!({"type":"object","properties":{"date":{"type":"string"},"routine":{"type":"string"},
                        "previous":{"type":"boolean"},"completed":{"type":"boolean"}},
                        "required":["date","routine","completed"],"additionalProperties":false}),
                    false,
                ));
            }
            let writes = &self.0.write_collections;
            result.tools.push(tool("planner_home", "Read the Home dashboard for a local day, current ISO week, and last closed ISO week.", &json!({"type":"object","properties":{"day":{"type":"string"},"week":{"type":"string"},"closed":{"type":"string"}},"required":["day","week","closed"],"additionalProperties":false}), true));
            result.tools.push(tool("planner_list_weekly_reviews", "List saved weekly reflections.", &json!({"type":"object","properties":{"period":{"type":"string"}},"required":["period"],"additionalProperties":false}), true));
            if writes.contains(planner::REFLECTION) {
                result.tools.push(tool("planner_save_weekly_review", "Save a weekly review with optional selected wins and snapshot statistics.", &json!({"type":"object","properties":{"period":{"type":"string"},"wins":{"type":"string"},"worked":{"type":"string"},"challenges":{"type":"string"},"lessons":{"type":"string"},"adjustments":{"type":"string"},"selected_wins":{"type":"array","items":{"type":"object"}},"snapshot_stats":{"type":"object"}},"required":["period","wins","worked","challenges","lessons","adjustments"],"additionalProperties":false}), false));
            }
            if writes.contains(planner::COMPASS) {
                result.tools.push(tool("planner_save_review_compass", "Save Compass scores for a quarterly or annual review.", &json!({"type":"object","properties":{"rhythm":{"type":"string"},"period":{"type":"string"},"scores":{"type":"object"}},"required":["rhythm","period","scores"],"additionalProperties":false}), false));
            }
            if writes.contains(planner::GOAL) {
                result.tools.push(tool("planner_save_goal_outcome", "Apply a review decision to the last observed goal record.", &json!({"type":"object","properties":{"rhythm":{"type":"string"},"period":{"type":"string"},"key":{"type":"string"},"previous":{"type":"object"},"decision":{"type":"string"}},"required":["rhythm","period","key","previous","decision"],"additionalProperties":false}), false));
            }
            result.tools.push(tool("planner_realign_load", "Read the Realign draft and current revision.", &json!({"type":"object","properties":{},"required":[],"additionalProperties":false}), true));
            if writes.contains(crate_projects::realign::DRAFT) {
                result.tools.push(tool("planner_realign_save", "Save a Realign draft using the last observed revision.", &json!({"type":"object","properties":{"state":{"type":"object"},"revision":{"type":["string","null"]}},"required":["state"],"additionalProperties":false}), false));
            }
            if writes.contains(crate_projects::realign::DRAFT) {
                result.tools.push(tool("planner_realign_finish", "Finalize the exact Realign draft revision into Planner records.", &json!({"type":"object","properties":{"revision":{"type":"string"}},"required":["revision"],"additionalProperties":false}), false));
            }
            for (name, description, rhythms) in [
                (
                    "planner_load_plan",
                    "Read the selected plan and eligible goals.",
                    &[
                        "weekly-plan",
                        "monthly-plan",
                        "quarterly-plan",
                        "annual-plan",
                    ][..],
                ),
                (
                    "planner_load_review",
                    "Read look-back evidence, outcomes, and saved reviews.",
                    &["monthly-review", "quarterly-review", "annual-review"][..],
                ),
            ] {
                result.tools.push(tool(name, description,
                    &json!({"type":"object","properties":{"rhythm":{"enum":rhythms},"period":{"type":"string"}},
                        "required":["rhythm","period"],"additionalProperties":false}), true));
            }
            let daily: Vec<_> = [
                planner::DAY,
                planner::TASK,
                planner::MEETING_NOTE,
                planner::CALENDAR_DAY,
            ]
            .into_iter()
            .filter(|collection| writes.contains(*collection))
            .collect();
            if !daily.is_empty() {
                result.tools.push(tool(
                    "planner_save_daily_change",
                    "Save a day, task, meeting note or calendar snapshot. Supply the last observed record as previous when updating.",
                    &json!({"type":"object","properties":{"collection":{"enum":daily},"key":{"type":"string"},
                        "previous":{"type":["object","null"]},"record":{"type":"object"}},
                        "required":["collection","key","record"],"additionalProperties":false}), false));
            }
            if writes.contains(planner::GOAL) {
                result.tools.push(tool(
                    "planner_save_period_goal",
                    "Save a standalone or linked goal. Supply an area for standalone goals.",
                    &json!({"type":"object","properties":{"rhythm":{"enum":["weekly-plan","monthly-plan","quarterly-plan","annual-plan"]},
                        "period":{"type":"string"},"title":{"type":"string"},"kind":{"type":"string"},"parent_goal":{"type":"string"},"area":{"type":"string"}},
                        "required":["rhythm","period","title","kind"],"additionalProperties":false}), false));
            }
            if writes.contains(planner::REFLECTION) {
                result.tools.push(tool(
                    "planner_save_period_review",
                    "Save a monthly, quarterly or annual review in the Planner Space.",
                    &json!({"type":"object","properties":{"rhythm":{"enum":["monthly-review","quarterly-review","annual-review"]},
                        "period":{"type":"string"},"answers":{"type":"array","items":{"type":"object"}},
                        "wins":{"type":"array","items":{"type":"object"}}},
                        "required":["rhythm","period","answers","wins"],"additionalProperties":false}), false));
            }
            result.tools.push(tool(
                "planner_daily_context",
                "Read saved day and task records for a local date or an ISO week.",
                &json!({"type":"object","properties":{"period":{"type":"string"}},"required":["period"],"additionalProperties":false}),
                true,
            ));
        }
        let read_only = self.0.write_collections.is_empty();
        result
            .tools
            .extend(account_tools.into_iter().filter(|tool| {
                !read_only
                    || matches!(
                        tool.name.as_ref(),
                        "get_record" | "export_space" | "planner_context"
                    )
            }));
        Ok(result)
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        if matches!(
            request.name.as_ref(),
            "install_template"
                | "create_record"
                | "get_record"
                | "update_record"
                | "export_space"
                | "import_space"
                | "planner_context"
                | "planner_load_plan"
                | "planner_load_review"
                | "planner_home"
                | "planner_list_weekly_reviews"
                | "planner_save_weekly_review"
                | "planner_save_review_compass"
                | "planner_save_goal_outcome"
                | "planner_realign_load"
                | "planner_realign_save"
                | "planner_realign_finish"
                | "planner_save_daily_change"
                | "planner_save_period_goal"
                | "planner_save_period_review"
                | "planner_daily_context"
                | "planner_calendar_set"
                | "planner_routine_tick"
        ) {
            let result = self.account_tool(&request.name, request.arguments).await;
            return Ok(match result {
                Ok(value) => CallToolResult::structured(value),
                Err(error) => CallToolResult::error(vec![rmcp::model::ContentBlock::text(error)]),
            }
            .into());
        }
        self.0.catalog.call_tool(request, context).await
    }

    async fn list_resources(
        &self,
        request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, McpError> {
        self.0.catalog.list_resources(request, context).await
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, McpError> {
        self.0.catalog.read_resource(request, context).await
    }

    async fn list_prompts(
        &self,
        request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListPromptsResult, McpError> {
        self.0.catalog.list_prompts(request, context).await
    }

    async fn get_prompt(
        &self,
        request: GetPromptRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<GetPromptResponse, McpError> {
        self.0.catalog.get_prompt(request, context).await
    }
}

pub(crate) async fn run(args: &[String], http: bool) -> Result<(), String> {
    let (fresh, read_only, args) = match args {
        [flag, args @ ..] if flag == "--fresh-space" => (true, false, args),
        [flag, args @ ..] if flag == "--read-only" && !http => (false, true, args),
        args => (false, false, args),
    };
    let [root, endpoint, did, collections @ ..] = args else {
        return Err("expected <package-directory> <https-dev-pds> <account-did>".into());
    };
    if read_only != collections.is_empty() {
        return Err(
            "provide write collections, or use mcp-account --read-only without collections".into(),
        );
    }
    let token = if http {
        Some(crate::mcp_http::configured_token()?)
    } else {
        None
    };
    let root = Path::new(root);
    let package = TemplatePackage::load(root)?;
    let personal = PersonalSpace::new(&package, did)?;
    let write_collections: BTreeSet<_> = collections.iter().cloned().collect();
    let mut scopes = vec![personal.scope(!read_only, None)?];
    for collection in &write_collections {
        let action = match collection.as_str() {
            planner::GOAL
            | planner::DAY
            | planner::CALENDAR_DAY
            | planner::TASK
            | crate_projects::realign::DRAFT
            | "social.crate.planner.routineLog"
            | planner::MEETING_NOTE => WriteAction::Put,
            _ => WriteAction::Create,
        };
        scopes.push(personal.scope(false, Some((collection, action)))?);
    }
    let scope = scopes.join(" ");
    let pds = dev_cli::authorize(endpoint, did, scope).await?;
    if fresh {
        personal.require_uninstalled(&pds).await?;
    }
    let server = AccountServer::from_package(package, did.clone(), write_collections, pds, fresh)?;
    if let Some(token) = token {
        return crate::mcp_http::run(server, token).await;
    }
    let running = server
        .serve(rmcp::transport::stdio())
        .await
        .map_err(|error| error.to_string())?;
    running.waiting().await.map_err(|error| error.to_string())?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests;
