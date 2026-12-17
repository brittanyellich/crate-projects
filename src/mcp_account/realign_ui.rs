use atrium_xrpc::XrpcClient;
use axum::{Json, http::StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};
use crate_projects::{
    personal::{RecordWrite, WriteAction},
    planner::{self, SPACE_TYPE},
    realign,
};

use super::AccountServer;

type UiResult = Result<Json<Value>, (StatusCode, Json<Value>)>;

fn error(status: StatusCode, message: impl Into<String>) -> (StatusCode, Json<Value>) {
    (status, Json(json!({"error":message.into()})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SaveDraft {
    state: Value,
    revision: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FinishRealign {
    revision: String,
}

#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WeeklyReview {
    pub(crate) period: String,
    pub(crate) wins: String,
    pub(crate) worked: String,
    pub(crate) challenges: String,
    pub(crate) lessons: String,
    pub(crate) adjustments: String,
    #[serde(default)]
    pub(crate) selected_wins: Vec<Value>,
    pub(crate) snapshot_stats: Option<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PeriodReview {
    rhythm: String,
    period: String,
    answers: Vec<Value>,
    wins: Vec<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PeriodGoal {
    rhythm: String,
    period: String,
    title: String,
    kind: String,
    parent_goal: Option<String>,
    area: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CompassReview {
    rhythm: String,
    period: String,
    scores: std::collections::BTreeMap<String, u8>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GoalOutcome {
    rhythm: String,
    period: String,
    key: String,
    previous: Value,
    decision: String,
}

fn plan_spec(rhythm: &str) -> Option<(&'static str, &'static str)> {
    match rhythm {
        "weekly-plan" => Some(("weekly", "weekly-review")),
        "monthly-plan" => Some(("monthly", "monthly-goals")),
        "quarterly-plan" => Some(("quarterly", "quarterly-compass")),
        "annual-plan" => Some(("annual", "annual-realign")),
        _ => None,
    }
}

fn review_spec(rhythm: &str) -> Option<(&'static str, &'static str)> {
    match rhythm {
        "monthly-review" => Some(("monthly", "monthly-goals")),
        "quarterly-review" => Some(("quarterly", "quarterly-compass")),
        "annual-review" => Some(("annual", "annual-realign")),
        _ => None,
    }
}

impl<X: XrpcClient + Sync + 'static> AccountServer<X> {
    async fn realign_access(&self) -> Result<(), (StatusCode, Json<Value>)> {
        if self.0.package.manifest().space_type != SPACE_TYPE {
            return Err(error(
                StatusCode::NOT_FOUND,
                "Realign requires the planner template",
            ));
        }
        self.require_record_access()
            .await
            .map_err(|message| error(StatusCode::CONFLICT, message))
    }

    pub(crate) async fn load_period_plan(&self, rhythm: &str, period: &str) -> UiResult {
        self.realign_access().await?;
        if plan_spec(rhythm).is_none() {
            return Err(error(StatusCode::BAD_REQUEST, "Invalid planning rhythm"));
        }
        let context_rhythm = if rhythm == "annual-plan" {
            "annual-review"
        } else {
            rhythm
        };
        self.planner_context("planner", context_rhythm, period, None)
            .await
            .map(Json)
            .map_err(|message| error(StatusCode::BAD_REQUEST, message))
    }

    pub(crate) async fn save_period_goal(&self, input: PeriodGoal) -> UiResult {
        use chrono::Datelike;
        self.realign_access().await?;
        self.require_write(planner::GOAL)
            .map_err(|message| error(StatusCode::FORBIDDEN, message))?;
        let (horizon, ritual) = plan_spec(&input.rhythm)
            .ok_or_else(|| error(StatusCode::BAD_REQUEST, "Invalid planning rhythm"))?;
        let (start, _) = planner::period_range(ritual, &input.period)
            .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
        let year = if horizon == "weekly" {
            start.iso_week().year()
        } else {
            start.year()
        };
        let title = input.title.trim();
        if title.is_empty() {
            return Err(error(StatusCode::BAD_REQUEST, "Enter a goal title"));
        }
        let space = self
            .personal("planner")
            .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
        let parent_key = input.parent_goal.as_deref().filter(|key| !key.is_empty());
        let mut value = json!({"$type":planner::GOAL,"year":year,"horizon":horizon,
            "period":input.period,"title":title,"kind":input.kind,"area":input.area,
            "status":"active"});
        if let Some(key) = parent_key {
            let parent = self
                .existing(&space, planner::GOAL, key)
                .await
                .map_err(|_| error(StatusCode::BAD_GATEWAY, "Could not read parent goal"))?
                .ok_or_else(|| error(StatusCode::BAD_REQUEST, "Parent goal was not found"))?;
            value["area"] = parent["area"].clone();
            value["parentGoal"] = json!(key);
            planner::check_goal_link(&value, &parent)
                .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
        }
        self.0
            .package
            .validate_record(planner::GOAL, &value)
            .and_then(|_| planner::goal_parent(&value).map(|_| ()))
            .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
        let rkey = planner::stable_record_key(format!("planner-period-goal/v1/{value}").as_bytes());
        let row = planner::Record { rkey, value };
        self.ensure_imported(&space, planner::GOAL, &row)
            .await
            .map_err(|_| {
                error(
                    StatusCode::BAD_GATEWAY,
                    "Could not confirm the save. Retry the same goal.",
                )
            })?;
        Ok(Json(json!({"rkey":row.rkey})))
    }

    pub(crate) async fn load_period_review(&self, rhythm: &str, period: &str) -> UiResult {
        self.realign_access().await?;
        let (kind, _) = review_spec(rhythm)
            .ok_or_else(|| error(StatusCode::BAD_REQUEST, "Invalid review rhythm"))?;
        let mut context = self
            .planner_context("planner", rhythm, period, None)
            .await
            .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
        let space = self
            .personal("planner")
            .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
        let mut bytes = 0;
        let rows = self
            .export_collection(
                &space,
                planner::REFLECTION,
                Some(("period", &json!(period))),
                &mut bytes,
            )
            .await
            .map_err(|_| error(StatusCode::BAD_GATEWAY, "Could not read saved reviews"))?;
        context["savedReviews"] = json!(
            rows.iter()
                .filter(|row| row["value"]["ritual"] == kind)
                .collect::<Vec<_>>()
        );
        Ok(Json(context))
    }

    pub(crate) async fn save_review_compass(&self, input: CompassReview) -> UiResult {
        use chrono::Datelike;
        self.realign_access().await?;
        self.require_write(planner::COMPASS)
            .map_err(|message| error(StatusCode::FORBIDDEN, message))?;
        let (period, ritual) = match input.rhythm.as_str() {
            "quarterly-review" => (input.period.clone(), "quarterly-compass"),
            "annual-review" => (format!("{}-end", input.period), "annual-realign"),
            _ => {
                return Err(error(
                    StatusCode::BAD_REQUEST,
                    "This review does not score the Compass",
                ));
            }
        };
        let (start, _) = planner::period_range(ritual, &input.period)
            .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
        let year = start.year();
        let space = self
            .personal("planner")
            .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
        let mut bytes = 0;
        let mut baseline = self
            .export_collection(
                &space,
                planner::COMPASS,
                Some(("year", &json!(year))),
                &mut bytes,
            )
            .await
            .map_err(|_| error(StatusCode::BAD_GATEWAY, "Could not load Compass history"))?;
        baseline.retain(|row| row["value"].get("period").is_none());
        baseline.sort_by(|left, right| left["rkey"].as_str().cmp(&right["rkey"].as_str()));
        let opening = baseline.first().map(|row| &row["value"]);
        let areas = input
            .scores
            .iter()
            .map(|(name, score)| {
                let target = opening
                    .and_then(|value| value["areas"][name]["target"].as_u64())
                    .unwrap_or(u64::from(*score));
                (name.clone(), json!({"score":score,"target":target}))
            })
            .collect::<serde_json::Map<_, _>>();
        let record = json!({"$type":planner::COMPASS,"year":year,"period":period,
            "areas":areas,"focusAreas":[]});
        self.0
            .package
            .validate_record(planner::COMPASS, &record)
            .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
        let key = planner::stable_record_key(format!("planner-review-compass/{period}").as_bytes());
        let row = planner::Record {
            rkey: key,
            value: record,
        };
        self.ensure_imported(&space, planner::COMPASS, &row).await
            .map_err(|_| error(StatusCode::CONFLICT,
                "Could not confirm the Compass save. Retry the same scores. If scores were already saved, review the existing record."))?;
        Ok(Json(
            json!({"rkey":row.rkey,"opening":opening.map(|value| &value["areas"]),
            "current":row.value["areas"]}),
        ))
    }

    pub(crate) async fn save_goal_outcome(&self, input: GoalOutcome) -> UiResult {
        use chrono::Datelike;
        self.realign_access().await?;
        self.require_write(planner::GOAL)
            .map_err(|message| error(StatusCode::FORBIDDEN, message))?;
        let (_, ritual) = review_spec(&input.rhythm)
            .ok_or_else(|| error(StatusCode::BAD_REQUEST, "Invalid review rhythm"))?;
        let (start, _) = planner::period_range(ritual, &input.period)
            .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
        let (horizon, status) = match (input.rhythm.as_str(), input.decision.as_str()) {
            ("monthly-review", "done") => ("monthly", "completed"),
            ("monthly-review", "carried") => ("monthly", "active"),
            ("monthly-review", "released") => ("monthly", "released"),
            ("quarterly-review", "onTrack" | "revised") => ("annual", "active"),
            ("quarterly-review", "paused") => ("annual", "paused"),
            ("quarterly-review" | "annual-review", "released") => ("annual", "released"),
            ("annual-review", "done") => ("annual", "completed"),
            ("annual-review", "partlyDone" | "rolled") => ("annual", "active"),
            _ => return Err(error(StatusCode::BAD_REQUEST, "Invalid goal decision")),
        };
        let space = self
            .personal("planner")
            .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
        let _guard = self.0.realign_writes.lock().await;
        let current = self
            .existing(&space, planner::GOAL, &input.key)
            .await
            .map_err(|_| error(StatusCode::BAD_GATEWAY, "Could not verify the goal"))?
            .ok_or_else(|| error(StatusCode::NOT_FOUND, "Goal not found"))?;
        if current["horizon"] != horizon
            || current["year"] != start.year()
            || (horizon == "monthly" && current["period"] != input.period)
        {
            return Err(error(
                StatusCode::BAD_REQUEST,
                "Goal is outside this review period",
            ));
        }
        let mut next = current.clone();
        let mut outcomes = current["reviewOutcomes"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        outcomes.retain(|outcome| outcome["period"] != input.period);
        outcomes.push(json!({"period":input.period,"decision":input.decision}));
        next["reviewOutcomes"] = json!(outcomes);
        next["status"] = json!(status);
        if next == current {
            return Ok(Json(current));
        }
        if current != input.previous {
            return Err(error(
                StatusCode::CONFLICT,
                "Goal changed. Reopen the review.",
            ));
        }
        self.0
            .package
            .validate_record(planner::GOAL, &next)
            .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
        self.space_goal_write(&space, &input.key, &next).await?;
        Ok(Json(next))
    }

    async fn space_goal_write(
        &self,
        space: &crate_projects::personal::PersonalSpace<'_>,
        key: &str,
        value: &Value,
    ) -> Result<(), (StatusCode, Json<Value>)> {
        space
            .write(
                &self.0.pds,
                RecordWrite {
                    action: WriteAction::Update,
                    collection: planner::GOAL,
                    key: Some(key),
                    value,
                },
            )
            .await
            .map(|_| ())
            .map_err(|_| {
                error(
                    StatusCode::BAD_GATEWAY,
                    "Could not confirm the goal update. Retry the same decision.",
                )
            })
    }

    pub(crate) async fn save_period_review(&self, input: PeriodReview) -> UiResult {
        use chrono::Datelike;
        self.realign_access().await?;
        self.require_write(planner::REFLECTION)
            .map_err(|message| error(StatusCode::FORBIDDEN, message))?;
        let (kind, ritual) = review_spec(&input.rhythm)
            .ok_or_else(|| error(StatusCode::BAD_REQUEST, "Invalid review rhythm"))?;
        let (start, _) = planner::period_range(ritual, &input.period)
            .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
        let answers: Vec<_> = input
            .answers
            .into_iter()
            .filter(|answer| {
                answer["answer"]
                    .as_str()
                    .is_some_and(|text| !text.trim().is_empty())
            })
            .collect();
        if answers.is_empty() && input.wins.is_empty() {
            return Err(error(
                StatusCode::BAD_REQUEST,
                "Add at least one answer or win",
            ));
        }
        let value = json!({"$type":planner::REFLECTION,"year":start.year(),
            "ritual":kind,"period":input.period,"answers":answers,"wins":input.wins});
        self.0
            .package
            .validate_record(planner::REFLECTION, &value)
            .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
        let rkey =
            planner::stable_record_key(format!("planner-period-review/v1/{value}").as_bytes());
        let space = self
            .personal("planner")
            .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
        let row = planner::Record { rkey, value };
        self.ensure_imported(&space, planner::REFLECTION, &row)
            .await
            .map_err(|_| {
                error(
                    StatusCode::BAD_GATEWAY,
                    "Could not confirm the save. Retry the same review.",
                )
            })?;
        Ok(Json(json!({"rkey":row.rkey})))
    }

    pub(crate) async fn load_weekly_reviews(&self, period: &str) -> UiResult {
        self.realign_access().await?;
        planner::period_range("weekly-review", period)
            .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
        let space = self
            .personal("planner")
            .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
        let mut bytes = 0;
        let rows = self
            .export_collection(
                &space,
                planner::REFLECTION,
                Some(("period", &json!(period))),
                &mut bytes,
            )
            .await
            .map_err(|_| {
                error(
                    StatusCode::BAD_GATEWAY,
                    "Could not load reflections. Try again.",
                )
            })?;
        let mut reflections = Vec::new();
        for row in rows {
            let value = &row["value"];
            if value["ritual"] == "weekly" {
                self.0
                    .package
                    .validate_record(planner::REFLECTION, value)
                    .map_err(|_| {
                        error(
                            StatusCode::BAD_GATEWAY,
                            "Could not read a saved reflection.",
                        )
                    })?;
                reflections.push(value["answers"].clone());
            }
        }
        Ok(Json(json!({"reflections":reflections})))
    }

    pub(crate) async fn save_weekly_review(&self, input: WeeklyReview) -> UiResult {
        use chrono::Datelike;

        self.realign_access().await?;
        self.require_write(planner::REFLECTION)
            .map_err(|message| error(StatusCode::FORBIDDEN, message))?;
        let (start, _) = planner::period_range("weekly-review", &input.period)
            .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
        let answers: Vec<_> = [
            ("What went well?", input.wins),
            ("What worked?", input.worked),
            ("What did not work?", input.challenges),
            ("What did you learn?", input.lessons),
            ("What will you adjust next week?", input.adjustments),
        ]
        .into_iter()
        .filter_map(|(prompt, answer)| {
            let answer = answer.trim();
            (!answer.is_empty()).then(|| json!({"prompt":prompt,"answer":answer}))
        })
        .collect();
        if answers.is_empty() && input.selected_wins.is_empty() {
            return Err(error(StatusCode::BAD_REQUEST, "Answer at least one prompt"));
        }
        let mut value = json!({
            "$type": planner::REFLECTION,
            "year": start.iso_week().year(),
            "ritual": "weekly",
            "period": input.period,
            "answers": answers,
        });
        if !input.selected_wins.is_empty() {
            value["wins"] = json!(input.selected_wins);
        }
        if let Some(stats) = input.snapshot_stats {
            value["stats"] = stats;
        }
        self.0
            .package
            .validate_record(planner::REFLECTION, &value)
            .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
        let key =
            planner::stable_record_key(format!("browser-weekly-review/v1/{value}").as_bytes());
        let space = self
            .personal("planner")
            .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
        let row = planner::Record { rkey: key, value };
        self.ensure_imported(&space, planner::REFLECTION, &row)
            .await
            .map_err(|_| {
                error(
                    StatusCode::BAD_GATEWAY,
                    "Could not confirm the save. Retry with the same answers.",
                )
            })?;
        Ok(Json(json!({"rkey":row.rkey})))
    }

    pub(crate) async fn realign_install(&self) -> UiResult {
        if self.0.package.manifest().space_type != SPACE_TYPE {
            return Err(error(
                StatusCode::NOT_FOUND,
                "Realign requires the planner template",
            ));
        }
        let result = self
            .account_tool(
                "install_template",
                Some(serde_json::Map::from_iter([(
                    "id".into(),
                    json!("planner"),
                )])),
            )
            .await
            .map_err(|message| error(StatusCode::CONFLICT, message))?;
        Ok(Json(result))
    }

    pub(crate) async fn realign_load(&self) -> UiResult {
        self.realign_access().await?;
        let space = self
            .personal("planner")
            .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
        let Some(record) = self
            .existing(&space, realign::DRAFT, realign::KEY)
            .await
            .map_err(|message| error(StatusCode::CONFLICT, message))?
        else {
            let prior_year = realign::KEY
                .parse::<u16>()
                .expect("Realign year is numeric")
                - 1;
            let mut bytes = 0;
            let review = self
                .export_collection(
                    &space,
                    planner::REFLECTION,
                    Some(("period", &json!(prior_year.to_string()))),
                    &mut bytes,
                )
                .await;
            let skip_look_back = review.as_ref().is_ok_and(|rows| {
                rows.iter().any(|row| {
                    row["value"]["ritual"] == "annual" && row["value"]["year"] == prior_year
                })
            });
            return Ok(Json(json!({
                "state":{},"revision":null,"skipLookBack":skip_look_back,
                "reviewHistoryUnavailable":review.is_err(),
            })));
        };
        let revision = realign::revision(&record)
            .map_err(|message| error(StatusCode::BAD_GATEWAY, message))?;
        let state: Value =
            serde_json::from_str(record["stateJson"].as_str().unwrap_or_default())
                .map_err(|_| error(StatusCode::BAD_GATEWAY, "invalid stored Realign state"))?;
        realign::validate_state(&state)
            .map_err(|message| error(StatusCode::BAD_GATEWAY, message))?;
        Ok(Json(json!({"state":state,"revision":revision})))
    }

    pub(crate) async fn realign_save(&self, input: SaveDraft) -> UiResult {
        self.realign_access().await?;
        let _guard = self.0.realign_writes.lock().await;
        self.require_write(realign::DRAFT)
            .map_err(|message| error(StatusCode::FORBIDDEN, message))?;
        let space = self
            .personal("planner")
            .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
        let record = realign::draft(&input.state)
            .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
        let revision = realign::revision(&record)
            .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
        let existing = self
            .existing(&space, realign::DRAFT, realign::KEY)
            .await
            .map_err(|message| error(StatusCode::CONFLICT, message))?;
        let actual = existing
            .as_ref()
            .map(realign::revision)
            .transpose()
            .map_err(|message| error(StatusCode::BAD_GATEWAY, message))?;
        if actual.as_deref() == Some(&revision) {
            return Ok(Json(json!({"revision":revision})));
        }
        if actual != input.revision {
            return Err(error(
                StatusCode::CONFLICT,
                "Realign changed; reload before saving",
            ));
        }
        let action = if existing.is_some() {
            WriteAction::Update
        } else {
            WriteAction::Create
        };
        space
            .write(
                &self.0.pds,
                RecordWrite {
                    action,
                    collection: realign::DRAFT,
                    key: Some(realign::KEY),
                    value: &record,
                },
            )
            .await
            .map_err(|message| error(StatusCode::CONFLICT, message))?;
        Ok(Json(json!({"revision":revision})))
    }

    pub(crate) async fn finish_realign(&self, input: FinishRealign) -> UiResult {
        self.realign_access().await?;
        let _guard = self.0.realign_writes.lock().await;
        let space = self
            .personal("planner")
            .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
        let draft = self
            .existing(&space, realign::DRAFT, realign::KEY)
            .await
            .map_err(|message| error(StatusCode::BAD_GATEWAY, message))?
            .ok_or_else(|| {
                error(
                    StatusCode::BAD_REQUEST,
                    "Save a draft before finishing Realign",
                )
            })?;
        if realign::revision(&draft).ok().as_deref() != Some(input.revision.as_str()) {
            return Err(error(
                StatusCode::CONFLICT,
                "The draft changed. Reopen Realign before finishing.",
            ));
        }
        let state: Value = serde_json::from_str(draft["stateJson"].as_str().unwrap_or_default())
            .map_err(|_| error(StatusCode::BAD_GATEWAY, "invalid stored Realign state"))?;
        self.import_realign(&space, &state, false).await
    }

    pub(crate) async fn realign_import(&self, state: Value) -> UiResult {
        self.realign_access().await?;
        let _guard = self.0.realign_writes.lock().await;
        let space = self
            .personal("planner")
            .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
        self.import_realign(&space, &state, true).await
    }

    async fn import_realign(
        &self,
        space: &crate_projects::personal::PersonalSpace<'_>,
        state: &Value,
        include_draft: bool,
    ) -> UiResult {
        let mut backup = realign::backup(state, space.uri())
            .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
        if !include_draft {
            backup["collections"]
                .as_object_mut()
                .expect("backup object")
                .remove(realign::DRAFT);
        }
        let mut unprojected = 0;
        for (collection, rows) in backup["collections"]
            .as_object_mut()
            .expect("backup object")
        {
            if collection != realign::DRAFT {
                let rows = rows.as_array_mut().expect("backup rows");
                let original = rows.len();
                rows.retain(|row| {
                    self.0
                        .package
                        .validate_record(collection, &row["value"])
                        .is_ok()
                });
                unprojected += original - rows.len();
            }
        }
        let mut receipt = self
            .import(space, backup)
            .await
            .map_err(|message| error(StatusCode::CONFLICT, message))?;
        receipt["unprojectedRecords"] = json!(unprojected);
        Ok(Json(receipt))
    }
}
