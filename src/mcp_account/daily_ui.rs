use atrium_xrpc::XrpcClient;
use axum::{Json, http::StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};
use crate_projects::{
    personal::{RecordWrite, WriteAction},
    planner::{self, CALENDAR_DAY, DAY, MEETING_NOTE, TASK},
};

use super::AccountServer;

const ROUTINE: &str = "social.crate.planner.routine";
const ROUTINE_LOG: &str = "social.crate.planner.routineLog";

type ResultJson = Result<Json<Value>, (StatusCode, Json<Value>)>;

fn failure(status: StatusCode, message: impl Into<String>) -> (StatusCode, Json<Value>) {
    (status, Json(json!({"error":message.into()})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DailyChange {
    collection: String,
    key: String,
    previous: Option<Value>,
    record: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RoutineTick {
    date: String,
    routine: String,
    previous: Option<bool>,
    completed: bool,
}

impl<X: XrpcClient + Sync + 'static> AccountServer<X> {
    pub(crate) async fn save_daily_change(&self, input: DailyChange) -> ResultJson {
        if !matches!(
            input.collection.as_str(),
            DAY | TASK | MEETING_NOTE | CALENDAR_DAY
        ) {
            return Err(failure(
                StatusCode::BAD_REQUEST,
                "Invalid daily collection.",
            ));
        }
        self.commit_daily_change(input).await
    }

    async fn commit_daily_change(&self, input: DailyChange) -> ResultJson {
        self.require_record_access()
            .await
            .map_err(|message| failure(StatusCode::FORBIDDEN, message))?;
        let space = self
            .personal("planner")
            .map_err(|message| failure(StatusCode::BAD_REQUEST, message))?;
        self.require_write(&input.collection)
            .map_err(|message| failure(StatusCode::FORBIDDEN, message))?;
        self.validate_planner_record(&space, &input.collection, Some(&input.key), &input.record)
            .await
            .map_err(|message| failure(StatusCode::BAD_REQUEST, message))?;

        let _guard = self.0.realign_writes.lock().await;
        let current = self
            .existing(&space, &input.collection, &input.key)
            .await
            .map_err(|_| failure(StatusCode::BAD_GATEWAY, "Could not read the latest record."))?;
        if current.as_ref() == Some(&input.record) {
            return Ok(Json(json!({"rkey":input.key})));
        }
        if current != input.previous {
            return Err(failure(
                StatusCode::CONFLICT,
                "This record changed. Refresh and try again.",
            ));
        }
        let action = if current.is_some() {
            WriteAction::Update
        } else {
            WriteAction::Create
        };
        space
            .write(
                &self.0.pds,
                RecordWrite {
                    action,
                    collection: &input.collection,
                    key: Some(&input.key),
                    value: &input.record,
                },
            )
            .await
            .map_err(|_| {
                failure(
                    StatusCode::BAD_GATEWAY,
                    "Could not confirm the save. Retry the same change.",
                )
            })?;
        Ok(Json(json!({"rkey":input.key})))
    }

    pub(crate) async fn save_routine_tick(&self, input: RoutineTick) -> ResultJson {
        use chrono::{Datelike, NaiveDate};
        self.require_record_access()
            .await
            .map_err(|message| failure(StatusCode::FORBIDDEN, message))?;
        self.require_write(ROUTINE_LOG)
            .map_err(|message| failure(StatusCode::FORBIDDEN, message))?;
        let day = NaiveDate::parse_from_str(&input.date, "%Y-%m-%d")
            .ok()
            .filter(|day| day.to_string() == input.date && (1..=9999).contains(&day.year()))
            .ok_or_else(|| failure(StatusCode::BAD_REQUEST, "Choose a valid date."))?;
        let space = self
            .personal("planner")
            .map_err(|message| failure(StatusCode::BAD_REQUEST, message))?;
        let routine = self
            .existing(&space, ROUTINE, &input.routine)
            .await
            .map_err(|_| failure(StatusCode::BAD_GATEWAY, "Could not read the routine."))?
            .ok_or_else(|| failure(StatusCode::NOT_FOUND, "Routine not found."))?;
        if routine["year"] != day.year() {
            return Err(failure(
                StatusCode::BAD_REQUEST,
                "Routine belongs to a different year.",
            ));
        }
        let value = |completed| {
            json!({"$type":ROUTINE_LOG,"year":day.year(),
            "routine":input.routine,"day":input.date,"completed":completed})
        };
        self.commit_daily_change(DailyChange {
            collection: ROUTINE_LOG.into(),
            key: planner::stable_record_key(
                format!("routine-log/{}/{}", input.date, input.routine).as_bytes(),
            ),
            previous: input.previous.map(value),
            record: value(input.completed),
        })
        .await
    }

    pub(crate) async fn load_home(&self, day: &str, week: &str, closed: &str) -> ResultJson {
        use chrono::{Datelike, NaiveDate};

        let date = NaiveDate::parse_from_str(day, "%Y-%m-%d")
            .map_err(|_| failure(StatusCode::BAD_REQUEST, "Choose a valid Home date."))?;
        planner::period_range("weekly-review", week)
            .and_then(|_| planner::period_range("weekly-review", closed))
            .map_err(|message| failure(StatusCode::BAD_REQUEST, message))?;
        let Json(mut today) = self.load_daily_context(day).await?;
        let space = self
            .personal("planner")
            .map_err(|message| failure(StatusCode::BAD_REQUEST, message))?;
        let yesterday = match date.pred_opt() {
            Some(previous) => self
                .existing(&space, DAY, &previous.to_string())
                .await
                .map_err(|_| {
                    failure(
                        StatusCode::BAD_GATEWAY,
                        "Could not load yesterday’s review.",
                    )
                })?,
            None => None,
        };
        today["yesterdayReviewed"] = json!(yesterday.as_ref().is_some_and(|record| {
            record["reviewed"] == true
                || record["wrapNote"]
                    .as_str()
                    .is_some_and(|note| !note.trim().is_empty())
        }));
        let mut bytes = 0;
        let mut goals = self
            .export_collection(
                &space,
                planner::GOAL,
                Some(("period", &json!(week))),
                &mut bytes,
            )
            .await
            .map_err(|_| failure(StatusCode::BAD_GATEWAY, "Could not load weekly goals."))?;
        goals.retain(|row| row["value"]["horizon"] == "weekly");
        let Json(review) = self.load_weekly_reviews(closed).await?;
        let intentions = self
            .export_collection(
                &space,
                "social.crate.planner.intentions",
                Some(("year", &json!(date.year()))),
                &mut bytes,
            )
            .await
            .map_err(|_| failure(StatusCode::BAD_GATEWAY, "Could not load review cadence."))?;
        let year_key = date.year().to_string();
        let cadence = intentions
            .iter()
            .find(|row| row["rkey"].as_str() == Some(year_key.as_str()))
            .or_else(|| intentions.first())
            .map(|row| &row["value"]["reviewCadence"]);
        let review_day = cadence
            .and_then(|value| value["weeklyDay"].as_u64())
            .unwrap_or(1);
        today["reviewCadence"] = json!(cadence);
        today["weeklyGoals"] = json!(goals);
        today["reviewWaiting"] = json!(
            u64::from(date.weekday().number_from_monday()) >= review_day
                && review["reflections"].as_array().is_some_and(Vec::is_empty)
        );
        Ok(Json(today))
    }

    pub(crate) async fn load_daily_context(&self, period: &str) -> ResultJson {
        use chrono::{Datelike, NaiveDate};
        self.require_record_access()
            .await
            .map_err(|message| failure(StatusCode::FORBIDDEN, message))?;
        let date = |value: &str| {
            NaiveDate::parse_from_str(value, "%Y-%m-%d")
                .ok()
                .filter(|date| (1..=9999).contains(&date.year()) && date.to_string() == value)
        };
        let (from, to, week) = if let Some(day) = date(period) {
            let week = day.iso_week();
            (day, day, format!("{:04}-W{:02}", week.year(), week.week()))
        } else {
            let (from, to) = planner::period_range("weekly-review", period)
                .map_err(|message| failure(StatusCode::BAD_REQUEST, message))?;
            (from, to, period.into())
        };
        let space = self
            .personal("planner")
            .map_err(|message| failure(StatusCode::BAD_REQUEST, message))?;
        let mut bytes = 0;
        let mut days = self
            .export_collection(&space, DAY, None, &mut bytes)
            .await
            .map_err(|_| failure(StatusCode::BAD_GATEWAY, "Could not load day records."))?;
        let mut tasks = self
            .export_collection(&space, TASK, None, &mut bytes)
            .await
            .map_err(|_| failure(StatusCode::BAD_GATEWAY, "Could not load tasks."))?;
        let in_range = |value: &str| date(value).is_some_and(|day| (from..=to).contains(&day));
        days.retain(|row| row["value"]["date"].as_str().is_some_and(in_range));
        days.sort_by(|left, right| left["rkey"].as_str().cmp(&right["rkey"].as_str()));
        let prior_triage: Vec<_> = if from != to {
            tasks
                .iter()
                .filter_map(|row| {
                    let task = &row["value"];
                    let history = task["triageHistory"].as_array()?;
                    let events: Vec<_> = history
                        .iter()
                        .filter(|event| event["date"].as_str().is_some_and(in_range))
                        .collect();
                    (!events.is_empty())
                        .then(|| json!({"rkey":row["rkey"],"title":task["title"],"events":events}))
                })
                .collect()
        } else {
            Vec::new()
        };
        let task_titles: std::collections::BTreeMap<_, _> = if from == to {
            tasks
                .iter()
                .filter_map(|row| {
                    Some((
                        row["rkey"].as_str()?.to_owned(),
                        row["value"]["title"].as_str()?.to_owned(),
                    ))
                })
                .collect()
        } else {
            Default::default()
        };
        let earlier_tasks: Vec<_> = if from == to {
            tasks
                .iter()
                .filter(|row| {
                    let task = &row["value"];
                    matches!(task["status"].as_str(), Some("open" | "inProgress"))
                        && task["plannedFor"]
                            .as_str()
                            .and_then(date)
                            .is_some_and(|day| day < from)
                })
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        let someday_tasks: Vec<_> = if from == to {
            tasks
                .iter()
                .filter(|row| {
                    let task = &row["value"];
                    task["plannedFor"] == "someday"
                        && !matches!(task["status"].as_str(), Some("done" | "dropped"))
                })
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        tasks.retain(|row| {
            let task = &row["value"];
            if task["status"] == "done" {
                return task["doneAt"]
                    .as_str()
                    .and_then(|timestamp| chrono::DateTime::parse_from_rfc3339(timestamp).ok())
                    .is_some_and(|timestamp| (from..=to).contains(&timestamp.date_naive()));
            }
            task["plannedFor"]
                .as_str()
                .is_some_and(|planned| planned == week || in_range(planned))
        });
        let meetings = if from == to {
            self.export_collection(
                &space,
                MEETING_NOTE,
                Some(("date", &json!(period))),
                &mut bytes,
            )
            .await
            .map_err(|_| failure(StatusCode::BAD_GATEWAY, "Could not load meeting links."))?
        } else {
            Vec::new()
        };
        let meeting_actions: std::collections::BTreeMap<_, _> = meetings
            .iter()
            .filter_map(|row| {
                let key = row["rkey"].as_str()?;
                let actions: Vec<_> = row["value"]["actionItems"]
                    .as_array()?
                    .iter()
                    .filter_map(|link| task_titles.get(link.as_str()?))
                    .collect();
                Some((key, actions))
            })
            .collect();
        let routine_logs = self
            .export_collection(&space, ROUTINE_LOG, None, &mut bytes)
            .await
            .map_err(|_| failure(StatusCode::BAD_GATEWAY, "Could not load routine checks."))?;
        let routine_logs: Vec<_> = routine_logs
            .into_iter()
            .filter(|row| row["value"]["day"].as_str().is_some_and(in_range))
            .collect();
        let routines = if from == to {
            self.export_collection(
                &space,
                ROUTINE,
                Some(("year", &json!(from.year()))),
                &mut bytes,
            )
            .await
            .map_err(|_| failure(StatusCode::BAD_GATEWAY, "Could not load routines."))?
        } else {
            Vec::new()
        };
        let mut events = Vec::new();
        for day in from.iter_days().take_while(|day| *day <= to) {
            let snapshot = self
                .existing(&space, planner::CALENDAR_DAY, &day.to_string())
                .await
                .map_err(|_| failure(StatusCode::BAD_GATEWAY, "Could not load calendar events."))?;
            if let Some(Value::Array(day_events)) =
                snapshot.and_then(|mut record| record.get_mut("events").map(Value::take))
            {
                events.extend(day_events);
            }
        }
        Ok(Json(
            json!({"period":period,"days":days,"tasks":tasks,"earlierTasks":earlier_tasks,"somedayTasks":someday_tasks,"meetingNotes":meetings,"meetingActions":meeting_actions,"calendarEvents":events,"routines":routines,"routineLogs":routine_logs,"triageEvidence":prior_triage}),
        ))
    }
}
