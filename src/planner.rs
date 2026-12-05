//! Planner-specific rules layered over offline Lexicon validation.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
};

use chrono::{Datelike, Duration, NaiveDate, Weekday};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::TemplatePackage;

pub const GOAL: &str = "social.crate.planner.goal";
pub const REFLECTION: &str = "social.crate.planner.reflection";
pub const COMPASS: &str = "social.crate.planner.compass";
pub const CHECKPOINT: &str = "social.crate.planner.realignStep";
pub const SPACE_TYPE: &str = "social.crate.planner.notebook";
const FULL: &[&str] = &[
    "checkin",
    "year-end",
    "compass",
    "release",
    "sparks",
    "intentions",
    "goals",
    "routines",
    "letter",
];
const SHORT: &[&str] = &["checkin", "compass", "intentions"];

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Backup {
    format_version: u32,
    pub template: String,
    pub space: String,
    pub collections: BTreeMap<String, Vec<Record>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub rkey: String,
    pub value: Value,
}

impl Backup {
    pub fn parse(value: Value, package: &TemplatePackage) -> Result<Self, String> {
        let backup: Self = serde_json::from_value(value).map_err(|_| "invalid backup format")?;
        if backup.format_version != 1 || backup.template != package.manifest().id {
            return Err("backup version or template does not match".into());
        }
        for (collection, rows) in &backup.collections {
            if !package.manifest().collections.contains_key(collection) {
                return Err(format!("undeclared backup collection {collection}"));
            }
            let mut keys = BTreeSet::new();
            for row in rows {
                if !keys.insert(&row.rkey) {
                    return Err(format!("duplicate record key in {collection}"));
                }
                crate::personal::check_key(&row.rkey)?;
                package.validate_record(collection, &row.value)?;
            }
        }
        Ok(backup)
    }

    fn rows(&self, collection: &str) -> &[Record] {
        self.collections.get(collection).map_or(&[], Vec::as_slice)
    }

    pub fn markdown(&self) -> String {
        let mut output = format!("# {} backup\n", markdown_text(&self.template));
        for (collection, rows) in &self.collections {
            if rows.is_empty() {
                continue;
            }
            writeln!(output, "\n## {}", markdown_text(collection)).unwrap();
            for row in rows {
                let title = row.value["title"].as_str().unwrap_or(&row.rkey);
                writeln!(
                    output,
                    "\n### {}\n\n- Record key: {}",
                    markdown_text(title),
                    markdown_text(&row.rkey)
                )
                .unwrap();
                if let Some(fields) = row.value.as_object() {
                    for (field, value) in fields {
                        if field == "$type" || field == "title" {
                            continue;
                        }
                        writeln!(
                            output,
                            "- **{}**: {}",
                            markdown_text(field),
                            format_value(value)
                        )
                        .unwrap();
                    }
                }
            }
        }
        output
    }

    pub fn annual_state(&self, year: u64) -> Result<Value, String> {
        let rows = self.rows(CHECKPOINT);
        let mut path = None;
        let mut completed = BTreeSet::new();
        for row in rows
            .iter()
            .filter(|row| row.value["year"].as_u64() == Some(year))
        {
            let (row_path, step) = checkpoint_parts(&row.value, &row.rkey)?;
            if path.replace(row_path).is_some_and(|old| old != row_path) || !completed.insert(step)
            {
                return Err("annual checkpoints disagree about the path or step".into());
            }
        }
        let steps = path.map(path_steps).transpose()?.unwrap_or(FULL);
        let prefix = steps
            .iter()
            .take_while(|step| completed.contains(*step))
            .count();
        if prefix != completed.len() {
            return Err("annual checkpoints have a missing earlier step".into());
        }
        Ok(
            json!({"year": year, "path":path, "completed": &steps[..prefix], "next": steps.get(prefix)}),
        )
    }

    pub fn context(
        &self,
        ritual: &str,
        period: &str,
        fresh_compass: Option<&str>,
    ) -> Result<Value, String> {
        let rhythm = ritual;
        let ritual = match rhythm {
            "weekly-plan" => "weekly-review",
            "monthly-review" | "monthly-plan" => "monthly-goals",
            "quarterly-review" | "quarterly-plan" => "quarterly-compass",
            "annual-review" => "annual-realign",
            _ => rhythm,
        };
        let (start, end) = period_range(ritual, period)?;
        let year = if ritual == "weekly-review" {
            start.iso_week().year()
        } else {
            start.year()
        };
        let mut context = json!({"ritual":rhythm,"period":period,"year":year});
        if rhythm == "annual-review" {
            context["quarterlyReflections"] =
                json!(self.period_reflections("quarterly", "quarterly-compass", start, end));
            context["annualGoals"] = json!(
                self.rows(GOAL)
                    .iter()
                    .filter(|row| { row.value["year"] == year && row.value["horizon"] == "annual" })
                    .map(|row| json!({"rkey":row.rkey,"value":row.value}))
                    .collect::<Vec<_>>()
            );
            context["letter"] = json!(
                self.rows("social.crate.planner.letter")
                    .iter()
                    .find(|row| row.value["year"] == year)
                    .map(|row| &row.value)
            );
            return Ok(context);
        }
        if ritual == "annual-realign" {
            context["hasPriorAnnualReview"] = json!(self.rows(REFLECTION).iter().any(|row| {
                row.value["ritual"] == "annual"
                    && row.value["year"] == year - 1
                    && row.value["period"] == format!("{:04}", year - 1)
            }));
            context["progress"] = self.annual_state(year as u64)?;
            context["savedRecords"] = Value::Object(
                self.collections
                    .iter()
                    .filter(|(collection, _)| collection.as_str() != CHECKPOINT)
                    .filter_map(|(collection, rows)| {
                        let keys: Vec<_> = rows
                            .iter()
                            .filter(|row| row.value["year"].as_i64() == Some(i64::from(year)))
                            .map(|row| &row.rkey)
                            .collect();
                        (!keys.is_empty()).then(|| (collection.clone(), json!(keys)))
                    })
                    .collect(),
            );
            return Ok(context);
        }
        let goals: Vec<_> =
            self.rows(GOAL)
                .iter()
                .filter(|goal| {
                    let goal_year = goal.value["year"].as_i64();
                    goal_year == Some(i64::from(year))
                        || goal_year == Some(i64::from(start.year()))
                        || goal_year == Some(i64::from(end.year()))
                })
                .filter(|goal| {
                    let horizon = goal.value["horizon"].as_str();
                    let goal_period = goal.value["period"].as_str().unwrap_or_default();
                    match (ritual, horizon) {
                        ("weekly-review", Some("weekly")) => goal_period == period,
                        ("weekly-review", Some("monthly")) => overlap(
                            goal_period,
                            "monthly-goals",
                            start,
                            end + Duration::weeks(1),
                        ),
                        ("monthly-goals", Some("annual"))
                        | ("quarterly-compass", Some("annual")) => true,
                        ("monthly-goals", Some("monthly")) => goal_period == period,
                        ("monthly-goals", Some("quarterly")) => {
                            overlap(goal_period, "quarterly-compass", start, end)
                        }
                        ("quarterly-compass", Some("quarterly")) => goal_period == period,
                        ("quarterly-compass", Some("monthly")) => {
                            overlap(goal_period, "monthly-goals", start, end)
                        }
                        _ => false,
                    }
                })
                .map(|row| json!({"rkey":row.rkey,"value":row.value}))
                .collect();
        context["goals"] = json!(goals);
        if ritual == "monthly-goals" {
            context["weeklyReflections"] =
                json!(self.period_reflections("weekly", "weekly-review", start, end));
        }
        if ritual == "quarterly-compass" {
            context["monthlyReflections"] =
                json!(self.period_reflections("monthly", "monthly-goals", start, end));
        }
        if ritual == "quarterly-compass"
            && let Some(key) = fresh_compass
        {
            if !self.rows(COMPASS).iter().any(|row| {
                row.rkey == key
                    && row.value["period"] == period
                    && row.value["year"].as_i64() == Some(i64::from(year))
            }) {
                return Err("save a fresh compass for this quarter before comparing scores".into());
            }
            let baseline = self
                .rows(COMPASS)
                .iter()
                .filter(|row| {
                    row.value.get("period").is_none()
                        && row.value["year"].as_i64() == Some(i64::from(year))
                })
                .min_by_key(|row| &row.rkey);
            context["compassHistory"] = json!(
                baseline
                    .into_iter()
                    .map(|row| json!({"rkey":row.rkey,"value":row.value}))
                    .collect::<Vec<_>>()
            );
        }
        Ok(context)
    }
    fn period_reflections(
        &self,
        kind: &str,
        ritual: &str,
        start: NaiveDate,
        end: NaiveDate,
    ) -> Vec<&Value> {
        self.rows(REFLECTION)
            .iter()
            .filter(|row| {
                row.value["ritual"] == kind
                    && row.value["period"]
                        .as_str()
                        .is_some_and(|period| overlap(period, ritual, start, end))
            })
            .map(|row| &row.value)
            .collect()
    }
}

pub fn checkpoint_parts<'a>(value: &'a Value, rkey: &str) -> Result<(&'a str, &'a str), String> {
    let year = value["year"].as_u64().ok_or("invalid checkpoint year")?;
    let path = value["path"].as_str().ok_or("invalid annual path")?;
    let step = value["step"].as_str().ok_or("invalid annual step")?;
    if !path_steps(path)?.contains(&step) || rkey != format!("{year:04}-{step}") {
        return Err("checkpoint key or step does not match the year and path".into());
    }
    Ok((path, step))
}

pub fn checkpoint_order(value: &Value) -> usize {
    FULL.iter()
        .position(|step| value["step"] == *step)
        .unwrap_or(FULL.len())
}

fn path_steps(path: &str) -> Result<&'static [&'static str], String> {
    match path {
        "full" => Ok(FULL),
        "short" => Ok(SHORT),
        _ => Err("unknown annual path".into()),
    }
}

pub fn goal_parent(goal: &Value) -> Result<Option<&str>, String> {
    let parent = goal["parentGoal"].as_str();
    let year = goal["year"].as_i64().ok_or("invalid goal year")?;
    let period = goal["period"].as_str();
    match goal["horizon"].as_str() {
        Some("annual") if parent.is_none() => {
            if let Some(period) = period
                && i64::from(period_range("annual-realign", period)?.0.year()) != year
            {
                return Err("annual goal period must match its year".into());
            }
        }
        Some("monthly" | "weekly" | "quarterly") => {
            let ritual = match goal["horizon"].as_str() {
                Some("monthly") => "monthly-goals",
                Some("quarterly") => "quarterly-compass",
                _ => "weekly-review",
            };
            let period = period.ok_or("goals at this horizon require a period")?;
            let (start, _) = period_range(ritual, period)?;
            let period_year = if ritual == "weekly-review" {
                start.iso_week().year()
            } else {
                start.year()
            };
            if i64::from(period_year) != year || parent.is_some_and(str::is_empty) {
                return Err(
                    "goals require a period matching their year and a valid parent key when linked"
                        .into(),
                );
            }
        }
        _ => {
            return Err(
                "annual goals cannot have a parent and goals require a valid horizon".into(),
            );
        }
    }
    Ok(parent)
}

pub fn check_goal_link(goal: &Value, parent: &Value) -> Result<(), String> {
    let matches_horizon = matches!(
        (goal["horizon"].as_str(), parent["horizon"].as_str()),
        (Some("monthly"), Some("annual" | "quarterly"))
            | (Some("quarterly"), Some("annual"))
            | (Some("weekly"), Some("monthly"))
    );
    if !matches_horizon
        || parent["$type"] != GOAL
        || goal["year"] != parent["year"]
        || goal["area"] != parent["area"]
    {
        return Err("parent goal must match the expected horizon, year, and area".into());
    }
    if goal["horizon"] == "monthly" && parent["horizon"] == "quarterly" {
        let (start, end) =
            period_range("monthly-goals", goal["period"].as_str().unwrap_or_default())?;
        if !overlap(
            parent["period"].as_str().unwrap_or_default(),
            "quarterly-compass",
            start,
            end,
        ) {
            return Err("monthly goal must overlap the parent quarter".into());
        }
    }
    if goal["horizon"] == "weekly" {
        let (start, end) =
            period_range("weekly-review", goal["period"].as_str().unwrap_or_default())?;
        if !overlap(
            parent["period"].as_str().unwrap_or_default(),
            "monthly-goals",
            start,
            end,
        ) {
            return Err("weekly goal must overlap the parent month".into());
        }
    }
    Ok(())
}

fn overlap(period: &str, ritual: &str, start: NaiveDate, end: NaiveDate) -> bool {
    period_range(ritual, period).is_ok_and(|(left, right)| left <= end && right >= start)
}

/// Derive a stable TID-shaped key for retrying an immutable record create.
pub fn stable_record_key(input: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(input);
    const ALPHABET: &[u8] = b"234567abcdefghijklmnopqrstuvwxyz";
    let mut key = String::from("3");
    key.extend(
        hash[..12]
            .iter()
            .map(|byte| ALPHABET[usize::from(byte & 31)] as char),
    );
    key
}

pub const TASK: &str = "social.crate.planner.task";
pub const CALENDAR_DAY: &str = "social.crate.planner.calendarDay";
pub const DAY: &str = "social.crate.planner.day";
pub const MEETING_NOTE: &str = "social.crate.planner.meetingNote";

fn daily_date(value: &Value) -> Result<NaiveDate, String> {
    let date = value
        .as_str()
        .ok_or("expected a date in YYYY-MM-DD format")?;
    let parsed = NaiveDate::parse_from_str(date, "%Y-%m-%d")
        .map_err(|_| "expected a valid date in YYYY-MM-DD format")?;
    if !(1..=9999).contains(&parsed.year()) || parsed.to_string() != date {
        return Err("expected a date in YYYY-MM-DD format".into());
    }
    Ok(parsed)
}

pub fn valid_schedule_link(value: &str) -> bool {
    value.len() <= 2048
        && url::Url::parse(value).is_ok_and(|url| {
            matches!(url.scheme(), "https" | "http")
                && url.host().is_some()
                && url.username().is_empty()
                && url.password().is_none()
        })
}

pub fn validate_daily_record(
    collection: &str,
    key: Option<&str>,
    value: &Value,
) -> Result<(), String> {
    match collection {
        CALENDAR_DAY => {
            let day = daily_date(&value["date"])?;
            if key != value["date"].as_str() {
                return Err("calendar record key must match its date".into());
            }
            let events = value["events"]
                .as_array()
                .ok_or("expected calendar events")?;
            let mut ids = std::collections::BTreeSet::new();
            for event in events {
                let id = event["id"].as_str().unwrap_or_default();
                let title = event["title"].as_str().unwrap_or_default();
                let start = chrono::DateTime::parse_from_rfc3339(
                    event["start"].as_str().unwrap_or_default(),
                )
                .map_err(|_| "expected an RFC3339 event start")?;
                let end =
                    chrono::DateTime::parse_from_rfc3339(event["end"].as_str().unwrap_or_default())
                        .map_err(|_| "expected an RFC3339 event end")?;
                if event["link"]
                    .as_str()
                    .is_some_and(|link| !valid_schedule_link(link))
                {
                    return Err("event link must be an HTTP or HTTPS URL".into());
                }
                if id.trim().is_empty()
                    || !ids.insert(id)
                    || title.trim().is_empty()
                    || start.date_naive() > day
                    || end.date_naive() < day
                    || end <= start
                {
                    return Err("event must have a unique ID, title, and a valid time within the selected day".into());
                }
            }
        }
        DAY => {
            let date = daily_date(&value["date"])?;
            if key != value["date"].as_str() {
                return Err("day record key must match its date".into());
            }
            for blocks in ["timeBlocks", "scheduleItems"]
                .iter()
                .filter_map(|field| value[*field].as_array())
            {
                for block in blocks {
                    let instant = |name: &str| {
                        let text = block[name].as_str().unwrap_or_default();
                        chrono::DateTime::parse_from_rfc3339(text).map_err(
                            |_| "schedule items and focus blocks must use valid RFC3339 times",
                        )
                    };
                    if block["link"]
                        .as_str()
                        .is_some_and(|link| !valid_schedule_link(link))
                    {
                        return Err("schedule link must be an HTTP or HTTPS URL".into());
                    }
                    let start = instant("start")?;
                    let end = instant("end")?;
                    if start.date_naive() != date
                        || end.date_naive() != date
                        || start >= end
                        || block["label"]
                            .as_str()
                            .is_none_or(|label| label.trim().is_empty())
                    {
                        return Err(
                            "schedule items and focus blocks require a title and an ordered time range within the day"
                                .into(),
                        );
                    }
                }
            }
        }
        MEETING_NOTE => {
            daily_date(&value["date"])?;
            let link = value["noteLink"]
                .as_str()
                .and_then(|link| url::Url::parse(link).ok())
                .filter(|url| {
                    url.scheme() == "obsidian"
                        && url.host_str() == Some("open")
                        && url.username().is_empty()
                        && url.password().is_none()
                });
            if link.is_none() {
                return Err("meeting note link must open a note in Obsidian".into());
            }
        }
        TASK => {
            let planned = value["plannedFor"].as_str().unwrap_or_default();
            if planned != "someday" && daily_date(&value["plannedFor"]).is_err() {
                period_range("weekly-review", planned)?;
            }
            if value["title"]
                .as_str()
                .is_none_or(|title| title.trim().is_empty())
            {
                return Err("task title must not be blank".into());
            }
            if let Some(notes) = value["progressNotes"].as_array() {
                for note in notes {
                    daily_date(&note["date"])?;
                }
            }
            if let Some(history) = value["triageHistory"].as_array() {
                for entry in history {
                    daily_date(&entry["date"])?;
                }
            }
            if (value["status"] == "done") != value["doneAt"].is_string() {
                return Err("only done tasks must have a completion timestamp".into());
            }
            if let Some(timestamp) = value["doneAt"].as_str() {
                chrono::DateTime::parse_from_rfc3339(timestamp)
                    .map_err(|_| "invalid task completion timestamp")?;
            }
        }
        _ => {}
    }
    Ok(())
}

pub fn period_range(ritual: &str, period: &str) -> Result<(NaiveDate, NaiveDate), String> {
    let fail = || "invalid ritual period; use YYYY, YYYY-Www, YYYY-MM, or YYYY-Qn".to_owned();
    let (year, suffix) = period.split_once('-').unwrap_or((period, ""));
    let year_number: i32 = year.parse().map_err(|_| fail())?;
    if year.len() != 4
        || !year.bytes().all(|byte| byte.is_ascii_digit())
        || !(1..=9999).contains(&year_number)
    {
        return Err(fail());
    }
    let date = |year, month, day| NaiveDate::from_ymd_opt(year, month, day).ok_or_else(fail);
    let month_range = |month, count| {
        let start = date(year_number, month, 1)?;
        let end_month = month + count;
        let next = if end_month == 13 {
            date(year_number + 1, 1, 1)?
        } else {
            date(year_number, end_month, 1)?
        };
        Ok((start, next - Duration::days(1)))
    };
    match ritual {
        "annual-realign" if period.len() == 4 => {
            Ok((date(year_number, 1, 1)?, date(year_number, 12, 31)?))
        }
        "weekly-review" if suffix.len() == 3 && suffix.starts_with('W') && digits(&suffix[1..]) => {
            let week = suffix[1..].parse().map_err(|_| fail())?;
            let start =
                NaiveDate::from_isoywd_opt(year_number, week, Weekday::Mon).ok_or_else(fail)?;
            Ok((start, start + Duration::days(6)))
        }
        "monthly-goals" if suffix.len() == 2 && digits(suffix) => {
            month_range(suffix.parse().map_err(|_| fail())?, 1)
        }
        "quarterly-compass"
            if suffix.len() == 2
                && suffix.starts_with('Q')
                && matches!(suffix.as_bytes()[1], b'1'..=b'4') =>
        {
            month_range(u32::from(suffix.as_bytes()[1] - b'1') * 3 + 1, 3)
        }
        _ => Err(fail()),
    }
}

fn digits(value: &str) -> bool {
    value.bytes().all(|byte| byte.is_ascii_digit())
}

fn markdown_text(value: &str) -> String {
    let mut output = String::new();
    for char in value.chars() {
        if char == '\r' {
            continue;
        }
        if char == '\n' {
            output.push_str(" / ");
            continue;
        }
        if char.is_ascii_punctuation() {
            output.push('\\');
        }
        output.push(char);
    }
    output
}

fn format_value(value: &Value) -> String {
    match value {
        Value::String(text) => markdown_text(text),
        Value::Array(values) => values
            .iter()
            .map(format_value)
            .collect::<Vec<_>>()
            .join("; "),
        Value::Object(fields) => fields
            .iter()
            .map(|(key, value)| format!("{}: {}", markdown_text(key), format_value(value)))
            .collect::<Vec<_>>()
            .join(", "),
        value => value.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn reviews_roll_up_recorded_wins_and_preserve_old_reflections() {
        let package =
            TemplatePackage::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("templates/planner"))
                .unwrap();
        let row = |key, year, ritual, period, wins: Value| {
            let mut value = json!({"$type":REFLECTION,"year":year,"ritual":ritual,"period":period,
                "answers":[{"prompt":"What worked?","answer":"Small steps"}]});
            if !wins.is_null() {
                value["wins"] = wins;
            }
            json!({"rkey":key,"value":value})
        };
        let quarterly_win = json!([{"text":"Finished the launch","source":"task-key"}]);
        let snapshot = Backup::parse(
            json!({
                "formatVersion":1,"template":"planner","space":"fixture",
                "collections":{REFLECTION:[
                    row("old",2026,"yearEnd","2026",Value::Null),
                    row("week",2026,"weekly","2026-W53",Value::Null),
                    row("month",2027,"monthly","2027-01",Value::Null),
                    row("quarter",2027,"quarterly","2027-Q1",quarterly_win.clone()),
                    row("annual",2027,"annual","2027",Value::Null)
                ]}
            }),
            &package,
        )
        .unwrap();
        let month = snapshot.context("monthly-review", "2027-01", None).unwrap();
        assert_eq!(month["weeklyReflections"][0]["period"], "2026-W53");
        let quarter = snapshot
            .context("quarterly-review", "2027-Q1", None)
            .unwrap();
        assert_eq!(quarter["monthlyReflections"][0]["period"], "2027-01");
        let year = snapshot.context("annual-review", "2027", None).unwrap();
        assert_eq!(year["quarterlyReflections"][0]["wins"], quarterly_win);
        assert_eq!(
            snapshot.context("annual-realign", "2027", None).unwrap()["hasPriorAnnualReview"],
            false
        );
        assert_eq!(
            snapshot.context("annual-realign", "2028", None).unwrap()["hasPriorAnnualReview"],
            true
        );
    }

    #[test]
    fn daily_records_validate_dates_and_completion() {
        let day = json!({"date":"2028-02-29"});
        assert!(validate_daily_record(DAY, Some("2028-02-29"), &day).is_ok());
        assert!(validate_daily_record(DAY, Some("2028-03-01"), &day).is_err());
        assert!(validate_daily_record(DAY, None, &day).is_err());

        let mut task = json!({"title":"Write draft","status":"done","plannedFor":"2026-W53",
            "doneAt":"2027-01-01T23:05:00-08:00","win":true});
        assert!(validate_daily_record(TASK, None, &task).is_ok());
        task["plannedFor"] = json!("2027-W53");
        assert!(validate_daily_record(TASK, None, &task).is_err());
        task["plannedFor"] = json!("someday");
        task["status"] = json!("open");
        assert!(validate_daily_record(TASK, None, &task).is_err());
        task.as_object_mut().unwrap().remove("doneAt");
        assert!(validate_daily_record(TASK, None, &task).is_ok());
        task["win"] = json!(false);
        assert!(validate_daily_record(TASK, None, &task).is_ok());
    }

    #[test]
    fn full_annual_path_resumes_from_the_completed_prefix() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("templates/planner");
        let package = TemplatePackage::load(&root).unwrap();
        let steps: Vec<_> = FULL
            .iter()
            .map(|step| {
                json!({
                    "rkey":format!("2027-{step}"),
                    "value":{"$type":CHECKPOINT,"year":2027,"path":"full","step":step}
                })
            })
            .collect();
        for completed in 0..=FULL.len() {
            let backup = Backup::parse(
                json!({
                    "formatVersion":1,"template":"planner","space":"fixture",
                    "collections":{CHECKPOINT:steps[..completed]}
                }),
                &package,
            )
            .unwrap();
            let state = backup.context("annual-realign", "2027", None).unwrap();
            assert_eq!(state["progress"]["completed"], json!(FULL[..completed]));
            assert_eq!(state["progress"]["next"], json!(FULL.get(completed)));
        }
    }
}
