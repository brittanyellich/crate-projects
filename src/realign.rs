//! Conversion from the original browser's realign-2027-v1 localStorage value.
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

pub const DRAFT: &str = "social.crate.planner.realignDraft";
pub const KEY: &str = "2027";
const AREAS: [(&str, &str); 8] = [
    ("personal", "personal"),
    ("fun", "recreation"),
    ("work", "workLearning"),
    ("family", "relationships"),
    ("health", "health"),
    ("spirit", "growth"),
    ("money", "financial"),
    ("space", "environment"),
];

pub fn draft(state: &Value) -> Result<Value, String> {
    validate_state(state)?;
    let encoded = serde_json::to_string(state).map_err(|_| "could not encode Realign state")?;
    if encoded.len() > 524_288 {
        return Err("Realign state exceeds the 512 KiB draft limit".into());
    }
    Ok(json!({"$type":DRAFT,"year":2027,"stateJson":encoded}))
}

pub fn validate_state(state: &Value) -> Result<(), String> {
    if !state.is_object() {
        return Err("expected the Realign browser state object".into());
    }
    if state.get("focus").is_some_and(|v| !v.is_array())
        || state.get("routines").is_some_and(|v| {
            !v.as_array()
                .is_some_and(|rows| rows.iter().all(Value::is_object))
        })
        || state.get("goals").is_some_and(|v| {
            !v.as_object().is_some_and(|areas| {
                areas.values().all(|area| {
                    area.is_object()
                        && area.get("items").is_none_or(|items| {
                            items
                                .as_array()
                                .is_some_and(|rows| rows.iter().all(Value::is_object))
                        })
                })
            })
        })
    {
        return Err("Realign goals, routines, or focus do not match the browser format".into());
    }
    if let Some(cadence) = state.get("reviewCadence")
        && (!cadence.is_object()
            || cadence
                .get("weeklyDay")
                .is_some_and(|value| !value.as_u64().is_some_and(|day| (1..=7).contains(&day)))
            || cadence
                .get("monthlyTiming")
                .is_some_and(|value| !matches!(value.as_str(), Some("lastDay" | "firstWeekend"))))
    {
        return Err("Realign review cadence contains an invalid date setting".into());
    }
    if let Some(compass) = state.get("compass") {
        let areas = compass
            .as_object()
            .ok_or("Realign compass must be an object")?;
        for (area, _) in AREAS {
            let Some(value) = areas.get(area) else {
                continue;
            };
            let scores = value
                .as_object()
                .ok_or_else(|| format!("Realign compass.{area} must be an object"))?;
            for field in ["now", "goal"] {
                if let Some(value) = scores.get(field)
                    && !value.is_null()
                    && !value.as_str().is_some_and(|text| text.trim().is_empty())
                    && score(value).is_none()
                {
                    return Err(format!(
                        "Realign compass.{area}.{field} must be an integer from 1 to 10 or blank"
                    ));
                }
            }
        }
    }
    Ok(())
}

pub fn revision(record: &Value) -> Result<String, String> {
    let encoded = record["stateJson"]
        .as_str()
        .ok_or("invalid stored Realign draft")?;
    Ok(format!("{:x}", Sha256::digest(encoded.as_bytes())))
}

/// Stable destination keys describe UI slots. The source never assigned IDs.
fn slot_key(slot: &str) -> String {
    crate::planner::stable_record_key(format!("realign-2027-v1/{slot}").as_bytes())
}

fn text(value: &Value) -> Option<&str> {
    value.as_str().filter(|text| !text.trim().is_empty())
}

fn strings(value: &Value) -> Vec<&str> {
    value
        .as_object()
        .into_iter()
        .flat_map(|map| map.values())
        .filter_map(text)
        .collect()
}

fn score(value: &Value) -> Option<u64> {
    value.as_u64().filter(|score| (1..=10).contains(score))
}

pub fn backup(state: &Value, space: &str) -> Result<Value, String> {
    let mut collections = Map::new();
    let draft = draft(state)?;
    {
        let mut add = |name: &str, key: String, mut value: Value| {
            let collection = format!("social.crate.planner.{name}");
            value["$type"] = json!(collection);
            value["year"] = json!(2027);
            collections
                .entry(collection)
                .or_insert_with(|| json!([]))
                .as_array_mut()
                .expect("record list")
                .push(json!({"rkey":key,"value":value}));
        };
        let checkin = &state["checkin"];
        if let (Some(energy), Some(feeling)) = (score(&checkin["energy"]), text(&checkin["emo"])) {
            let mut record = json!({"energy":energy,"feeling":feeling});
            for (legacy, native) in [("heavy", "heavy"), ("lift", "lifting")] {
                if let Some(value) = text(&checkin[legacy]) {
                    record[native] = json!(value);
                }
            }
            add("checkin", slot_key("checkin"), record);
        }

        let areas: Option<Map<String, Value>> = AREAS
            .iter()
            .map(|(legacy, area)| {
                let row = &state["compass"][legacy];
                Some((
                    area.to_string(),
                    json!({"score":score(&row["now"])?, "target":score(&row["goal"])?}),
                ))
            })
            .collect();
        if let Some(areas) = areas {
            let focus: Vec<_> = state["focus"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|value| {
                    AREAS
                        .iter()
                        .find(|(key, _)| value == key)
                        .map(|(_, area)| *area)
                })
                .collect();
            add(
                "compass",
                slot_key("compass"),
                json!({"areas":areas,"focusAreas":focus}),
            );
        }

        for (section, ritual, period) in [
            ("look", "yearEnd", "2026"),
            ("release", "release", "2027"),
            ("spark", "sparks", "2027"),
        ] {
            let answers: Vec<_> = state[section]
                .as_object()
                .into_iter()
                .flat_map(|map| map.iter())
                .filter_map(|(field, value)| {
                    let answer = text(value)
                        .map(str::to_owned)
                        .unwrap_or_else(|| strings(value).join("\n"));
                    (!answer.is_empty())
                        .then(|| json!({"prompt":format!("{section}.{field}"),"answer":answer}))
                })
                .collect();
            if !answers.is_empty() {
                add(
                    "reflection",
                    slot_key(section),
                    json!({"ritual":ritual,"period":period,"answers":answers}),
                );
            }
        }

        let intent = &state["intent"];
        if let Some(word) = text(&intent["word"]) {
            let focus: Vec<_> = AREAS.iter().filter_map(|(legacy,area)| {
                let goal = &state["goals"][legacy];
                Some(json!({"area":area,"focus":text(&goal["focus"])?,"why":text(&goal["why"])?}))
            }).collect();
            let mut value = json!({"word":word,"values":strings(&intent["values"]),
                "yes":text(&intent["yes"]).into_iter().collect::<Vec<_>>(),
                "no":text(&intent["no"]).into_iter().collect::<Vec<_>>(),
                "habits":strings(&intent["habits"]),"focus":focus});
            if let Some(cadence) = state.get("reviewCadence") {
                value["reviewCadence"] = cadence.clone();
            }
            add("intentions", KEY.into(), value);
        }

        for (legacy, area) in AREAS {
            for (index, row) in state["goals"][legacy]["items"]
                .as_array()
                .into_iter()
                .flatten()
                .enumerate()
            {
                if let Some(title) = text(&row["t"])
                    && let Some(kind @ ("stretch" | "progress" | "maintain")) = row["type"].as_str()
                {
                    add(
                        "goal",
                        slot_key(&format!("goal/{legacy}/{index}")),
                        json!({"title":title,"area":area,"kind":kind,"horizon":"annual","status":"active"}),
                    );
                }
            }
        }

        for (index, row) in state["routines"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
        {
            if let (Some(habit), Some(cadence), Some(anchor)) = (
                text(&row["habit"]),
                text(&row["when"]),
                text(&row["anchor"]),
            ) {
                add(
                    "routine",
                    slot_key(&format!("routine/{index}")),
                    json!({"habit":habit,"cadence":cadence,"anchor":anchor}),
                );
            }
        }
        if let Some(letter) = text(&state["letter"]["letter"]) {
            let affirmations: Vec<_> = text(&state["letter"]["affirm"]).into_iter().collect();
            add(
                "letter",
                KEY.into(),
                json!({"text":letter,"affirmations":affirmations}),
            );
        }
    }
    collections.insert(DRAFT.into(), json!([{"rkey":KEY,"value":draft}]));
    Ok(json!({"formatVersion":1,"template":"planner","space":space,"collections":collections}))
}
