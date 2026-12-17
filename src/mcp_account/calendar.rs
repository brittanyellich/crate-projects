use atrium_xrpc::XrpcClient;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use crate_projects::{
    personal::{RecordWrite, WriteAction},
    planner::CALENDAR_DAY,
};

use super::AccountServer;

const MAX_EVENTS: usize = 50;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CalendarInput {
    date: String,
    events: Vec<CalendarEvent>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CalendarEvent {
    id: String,
    title: String,
    start: String,
    end: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    link: Option<String>,
}

pub(super) fn input_schema() -> Value {
    json!({"type":"object","properties":{"date":{"type":"string","description":"Local date in YYYY-MM-DD format"},
        "events":{"type":"array","maxItems":MAX_EVENTS,"items":{"type":"object",
            "properties":{"id":{"type":"string"},"title":{"type":"string"},"start":{"type":"string","format":"date-time"},"end":{"type":"string","format":"date-time"},"link":{"type":"string","maxLength":2048}},
            "required":["id","title","start","end"],"additionalProperties":false}}},
        "required":["date","events"],"additionalProperties":false})
}

impl<X: XrpcClient + Sync + 'static> AccountServer<X> {
    pub(super) async fn set_calendar(&self, input: CalendarInput) -> Result<Value, String> {
        self.require_record_access().await?;
        let space = self.personal("planner")?;
        self.require_write(CALENDAR_DAY)?;
        let record = json!({"$type":CALENDAR_DAY,"date":input.date,"events":input.events});
        self.validate_planner_record(&space, CALENDAR_DAY, Some(&input.date), &record)
            .await?;
        let _guard = self.0.realign_writes.lock().await;
        let current = self.existing(&space, CALENDAR_DAY, &input.date).await?;
        if current.as_ref() != Some(&record) {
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
                        collection: CALENDAR_DAY,
                        key: Some(&input.date),
                        value: &record,
                    },
                )
                .await?;
        }
        Ok(json!({"date":input.date,"eventCount":input.events.len()}))
    }
}
