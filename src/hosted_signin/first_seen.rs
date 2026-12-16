//! Durable first-seen times for Projects records (option C of
//! docs/design/lease-time-trust.md).
//!
//! Each verified sync round sends the round's record keys to one store. The
//! store gives every new key the same time from its own clock and the next
//! batch number, in one transaction, and returns the stored value for every
//! key. Replay only applies records whose times are stored, so accepted
//! history depends only on the records and these rows.
//!
//! Production uses the `ProjectsPolicyStore` Durable Object's SQL tables
//! (`deploy/projects/projects-worker.js`). Without the Worker, an in-process
//! store with the same rules is used, which a restart loses.
use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex, RwLock},
};

use serde::{Deserialize, Serialize};

use crate::project_board::store::Error as BoardError;
use crate_projects::shared::SharedRecord;

const ENDPOINT: &str = "http://projects-policy-store.internal/first-seen";
pub(super) const PREFIX: &str = "social.crate.projects.";
pub(super) const MEMBER_COLLECTION: &str = crate_projects::projects_members::MEMBER_COLLECTION;
/// Shown to the owner while a Space fails closed.
pub(super) const LOST_NOTICE: &str =
    "Board timing history is unavailable; an operator must restore or reset it";

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub(super) struct Key {
    pub(super) repo: String,
    pub(super) collection: String,
    pub(super) rkey: String,
    pub(super) cid: String,
}

impl Key {
    pub(super) fn of(row: &SharedRecord) -> Option<Self> {
        row.collection.starts_with(PREFIX).then(|| Self {
            repo: row.repo.clone(),
            collection: row.collection.clone(),
            rkey: row.rkey.clone(),
            cid: row
                .verified_cid
                .as_ref()
                .map(|cid| cid.as_ref().to_string())
                .unwrap_or_else(|| "unverified".into()),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Seen {
    pub(super) seen_ms: i64,
    pub(super) batch: u64,
    pub(super) legacy: bool,
    /// The role a member record named, kept because a replaced member
    /// record's old version can no longer be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) role: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Row {
    #[serde(flatten)]
    pub(super) key: Key,
    #[serde(flatten)]
    pub(super) seen: Seen,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct NewKey {
    #[serde(flatten)]
    pub(super) key: Key,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) role: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Request {
    pub(super) keys: Vec<NewKey>,
    /// Every member repo was read and verified in this round.
    pub(super) complete: bool,
    /// This process has seen the Space's cutover.
    pub(super) known: bool,
    /// The space index lists this Space.
    pub(super) known_in_index: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(super) enum Reply {
    Ok {
        epoch: String,
        cutover_ms: i64,
        #[serde(default)]
        reset_ms: Option<i64>,
        rows: Vec<Row>,
        members: Vec<Row>,
    },
    /// No cutover yet and this round can't make one.
    Pending { epoch: String },
    /// The Space had timing history that is gone.
    Lost { epoch: String },
}

#[async_trait::async_trait]
pub(super) trait Store: Send + Sync {
    async fn record(&self, space_id: &str, request: &Request) -> Result<Reply, String>;
}

pub(super) struct WorkerStore(reqwest::Client);

impl WorkerStore {
    pub(super) fn new() -> Result<Self, String> {
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .map(Self)
            .map_err(|error| error.to_string())
    }
}

#[async_trait::async_trait]
impl Store for WorkerStore {
    async fn record(&self, space_id: &str, request: &Request) -> Result<Reply, String> {
        let response = self
            .0
            .post(format!("{ENDPOINT}/{space_id}"))
            .header("content-type", "application/json")
            .body(serde_json::to_vec(request).map_err(|error| error.to_string())?)
            .send()
            .await
            .map_err(|error| error.to_string())?;
        if response.status() != 200 {
            return Err(format!("first-seen store returned {}", response.status()));
        }
        let body = response.bytes().await.map_err(|error| error.to_string())?;
        serde_json::from_slice(&body).map_err(|error| error.to_string())
    }
}

#[derive(Clone, Default)]
struct Cutover {
    cutover_ms: Option<i64>,
    next_batch: u64,
    reset_ms: Option<i64>,
}

#[derive(Clone)]
pub(super) struct Tables {
    epoch: String,
    recreated: bool,
    first_seen: BTreeMap<(String, Key), Seen>,
    cutover: BTreeMap<String, Cutover>,
}

/// The Durable Object's rules, in process. Used without the Worker and as the
/// fake store in tests, where it can fail, lose its tables or be restored.
#[derive(Default)]
pub(super) struct MemoryStore {
    tables: Mutex<Option<Tables>>,
    /// Like the Durable Object's key-value marker: survives losing the tables.
    initialized: Mutex<bool>,
    #[cfg(test)]
    pub(super) clock: Mutex<Option<i64>>,
    #[cfg(test)]
    pub(super) failing: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    pub(super) gate: Mutex<Option<Arc<tokio::sync::Notify>>>,
}

impl MemoryStore {
    fn now(&self) -> i64 {
        #[cfg(test)]
        if let Some(now) = *self.clock.lock().unwrap() {
            return now;
        }
        chrono::Utc::now().timestamp_millis()
    }

    fn apply(&self, space_id: &str, request: &Request) -> Reply {
        let now = self.now();
        let mut guard = self.tables.lock().unwrap();
        let tables = guard.get_or_insert_with(|| {
            let mut initialized = self.initialized.lock().unwrap();
            let recreated = *initialized;
            *initialized = true;
            Tables {
                epoch: super::nonce(),
                recreated,
                first_seen: Default::default(),
                cutover: Default::default(),
            }
        });
        let epoch = tables.epoch.clone();
        let insert_legacy = |tables: &mut Tables| {
            tables
                .first_seen
                .retain(|(space, _), _| space.as_str() != space_id);
            for key in &request.keys {
                tables.first_seen.insert(
                    (space_id.to_owned(), key.key.clone()),
                    Seen {
                        seen_ms: now,
                        batch: 0,
                        legacy: true,
                        role: key.role.clone(),
                    },
                );
            }
        };
        match tables.cutover.get(space_id).cloned() {
            None => {
                if request.known || (tables.recreated && request.known_in_index) {
                    return Reply::Lost { epoch };
                }
                if !request.complete {
                    return Reply::Pending { epoch };
                }
                insert_legacy(tables);
                tables.cutover.insert(
                    space_id.into(),
                    Cutover {
                        cutover_ms: Some(now),
                        next_batch: 1,
                        reset_ms: None,
                    },
                );
            }
            Some(Cutover {
                cutover_ms: None,
                reset_ms,
                ..
            }) => {
                if !request.complete {
                    return Reply::Pending { epoch };
                }
                insert_legacy(tables);
                tables.cutover.insert(
                    space_id.into(),
                    Cutover {
                        cutover_ms: Some(now),
                        next_batch: 1,
                        reset_ms,
                    },
                );
            }
            Some(mut cutover) => {
                let fresh: Vec<_> = request
                    .keys
                    .iter()
                    .filter(|key| {
                        !tables
                            .first_seen
                            .contains_key(&(space_id.to_owned(), key.key.clone()))
                    })
                    .collect();
                if !fresh.is_empty() {
                    let batch = cutover.next_batch;
                    cutover.next_batch += 1;
                    for key in fresh {
                        tables.first_seen.insert(
                            (space_id.to_owned(), key.key.clone()),
                            Seen {
                                seen_ms: now,
                                batch,
                                legacy: false,
                                role: key.role.clone(),
                            },
                        );
                    }
                    tables.cutover.insert(space_id.into(), cutover);
                }
            }
        }
        let cutover = &tables.cutover[space_id];
        let row = |key: &Key| {
            tables
                .first_seen
                .get(&(space_id.to_owned(), key.clone()))
                .map(|seen| Row {
                    key: key.clone(),
                    seen: seen.clone(),
                })
        };
        Reply::Ok {
            epoch,
            cutover_ms: cutover.cutover_ms.unwrap_or(now),
            reset_ms: cutover.reset_ms,
            rows: request
                .keys
                .iter()
                .filter_map(|key| row(&key.key))
                .collect(),
            members: tables
                .first_seen
                .iter()
                .filter(|((space, key), _)| {
                    space.as_str() == space_id && key.collection == MEMBER_COLLECTION
                })
                .map(|((_, key), seen)| Row {
                    key: key.clone(),
                    seen: seen.clone(),
                })
                .collect(),
        }
    }
}

#[cfg(test)]
impl Tables {
    pub(super) fn debug(&self) -> String {
        format!(
            "{} {:?} {:?}",
            self.epoch,
            self.first_seen,
            self.cutover
                .iter()
                .map(|(space, cutover)| (space, cutover.cutover_ms, cutover.next_batch))
                .collect::<Vec<_>>()
        )
    }
}

#[cfg(test)]
impl MemoryStore {
    /// The tables are dropped; the initialized marker survives.
    pub(super) fn lose_tables(&self) {
        *self.tables.lock().unwrap() = None;
    }

    /// What an operator's reset does: a pending cutover for the Space.
    pub(super) fn operator_reset(&self, space_id: &str, reset_ms: i64) {
        let mut guard = self.tables.lock().unwrap();
        let tables = guard.as_mut().expect("tables exist");
        tables.cutover.insert(
            space_id.into(),
            Cutover {
                cutover_ms: None,
                next_batch: 1,
                reset_ms: Some(reset_ms),
            },
        );
    }

    pub(super) fn snapshot(&self) -> (Option<Tables>, bool) {
        (
            self.tables.lock().unwrap().clone(),
            *self.initialized.lock().unwrap(),
        )
    }

    /// Point-in-time recovery to a snapshot.
    pub(super) fn restore(&self, snapshot: (Option<Tables>, bool)) {
        *self.tables.lock().unwrap() = snapshot.0;
        *self.initialized.lock().unwrap() = snapshot.1;
    }
}

#[async_trait::async_trait]
impl Store for MemoryStore {
    async fn record(&self, space_id: &str, request: &Request) -> Result<Reply, String> {
        #[cfg(test)]
        {
            let gate = self.gate.lock().unwrap().clone();
            if let Some(gate) = gate {
                gate.notified().await;
            }
            if self.failing.load(std::sync::atomic::Ordering::SeqCst) {
                return Err("first-seen store unreachable".into());
            }
        }
        Ok(self.apply(space_id, request))
    }
}

/// The stored times a replay reads.
#[derive(Clone, Debug, Default)]
pub(super) struct Times {
    pub(super) reset_ms: Option<i64>,
    pub(super) seen: HashMap<Key, Seen>,
    /// Every member record version this Space has had, present or not.
    pub(super) members: BTreeMap<Key, Seen>,
}

impl Times {
    /// Every row legacy at `cutover_ms`, as a first cutover stores them.
    #[cfg(test)]
    pub(super) fn legacy(rows: &[SharedRecord], cutover_ms: i64) -> Self {
        let mut times = Self::default();
        for row in rows {
            let Some(key) = Key::of(row) else { continue };
            let seen = Seen {
                seen_ms: cutover_ms,
                batch: 0,
                legacy: true,
                role: member_role(&key, row),
            };
            if key.collection == MEMBER_COLLECTION {
                times.members.insert(key.clone(), seen.clone());
            }
            times.seen.insert(key, seen);
        }
        times
    }

    pub(super) fn of(&self, row: &SharedRecord) -> Option<&Seen> {
        self.seen.get(&Key::of(row)?)
    }

    pub(super) fn notice(&self) -> Option<String> {
        self.reset_ms.map(|ms| {
            let date = chrono::DateTime::from_timestamp_millis(ms)
                .map(|at| at.format("%Y-%m-%d").to_string())
                .unwrap_or_default();
            format!("timing history was reset on {date}")
        })
    }
}

/// Records ready to replay, and whether this round may write.
pub(super) struct Timed {
    pub(super) rows: Vec<SharedRecord>,
    pub(super) times: Arc<Times>,
    /// Why writes are refused, when the rows are the last good state.
    pub(super) refused: Option<Refusal>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Refusal {
    /// The store can't be reached, or no complete round has cut over yet.
    Unavailable,
    /// The Space's timing history is gone (fail-closed).
    Lost,
}

impl Refusal {
    pub(super) fn error(self) -> BoardError {
        match self {
            Self::Unavailable => BoardError::TimingUnavailable,
            Self::Lost => BoardError::TimingLost,
        }
    }
}

impl Timed {
    pub(super) fn writable(&self) -> Result<(), BoardError> {
        self.refused.map_or(Ok(()), |refusal| Err(refusal.error()))
    }

    pub(super) fn notice(&self) -> Option<String> {
        match self.refused {
            Some(Refusal::Lost) => Some(LOST_NOTICE.into()),
            _ => self.times.notice(),
        }
    }
}

#[derive(Default)]
struct SpaceState {
    epoch: Option<String>,
    cutover_ms: Option<i64>,
    seen: HashMap<Key, Seen>,
    members: BTreeMap<Key, Seen>,
    last_good: Option<(Vec<SharedRecord>, Arc<Times>)>,
}

pub(super) struct Timing {
    store: RwLock<Arc<dyn Store>>,
    spaces: Mutex<HashMap<String, SpaceState>>,
}

impl Timing {
    pub(super) fn new(store: Arc<dyn Store>) -> Arc<Self> {
        Arc::new(Self {
            store: RwLock::new(store),
            spaces: Default::default(),
        })
    }

    pub(super) fn from_env() -> Arc<Self> {
        if std::env::var("PROJECTS_POLICY_WORKER").as_deref() == Ok("1") {
            match WorkerStore::new() {
                Ok(store) => return Self::new(Arc::new(store)),
                Err(error) => eprintln!("projects: first-seen store client failed: {error}"),
            }
        }
        Self::new(Arc::new(MemoryStore::default()))
    }

    #[cfg(test)]
    pub(super) fn set_store(&self, store: Arc<dyn Store>) {
        *self.store.write().unwrap() = store;
        self.restart();
    }

    /// Forget everything in memory, as a container restart does.
    #[cfg(test)]
    pub(super) fn restart(&self) {
        self.spaces.lock().unwrap().clear();
    }

    fn store(&self) -> Arc<dyn Store> {
        self.store.read().unwrap().clone()
    }

    /// Whether this process has seen the Space's cutover.
    pub(super) fn knows(&self, space: &str) -> bool {
        self.spaces
            .lock()
            .unwrap()
            .get(space)
            .is_some_and(|state| state.epoch.is_some())
    }

    pub(super) fn stale(&self, space: &str, refusal: Refusal) -> Result<Timed, BoardError> {
        let spaces = self.spaces.lock().unwrap();
        let (rows, times) = spaces
            .get(space)
            .and_then(|state| state.last_good.clone())
            .ok_or(refusal.error())?;
        Ok(Timed {
            rows,
            times,
            refused: Some(refusal),
        })
    }

    /// Time one verified round of `rows` and return what replay may use.
    pub(super) async fn round(
        &self,
        space: &str,
        rows: Vec<SharedRecord>,
        complete: bool,
        known_in_index: bool,
    ) -> Result<Timed, BoardError> {
        let id = space_id(space);
        for resend_all in [false, true] {
            let (keys, known) = {
                let spaces = self.spaces.lock().unwrap();
                let state = spaces.get(space);
                let known = state.is_some_and(|state| state.epoch.is_some());
                let keys: Vec<NewKey> = rows
                    .iter()
                    .filter_map(|row| Some((Key::of(row)?, row)))
                    .filter(|(key, _)| {
                        resend_all || state.is_none_or(|state| !state.seen.contains_key(key))
                    })
                    .map(|(key, row)| NewKey {
                        role: member_role(&key, row),
                        key,
                    })
                    .collect();
                (keys, known)
            };
            let sent_all = keys.len() == rows.iter().filter_map(Key::of).count();
            // A cutover marks every key in the batch legacy, so it needs them all.
            let request = Request {
                keys,
                complete: complete && sent_all,
                known,
                known_in_index,
            };
            let reply = match self.store().record(&id, &request).await {
                Ok(reply) => reply,
                Err(error) => {
                    eprintln!("projects: first-seen store unavailable for {space}: {error}");
                    return self.stale(space, Refusal::Unavailable);
                }
            };
            let (epoch, cutover_ms, reset_ms, stored, members) = match reply {
                Reply::Pending { .. } if complete && !sent_all => continue,
                Reply::Pending { .. } => {
                    eprintln!("projects: {space} waits for a complete round to start timing");
                    return self.stale(space, Refusal::Unavailable);
                }
                Reply::Lost { epoch } => {
                    if let Some(state) = self.spaces.lock().unwrap().get_mut(space) {
                        // A reset needs every key again.
                        state.seen.clear();
                    }
                    eprintln!(
                        "projects: timing history for {space} is unavailable (first-seen id {id}, table epoch {epoch}); an operator must restore or reset it"
                    );
                    return self.stale(space, Refusal::Lost);
                }
                Reply::Ok {
                    epoch,
                    cutover_ms,
                    reset_ms,
                    rows,
                    members,
                } => (epoch, cutover_ms, reset_ms, rows, members),
            };
            let mut spaces = self.spaces.lock().unwrap();
            let state = spaces.entry(space.into()).or_default();
            if state.epoch.as_deref() != Some(&epoch) || state.cutover_ms != Some(cutover_ms) {
                if state.epoch.is_some() {
                    eprintln!(
                        "projects: timing history for {space} changed (restored or reset); rereading it"
                    );
                }
                // Values from before a restore or reset don't apply.
                state.seen.clear();
                state.epoch = Some(epoch);
                state.cutover_ms = Some(cutover_ms);
            }
            for row in stored {
                state.seen.insert(row.key, row.seen);
            }
            state.members = members.into_iter().map(|row| (row.key, row.seen)).collect();
            let seen: HashMap<Key, Seen> = rows
                .iter()
                .filter_map(Key::of)
                .filter_map(|key| Some((key.clone(), state.seen.get(&key)?.clone())))
                .collect();
            if seen.len() != rows.iter().filter_map(Key::of).count() {
                // Keys this round didn't resend after a restore or reset.
                continue;
            }
            let times = Arc::new(Times {
                reset_ms,
                seen,
                members: state.members.clone(),
            });
            state.last_good = Some((rows.clone(), times.clone()));
            return Ok(Timed {
                rows,
                times,
                refused: None,
            });
        }
        eprintln!("projects: first-seen store returned an incomplete batch for {space}");
        self.stale(space, Refusal::Unavailable)
    }

    /// Record a write Projects accepted, as its own batch. A failure only
    /// delays its time to the next round.
    pub(super) async fn record_live(&self, space: &str, row: &SharedRecord) {
        let Some(key) = Key::of(row) else { return };
        let request = Request {
            keys: vec![NewKey {
                role: member_role(&key, row),
                key,
            }],
            complete: false,
            known: true,
            known_in_index: true,
        };
        match self.store().record(&space_id(space), &request).await {
            Ok(Reply::Ok {
                epoch,
                rows: stored,
                ..
            }) => {
                let mut spaces = self.spaces.lock().unwrap();
                if let Some(state) = spaces.get_mut(space)
                    && state.epoch.as_deref() == Some(&epoch)
                {
                    for row in stored {
                        state.seen.insert(row.key, row.seen);
                    }
                }
            }
            Ok(_) => {}
            Err(error) => eprintln!("projects: could not time a live write in {space}: {error}"),
        }
    }
}

fn member_role(key: &Key, row: &SharedRecord) -> Option<String> {
    (key.collection == MEMBER_COLLECTION)
        .then(|| row.value["role"].as_str().map(str::to_owned))
        .flatten()
}

/// The hashed Space id used in the store path, the same as the space index.
pub(super) fn space_id(space: &str) -> String {
    super::space_index::doc_id("space", space)
}
