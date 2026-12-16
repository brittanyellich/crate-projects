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

/// One request to the store. Rounds after the cutover each make one batch.
/// The first snapshot (and one after an operator reset) is staged in chunks
/// under a manifest and becomes visible only in one publish transaction.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub(super) enum Request {
    Round {
        keys: Vec<NewKey>,
        /// Every member repo was read and verified in this round.
        complete: bool,
        /// This process has seen the Space's cutover.
        known: bool,
        /// The space index lists this Space.
        known_in_index: bool,
    },
    /// The snapshot's chunk count and a SHA-256 over its sorted key list.
    Manifest {
        snapshot: String,
        chunks: u32,
        hash: String,
    },
    Stage {
        snapshot: String,
        chunk: u32,
        keys: Vec<NewKey>,
    },
    Publish {
        snapshot: String,
    },
}

impl Request {
    pub(super) fn round(keys: Vec<NewKey>, complete: bool, known: bool, index: bool) -> Self {
        Self::Round {
            keys,
            complete,
            known,
            known_in_index: index,
        }
    }

    #[cfg(test)]
    fn kind(&self) -> &'static str {
        match self {
            Self::Round {
                complete: false, ..
            } => "live",
            Self::Round { .. } => "round",
            Self::Manifest { .. } => "manifest",
            Self::Stage { .. } => "stage",
            Self::Publish { .. } => "publish",
        }
    }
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
    /// No cutover yet: send the whole round as a snapshot.
    NeedsSnapshot { epoch: String },
    /// A manifest or chunk is staged; nothing is visible yet.
    Staged { epoch: String },
    /// Publish found chunks missing; staging is kept so they can be resent.
    Incomplete { epoch: String },
    /// Publish found staged keys that don't match the manifest; staging dropped.
    Mismatch { epoch: String },
    /// The Space has a cutover (now, or from an earlier publish).
    Published { epoch: String },
}

/// Abandoned staging expires after this long.
pub(super) const STAGING_TTL_MS: i64 = 60 * 60 * 1000;
/// Chunk and round request bodies stay well under the 4 MB request limit.
const CHUNK_BYTES: usize = 1_000_000;

/// SHA-256 (hex) over the sorted keys, one field per line, as the store checks it.
pub(super) fn manifest_hash(keys: &[NewKey]) -> String {
    use sha2::{Digest, Sha256};
    let mut sorted: Vec<&NewKey> = keys.iter().collect();
    sorted.sort_by(|left, right| left.key.cmp(&right.key));
    let mut hash = Sha256::new();
    for key in sorted {
        for field in [
            &key.key.repo,
            &key.key.collection,
            &key.key.rkey,
            &key.key.cid,
            key.role.as_deref().unwrap_or(""),
        ] {
            hash.update(field.as_bytes());
            hash.update(b"\n");
        }
    }
    hash.finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Split keys into chunks whose JSON stays under `limit` bytes. Always at
/// least one chunk, so an empty round is still sent.
pub(super) fn chunks(keys: Vec<NewKey>, limit: usize) -> Vec<Vec<NewKey>> {
    let mut out = vec![Vec::new()];
    let mut size = 0;
    for key in keys {
        let len = serde_json::to_vec(&key).map_or(0, |bytes| bytes.len()) + 1;
        if size + len > limit && !out.last().unwrap().is_empty() {
            out.push(Vec::new());
            size = 0;
        }
        size += len;
        out.last_mut().unwrap().push(key);
    }
    out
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

#[derive(Clone, Default, Debug)]
struct Staging {
    created_ms: i64,
    manifest: Option<(u32, String)>,
    chunks: std::collections::BTreeSet<u32>,
    keys: BTreeMap<Key, Option<String>>,
}

#[derive(Clone)]
pub(super) struct Tables {
    epoch: String,
    recreated: bool,
    first_seen: BTreeMap<(String, Key), Seen>,
    cutover: BTreeMap<String, Cutover>,
    staging: BTreeMap<(String, String), Staging>,
}

/// The durable record kept outside the tables, like the Durable Object's
/// key-value entries: whether tables ever existed, and every Space that has
/// cut over.
type Marker = Option<std::collections::BTreeSet<String>>;

#[cfg(test)]
#[derive(Clone, Copy)]
pub(super) struct Fault {
    pub(super) kind: &'static str,
    /// Matching requests to let through first.
    pub(super) skip: usize,
    /// Apply the request, then fail (the reply is lost).
    pub(super) after: bool,
}

/// The Durable Object's rules, in process. Used without the Worker and as the
/// fake store in tests, where it can fail, lose its tables or be restored.
#[derive(Default)]
pub(super) struct MemoryStore {
    tables: Mutex<Option<Tables>>,
    marker: Mutex<Marker>,
    #[cfg(test)]
    pub(super) clock: Mutex<Option<i64>>,
    #[cfg(test)]
    pub(super) failing: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    pub(super) faults: Mutex<Vec<Fault>>,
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
        let mut marker = self.marker.lock().unwrap();
        let mut guard = self.tables.lock().unwrap();
        let tables = guard.get_or_insert_with(|| {
            let recreated = marker.is_some();
            marker.get_or_insert_with(Default::default);
            Tables {
                epoch: super::nonce(),
                recreated,
                first_seen: Default::default(),
                cutover: Default::default(),
                staging: Default::default(),
            }
        });
        let cut_over = marker.as_mut().expect("marker set");
        tables
            .staging
            .retain(|_, staged| staged.created_ms >= now - STAGING_TTL_MS);
        let epoch = tables.epoch.clone();
        fn stage<'a>(
            tables: &'a mut Tables,
            space: &str,
            snapshot: &str,
            now: i64,
        ) -> &'a mut Staging {
            tables
                .staging
                .entry((space.into(), snapshot.into()))
                .or_insert_with(|| Staging {
                    created_ms: now,
                    ..Default::default()
                })
        }
        match request {
            Request::Round {
                keys,
                complete,
                known,
                known_in_index,
            } => match tables.cutover.get(space_id).cloned() {
                None => {
                    if cut_over.contains(space_id)
                        || *known
                        || (tables.recreated && *known_in_index)
                    {
                        return Reply::Lost { epoch };
                    }
                    if !complete {
                        return Reply::Pending { epoch };
                    }
                    Reply::NeedsSnapshot { epoch }
                }
                Some(Cutover {
                    cutover_ms: None, ..
                }) => {
                    if !complete {
                        return Reply::Pending { epoch };
                    }
                    Reply::NeedsSnapshot { epoch }
                }
                Some(mut cutover) => {
                    cut_over.insert(space_id.into());
                    let fresh: Vec<_> = keys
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
                        tables.cutover.insert(space_id.into(), cutover.clone());
                    }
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
                        rows: keys.iter().filter_map(|key| row(&key.key)).collect(),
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
            },
            Request::Manifest {
                snapshot,
                chunks,
                hash,
            } => {
                stage(tables, space_id, snapshot, now).manifest = Some((*chunks, hash.clone()));
                Reply::Staged { epoch }
            }
            Request::Stage {
                snapshot,
                chunk,
                keys,
            } => {
                let staged = stage(tables, space_id, snapshot, now);
                staged.chunks.insert(*chunk);
                for key in keys {
                    staged
                        .keys
                        .entry(key.key.clone())
                        .or_insert_with(|| key.role.clone());
                }
                Reply::Staged { epoch }
            }
            Request::Publish { snapshot } => {
                let slot = (space_id.to_owned(), snapshot.clone());
                let pending_reset = match tables.cutover.get(space_id) {
                    Some(Cutover {
                        cutover_ms: Some(_),
                        ..
                    }) => {
                        tables.staging.remove(&slot);
                        return Reply::Published { epoch };
                    }
                    Some(cutover) => cutover.reset_ms,
                    None if cut_over.contains(space_id) => return Reply::Lost { epoch },
                    None => None,
                };
                let Some(staged) = tables.staging.get(&slot) else {
                    return Reply::Incomplete { epoch };
                };
                let Some((count, hash)) = staged.manifest.clone() else {
                    return Reply::Incomplete { epoch };
                };
                if (0..count).any(|chunk| !staged.chunks.contains(&chunk)) {
                    return Reply::Incomplete { epoch };
                }
                let keys: Vec<NewKey> = staged
                    .keys
                    .iter()
                    .map(|(key, role)| NewKey {
                        key: key.clone(),
                        role: role.clone(),
                    })
                    .collect();
                if manifest_hash(&keys) != hash {
                    tables.staging.remove(&slot);
                    return Reply::Mismatch { epoch };
                }
                tables
                    .first_seen
                    .retain(|(space, _), _| space.as_str() != space_id);
                for key in keys {
                    tables.first_seen.insert(
                        (space_id.to_owned(), key.key),
                        Seen {
                            seen_ms: now,
                            batch: 0,
                            legacy: true,
                            role: key.role,
                        },
                    );
                }
                tables.cutover.insert(
                    space_id.into(),
                    Cutover {
                        cutover_ms: Some(now),
                        next_batch: 1,
                        reset_ms: pending_reset,
                    },
                );
                tables.staging.remove(&slot);
                cut_over.insert(space_id.into());
                Reply::Published { epoch }
            }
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

    pub(super) fn legacy_rows(&self, space_id: &str) -> usize {
        self.first_seen
            .iter()
            .filter(|((space, _), seen)| space == space_id && seen.legacy)
            .count()
    }

    pub(super) fn cutover_ms(&self, space_id: &str) -> Option<i64> {
        self.cutover
            .get(space_id)
            .and_then(|cutover| cutover.cutover_ms)
    }

    pub(super) fn staged(&self) -> usize {
        self.staging.len()
    }

    pub(super) fn seen(&self, space_id: &str, rkey: &str) -> Option<Seen> {
        self.first_seen
            .iter()
            .find(|((space, key), _)| space == space_id && key.rkey == rkey)
            .map(|(_, seen)| seen.clone())
    }
}

#[cfg(test)]
impl MemoryStore {
    /// The tables are dropped; the key-value marker survives.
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

    pub(super) fn snapshot(&self) -> (Option<Tables>, Marker) {
        (
            self.tables.lock().unwrap().clone(),
            self.marker.lock().unwrap().clone(),
        )
    }

    /// What a whole-object point-in-time recovery does.
    pub(super) fn restore(&self, snapshot: (Option<Tables>, Marker)) {
        *self.tables.lock().unwrap() = snapshot.0;
        *self.marker.lock().unwrap() = snapshot.1;
    }

    pub(super) fn fault(&self, kind: &'static str, skip: usize, after: bool) {
        self.faults
            .lock()
            .unwrap()
            .push(Fault { kind, skip, after });
    }
}

#[async_trait::async_trait]
impl Store for MemoryStore {
    async fn record(&self, space_id: &str, request: &Request) -> Result<Reply, String> {
        #[cfg(test)]
        {
            if self.failing.load(std::sync::atomic::Ordering::SeqCst) {
                return Err("first-seen store unreachable".into());
            }
            let fault = {
                let mut faults = self.faults.lock().unwrap();
                let position = faults.iter().position(|fault| fault.kind == request.kind());
                match position {
                    Some(index) if faults[index].skip > 0 => {
                        faults[index].skip -= 1;
                        None
                    }
                    Some(index) => Some(faults.remove(index)),
                    None => None,
                }
            };
            match fault {
                Some(Fault { after: false, .. }) => return Err("injected failure".into()),
                Some(Fault { after: true, .. }) => {
                    self.apply(space_id, request);
                    return Err("injected lost reply".into());
                }
                None => {}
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
    chunk_bytes: std::sync::atomic::AtomicUsize,
}

impl Timing {
    pub(super) fn new(store: Arc<dyn Store>) -> Arc<Self> {
        Arc::new(Self {
            store: RwLock::new(store),
            spaces: Default::default(),
            chunk_bytes: CHUNK_BYTES.into(),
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

    #[cfg(test)]
    pub(super) fn set_chunk_bytes(&self, bytes: usize) {
        self.chunk_bytes
            .store(bytes, std::sync::atomic::Ordering::SeqCst);
    }

    /// Forget everything in memory, as a container restart does.
    #[cfg(test)]
    pub(super) fn restart(&self) {
        self.spaces.lock().unwrap().clear();
    }

    fn store(&self) -> Arc<dyn Store> {
        self.store.read().unwrap().clone()
    }

    fn chunk_bytes(&self) -> usize {
        self.chunk_bytes.load(std::sync::atomic::Ordering::SeqCst)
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

    fn lost(&self, space: &str, epoch: &str) -> Result<Timed, BoardError> {
        if let Some(state) = self.spaces.lock().unwrap().get_mut(space) {
            // A reset needs every key again.
            state.seen.clear();
        }
        eprintln!(
            "projects: timing history for {space} is unavailable (first-seen id {}, table epoch {epoch}); an operator must restore or reset it",
            space_id(space)
        );
        self.stale(space, Refusal::Lost)
    }

    /// Stage the whole round as a snapshot and publish it in one step.
    async fn snapshot(&self, space: &str, rows: &[SharedRecord]) -> Result<(), Refusal> {
        let id = space_id(space);
        let keys: Vec<NewKey> = rows
            .iter()
            .filter_map(|row| {
                let key = Key::of(row)?;
                Some(NewKey {
                    role: member_role(&key, row),
                    key,
                })
            })
            .collect();
        let hash = manifest_hash(&keys);
        let parts = chunks(keys, self.chunk_bytes());
        let store = self.store();
        let send = async |request: Request| match store.record(&id, &request).await {
            Ok(reply) => Ok(reply),
            Err(error) => {
                eprintln!("projects: first-seen snapshot for {space} failed: {error}");
                Err(Refusal::Unavailable)
            }
        };
        let snapshot = hash.clone();
        let manifest = Request::Manifest {
            snapshot: snapshot.clone(),
            chunks: parts.len() as u32,
            hash,
        };
        if !matches!(send(manifest).await?, Reply::Staged { .. }) {
            return Err(Refusal::Unavailable);
        }
        for (chunk, keys) in parts.into_iter().enumerate() {
            let stage = Request::Stage {
                snapshot: snapshot.clone(),
                chunk: chunk as u32,
                keys,
            };
            if !matches!(send(stage).await?, Reply::Staged { .. }) {
                return Err(Refusal::Unavailable);
            }
        }
        match send(Request::Publish { snapshot }).await? {
            Reply::Published { .. } => {
                eprintln!("projects: {space} cut over to first-seen times");
                Ok(())
            }
            Reply::Lost { .. } => Err(Refusal::Lost),
            other => {
                eprintln!("projects: first-seen snapshot for {space} not published: {other:?}");
                Err(Refusal::Unavailable)
            }
        }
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
        let mut snapshotted = false;
        'attempt: for attempt in 0..3 {
            let (keys, known) = {
                let spaces = self.spaces.lock().unwrap();
                let state = spaces.get(space);
                let known = state.is_some_and(|state| state.epoch.is_some());
                let keys: Vec<NewKey> = rows
                    .iter()
                    .filter_map(|row| Some((Key::of(row)?, row)))
                    .filter(|(key, _)| {
                        attempt > 0 || state.is_none_or(|state| !state.seen.contains_key(key))
                    })
                    .map(|(key, row)| NewKey {
                        role: member_role(&key, row),
                        key,
                    })
                    .collect();
                (keys, known)
            };
            let mut reply_meta = None;
            let mut stored = Vec::new();
            let mut members = Vec::new();
            // A round too large for one request becomes consecutive batches.
            for part in chunks(keys, self.chunk_bytes()) {
                let request = Request::round(part, complete, known, known_in_index);
                let reply = match self.store().record(&id, &request).await {
                    Ok(reply) => reply,
                    Err(error) => {
                        eprintln!("projects: first-seen store unavailable for {space}: {error}");
                        return self.stale(space, Refusal::Unavailable);
                    }
                };
                match reply {
                    Reply::Pending { .. } => {
                        eprintln!("projects: {space} waits for a complete round to start timing");
                        return self.stale(space, Refusal::Unavailable);
                    }
                    Reply::Lost { epoch } => return self.lost(space, &epoch),
                    Reply::NeedsSnapshot { epoch } if !snapshotted => {
                        match self.snapshot(space, &rows).await {
                            Ok(()) => {
                                snapshotted = true;
                                continue 'attempt;
                            }
                            Err(Refusal::Lost) => return self.lost(space, &epoch),
                            Err(refusal) => return self.stale(space, refusal),
                        }
                    }
                    Reply::Ok {
                        epoch,
                        cutover_ms,
                        reset_ms,
                        rows: part_rows,
                        members: part_members,
                    } => {
                        reply_meta = Some((epoch, cutover_ms, reset_ms));
                        stored.extend(part_rows);
                        members = part_members;
                    }
                    other => {
                        eprintln!("projects: unexpected first-seen reply for {space}: {other:?}");
                        return self.stale(space, Refusal::Unavailable);
                    }
                }
            }
            let Some((epoch, cutover_ms, reset_ms)) = reply_meta else {
                continue;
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

    /// Time a record Projects just wrote, as its own batch. The CID is only
    /// known after the write, so this runs after it; on failure the caller
    /// must not report success, and the record stays untimed (never
    /// applied) until a later round times it.
    pub(super) async fn record_live(&self, space: &str, row: &SharedRecord) -> Result<(), Refusal> {
        let Some(key) = Key::of(row) else {
            return Ok(());
        };
        let request = Request::round(
            vec![NewKey {
                role: member_role(&key, row),
                key,
            }],
            false,
            self.knows(space),
            false,
        );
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
                Ok(())
            }
            Ok(Reply::Lost { .. }) => Err(Refusal::Lost),
            // Before the Space's first cutover: its snapshot will time this.
            Ok(Reply::Pending { .. }) => Ok(()),
            Ok(other) => {
                eprintln!("projects: could not time a live write in {space}: {other:?}");
                Err(Refusal::Unavailable)
            }
            Err(error) => {
                eprintln!("projects: could not time a live write in {space}: {error}");
                Err(Refusal::Unavailable)
            }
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
