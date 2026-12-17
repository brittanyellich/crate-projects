use std::{
    collections::BTreeMap,
    fs::{self, DirBuilder, File, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::SystemTime,
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rustix::fs::{FlockOperation, flock};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::planning::{PendingDecision, Plan, PlanChange, ReadyStep};

#[derive(Clone)]
pub(super) struct Store(PathBuf);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Role {
    Human,
    Agent,
    FutureAgent,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Member {
    pub did: String,
    pub label: String,
    pub role: Role,
    pub(crate) token: String,
    /// The person an agent acts for: whoever added it to the Space.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct State {
    pub(crate) members: Vec<Member>,
    pub(crate) boards: BTreeMap<String, Board>,
    #[serde(default)]
    pub(crate) crafts: BTreeMap<String, Craft>,
    /// The hosted board's Space URI, the only room its chat may name.
    /// Local boards have no Space, so their chat is a link only.
    #[serde(skip)]
    pub(crate) space_uri: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Board {
    #[serde(default)]
    title: String,
    #[serde(default)]
    pub(crate) icon: Option<String>,
    /// The Space's atagents.chat room, if it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) chat: Option<ChatLink>,
    #[serde(default)]
    pub(crate) statuses: BTreeMap<String, StatusStyle>,
    pub(crate) members: Vec<String>,
    revision: u64,
    streams: BTreeMap<String, Workstream>,
    #[serde(default)]
    future: BTreeMap<String, FutureItem>,
    #[serde(default)]
    requests: BTreeMap<String, String>,
    /// Set once by the owner's opt-in; see docs/design/agent-rights-epoch.md.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) agent_rights: Option<AgentRights>,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
pub(crate) struct AgentRights {
    pub(crate) epoch: String,
}

impl AgentRights {
    pub(crate) fn generate() -> Self {
        Self {
            epoch: rand::random::<[u8; 16]>()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
        }
    }

    pub(crate) fn valid(&self) -> bool {
        self.epoch.len() == 32
            && self
                .epoch
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    }
}

/// Lasting team know-how (runbooks, procedures, agent skills) in the CRAFT.md
/// shape: markdown body plus name, description, tags and version frontmatter.
/// Crafts belong to the whole Space. With no `repos` a craft is shared;
/// otherwise it applies to the listed repositories.
///
/// Writes arrive as events on any board, so the current state is folded from
/// the revision log in time order rather than in application order.
#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct Craft {
    revisions: Vec<CraftRevision>,
}

#[derive(Clone, Serialize, Deserialize)]
struct CraftRevision {
    #[serde(flatten)]
    edit: CraftEdit,
    board: String,
    board_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    note: Option<String>,
    #[serde(flatten)]
    attribution: Attribution,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum CraftEdit {
    Save {
        description: String,
        tags: Vec<String>,
        #[serde(default)]
        repos: Vec<String>,
        version: String,
        body: String,
    },
    Archive {
        archived: bool,
    },
}

#[derive(Serialize)]
pub(super) struct CraftView<'a> {
    description: &'a str,
    tags: &'a [String],
    repos: &'a [String],
    version: &'a str,
    body: &'a str,
    archived: bool,
    revisions: Vec<CraftRevisionView<'a>>,
}

#[derive(Serialize)]
struct CraftRevisionView<'a> {
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    archived: Option<bool>,
    board: &'a str,
    board_revision: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<&'a str>,
    author: &'a str,
    at: &'a str,
}

fn event_time(at: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    chrono::DateTime::parse_from_rfc3339(at)
        .ok()
        .map(|time| time.with_timezone(&chrono::Utc))
}

impl Craft {
    /// A craft with one saved revision, for seeded boards.
    pub(super) fn seeded(
        description: &str,
        tags: Vec<String>,
        body: &str,
        board: &str,
        attribution: Attribution,
    ) -> Self {
        let mut craft = Self::default();
        craft.record(CraftRevision {
            edit: CraftEdit::Save {
                description: description.into(),
                tags,
                repos: vec![],
                version: "1".into(),
                body: body.into(),
            },
            board: board.into(),
            board_revision: 1,
            note: None,
            attribution,
        });
        craft
    }

    fn record(&mut self, revision: CraftRevision) {
        let key = |entry: &CraftRevision| {
            (
                event_time(&entry.attribution.at),
                entry.board.clone(),
                entry.board_revision,
            )
        };
        let position = self
            .revisions
            .partition_point(|entry| key(entry) <= key(&revision));
        self.revisions.insert(position, revision);
    }

    fn exists(&self) -> bool {
        self.revisions
            .iter()
            .any(|entry| matches!(entry.edit, CraftEdit::Save { .. }))
    }

    pub(super) fn view(&self) -> Option<CraftView<'_>> {
        let mut current = None;
        let mut archived = false;
        for entry in &self.revisions {
            match &entry.edit {
                CraftEdit::Save { .. } => current = Some(&entry.edit),
                CraftEdit::Archive { archived: value } if current.is_some() => archived = *value,
                CraftEdit::Archive { .. } => {}
            }
        }
        let Some(CraftEdit::Save {
            description,
            tags,
            repos,
            version,
            body,
        }) = current
        else {
            return None;
        };
        Some(CraftView {
            description,
            tags,
            repos,
            version,
            body,
            archived,
            revisions: self
                .revisions
                .iter()
                .map(|entry| {
                    let (kind, version, archived) = match &entry.edit {
                        CraftEdit::Save { version, .. } => ("save", Some(version.as_str()), None),
                        CraftEdit::Archive { archived } => ("archive", None, Some(*archived)),
                    };
                    CraftRevisionView {
                        kind,
                        version,
                        archived,
                        board: &entry.board,
                        board_revision: entry.board_revision,
                        note: entry.note.as_deref(),
                        author: &entry.attribution.author,
                        at: &entry.attribution.at,
                    }
                })
                .collect(),
        })
    }
}

/// Repository scopes use GitHub's `owner/name` form and are matched
/// case-insensitively, so they are stored lowercase.
fn normalize_repos(repos: Vec<String>) -> Option<Vec<String>> {
    let part = |text: &str| {
        !text.is_empty()
            && text.len() <= 100
            && text
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    };
    if repos.len() > 16 {
        return None;
    }
    let mut normalized = repos
        .into_iter()
        .map(|repo| {
            let repo = repo.trim().to_ascii_lowercase();
            let (owner, name) = repo.split_once('/')?;
            (part(owner) && part(name)).then_some(repo)
        })
        .collect::<Option<Vec<_>>>()?;
    normalized.sort();
    normalized.dedup();
    Some(normalized)
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(from = "WorkstreamData")]
pub(super) struct Workstream {
    pub title: String,
    pub archived: bool,
    pub milestones: Vec<Milestone>,
    pub timeline: Vec<TimelineEntry>,
    pub plan: Plan,
    pub decisions: Vec<Decision>,
    pub checklist: BTreeMap<String, Task>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub crafts: Vec<String>,
    pub completed: usize,
    pub total: usize,
}

#[derive(Deserialize)]
struct WorkstreamData {
    #[serde(default)]
    archived: bool,
    #[serde(default)]
    plan: Plan,
    #[serde(default)]
    timeline: Vec<TimelineEntry>,
    pub title: String,
    pub milestones: Vec<Milestone>,
    pub decisions: Vec<Decision>,
    #[serde(default)]
    checklist: BTreeMap<String, Task>,
    #[serde(default)]
    crafts: Vec<String>,
}

impl From<WorkstreamData> for Workstream {
    fn from(data: WorkstreamData) -> Self {
        let completed = data.checklist.values().filter(|task| task.done).count();
        let total = data.checklist.len();
        Self {
            title: data.title,
            archived: data.archived,
            milestones: data.milestones,
            timeline: data.timeline,
            plan: data.plan,
            decisions: data.decisions,
            checklist: data.checklist,
            crafts: data.crafts,
            completed,
            total,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct TimelineEntry {
    text: String,
    evidence: Vec<String>,
    #[serde(flatten)]
    attribution: Attribution,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Task {
    title: String,
    done: bool,
    #[serde(flatten)]
    attribution: Attribution,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Attribution {
    pub author: String,
    pub at: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Milestone {
    pub progress: Progress,
    #[serde(flatten)]
    pub attribution: Attribution,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Progress {
    pub summary: String,
    pub evidence: Vec<String>,
    pub next_step: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Decision {
    pub question: String,
    pub addressed_to: String,
    pub opened: Attribution,
    pub answer: Option<Answer>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Answer {
    pub text: String,
    #[serde(flatten)]
    pub attribution: Attribution,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum FutureStatus {
    Queued,
    InProgress,
    Blocked,
    Done,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StatusStyle {
    label: String,
    color: String,
}

#[derive(Clone, Serialize, Deserialize)]
struct FutureItem {
    title: String,
    #[serde(default)]
    archived: bool,
    owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    claimed_by: Option<String>,
    status: FutureStatus,
    updates: Vec<FutureUpdate>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    crafts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    claimed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    lease_expires_at: Option<String>,
    /// The item was assigned to the lease holder before they claimed it, so
    /// an expired lease keeps the assignment.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    assigned: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    done_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    blocker: Option<Blocker>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Blocker {
    reason: String,
    needs: Needs,
    /// The human who should unblock it: the agent's principal when it needs
    /// a person. Absent means any board human (or any agent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    addressed_to: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Needs {
    Person,
    Agent,
    Any,
}

pub(super) const DEFAULT_LEASE_MINUTES: u32 = 30;
pub(super) const MAX_LEASE_MINUTES: u32 = 240;

#[derive(Clone, Serialize, Deserialize)]
struct FutureUpdate {
    note: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    status_only: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    lease_expired: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    evidence: Vec<String>,
    owner: Option<String>,
    status: FutureStatus,
    #[serde(flatten)]
    attribution: Attribution,
}

impl FutureItem {
    /// Whoever wrote the item's first entry, which `add` always records.
    fn created_by(&self, did: &str) -> bool {
        self.updates
            .first()
            .is_some_and(|update| update.attribution.author == did)
    }

    fn update(&mut self, note: String, attribution: Attribution) {
        self.report(note, Vec::new(), attribution);
    }

    fn report(&mut self, note: String, evidence: Vec<String>, attribution: Attribution) {
        self.updates.push(FutureUpdate {
            note,
            status_only: false,
            lease_expired: false,
            evidence,
            owner: self.owner.clone(),
            status: self.status,
            attribution,
        });
    }

    fn end_lease(&mut self) {
        self.claimed_at = None;
        self.lease_expires_at = None;
        self.assigned = false;
    }

    /// Releases the item once its lease has lapsed. The entry is dated at the
    /// expiry and credited to the holder, so replaying the same events gives
    /// the same history no matter when the lapse is noticed.
    fn expire_lease(&mut self, now: chrono::DateTime<chrono::Utc>) {
        let Some(expires) = self.lease_expires_at.clone() else {
            return;
        };
        if event_time(&expires).is_some_and(|time| time > now) {
            return;
        }
        let holder = self
            .claimed_by
            .take()
            .or_else(|| self.owner.clone())
            .unwrap_or_default();
        if !self.assigned {
            self.owner = None;
        }
        self.end_lease();
        if matches!(self.status, FutureStatus::InProgress) {
            self.status = FutureStatus::Queued;
        }
        self.updates.push(FutureUpdate {
            note: "Lease expired; released".into(),
            status_only: false,
            lease_expired: true,
            evidence: Vec::new(),
            owner: self.owner.clone(),
            status: self.status,
            attribution: Attribution {
                author: holder,
                at: expires,
            },
        });
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum FutureChange {
    Add {
        item: String,
        title: String,
        #[serde(default)]
        owner: Option<String>,
        note: String,
    },
    Claim {
        item: String,
        note: String,
    },
    Unclaim {
        item: String,
        note: String,
    },
    Assign {
        item: String,
        owner: String,
        note: String,
    },
    Update {
        item: String,
        status: FutureStatus,
        note: String,
    },
    /// Claim with a lease, or extend a lease the actor already holds.
    Lease {
        item: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        minutes: Option<u32>,
    },
    Report {
        item: String,
        status: FutureStatus,
        note: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        evidence: Vec<String>,
    },
    Block {
        item: String,
        reason: String,
        needs: Needs,
    },
    Finish {
        item: String,
        evidence: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    },
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ChatLink {
    pub(crate) url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) room: Option<String>,
}

impl ChatLink {
    /// Only links into atagents.chat itself, so a board can't carry a lookalike,
    /// and the room, when given, is exactly this board's own Space.
    fn valid(&self, space_uri: Option<&str>) -> bool {
        self.url.len() <= 2048
            && url::Url::parse(&self.url).is_ok_and(|url| {
                url.scheme() == "https"
                    && url.host_str() == Some("atagents.chat")
                    && url.port().is_none()
                    && url.username().is_empty()
                    && url.password().is_none()
            })
            && self
                .room
                .as_deref()
                .is_none_or(|room| space_uri == Some(room))
    }
}

#[derive(Serialize)]
pub(super) struct Snapshot<'a> {
    viewer: &'a str,
    viewer_label: &'a str,
    title: &'a str,
    icon: Option<&'a str>,
    chat: Option<&'a ChatLink>,
    #[serde(skip_serializing_if = "Option::is_none")]
    space_uri: Option<&'a str>,
    statuses: &'a BTreeMap<String, StatusStyle>,
    can_edit_profile: bool,
    archived_cards: Vec<ArchivedCard<'a>>,
    revision: u64,
    participants: Vec<Participant<'a>>,
    workstreams: BTreeMap<&'a str, &'a Workstream>,
    needs_me: Vec<&'a str>,
    needs_you: Vec<Attention<'a>>,
    future: BTreeMap<&'a str, &'a FutureItem>,
    help_wanted: Vec<Attention<'a>>,
    ready_steps: Vec<ReadyStep<'a>>,
    pending_plan_decisions: Vec<PendingDecision<'a>>,
    can_edit_crafts: bool,
    can_edit_agent_guide: bool,
    crafts: BTreeMap<&'a str, CraftView<'a>>,
}

#[derive(Serialize)]
struct ArchivedCard<'a> {
    kind: CardKind,
    id: &'a str,
    title: &'a str,
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Attention<'a> {
    Ask {
        agent: &'a str,
        addressed_to: &'a str,
        workstream: &'a str,
        title: &'a str,
        question: &'a str,
        at: &'a str,
    },
    Blocked {
        agent: &'a str,
        item: &'a str,
        title: &'a str,
        note: Option<&'a str>,
        at: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        needs: Option<Needs>,
        #[serde(skip_serializing_if = "Option::is_none")]
        addressed_to: Option<&'a str>,
    },
}

#[derive(Serialize)]
struct Participant<'a> {
    did: &'a str,
    label: &'a str,
    role: Role,
    #[serde(skip_serializing_if = "Option::is_none")]
    principal: Option<Principal<'a>>,
}

/// An agent's person. `member` is false once they leave the Space or lose
/// access, so the board can say so instead of showing a stale name.
#[derive(Serialize)]
struct Principal<'a> {
    did: &'a str,
    label: Option<&'a str>,
    member: bool,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Change {
    pub revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub workstream: String,
    operation: Action,
    /// The rules version: the board's agent rights epoch, stamped by the
    /// server, never taken from a client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) agent_rights_epoch: Option<String>,
}

impl Change {
    fn requires_owner(&self) -> bool {
        matches!(
            self.operation,
            Action::AddAgent { .. }
                | Action::SetProfile { .. }
                | Action::SetChat { .. }
                | Action::MoveItem { .. }
                | Action::EditCard { .. }
                | Action::EnableAgentRights {}
        )
    }

    pub(crate) fn enables_agent_rights(&self) -> bool {
        matches!(self.operation, Action::EnableAgentRights {})
    }

    /// The owner-only changes an accepted agent may still make: archiving or
    /// restoring a card (nothing else in the same call) and blocking an item.
    fn agent_may_without_owner(&self) -> bool {
        matches!(
            self.operation,
            Action::EditCard {
                title: None,
                archived: Some(_),
                ..
            } | Action::MoveItem {
                status: FutureStatus::Blocked,
                ..
            }
        )
    }
}

impl Change {
    /// Whether this change saves or archives the agent guide or a role craft.
    pub(crate) fn edits_agent_guide(&self) -> bool {
        match &self.operation {
            Action::SaveCraft { name, .. } | Action::ArchiveCraft { name, .. } => {
                is_agent_guide_craft(name)
            }
            _ => false,
        }
    }

    /// Drops a chat room this board would now refuse, so links saved under
    /// the older at:// rule still replay, as a plain link.
    pub(crate) fn drop_foreign_chat_room(&mut self, space_uri: Option<&str>) {
        if let Action::SetChat { chat: Some(chat) } = &mut self.operation
            && chat.room.is_some()
            && chat.room.as_deref() != space_uri
        {
            chat.room = None;
        }
    }

    pub(crate) fn add_agent(revision: u64, request_id: String, did: String) -> Self {
        Self {
            revision,
            request_id: Some(request_id),
            workstream: String::new(),
            operation: Action::AddAgent { did },
            agent_rights_epoch: None,
        }
    }

    pub(crate) fn agent_to_add(&self) -> Option<&str> {
        match &self.operation {
            Action::AddAgent { did } => Some(did),
            _ => None,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Action {
    CreateWorkstream {
        title: String,
    },
    EditCard {
        kind: CardKind,
        id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        title: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        archived: Option<bool>,
    },
    SetProfile {
        title: String,
        icon: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        statuses: Option<BTreeMap<String, StatusStyle>>,
    },
    MoveItem {
        item: String,
        status: FutureStatus,
    },
    SetChat {
        chat: Option<ChatLink>,
    },
    /// The owner's one-way opt-in to the agent rights epoch.
    EnableAgentRights {},
    AddAgent {
        did: String,
    },
    Future {
        change: FutureChange,
    },
    Plan {
        change: PlanChange,
    },
    AddTask {
        task: String,
        title: String,
    },
    SetTask {
        task: String,
        done: bool,
    },
    Record {
        progress: Progress,
    },
    AppendTimeline {
        text: String,
        #[serde(default)]
        evidence: Vec<String>,
    },
    Ask {
        question: String,
        addressed_to: String,
    },
    Answer {
        text: String,
    },
    SaveCraft {
        name: String,
        description: String,
        #[serde(default)]
        tags: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        repos: Vec<String>,
        version: String,
        body: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    },
    ArchiveCraft {
        name: String,
        archived: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    },
    LinkCraft {
        craft: String,
        kind: CardKind,
        id: String,
        linked: bool,
    },
}

/// Who may write, archive and link crafts. Humans and agents edit freely,
/// with no approval step. Kept in one place so a per-Space role
/// configuration can replace it without touching callers.
pub(super) fn can_edit_crafts(role: Role) -> bool {
    matches!(role, Role::Human | Role::Agent)
}

/// The Space agent guide every connected agent reads.
pub(crate) const AGENT_GUIDE_CRAFT: &str = "agent-guide";
/// Prefix of per-role agent instructions, for example `agent-role-triage`.
pub(crate) const AGENT_ROLE_PREFIX: &str = "agent-role-";

pub(crate) fn valid_agent_role(role: &str) -> bool {
    !role.is_empty()
        && role.len() <= 32
        && role
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// Whether a craft name is reserved for the agent guide or a role.
pub(crate) fn is_agent_guide_craft(name: &str) -> bool {
    name == AGENT_GUIDE_CRAFT || name.starts_with(AGENT_ROLE_PREFIX)
}

/// Guide crafts steer every agent in the Space, so only humans may change
/// them here. Hosted Spaces narrow this further to the owner and admins.
pub(super) fn can_edit_agent_guide(role: Role) -> bool {
    role == Role::Human
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum CardKind {
    Workstream,
    Idea,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Error {
    Unauthorized,
    Missing,
    Forbidden,
    Conflict,
    Invalid,
    Storage,
    OwnerRequired,
    CatalogRequired,
    InvitationIncomplete,
    SpaceAbsent,
    /// A saved grant predates the scopes this release needs.
    Reauthorize,
}

impl Store {
    pub fn init(path: &Path) -> anyhow::Result<()> {
        let (state, credentials) = seed::demo();
        Self::initialize(path, state, credentials)
    }

    pub fn init_daily(path: &Path, source: &Path) -> anyhow::Result<()> {
        let input = serde_json::from_reader(File::open(source)?)?;
        let (state, credentials) = seed::daily(input)?;
        Self::initialize(path, state, credentials)
    }

    pub fn projects_catalog(
        source: &Path,
        authority: &str,
        participants: &[String],
    ) -> anyhow::Result<serde_json::Value> {
        let valid_did = |did: &str| {
            did.strip_prefix("did:plc:").is_some_and(|value| {
                value.len() == 24
                    && value
                        .bytes()
                        .all(|byte| byte.is_ascii_lowercase() || (b'2'..=b'7').contains(&byte))
            })
        };
        anyhow::ensure!(
            valid_did(authority) && participants.iter().all(|did| valid_did(did)),
            "use verified PLC DIDs"
        );
        let mut members = vec![authority.to_owned()];
        members.extend(participants.iter().cloned());
        members.sort();
        members.dedup();
        anyhow::ensure!(
            members.len() <= 16,
            "Projects supports at most 16 participants per Space"
        );
        let (mut state, _) = seed::daily(serde_json::from_reader(File::open(source)?)?)?;
        for board in state.boards.values_mut() {
            board.members = members.clone();
            for stream in board.streams.values_mut() {
                for decision in &mut stream.decisions {
                    decision.addressed_to = authority.into();
                }
            }
        }
        Ok(serde_json::json!({"$type":"social.crate.projects.event","catalog":state.boards}))
    }

    fn initialize(
        path: &Path,
        state: State,
        credentials: Vec<(String, String)>,
    ) -> anyhow::Result<()> {
        DirBuilder::new().mode(0o700).create(path)?;
        let store = Self::open(path)?;
        store.save(&state)?;
        for (label, token) in credentials {
            println!("{label} token: {token}");
        }
        Ok(())
    }

    pub fn open(path: &Path) -> anyhow::Result<Self> {
        let meta = fs::symlink_metadata(path)?;
        anyhow::ensure!(
            meta.is_dir() && meta.permissions().mode() & 0o077 == 0,
            "board data directory must be private (mode 0700)"
        );
        Ok(Self(path.canonicalize()?))
    }

    fn save(&self, state: &State) -> anyhow::Result<()> {
        let mut temp = tempfile::NamedTempFile::new_in(&self.0)?;
        serde_json::to_writer(&mut temp, state)?;
        temp.flush()?;
        temp.as_file().sync_all()?;
        temp.persist(self.0.join("board.json"))?;
        File::open(&self.0)?.sync_all()?;
        Ok(())
    }

    pub fn access(
        &self,
        token: &str,
        board_id: &str,
        change: Option<Change>,
    ) -> Result<serde_json::Value, Error> {
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(self.0.join("board.lock"))
            .map_err(crate::stage_error!(LocalStore))?;
        flock(&lock, FlockOperation::LockExclusive).map_err(crate::stage_error!(LocalStore))?;
        let file =
            File::open(self.0.join("board.json")).map_err(crate::stage_error!(LocalStore))?;
        let mut state: State =
            serde_json::from_reader(file).map_err(crate::stage_error!(LocalStore))?;
        let changed = change.is_some();
        let mut change = change;
        if let Some(change) = change.as_mut() {
            state.stamp_agent_rights(token, board_id, change)?;
        }
        let snapshot = state.access(
            token,
            board_id,
            change,
            chrono::DateTime::<chrono::Utc>::from(SystemTime::now()).to_rfc3339(),
        )?;
        if changed {
            self.save(&state).map_err(crate::stage_error!(LocalStore))?;
        }
        Ok(snapshot)
    }
}

impl State {
    /// Refuses a client-chosen epoch, then stamps the board's own epoch on an
    /// accepted agent's change. Only write entry points call this; replay
    /// takes the epoch from the stored event.
    pub(crate) fn stamp_agent_rights(
        &self,
        token: &str,
        board_id: &str,
        change: &mut Change,
    ) -> Result<(), Error> {
        if change.agent_rights_epoch.is_some() {
            return Err(Error::Invalid);
        }
        let member = self
            .members
            .iter()
            .find(|member| bool::from(member.token.as_bytes().ct_eq(token.as_bytes())));
        if let (Some(member), Some(board)) = (member, self.boards.get(board_id))
            && member.role == Role::Agent
            && board.members.contains(&member.did)
        {
            change.agent_rights_epoch = board
                .agent_rights
                .as_ref()
                .map(|rights| rights.epoch.clone());
        }
        Ok(())
    }

    pub fn access(
        &mut self,
        token: &str,
        board_id: &str,
        change: Option<Change>,
        at: String,
    ) -> Result<serde_json::Value, Error> {
        self.access_with_owner(token, board_id, change, at, None)
    }

    /// Applies one replayed change all or nothing. A rejected change may
    /// already have touched the board (lapsed leases, a status set before a
    /// later check), so on any error the board, and the Space's crafts when
    /// the change could edit them, go back to how they were.
    pub(crate) fn replay_change(
        &mut self,
        token: &str,
        board_id: &str,
        change: Change,
        at: String,
        owner: Option<&str>,
    ) -> Result<(), Error> {
        let board = self.boards.get(board_id).cloned();
        let crafts = matches!(
            change.operation,
            Action::SaveCraft { .. } | Action::ArchiveCraft { .. }
        )
        .then(|| self.crafts.clone());
        let result = self.access_with_owner(token, board_id, Some(change), at, owner);
        if result.is_err() {
            match board {
                Some(board) => self.boards.insert(board_id.to_owned(), board),
                None => self.boards.remove(board_id),
            };
            if let Some(crafts) = crafts {
                self.crafts = crafts;
            }
        }
        result.map(drop)
    }

    pub(crate) fn access_with_owner(
        &mut self,
        token: &str,
        board_id: &str,
        change: Option<Change>,
        at: String,
        owner: Option<&str>,
    ) -> Result<serde_json::Value, Error> {
        let member = self
            .members
            .iter()
            .find(|member| bool::from(member.token.as_bytes().ct_eq(token.as_bytes())))
            .ok_or(Error::Unauthorized)?;
        if board_id.is_empty() && change.is_none() {
            let boards: Vec<_> = self
                .boards
                .iter()
                .filter(|(_, board)| board.members.contains(&member.did))
                .map(|(id, board)| {
                    let mut entry = serde_json::json!({"id": id, "title": board.title});
                    if let Some(icon) = &board.icon {
                        entry["icon"] = serde_json::json!(icon);
                    }
                    entry
                })
                .collect();
            return Ok(
                serde_json::json!({"boards": boards, "viewer": member.did, "viewer_label": member.label}),
            );
        }
        let board = self
            .boards
            .get_mut(board_id)
            .filter(|board| board.members.contains(&member.did))
            .ok_or(Error::Missing)?;
        if let Some(now) = event_time(&at) {
            for item in board.future.values_mut() {
                item.expire_lease(now);
            }
        }

        let can_edit_profile =
            member.role == Role::Human && owner.is_none_or(|did| did == member.did);
        // New agent rights need an accepted agent and a change carrying this
        // board's epoch; everything else keeps the legacy rules.
        let rights = member.role == Role::Agent
            && board.agent_rights.as_ref().is_some_and(|rights| {
                change
                    .as_ref()
                    .and_then(|change| change.agent_rights_epoch.as_ref())
                    == Some(&rights.epoch)
            });
        let agent_allowed = rights && change.as_ref().is_some_and(Change::agent_may_without_owner);
        if change.as_ref().is_some_and(Change::requires_owner)
            && !agent_allowed
            && (!can_edit_profile
                || (owner.is_none()
                    && matches!(
                        change.as_ref().map(|change| &change.operation),
                        Some(Action::AddAgent { .. })
                    )))
        {
            return Err(Error::Forbidden);
        }

        let request = change
            .as_ref()
            .and_then(|change| change.request_id.as_ref().map(|id| (id, change)))
            .map(|(id, change)| {
                if !valid_key(id) {
                    return Err(Error::Invalid);
                }
                let encoded =
                    serde_json::to_vec(change).map_err(crate::stage_error!(LocalStore))?;
                let digest = URL_SAFE_NO_PAD.encode(Sha256::digest(encoded));
                Ok((format!("{}:{id}", member.did), digest))
            })
            .transpose()?;
        let repeated = match request
            .as_ref()
            .and_then(|(key, _)| board.requests.get(key))
        {
            Some(existing)
                if request
                    .as_ref()
                    .is_some_and(|(_, digest)| digest == existing) =>
            {
                true
            }
            Some(_) => return Err(Error::Conflict),
            None => false,
        };

        if let Some(change) = change.filter(|_| !repeated) {
            if board.revision != change.revision {
                return Err(Error::Conflict);
            }
            let attribution = Attribution {
                author: member.did.clone(),
                at,
            };
            match change.operation {
                Action::CreateWorkstream { title } => {
                    if !matches!(member.role, Role::Human | Role::Agent) {
                        return Err(Error::Forbidden);
                    }
                    if !valid_key(&change.workstream) || !valid_text(&title) {
                        return Err(Error::Invalid);
                    }
                    if board.streams.contains_key(&change.workstream) {
                        return Err(Error::Conflict);
                    }
                    board.streams.insert(
                        change.workstream,
                        WorkstreamData {
                            title: title.trim().into(),
                            archived: false,
                            plan: Default::default(),
                            timeline: vec![],
                            milestones: vec![],
                            decisions: vec![],
                            checklist: Default::default(),
                            crafts: vec![],
                        }
                        .into(),
                    );
                }
                Action::EditCard {
                    kind,
                    id,
                    title,
                    archived,
                } => {
                    if !change.workstream.is_empty()
                        || (title.is_none() && archived.is_none())
                        || title.as_deref().is_some_and(|text| !valid_text(text))
                    {
                        return Err(Error::Invalid);
                    }
                    let (name, hidden) = match kind {
                        CardKind::Workstream => {
                            let card = board.streams.get_mut(&id).ok_or(Error::Missing)?;
                            (&mut card.title, &mut card.archived)
                        }
                        CardKind::Idea => {
                            let card = board.future.get_mut(&id).ok_or(Error::Missing)?;
                            (&mut card.title, &mut card.archived)
                        }
                    };
                    if let Some(title) = title {
                        *name = title.trim().into();
                    }
                    if let Some(archived) = archived {
                        *hidden = archived;
                    }
                    // Owner edits never left a trail; an agent's archive does.
                    if rights {
                        let note = if archived == Some(true) {
                            "Archived."
                        } else {
                            "Restored."
                        };
                        match kind {
                            CardKind::Workstream => {
                                if let Some(stream) = board.streams.get_mut(&id) {
                                    stream.timeline.push(TimelineEntry {
                                        text: note.into(),
                                        evidence: Vec::new(),
                                        attribution,
                                    });
                                }
                            }
                            CardKind::Idea => {
                                if let Some(item) = board.future.get_mut(&id) {
                                    item.update(note.into(), attribution);
                                }
                            }
                        }
                    }
                }
                Action::SetProfile {
                    title,
                    icon,
                    statuses,
                } => {
                    if !change.workstream.is_empty()
                        || title.trim().is_empty()
                        || title.chars().count() > 120
                        || title.chars().any(char::is_control)
                        || icon.as_ref().is_some_and(|icon| {
                            icon.trim().is_empty()
                                || icon.chars().count() > 12
                                || icon.chars().any(char::is_whitespace)
                                || icon.chars().any(char::is_control)
                        })
                    {
                        return Err(Error::Invalid);
                    }
                    if let Some(statuses) = statuses {
                        if statuses.iter().any(|(key, style)| {
                            !matches!(key.as_str(), "queued" | "in_progress" | "blocked" | "done")
                                || style.label.trim().is_empty()
                                || style.label.chars().count() > 32
                                || style.label.chars().any(char::is_control)
                                || !matches!(
                                    style.color.as_str(),
                                    "gray" | "purple" | "red" | "green" | "blue" | "orange"
                                )
                        }) {
                            return Err(Error::Invalid);
                        }
                        board.statuses = statuses;
                    }
                    board.title = title.trim().into();
                    board.icon = icon;
                }
                Action::SetChat { chat } => {
                    if !change.workstream.is_empty()
                        || chat
                            .as_ref()
                            .is_some_and(|chat| !chat.valid(self.space_uri.as_deref()))
                    {
                        return Err(Error::Invalid);
                    }
                    board.chat = chat;
                }
                Action::MoveItem { item, status } => {
                    if !change.workstream.is_empty() {
                        return Err(Error::Invalid);
                    }
                    let record = board.future.get_mut(&item).ok_or(Error::Missing)?;
                    record.status = status;
                    record.updates.push(FutureUpdate {
                        note: "Changed status.".into(),
                        status_only: true,
                        lease_expired: false,
                        evidence: Vec::new(),
                        owner: record.owner.clone(),
                        status,
                        attribution,
                    });
                }
                Action::EnableAgentRights {} => {
                    // Hosted boards keep the epoch in an owner record instead.
                    if owner.is_some() {
                        return Err(Error::Forbidden);
                    }
                    if !change.workstream.is_empty() {
                        return Err(Error::Invalid);
                    }
                    if board.agent_rights.is_some() {
                        return Err(Error::Conflict);
                    }
                    board.agent_rights = Some(AgentRights::generate());
                }
                Action::AddAgent { did } => {
                    if change.request_id.is_none() || !change.workstream.is_empty() {
                        return Err(Error::Invalid);
                    }
                    if !self.members.iter().any(|candidate| {
                        candidate.did == did
                            && matches!(candidate.role, Role::Agent | Role::FutureAgent)
                    }) {
                        return Err(Error::Forbidden);
                    }
                    if board.members.contains(&did) {
                        return Err(Error::Conflict);
                    }
                    board.members.push(did);
                }
                Action::Future { change } => {
                    let future_members = self
                        .members
                        .iter()
                        .filter(|candidate| {
                            board.members.contains(&candidate.did)
                                && match &change {
                                    // Accepted agents may hand work to any current
                                    // person or accepted agent on this board.
                                    _ if rights => {
                                        matches!(candidate.role, Role::Human | Role::Agent)
                                    }
                                    FutureChange::Assign { .. } if member.role != Role::Human => {
                                        candidate.role == Role::Human
                                    }
                                    _ => true,
                                }
                        })
                        .map(|candidate| candidate.did.as_str())
                        .collect::<Vec<_>>();
                    let principal = member.principal.as_deref().filter(|did| {
                        board.members.iter().any(|candidate| candidate == did)
                            && self
                                .members
                                .iter()
                                .any(|person| &person.did == did && person.role == Role::Human)
                    });
                    apply_future(
                        &mut board.future,
                        &future_members,
                        member,
                        rights,
                        principal,
                        change,
                        attribution,
                    )?;
                }
                Action::SaveCraft {
                    name,
                    description,
                    tags,
                    repos,
                    version,
                    body,
                    note,
                } => {
                    if !can_edit_crafts(member.role)
                        || (is_agent_guide_craft(&name) && !can_edit_agent_guide(member.role))
                    {
                        return Err(Error::Forbidden);
                    }
                    if !change.workstream.is_empty()
                        || !valid_key(&name)
                        || name
                            .strip_prefix(AGENT_ROLE_PREFIX)
                            .is_some_and(|role| !valid_agent_role(role))
                        || !valid_text(&description)
                        || description.len() > 1024
                        || tags.len() > 16
                        || tags.iter().any(|tag| !valid_key(tag) || tag.len() > 32)
                        || version.is_empty()
                        || version.len() > 32
                        || version.chars().any(|c| c.is_whitespace() || c.is_control())
                        || body.trim().is_empty()
                        || body.len() > MAX_CRAFT_BODY
                        || note.as_deref().is_some_and(|note| !valid_text(note))
                    {
                        return Err(Error::Invalid);
                    }
                    let repos = normalize_repos(repos).ok_or(Error::Invalid)?;
                    let mut tags = tags;
                    tags.sort();
                    tags.dedup();
                    self.crafts.entry(name).or_default().record(CraftRevision {
                        edit: CraftEdit::Save {
                            description: description.trim().into(),
                            tags,
                            repos,
                            version,
                            body,
                        },
                        board: board_id.into(),
                        board_revision: change.revision + 1,
                        note,
                        attribution,
                    });
                }
                Action::ArchiveCraft {
                    name,
                    archived,
                    note,
                } => {
                    if !can_edit_crafts(member.role)
                        || (is_agent_guide_craft(&name) && !can_edit_agent_guide(member.role))
                    {
                        return Err(Error::Forbidden);
                    }
                    if !change.workstream.is_empty()
                        || note.as_deref().is_some_and(|note| !valid_text(note))
                    {
                        return Err(Error::Invalid);
                    }
                    let craft = self
                        .crafts
                        .get_mut(&name)
                        .filter(|craft| craft.exists())
                        .ok_or(Error::Missing)?;
                    if craft.view().is_some_and(|view| view.archived == archived) {
                        return Err(Error::Conflict);
                    }
                    craft.record(CraftRevision {
                        edit: CraftEdit::Archive { archived },
                        board: board_id.into(),
                        board_revision: change.revision + 1,
                        note,
                        attribution,
                    });
                }
                Action::LinkCraft {
                    craft,
                    kind,
                    id,
                    linked,
                } => {
                    if !can_edit_crafts(member.role) {
                        return Err(Error::Forbidden);
                    }
                    if !change.workstream.is_empty() {
                        return Err(Error::Invalid);
                    }
                    if linked
                        && !self
                            .crafts
                            .get(&craft)
                            .and_then(Craft::view)
                            .is_some_and(|view| !view.archived)
                    {
                        return Err(Error::Missing);
                    }
                    let links = match kind {
                        CardKind::Workstream => {
                            &mut board.streams.get_mut(&id).ok_or(Error::Missing)?.crafts
                        }
                        CardKind::Idea => {
                            &mut board.future.get_mut(&id).ok_or(Error::Missing)?.crafts
                        }
                    };
                    let present = links.contains(&craft);
                    if linked == present {
                        return Err(Error::Conflict);
                    }
                    if linked {
                        if links.len() >= 16 {
                            return Err(Error::Invalid);
                        }
                        links.push(craft);
                    } else {
                        links.retain(|existing| existing != &craft);
                    }
                }
                Action::Plan { change: plan } => {
                    let participants = self
                        .members
                        .iter()
                        .filter(|candidate| board.members.contains(&candidate.did))
                        .collect::<Vec<_>>();
                    let stream = board
                        .streams
                        .get_mut(&change.workstream)
                        .ok_or(Error::Missing)?;
                    stream
                        .plan
                        .apply(plan, member, &participants, attribution)?;
                }
                operation => {
                    let stream = board
                        .streams
                        .get_mut(&change.workstream)
                        .ok_or(Error::Missing)?;
                    match operation {
                        Action::AddTask { task, title } => {
                            if !matches!(member.role, Role::Human | Role::Agent) {
                                return Err(Error::Forbidden);
                            }
                            if !valid_key(&task) || !valid_text(&title) {
                                return Err(Error::Invalid);
                            }
                            if stream.checklist.contains_key(&task) {
                                return Err(Error::Conflict);
                            }
                            stream.checklist.insert(
                                task,
                                Task {
                                    title,
                                    done: false,
                                    attribution,
                                },
                            );
                            stream.total += 1;
                        }
                        Action::SetTask { task, done } => {
                            if member.role != Role::Agent {
                                return Err(Error::Forbidden);
                            }
                            let item = stream.checklist.get_mut(&task).ok_or(Error::Missing)?;
                            if item.done != done {
                                item.done = done;
                                item.attribution = attribution;
                                stream.completed =
                                    stream.checklist.values().filter(|task| task.done).count();
                            }
                        }
                        Action::Record { progress } => {
                            if member.role != Role::Agent {
                                return Err(Error::Forbidden);
                            }
                            progress.validate()?;
                            stream.milestones.push(Milestone {
                                progress,
                                attribution,
                            });
                        }
                        Action::AppendTimeline { text, evidence } => {
                            if member.role != Role::Agent {
                                return Err(Error::Forbidden);
                            }
                            if !valid_text(&text) || !valid_evidence(&evidence) {
                                return Err(Error::Invalid);
                            }
                            stream.timeline.push(TimelineEntry {
                                text,
                                evidence,
                                attribution,
                            });
                        }
                        Action::Ask {
                            question,
                            addressed_to,
                        } => {
                            if member.role != Role::Agent
                                || !board.members.contains(&addressed_to)
                                || !self.members.iter().any(|member| {
                                    member.did == addressed_to && member.role == Role::Human
                                })
                            {
                                return Err(Error::Forbidden);
                            }
                            if stream
                                .decisions
                                .last()
                                .is_some_and(|decision| decision.answer.is_none())
                            {
                                return Err(Error::Conflict);
                            }
                            if !valid_text(&question) {
                                return Err(Error::Invalid);
                            }
                            stream.decisions.push(Decision {
                                question,
                                addressed_to,
                                opened: attribution,
                                answer: None,
                            });
                        }
                        Action::CreateWorkstream { .. }
                        | Action::EditCard { .. }
                        | Action::SetProfile { .. }
                        | Action::SetChat { .. }
                        | Action::MoveItem { .. }
                        | Action::AddAgent { .. }
                        | Action::EnableAgentRights {}
                        | Action::Future { .. }
                        | Action::SaveCraft { .. }
                        | Action::ArchiveCraft { .. }
                        | Action::LinkCraft { .. }
                        | Action::Plan { .. } => {
                            unreachable!()
                        }
                        Action::Answer { text } => {
                            let decision = stream
                                .decisions
                                .last_mut()
                                .filter(|decision| decision.addressed_to == member.did)
                                .ok_or(Error::Forbidden)?;
                            if decision.answer.is_some() {
                                return Err(Error::Conflict);
                            }
                            if !valid_text(&text) {
                                return Err(Error::Invalid);
                            }
                            decision.answer = Some(Answer { text, attribution });
                        }
                    }
                }
            }
            board.revision = board.revision.checked_add(1).ok_or(Error::Storage)?;
            if let Some((key, digest)) = request {
                board.requests.insert(key, digest);
            }
        }

        serde_json::to_value(Snapshot {
            viewer: &member.did,
            viewer_label: &member.label,
            title: &board.title,
            icon: board.icon.as_deref(),
            chat: board.chat.as_ref(),
            space_uri: self.space_uri.as_deref(),
            statuses: &board.statuses,
            can_edit_profile,
            archived_cards: if can_edit_profile {
                board
                    .streams
                    .iter()
                    .filter(|(_, stream)| stream.archived)
                    .map(|(id, stream)| ArchivedCard {
                        kind: CardKind::Workstream,
                        id,
                        title: &stream.title,
                    })
                    .chain(board.future.iter().filter(|(_, item)| item.archived).map(
                        |(id, item)| ArchivedCard {
                            kind: CardKind::Idea,
                            id,
                            title: &item.title,
                        },
                    ))
                    .collect()
            } else {
                vec![]
            },
            revision: board.revision,
            can_edit_crafts: can_edit_crafts(member.role),
            can_edit_agent_guide: can_edit_agent_guide(member.role),
            crafts: self
                .crafts
                .iter()
                .filter_map(|(name, craft)| Some((name.as_str(), craft.view()?)))
                .collect(),
            participants: self
                .members
                .iter()
                .filter(|member| board.members.contains(&member.did))
                .map(|member| Participant {
                    did: &member.did,
                    label: &member.label,
                    role: member.role,
                    principal: member
                        .principal
                        .as_deref()
                        .filter(|_| matches!(member.role, Role::Agent | Role::FutureAgent))
                        .map(|did| {
                            let person = self
                                .members
                                .iter()
                                .find(|person| person.did == did && person.role == Role::Human);
                            Principal {
                                did,
                                label: person.map(|person| person.label.as_str()),
                                member: person.is_some(),
                            }
                        }),
                })
                .collect(),
            workstreams: board
                .streams
                .iter()
                .filter(|(_, stream)| !stream.archived)
                .map(|(id, stream)| (id.as_str(), stream))
                .collect(),
            future: board
                .future
                .iter()
                .filter(|(_, item)| !item.archived)
                .map(|(id, item)| (id.as_str(), item))
                .collect(),
            ready_steps: board
                .streams
                .iter()
                .filter(|(_, stream)| !stream.archived)
                .flat_map(|(id, stream)| stream.plan.ready(id, member))
                .collect(),
            pending_plan_decisions: board
                .streams
                .iter()
                .filter(|(_, stream)| !stream.archived)
                .flat_map(|(id, stream)| stream.plan.pending(id, member))
                .collect(),
            needs_you: board
                .streams
                .iter()
                .filter(|(_, stream)| !stream.archived)
                .filter_map(|(id, stream)| {
                    let decision = stream.decisions.last()?;
                    decision.answer.is_none().then_some(Attention::Ask {
                        agent: &decision.opened.author,
                        addressed_to: &decision.addressed_to,
                        workstream: id,
                        title: &stream.title,
                        question: &decision.question,
                        at: &decision.opened.at,
                    })
                })
                .chain(
                    board
                        .future
                        .iter()
                        .filter(|(_, item)| {
                            !item.archived && matches!(item.status, FutureStatus::Blocked)
                        })
                        .filter(|(_, item)| {
                            item.blocker
                                .as_ref()
                                .is_none_or(|blocker| blocker.needs != Needs::Agent)
                        })
                        .filter_map(|(id, item)| blocked(&self.members, id, item)),
                )
                .collect(),
            help_wanted: board
                .future
                .iter()
                .filter(|(_, item)| {
                    !item.archived
                        && matches!(item.status, FutureStatus::Blocked)
                        && item
                            .blocker
                            .as_ref()
                            .is_some_and(|blocker| blocker.needs != Needs::Person)
                })
                .filter_map(|(id, item)| blocked(&self.members, id, item))
                .collect(),
            needs_me: board
                .streams
                .iter()
                .filter(|(_, stream)| !stream.archived)
                .filter_map(|(id, stream)| {
                    stream
                        .decisions
                        .last()
                        .filter(|decision| {
                            decision.answer.is_none() && decision.addressed_to == member.did
                        })
                        .map(|_| id.as_str())
                })
                .collect(),
        })
        .map_err(crate::stage_error!(LocalStore))
    }
}

fn blocked<'a>(members: &[Member], id: &'a str, item: &'a FutureItem) -> Option<Attention<'a>> {
    let owner = item.owner.as_deref()?;
    (item.blocker.is_some()
        || members.iter().any(|candidate| {
            candidate.did == owner && matches!(candidate.role, Role::Agent | Role::FutureAgent)
        }))
    .then(|| {
        let last = item.updates.last();
        Attention::Blocked {
            agent: owner,
            item: id,
            title: &item.title,
            note: last.map(|update| update.note.as_str()),
            at: last.map(|update| update.attribution.at.as_str()),
            needs: item.blocker.as_ref().map(|blocker| blocker.needs),
            addressed_to: item
                .blocker
                .as_ref()
                .and_then(|blocker| blocker.addressed_to.as_deref()),
        }
    })
}

fn apply_future(
    items: &mut BTreeMap<String, FutureItem>,
    owners: &[&str],
    actor: &Member,
    rights: bool,
    principal: Option<&str>,
    change: FutureChange,
    attribution: Attribution,
) -> Result<(), Error> {
    match change {
        FutureChange::Add {
            item,
            title,
            owner,
            note,
        } => {
            let allowed = match owner.as_deref() {
                None => matches!(actor.role, Role::Human | Role::Agent),
                Some(owner) => {
                    owner == actor.did
                        || ((actor.role == Role::Human || rights) && owners.contains(&owner))
                }
            };
            if !allowed {
                return Err(Error::Forbidden);
            }
            if !valid_key(&item) || !valid_text(&title) || !valid_text(&note) {
                return Err(Error::Invalid);
            }
            if items.contains_key(&item) {
                return Err(Error::Conflict);
            }
            let mut record = FutureItem {
                title,
                archived: false,
                owner,
                claimed_by: None,
                status: FutureStatus::Queued,
                updates: Vec::new(),
                crafts: Vec::new(),
                claimed_at: None,
                lease_expires_at: None,
                assigned: false,
                done_at: None,
                blocker: None,
            };
            record.update(note, attribution);
            items.insert(item, record);
        }
        FutureChange::Assign { item, owner, note } => {
            if !owners.contains(&owner.as_str()) {
                return Err(Error::Forbidden);
            }
            if !valid_text(&note) {
                return Err(Error::Invalid);
            }
            let record = items.get_mut(&item).ok_or(Error::Missing)?;
            if !rights
                && record.owner.as_deref() != Some(&actor.did)
                && (record.owner.is_some() || actor.role != Role::Human)
            {
                return Err(Error::Conflict);
            }
            record.owner = Some(owner);
            record.claimed_by = None;
            record.end_lease();
            record.update(note, attribution);
        }
        FutureChange::Claim { item, note } => {
            if !matches!(actor.role, Role::Human | Role::Agent) {
                return Err(Error::Forbidden);
            }
            if !valid_text(&note) {
                return Err(Error::Invalid);
            }
            let record = items.get_mut(&item).ok_or(Error::Missing)?;
            if record.archived || matches!(record.status, FutureStatus::Done) {
                return Err(Error::Invalid);
            }
            if record.owner.is_some() {
                return Err(Error::Conflict);
            }
            record.owner = Some(actor.did.clone());
            record.claimed_by = Some(actor.did.clone());
            record.update(note, attribution);
        }
        FutureChange::Unclaim { item, note } => {
            if !valid_text(&note) {
                return Err(Error::Invalid);
            }
            let record = items.get_mut(&item).ok_or(Error::Missing)?;
            if record.owner.as_deref() != Some(&actor.did) {
                return Err(Error::Forbidden);
            }
            record.owner = None;
            record.claimed_by = None;
            record.end_lease();
            if matches!(record.status, FutureStatus::InProgress) {
                record.status = FutureStatus::Queued;
            }
            record.update(note, attribution);
        }
        FutureChange::Update { item, status, note } => {
            let record = items.get_mut(&item).ok_or(Error::Missing)?;
            let agent_may = rights
                && (record.created_by(&actor.did) || matches!(status, FutureStatus::Blocked));
            if !agent_may
                && (!matches!(actor.role, Role::Human | Role::Agent | Role::FutureAgent)
                    || record.owner.as_deref() != Some(&actor.did))
            {
                return Err(Error::Forbidden);
            }
            if !valid_text(&note) {
                return Err(Error::Invalid);
            }
            record.status = status;
            record.update(note, attribution);
        }
        FutureChange::Lease { item, minutes } => {
            if !matches!(actor.role, Role::Human | Role::Agent) {
                return Err(Error::Forbidden);
            }
            let minutes = minutes.unwrap_or(DEFAULT_LEASE_MINUTES);
            if !(1..=MAX_LEASE_MINUTES).contains(&minutes) {
                return Err(Error::Invalid);
            }
            let record = items.get_mut(&item).ok_or(Error::Missing)?;
            if record.archived || matches!(record.status, FutureStatus::Done) {
                return Err(Error::Invalid);
            }
            if record
                .owner
                .as_deref()
                .is_some_and(|owner| owner != actor.did)
                || (record.lease_expires_at.is_some()
                    && record.claimed_by.as_deref() != Some(&actor.did))
            {
                return Err(Error::Conflict);
            }
            let expires = event_time(&attribution.at).ok_or(Error::Invalid)?
                + chrono::Duration::minutes(i64::from(minutes));
            let expires = expires.to_rfc3339();
            let extending = record.lease_expires_at.is_some();
            if !extending {
                record.assigned = record.owner.is_some() && record.claimed_by.is_none();
                record.owner = Some(actor.did.clone());
                record.claimed_by = Some(actor.did.clone());
                record.claimed_at = Some(attribution.at.clone());
            }
            record.lease_expires_at = Some(expires);
            record.blocker = None;
            if !extending || !matches!(record.status, FutureStatus::InProgress) {
                record.status = FutureStatus::InProgress;
                record.update(format!("Claimed for {minutes} minutes."), attribution);
            }
        }
        FutureChange::Report {
            item,
            status,
            note,
            evidence,
        } => {
            let record = owned(items, &item, actor, rights)?;
            if !valid_text(&note)
                || !valid_evidence(&evidence)
                || matches!(status, FutureStatus::Blocked | FutureStatus::Done)
            {
                return Err(Error::Invalid);
            }
            record.status = status;
            record.blocker = None;
            record.report(note, evidence, attribution);
        }
        FutureChange::Block {
            item,
            reason,
            needs,
        } => {
            let record = if rights {
                let record = items.get_mut(&item).ok_or(Error::Missing)?;
                if record.archived {
                    return Err(Error::Invalid);
                }
                record
            } else {
                owned(items, &item, actor, rights)?
            };
            if !valid_text(&reason) {
                return Err(Error::Invalid);
            }
            record.status = FutureStatus::Blocked;
            record.lease_expires_at = None;
            record.blocker = Some(Blocker {
                reason: reason.clone(),
                needs,
                addressed_to: principal
                    .filter(|_| needs == Needs::Person)
                    .map(str::to_owned),
            });
            record.update(reason, attribution);
        }
        FutureChange::Finish {
            item,
            evidence,
            note,
        } => {
            let record = owned(items, &item, actor, rights)?;
            if !valid_evidence(&evidence)
                || !evidence.iter().any(|link| link.starts_with("https://"))
                || note.as_deref().is_some_and(|note| !valid_text(note))
            {
                return Err(Error::Invalid);
            }
            record.status = FutureStatus::Done;
            record.done_at = Some(attribution.at.clone());
            record.lease_expires_at = None;
            record.blocker = None;
            record.report(
                note.unwrap_or_else(|| "Done.".into()),
                evidence,
                attribution,
            );
        }
    }
    Ok(())
}

fn owned<'a>(
    items: &'a mut BTreeMap<String, FutureItem>,
    item: &str,
    actor: &Member,
    rights: bool,
) -> Result<&'a mut FutureItem, Error> {
    let record = items.get_mut(item).ok_or(Error::Missing)?;
    let creator = rights && record.created_by(&actor.did);
    if !creator
        && (!matches!(actor.role, Role::Human | Role::Agent | Role::FutureAgent)
            || record.owner.as_deref() != Some(&actor.did))
    {
        return Err(Error::Forbidden);
    }
    if record.archived {
        return Err(Error::Invalid);
    }
    Ok(record)
}

pub(super) const MAX_CRAFT_BODY: usize = 32 * 1024;

pub(super) fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 64
        && key
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

impl Progress {
    fn validate(&self) -> Result<(), Error> {
        if valid_text(&self.summary)
            && valid_text(&self.next_step)
            && valid_evidence(&self.evidence)
        {
            Ok(())
        } else {
            Err(Error::Invalid)
        }
    }
}

pub(super) fn valid_evidence(evidence: &[String]) -> bool {
    evidence.len() <= 20
        && evidence.iter().all(|link| {
            link.len() <= 2048
                && url::Url::parse(link).is_ok_and(|url| {
                    matches!(url.scheme(), "http" | "https")
                        && url.host().is_some()
                        && url.username().is_empty()
                        && url.password().is_none()
                })
        })
}

pub(super) fn valid_text(text: &str) -> bool {
    !text.trim().is_empty() && text.len() <= 4096
}

impl Member {
    pub fn demo(label: &str, role: Role) -> Self {
        let did = format!(
            "did:plc:{}",
            rand::random::<[u8; 24]>()
                .into_iter()
                .map(|byte| char::from(b"abcdefghijklmnopqrstuvwxyz234567"[usize::from(byte & 31)]))
                .collect::<String>()
        );
        Self {
            did,
            label: label.into(),
            role,
            token: URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>()),
            principal: None,
        }
    }
}

#[path = "seed.rs"]
pub(super) mod seed;
