use std::{
    collections::{BTreeMap, BTreeSet},
    hash::{DefaultHasher, Hash, Hasher},
};

use atproto_space::{RecordUri, SpaceUri};
use atrium_xrpc::{InputDataOrBytes, OutputDataOrBytes, XrpcClient, XrpcRequest};
use axum::http::Method;
use crate_projects::projects_invitation::{
    ACCEPTANCE_COLLECTION, INVITATION_COLLECTION, owner_invitation, verify_invitation,
};
use crate_projects::projects_members::{
    self as member_records, MAX_MEMBERS, MEMBER_COLLECTION, MemberRole, ResolvedMember,
};
use crate_projects::shared_sync::SharedSync;
use serde::Serialize;

use super::*;
use crate::project_board::store::{
    Board, Change, Error as BoardError, Member, Role, State as BoardState,
};

pub(super) const SPACE_TYPE: &str = "social.crate.projects.boardSpace";
pub(super) const COLLECTION: &str = "social.crate.projects.event";
const INVITATION_REQUEST_PREFIX: &str = "invite-";
pub(super) type Call = Arc<
    dyn Fn(
            &'static str,
            Method,
            Value,
        ) -> Pin<Box<dyn Future<Output = Result<Value, BoardError>> + Send>>
        + Send
        + Sync,
>;

pub(super) type PolicyCheck =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Result<(), BoardError>> + Send>> + Send + Sync>;

pub(super) struct ProjectsSpace {
    pub(super) space: SpaceUri,
    pub(super) roster: BTreeMap<String, Profile>,
    sync: SharedSync,
    pds: String,
    pub(super) plc: Option<Url>,
    #[cfg(test)]
    pub(super) fixture_records: std::sync::Mutex<Option<Vec<crate_projects::shared::SharedRecord>>>,
    owner_policy: tokio::sync::Mutex<Option<(Instant, PolicyCheck)>>,
    pub(super) durable_policy: std::sync::OnceLock<PolicyCheck>,
    saved_policy: Arc<std::sync::OnceLock<SavedPolicy>>,
    index: Arc<std::sync::OnceLock<Arc<super::space_index::SpaceIndex>>>,
    /// First-seen times, shared with every sibling Space built from this one.
    pub(super) timing: Arc<super::first_seen::Timing>,
}

/// Reattaches an owner's saved policy grant to a personal Space rebuilt after a restart.
pub(super) type SavedPolicy = Arc<dyn Fn(&ProjectsSpace) + Send + Sync>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Profile {
    pub(super) label: String,
    pub(super) role: Role,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Event {
    board: String,
    change: Change,
    at: String,
}

#[derive(Clone)]
pub(super) struct ProjectGrant {
    space: Arc<ProjectsSpace>,
    pub(super) actor: String,
    pub(super) role: Role,
    pub(super) setup: bool,
    pub(super) manage_members: bool,
    pub(super) owned_spaces: bool,
    pub(super) call: Call,
    pub(super) selected_policy_slot: Option<super::projects_sessions::Slot>,
    pub(super) connector_seed: Option<atrium_oauth::store::session::Session>,
    pub(super) browser_seed: Option<atrium_oauth::store::session::Session>,
}

impl ProjectsSpace {
    #[cfg(test)]
    pub(super) fn new(
        authority: &str,
        key: &str,
        pds: &str,
        roster: BTreeMap<String, Profile>,
    ) -> Result<Arc<Self>, String> {
        Self::new_with_plc(authority, key, pds, roster, None, None)
    }

    pub(super) fn new_with_plc(
        authority: &str,
        key: &str,
        pds: &str,
        roster: BTreeMap<String, Profile>,
        plc: Option<Url>,
        capability: Option<&str>,
    ) -> Result<Arc<Self>, String> {
        let mut sync = SharedSync::new(pds, pds, &[])?.with_open_members()?;
        if let Some(directory) = &plc {
            sync = sync.with_plc_directory(directory.as_str())?;
        }
        if let Some(capability) = capability {
            sync = sync.with_projects_snapshot_ingress(capability)?;
        }
        Self::new_with_transport(
            authority,
            key,
            pds,
            roster,
            plc,
            sync,
            Default::default(),
            Default::default(),
            super::first_seen::Timing::from_env(),
        )
    }

    fn new_with_transport(
        authority: &str,
        key: &str,
        pds: &str,
        roster: BTreeMap<String, Profile>,
        plc: Option<Url>,
        sync: SharedSync,
        saved_policy: Arc<std::sync::OnceLock<SavedPolicy>>,
        index: Arc<std::sync::OnceLock<Arc<super::space_index::SpaceIndex>>>,
        timing: Arc<super::first_seen::Timing>,
    ) -> Result<Arc<Self>, String> {
        let space = SpaceUri::parse(&format!("at:space/{authority}/{SPACE_TYPE}/{key}"))
            .map_err(|_| "invalid Projects Space URI")?;
        if !(1..=crate_projects::projects_members::MAX_MEMBERS + 1).contains(&roster.len())
            || roster
                .get(authority)
                .is_none_or(|profile| profile.role != Role::Human)
            || roster.iter().any(|(did, profile)| {
                let valid = did.strip_prefix("did:plc:").is_some_and(|value| {
                    value.len() == 24
                        && value
                            .bytes()
                            .all(|byte| byte.is_ascii_lowercase() || (b'2'..=b'7').contains(&byte))
                });
                !valid || profile.label.trim().is_empty() || profile.label.len() > 120
            })
        {
            return Err("Projects requires a fixed roster of verified PLC DIDs including the human Space authority".into());
        }
        Ok(Arc::new(Self {
            space,
            roster,
            sync,
            plc,
            pds: pds.into(),
            #[cfg(test)]
            fixture_records: Default::default(),
            owner_policy: Default::default(),
            durable_policy: Default::default(),
            saved_policy,
            index,
            timing,
        }))
    }

    pub(super) fn set_saved_policy(&self, restore: SavedPolicy) {
        let _ = self.saved_policy.set(restore);
    }

    /// Shared with every sibling Space built from this one.
    pub(super) fn set_index(&self, index: Arc<super::space_index::SpaceIndex>) {
        let _ = self.index.set(index);
    }

    pub(super) fn index(&self) -> Option<&Arc<super::space_index::SpaceIndex>> {
        self.index.get()
    }

    /// Rewrite this Space's index entries. The index only steers listings, so
    /// a failure is logged rather than failing the change that triggered it.
    pub(super) async fn reindex(&self, rows: &[crate_projects::shared::SharedRecord]) {
        self.write_index(rows, true).await;
    }

    /// Backfill on a read: skip the write when this process already wrote
    /// the same people for this Space.
    pub(super) async fn reindex_on_read(&self, rows: &[crate_projects::shared::SharedRecord]) {
        self.write_index(rows, false).await;
    }

    async fn write_index(&self, rows: &[crate_projects::shared::SharedRecord], force: bool) {
        let Some(index) = self.index() else { return };
        let entries = self.index_entries(rows);
        let cache_key = format!("{:p}|{}", Arc::as_ptr(index), self.space);
        let digest = {
            let mut hash = DefaultHasher::new();
            serde_json::to_string(&entries)
                .unwrap_or_default()
                .hash(&mut hash);
            hash.finish()
        };
        if !force && INDEXED.lock().unwrap().get(&cache_key) == Some(&digest) {
            return;
        }
        if let Err(error) = index.replace_space(&self.space.to_string(), entries).await {
            eprintln!(
                "could not update the Projects Space index for {}: {error}",
                self.space
            );
            return;
        }
        INDEXED.lock().unwrap().insert(cache_key, digest);
    }

    /// Who this Space's records say was added or invited, for the index.
    pub(super) fn index_entries(
        &self,
        rows: &[crate_projects::shared::SharedRecord],
    ) -> BTreeMap<String, super::space_index::Entry> {
        use super::space_index::{Entry, Status};
        let owner = self.space.space_did.as_str();
        let space = self.space.to_string();
        let catalog = rows
            .iter()
            .find(|row| row.repo == owner && row.collection == COLLECTION && row.rkey == "catalog")
            .map(|row| &row.value["catalog"]["crate"]);
        let title = catalog
            .and_then(|board| board["title"].as_str())
            .map(str::to_owned);
        let icon = catalog
            .and_then(|board| board["icon"].as_str())
            .map(str::to_owned);
        let members = self.effective(rows);
        let removed: BTreeSet<&String> = members
            .iter()
            .filter(|(_, member)| member.role == MemberRole::Removed)
            .map(|(did, _)| did)
            .collect();
        let mut entries: BTreeMap<String, Entry> = members
            .iter()
            .filter(|(did, member)| did.as_str() != owner && member.role != MemberRole::Removed)
            .map(|(did, _)| {
                let did = did.clone();
                let entry = Entry {
                    space: space.clone(),
                    owner: owner.into(),
                    status: Status::Member,
                    board: None,
                    invitation: None,
                    title: title.clone(),
                    icon: icon.clone(),
                };
                (did, entry)
            })
            .collect();
        for invitation in rows
            .iter()
            .filter_map(|row| owner_invitation(&self.space, row))
        {
            let recipient = invitation.recipient().to_owned();
            if removed.contains(&recipient) || recipient == owner {
                continue;
            }
            // An agent's membership is its invitation plus its acceptance.
            let accepted = rows.iter().any(|row| invitation.matches_acceptance(row));
            if accepted {
                entries.entry(recipient).or_insert_with(|| Entry {
                    space: space.clone(),
                    owner: owner.into(),
                    status: Status::Member,
                    board: Some(invitation.board.clone()),
                    invitation: None,
                    title: title.clone(),
                    icon: icon.clone(),
                });
                continue;
            }
            entries.insert(
                recipient,
                Entry {
                    space: space.clone(),
                    owner: owner.into(),
                    status: Status::Invited,
                    board: Some(invitation.board.clone()),
                    invitation: Some(invitation.locator().to_owned()),
                    title: title.clone(),
                    icon: icon.clone(),
                },
            );
        }
        entries
    }

    pub(super) fn sibling(
        &self,
        authority: &str,
        key: &str,
        pds: &str,
        label: String,
    ) -> Result<Arc<Self>, String> {
        if super::endpoint(pds)? != super::endpoint(&self.pds)? {
            return Err("Projects Space must use the configured PDS".into());
        }
        Self::new_with_transport(
            authority,
            key,
            pds,
            BTreeMap::from([(
                authority.to_owned(),
                Profile {
                    label,
                    role: Role::Human,
                },
            )]),
            self.plc.clone(),
            self.sync.clone().without_projects_snapshot_ingress(),
            self.saved_policy.clone(),
            self.index.clone(),
            self.timing.clone(),
        )
        .inspect(|space| {
            if key.starts_with(ProjectGrant::OWNED_PREFIX)
                && let Some(restore) = self.saved_policy.get()
            {
                restore(space);
            }
        })
    }

    // Owned Space grants are reconstructed for each request. Serialize their
    // revision checks and writes by Space URI, even across separate grants.
    fn transaction(&self) -> &'static tokio::sync::Mutex<()> {
        const STRIPES: usize = 64;
        static LOCKS: [tokio::sync::Mutex<()>; STRIPES] =
            [const { tokio::sync::Mutex::const_new(()) }; STRIPES];
        let mut hash = DefaultHasher::new();
        self.space.to_string().hash(&mut hash);
        &LOCKS[(hash.finish() % STRIPES as u64) as usize]
    }

    pub(super) fn personal_scope(&self, setup: bool) -> String {
        let key = &self.space.space_key;
        if setup {
            format!("space:{SPACE_TYPE}?authority=self&skey={key}&action=read_self&manage=create")
        } else {
            format!(
                "space:{SPACE_TYPE}?authority=self&skey={key}&action=read&action=read_self&action=create&collection={COLLECTION}"
            )
        }
    }

    pub(super) fn scope(&self) -> String {
        format!(
            "space:{SPACE_TYPE}?authority={}&skey={}&action=read&action=read_self&action=create&action=delete&collection={COLLECTION}&collection={MEMBER_COLLECTION} {}",
            self.space.space_did,
            self.space.space_key,
            Self::member_scope()
        )
    }

    pub(super) fn agent_scope(&self) -> String {
        Self::agent_scope_for(&self.space)
    }

    pub(super) fn agent_scope_for(space: &SpaceUri) -> String {
        format!(
            "space:{SPACE_TYPE}?authority={}&skey={}&action=read&action=read_self&action=create&collection={COLLECTION}&collection={ACCEPTANCE_COLLECTION} {}",
            space.space_did,
            space.space_key,
            Self::member_scope()
        )
    }

    /// Every Projects Space this account is a member of. The owner's PDS
    /// still checks membership of each Space on every request.
    pub(super) fn member_scope() -> String {
        format!(
            "space:{SPACE_TYPE}?authority=*&skey=*&action=read&action=read_self&action=create&collection={COLLECTION}&collection={ACCEPTANCE_COLLECTION}"
        )
    }

    pub(super) fn members_scope(&self) -> String {
        Self::members_scope_for(&self.space)
    }

    pub(super) fn members_scope_for(space: &SpaceUri) -> String {
        format!(
            "space:{SPACE_TYPE}?authority={}&skey={}&action=read&action=read_self&action=create&action=delete&collection={COLLECTION}&collection={INVITATION_COLLECTION}&collection={MEMBER_COLLECTION}&manage=update",
            space.space_did, space.space_key
        )
    }

    pub(super) fn owned_uri(authority: &str, key: &str) -> Result<SpaceUri, BoardError> {
        if pds::plc_did(authority).is_err()
            || !key.starts_with(ProjectGrant::OWNED_PREFIX)
            || !key_is_safe(key)
        {
            return Err(BoardError::Invalid);
        }
        SpaceUri::parse(&format!("at:space/{authority}/{SPACE_TYPE}/{key}"))
            .map_err(|_| BoardError::Invalid)
    }

    pub(super) fn policy_scope(&self) -> String {
        Self::policy_scope_for(&self.space)
    }

    pub(super) fn policy_scope_for(space: &SpaceUri) -> String {
        format!(
            "space:{SPACE_TYPE}?authority={}&skey={}&action=read_self",
            space.space_did, space.space_key
        )
    }

    pub(super) fn setup_scope(&self) -> String {
        format!("{}&manage=create", self.policy_scope())
    }

    pub(super) async fn bind(
        self: &Arc<Self>,
        actor: String,
        setup: bool,
        allow_invitee: bool,
        pds: impl XrpcClient + Sync + 'static,
    ) -> Result<ProjectGrant, ()> {
        let session = Arc::new(pds);
        let call = Arc::new(move |nsid, method, value| {
            let session = session.clone();
            Box::pin(async move { xrpc(session.as_ref(), nsid, method, value).await })
                as Pin<Box<dyn Future<Output = Result<Value, BoardError>> + Send>>
        });
        if self.roster.contains_key(&actor) {
            return self.bind_call(actor, setup, call);
        }
        if setup {
            return Err(());
        }
        let mut grant = self.grant(actor, Role::Agent, false, call);
        if let Ok(Some(role)) = grant.record_role().await {
            grant.role = role;
            return Ok(grant);
        }
        if !allow_invitee || !member_records::member_did(&grant.actor) {
            return Err(());
        }
        if grant.check_invitee_login().await.is_ok() || grant.belongs_elsewhere().await {
            return Ok(grant);
        }
        eprintln!(
            "projects: {} isn't a member of {} and has no other Projects Space",
            grant.actor, self.space
        );
        super::projects::record_failure(&grant.actor, super::projects::SignInFailure::NoSpace);
        Err(())
    }

    pub(super) fn bind_call(
        self: &Arc<Self>,
        actor: String,
        setup: bool,
        call: Call,
    ) -> Result<ProjectGrant, ()> {
        let role = self.roster.get(&actor).ok_or(())?.role;
        Ok(self.grant(actor, role, setup, call))
    }

    fn grant(self: &Arc<Self>, actor: String, role: Role, setup: bool, call: Call) -> ProjectGrant {
        ProjectGrant {
            space: self.clone(),
            actor,
            role,
            setup,
            call,
            selected_policy_slot: None,
            connector_seed: None,
            browser_seed: None,
            manage_members: false,
            owned_spaces: false,
        }
    }

    fn members(
        &self,
        rows: &[crate_projects::shared::SharedRecord],
    ) -> Result<Vec<Member>, BoardError> {
        let mut members: BTreeMap<_, _> = self
            .roster
            .iter()
            .map(|(did, profile)| {
                (
                    did.clone(),
                    Member {
                        did: did.clone(),
                        label: profile.label.clone(),
                        role: profile.role,
                        token: did.clone(),
                        principal: None,
                    },
                )
            })
            .collect();
        // A signed owner-authored board addition is historical roster evidence.
        // Live access for an unconfigured agent separately requires an invitation.
        let owner_additions = rows
            .iter()
            .filter(|row| {
                row.repo == self.space.space_did
                    && row.collection == COLLECTION
                    && row.verified_cid.is_some()
                    && row.value["$type"] == COLLECTION
            })
            .filter_map(|row| {
                let event: Event = serde_json::from_value(row.value["event"].clone()).ok()?;
                if row.rkey != format!("{}-{}", event.board, event.change.revision) {
                    return None;
                }
                event.change.agent_to_add().map(str::to_owned)
            });
        for did in owner_additions {
            if !member_records::member_did(&did) {
                continue;
            }
            members.entry(did.clone()).or_insert_with(|| Member {
                did: did.clone(),
                label: did.clone(),
                role: Role::Agent,
                token: did,
                principal: Some(self.space.space_did.as_str().to_owned()),
            });
        }
        for (did, member) in self.effective(rows) {
            members.entry(did.clone()).or_insert_with(|| Member {
                label: member.label.unwrap_or_else(|| did.clone()),
                role: board_role(member.role),
                token: did.clone(),
                // Whoever wrote an agent's member record added it, and it acts for them.
                principal: member
                    .granted_by
                    .filter(|_| member.role == MemberRole::Agent),
                did,
            });
        }
        if members.len() > MAX_MEMBERS + 1 {
            return Err(BoardError::Storage);
        }
        Ok(members.into_values().collect())
    }

    /// Members from records, with the configured roster as the migration fallback.
    pub(super) fn effective(
        &self,
        rows: &[crate_projects::shared::SharedRecord],
    ) -> BTreeMap<String, ResolvedMember> {
        let fallback = self
            .roster
            .iter()
            .filter_map(|(did, profile)| {
                let role = match profile.role {
                    Role::Human => MemberRole::Human,
                    Role::Agent => MemberRole::Agent,
                    Role::FutureAgent => return None,
                };
                Some((did.clone(), (role, profile.label.clone())))
            })
            .collect();
        member_records::effective_members(&self.space, rows, &fallback)
    }
}

fn board_role(role: MemberRole) -> Role {
    match role {
        MemberRole::Agent => Role::Agent,
        MemberRole::Admin | MemberRole::Human | MemberRole::Removed => Role::Human,
    }
}

fn role_name(role: MemberRole) -> &'static str {
    match role {
        MemberRole::Admin => "admin",
        MemberRole::Human => "human",
        MemberRole::Agent => "agent",
        MemberRole::Removed => "removed",
    }
}

impl ProjectGrant {
    pub(super) fn space_owner(&self) -> String {
        self.space.space.space_did.to_string()
    }

    pub(super) fn is_owner(&self) -> bool {
        self.role == Role::Human && self.actor == self.space.space.space_did
    }

    const OWNED_PREFIX: &str = "workspace-";

    pub(super) fn owned_space_runtime(&self, key: &str) -> Result<Arc<ProjectsSpace>, BoardError> {
        if !self.owned_spaces
            || !self.is_owner()
            || ProjectsSpace::owned_uri(&self.actor, key).is_err()
        {
            return Err(BoardError::Forbidden);
        }
        let profile = self
            .space
            .roster
            .get(&self.actor)
            .ok_or(BoardError::Forbidden)?;
        self.space
            .sibling(&self.actor, key, &self.space.pds, profile.label.clone())
            .map_err(|_| BoardError::Invalid)
    }

    fn owned_space(&self, key: &str) -> Result<Self, BoardError> {
        self.owned_space_runtime(key)?
            .bind_call(self.actor.clone(), false, self.call.clone())
            .map_err(|_| BoardError::Forbidden)
    }

    pub(super) async fn create_owned_space(
        &self,
        draft: &super::projects::SpaceDraft,
    ) -> Result<String, BoardError> {
        let key = format!("{}{}", Self::OWNED_PREFIX, draft.id);
        let mut grant = self.owned_space(&key)?;
        grant.setup = true;
        grant.install_space().await?;
        let uri = grant.space.space.to_string();
        let record = catalog_record(&self.actor, &draft.title, draft.icon.as_deref());
        match grant.create_event(&uri, "catalog", record).await {
            Ok(()) | Err(BoardError::Conflict) => Ok(key),
            Err(error) => Err(error),
        }
    }

    pub(super) fn workspace_policy_runtime(
        &self,
        key: &str,
    ) -> Result<Arc<ProjectsSpace>, BoardError> {
        if self.managed_workspace_key() == Some(key) {
            return Ok(self.space.clone());
        }
        self.owned_space_runtime(key)
    }

    pub(super) fn workspace_key(&self) -> Option<&str> {
        let key = self.space.space.space_key.as_str();
        key.starts_with(Self::OWNED_PREFIX).then_some(key)
    }

    pub(super) fn managed_workspace_key(&self) -> Option<&str> {
        (self.is_owner() && self.manage_members)
            .then(|| self.workspace_key())
            .flatten()
    }

    /// Board selector for a Space another owner added this account to.
    pub(super) const SHARED_PREFIX: &str = "shared:";

    pub(super) fn parse_shared(selector: &str) -> Option<(&str, &str)> {
        let (owner, key) = selector
            .strip_prefix(Self::SHARED_PREFIX)?
            .rsplit_once(':')?;
        (member_records::member_did(owner)
            && key.starts_with(Self::OWNED_PREFIX)
            && key_is_safe(key))
        .then_some((owner, key))
    }

    /// A grant for a Space someone else owns, using this account's own
    /// session. The PDS checks this account's membership of that Space on
    /// every call, so removal there ends access at once.
    pub(super) async fn shared_space(&self, owner: &str, key: &str) -> Result<Self, BoardError> {
        if self.setup || owner == self.actor || !key.starts_with(Self::OWNED_PREFIX) {
            return Err(BoardError::Forbidden);
        }
        #[cfg(test)]
        let fixture = TEST_SPACES
            .lock()
            .unwrap()
            .iter()
            .find(|space| {
                space.space.space_did.as_str() == owner && space.space.space_key.as_str() == key
            })
            .cloned();
        #[cfg(not(test))]
        let fixture: Option<Arc<ProjectsSpace>> = None;
        let space = match fixture {
            Some(space) => space,
            None => self
                .space
                .sibling(owner, key, &self.space.pds, owner.into())
                .map_err(|_| BoardError::Invalid)?,
        };
        let mut grant = space.grant(self.actor.clone(), Role::Agent, false, self.call.clone());
        grant.role = grant.record_role().await?.unwrap_or(Role::Agent);
        Ok(grant)
    }

    /// Whether the index lists another Space this account was added to or
    /// invited into. Such an agent may connect here without access to this
    /// Space; each Space's PDS still checks every request.
    pub(super) async fn belongs_elsewhere(&self) -> bool {
        self.shared_listing()
            .await
            .is_ok_and(|(boards, invitations)| !boards.is_empty() || !invitations.is_empty())
    }

    /// Spaces this account was added to (as boards) and invited into.
    pub(super) async fn shared_listing(&self) -> Result<(Vec<Value>, Vec<Value>), BoardError> {
        let Some(index) = self.space.index() else {
            return Ok(Default::default());
        };
        let entries = index
            .spaces_for(&self.actor)
            .await
            .map_err(crate::storage_error!())?;
        let (mut boards, mut invitations) = (Vec::new(), Vec::new());
        for entry in entries {
            let Ok(uri) = SpaceUri::parse(&entry.space) else {
                continue;
            };
            if uri == self.space.space || entry.owner == self.actor {
                continue;
            }
            let id = format!("{}{}:{}", Self::SHARED_PREFIX, uri.space_did, uri.space_key);
            let title = entry.title.clone().unwrap_or_else(|| "Shared Space".into());
            match entry.status {
                super::space_index::Status::Member => boards.push(json!({
                    "id": id, "title": title, "icon": entry.icon, "shared": true, "owner": entry.owner,
                })),
                super::space_index::Status::Invited => invitations.push(json!({
                    "space": id, "title": title, "icon": entry.icon, "owner": entry.owner,
                    "board": entry.board, "invitation": entry.invitation,
                })),
            }
        }
        Ok((boards, invitations))
    }

    /// Accept an invitation for this grant's Space or any other Space.
    pub(super) async fn accept_any_invitation(&self, locator: &str) -> Result<Value, BoardError> {
        let address = Self::invitation_address(locator)?;
        if address.space == self.space.space {
            return self.accept_invitation(locator).await;
        }
        let grant = self
            .shared_space(
                address.space.space_did.as_str(),
                address.space.space_key.as_str(),
            )
            .await?;
        let mut receipt = grant.accept_invitation(locator).await?;
        receipt["board"] = json!(format!(
            "{}{}:{}",
            Self::SHARED_PREFIX,
            address.space.space_did,
            address.space.space_key
        ));
        Ok(receipt)
    }

    pub(super) async fn browser_access(
        &self,
        board: &str,
        change: Option<Change>,
    ) -> Result<Value, BoardError> {
        if let Some((owner, key)) = Self::parse_shared(board) {
            let grant = self.shared_space(owner, key).await?;
            let mut view = grant.access("crate", change).await?;
            view["id"] = json!(board);
            return Ok(view);
        }
        let mut listing = self.own_browser_access(board, change).await;
        if !board.is_empty() {
            return listing;
        }
        let Ok((shared, invitations)) = self.shared_listing().await else {
            return listing;
        };
        if let Err(BoardError::Forbidden | BoardError::Unauthorized | BoardError::OwnerRequired) =
            listing
            && (!shared.is_empty() || !invitations.is_empty())
        {
            // Not a member of this connection's own Space: list the others.
            listing = Ok(json!({"boards": [], "revision": 0}));
        }
        if let Ok(listing) = &mut listing
            && let Some(boards) = listing["boards"].as_array_mut()
        {
            boards.extend(shared);
            listing["invitations"] = json!(invitations);
        }
        listing
    }

    async fn own_browser_access(
        &self,
        board: &str,
        change: Option<Change>,
    ) -> Result<Value, BoardError> {
        if let Some(key) = self.managed_workspace_key() {
            if board == key {
                return self.access("crate", change).await;
            }
            if !board.is_empty() || change.is_some() {
                return Err(BoardError::Forbidden);
            }
            let mut listing = self.access("", None).await?;
            let boards = listing["boards"]
                .as_array_mut()
                .ok_or(BoardError::Storage)?;
            boards.retain(|board| board["id"] == "crate");
            for board in boards {
                board["id"] = json!(key);
            }
            return Ok(listing);
        }
        if !self.owned_spaces || !self.is_owner() {
            return self.access(board, change).await;
        }
        if board.starts_with(Self::OWNED_PREFIX) {
            let grant = self.owned_space(board)?;
            grant.activate_owner().await?;
            return grant.access("crate", change).await;
        }
        if !board.is_empty() {
            return self.access(board, change).await;
        }
        let mut listing = match self.access("", None).await {
            Ok(listing) => listing,
            Err(
                BoardError::SpaceAbsent | BoardError::OwnerRequired | BoardError::CatalogRequired,
            ) => json!({"boards": [], "viewer": self.actor}),
            Err(error) => return Err(error),
        };
        listing["can_create_space"] = json!(true);
        let mut cursor = None;
        let mut seen = BTreeSet::new();
        let boards = listing["boards"]
            .as_array_mut()
            .ok_or(BoardError::Storage)?;
        for page_index in 0..10 {
            let mut query = json!({"spaceType": SPACE_TYPE, "spaceDid": self.actor, "limit": 100});
            if let Some(cursor) = cursor {
                query["cursor"] = Value::String(cursor);
            }
            let page = match (self.call)("com.atproto.space.listSpaces", Method::GET, query).await {
                Ok(page) => page,
                Err(BoardError::Missing) if page_index == 0 && !boards.is_empty() => {
                    listing["can_create_space"] = json!(false);
                    return Ok(listing);
                }
                Err(error) => return Err(error),
            };
            for entry in page["spaces"].as_array().ok_or(BoardError::Storage)? {
                let Some(uri) = entry["space"]
                    .as_str()
                    .and_then(|uri| SpaceUri::parse(uri).ok())
                else {
                    continue;
                };
                let key = uri.space_key.to_string();
                if uri.space_did != self.actor || !key.starts_with(Self::OWNED_PREFIX) {
                    continue;
                }
                let grant = self.owned_space(&key)?;
                if uri.to_string() != grant.space.space.to_string() {
                    continue;
                }
                match verify_policy(&self.call, &uri).await {
                    Ok(()) => {}
                    Err(BoardError::Forbidden | BoardError::SpaceAbsent) => continue,
                    Err(error) => return Err(error),
                }
                match (self.call)("com.atproto.space.getRecord", Method::GET, json!({
                    "space": uri.to_string(), "repo": self.actor, "collection": COLLECTION, "rkey": "catalog",
                })).await {
                    Ok(record) => {
                        if record["value"]["$type"] == COLLECTION
                            && let Some(title) = record["value"]["catalog"]["crate"]["title"].as_str()
                        {
                            boards.push(json!({"id": key, "title": title, "icon": record["value"]["catalog"]["crate"]["icon"]}));
                        }
                    }
                    Err(BoardError::Missing | BoardError::SpaceAbsent) => {}
                    Err(error) => return Err(error),
                }
            }
            match page["cursor"].as_str() {
                None => return Ok(listing),
                Some(next) if seen.insert(next.to_owned()) => cursor = Some(next.to_owned()),
                Some(_) => return Err(BoardError::Storage),
            }
        }
        Err(BoardError::Storage)
    }

    pub(super) async fn install_space(&self) -> Result<(), BoardError> {
        if !self.setup || !self.is_owner() {
            return Err(BoardError::Forbidden);
        }
        tokio::time::timeout(Duration::from_secs(25), async {
            let _transaction = self.space.transaction().lock().await;
            let space = &self.space.space;
            match verify_policy(&self.call, space).await {
                Ok(()) => return Ok(()),
                Err(BoardError::SpaceAbsent) => {}
                Err(error) => return Err(error),
            }
            let result = (self.call)(
                "com.atproto.space.createSpace",
                Method::POST,
                json!({
                    "spaceType": SPACE_TYPE, "skey": space.space_key.to_string(),
                    "policy": {"$type":"com.atproto.memberspace.policy","publicRead":false,
                        "publicWrite":false,"publishPolicy":false,"publishMembers":false}
                }),
            )
            .await;
            match result {
                Ok(value) if value["space"] == space.to_string() => {}
                Ok(_) => return Err(BoardError::Forbidden),
                Err(BoardError::Conflict) => {}
                Err(error) => return Err(error),
            }
            verify_policy(&self.call, space).await
        })
        .await
        .map_err(crate::storage_error!())?
    }

    pub(super) async fn bootstrap_catalog(&self, title: &str) -> Result<(), BoardError> {
        if self.setup || !self.is_owner() {
            return Err(BoardError::Forbidden);
        }
        let title = title.trim();
        if title.is_empty() || title.chars().count() > 120 || title.chars().any(char::is_control) {
            return Err(BoardError::Invalid);
        }
        tokio::time::timeout(Duration::from_secs(25), async {
            let _transaction = self.space.transaction().lock().await;
            let space = &self.space.space;
            verify_policy(&self.call, space).await?;
            let token = self.delegation().await?;
            let rows = self.records(&token).await?;
            if rows.iter().any(|row| row.collection == COLLECTION) {
                return Err(BoardError::Conflict);
            }
            let uri = space.to_string();
            let record = catalog_record(&self.actor, title, None);
            self.create_event(&uri, "catalog", record).await?;
            Ok(())
        })
        .await
        .map_err(crate::storage_error!())?
    }

    pub(super) async fn check_login(&self) -> Result<(), BoardError> {
        tokio::time::timeout(Duration::from_secs(15), async {
            let token = self.delegation().await?;
            #[cfg(test)]
            if self.space.fixture_records.lock().unwrap().is_some() {
                return Ok(());
            }
            self.space
                .sync
                .check_projects_access(&self.space.space, &token)
                .await
                .map_err(space_error)
        })
        .await
        .map_err(crate::storage_error!())?
    }

    async fn delegation(&self) -> Result<String, BoardError> {
        let response = (self.call)(
            "com.atproto.space.getDelegationToken",
            Method::GET,
            json!({"space": self.space.space.to_string()}),
        )
        .await?;
        response["token"]
            .as_str()
            .filter(|token| !token.is_empty() && token.len() <= 8192)
            .map(str::to_owned)
            .ok_or(BoardError::Forbidden)
    }

    pub(super) async fn verify_owner_policy(&self) -> Result<(), BoardError> {
        if self.setup || !self.is_owner() {
            return Err(BoardError::Forbidden);
        }
        verify_policy(&self.call, &self.space.space).await
    }

    pub(super) async fn activate_owner(&self) -> Result<(), BoardError> {
        if self.setup {
            return Err(BoardError::Forbidden);
        }
        if self.is_owner() {
            let mut check = owner_policy_check(self.call.clone(), self.space.space.clone());
            if let Err(error) = check().await {
                // Fall back to the saved grant so agents keep working.
                let Some(saved) = self.space.durable_policy.get().cloned() else {
                    return Err(error);
                };
                if saved().await.is_err() {
                    return Err(error);
                }
                check = saved;
            }
            *self.space.owner_policy.lock().await =
                Some((Instant::now() + Duration::from_secs(1800), check));
        }
        Ok(())
    }

    pub(super) async fn access(
        &self,
        board: &str,
        change: Option<Change>,
    ) -> Result<Value, BoardError> {
        if change
            .as_ref()
            .and_then(|change| change.request_id.as_deref())
            .is_some_and(|id| id.starts_with(INVITATION_REQUEST_PREFIX))
        {
            return Err(BoardError::Invalid);
        }
        if self.setup {
            return Err(BoardError::Forbidden);
        }
        tokio::time::timeout(Duration::from_secs(25), self.access_inner(board, change))
            .await
            .map_err(crate::storage_error!())?
    }

    async fn access_inner(&self, board: &str, change: Option<Change>) -> Result<Value, BoardError> {
        let _transaction = self.space.transaction().lock().await;
        let timed = self.timed_records().await?;
        let rows = &timed.rows;
        if self.space.roster.contains_key(&self.actor)
            || self.space.effective(rows).contains_key(&self.actor)
        {
            return self.access_records(board, change, timed).await;
        }
        let accepted: BTreeSet<_> = rows
            .iter()
            .filter_map(|row| owner_invitation(&self.space.space, row))
            .filter(|invite| {
                invite.recipient() == self.actor
                    && rows.iter().any(|row| invite.matches_acceptance(row))
            })
            .map(|invite| invite.board)
            .collect();
        if !board.is_empty() && !accepted.contains(board) {
            return Err(BoardError::Forbidden);
        }
        let mut result = self.access_records(board, change, timed).await?;
        if board.is_empty() {
            result["boards"]
                .as_array_mut()
                .ok_or(BoardError::Storage)?
                .retain(|entry| entry["id"].as_str().is_some_and(|id| accepted.contains(id)));
        }
        Ok(result)
    }

    async fn check_invitee_login(&self) -> Result<(), BoardError> {
        tokio::time::timeout(Duration::from_secs(25), async {
            let _lock = self.space.transaction().lock().await;
            let timed = self.timed_records().await?;
            let rows = &timed.rows;
            let invited: BTreeSet<_> = rows
                .iter()
                .filter_map(|row| owner_invitation(&self.space.space, row))
                .filter(|invite| invite.recipient() == self.actor)
                .map(|invite| invite.board)
                .collect();
            if invited.is_empty() {
                return Err(BoardError::Forbidden);
            }
            let board_access = self.access_records("", None, timed).await?;
            if !board_access["boards"].as_array().is_some_and(|boards| {
                boards
                    .iter()
                    .any(|entry| entry["id"].as_str().is_some_and(|id| invited.contains(id)))
            }) {
                return Err(BoardError::Forbidden);
            }
            Ok(())
        })
        .await
        .map_err(crate::storage_error!())?
    }

    async fn checked_records(
        &self,
    ) -> Result<Vec<crate_projects::shared::SharedRecord>, BoardError> {
        let owner = self
            .space
            .owner_policy
            .lock()
            .await
            .as_ref()
            .filter(|(expires, _)| *expires > Instant::now())
            .map(|(_, call)| call.clone())
            .or_else(|| self.space.durable_policy.get().cloned())
            .ok_or(BoardError::OwnerRequired)?;
        owner().await?;
        let token = self.delegation().await?;
        self.records(&token).await
    }

    /// A verified round of records with their first-seen times. When the
    /// store can't time the round, this is the last good round, read-only.
    async fn timed_records(&self) -> Result<super::first_seen::Timed, BoardError> {
        let rows = self.checked_records().await?;
        let space = self.space.space.to_string();
        let timing = &self.space.timing;
        let known_in_index = match self.space.index() {
            Some(index) if !timing.knows(&space) => match index.knows_space(&space).await {
                Ok(known) => known,
                Err(error) => {
                    eprintln!("projects: space index unavailable while timing {space}: {error}");
                    return timing.stale(&space, super::first_seen::Refusal::Unavailable);
                }
            },
            _ => false,
        };
        // A pull returns every member repo, verified, or fails.
        timing.round(&space, rows, true, known_in_index).await
    }

    pub(super) fn invitation_address(locator: &str) -> Result<RecordUri, BoardError> {
        if locator.len() > 512 {
            return Err(BoardError::Forbidden);
        }
        let address = RecordUri::parse(locator).map_err(|_| BoardError::Invalid)?;
        if address.author_did != address.space.space_did
            || address.collection != INVITATION_COLLECTION
        {
            return Err(BoardError::Forbidden);
        }
        Ok(address)
    }

    pub(super) async fn verify_selected_invitation(&self, locator: &str) -> Result<(), BoardError> {
        let address = Self::invitation_address(locator)?;
        if self.role != Role::Agent || address.space != self.space.space {
            return Err(BoardError::Forbidden);
        }
        tokio::time::timeout(Duration::from_secs(25), async {
            let timed = self.timed_records().await?;
            let invitation = timed
                .rows
                .iter()
                .find_map(|row| verify_invitation(&self.space.space, locator, &self.actor, row))
                .ok_or(BoardError::Forbidden)?;
            self.access_records(&invitation.board, None, timed).await?;
            Ok(())
        })
        .await
        .map_err(crate::storage_error!())?
    }

    /// Why `accept_invitation` can't use this locator with this grant, in words
    /// an agent can act on. `None` means the checks that follow apply.
    pub(super) fn invitation_problem(&self, locator: &str) -> Option<String> {
        if locator.starts_with("at://") {
            return Some(format!(
                "Use the full Space invitation id (it starts with at:space/), not an at:// record link. Ask the Space owner to copy it from Settings › Agents › Copy invite. Received {locator}."
            ));
        }
        let address = match Self::invitation_address(locator) {
            Ok(address) => address,
            Err(_) => {
                return Some(
                    "That isn't a Projects invitation id. It should look like at:space/<owner DID>/social.crate.projects.boardSpace/<Space key>/<owner DID>/social.crate.projects.invitation/<id>.".into(),
                );
            }
        };
        if address.space != self.space.space
            && !self.setup
            && address
                .space
                .space_key
                .as_str()
                .starts_with(Self::OWNED_PREFIX)
        {
            // Another workspace Space: its own PDS decides when accepting.
            return None;
        }
        if self.setup || self.role != Role::Agent {
            return Some(format!(
                "Only an agent account can accept a board invitation; {} is signed in with a non-agent role in this Space.",
                self.actor
            ));
        }
        if address.space != self.space.space {
            return Some(format!(
                "This connection is signed in to Space {}, but the invitation is for Space {}, which isn't a Projects workspace Space this connection can join.",
                self.space.space, address.space
            ));
        }
        None
    }

    pub(super) fn not_member_message(&self) -> String {
        format!(
            "{} isn't a member of Space {}, so it can't list members. Only the owner and members can.",
            self.actor, self.space.space
        )
    }

    pub(super) async fn accept_invitation(&self, locator: &str) -> Result<Value, BoardError> {
        if self.setup || self.role != Role::Agent {
            return Err(BoardError::Forbidden);
        }
        let address = Self::invitation_address(locator)?;
        if address.space != self.space.space {
            return Err(BoardError::Forbidden);
        }
        let result = tokio::time::timeout(Duration::from_secs(25), async {
            let _transaction = self.space.transaction().lock().await;
            let timed = self.timed_records().await?;
            let find_invitation = |rows: &[crate_projects::shared::SharedRecord]| {
                rows.iter()
                    .find_map(|row| verify_invitation(&self.space.space, locator, &self.actor, row))
                    .ok_or(BoardError::Forbidden)
            };
            let invitation = find_invitation(&timed.rows)?;
            let already_accepted = timed
                .rows
                .iter()
                .any(|row| invitation.matches_acceptance(row));
            if !already_accepted {
                timed.writable()?;
            }
            self.access_records(&invitation.board, None, timed).await?;
            if !already_accepted {
                let at = chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now())
                    .to_rfc3339();
                let created = self
                    .create_record(
                        &address.space.to_string(),
                        ACCEPTANCE_COLLECTION,
                        &address.rkey,
                        invitation.acceptance_record(&at),
                    )
                    .await;
                match created {
                    Ok(()) => {}
                    Err(BoardError::Conflict) => {
                        // Another writer may have committed while our snapshot was stale.
                        // Recheck access and the signed receipt before accepting the conflict.
                        let timed = self.timed_records().await?;
                        let current = find_invitation(&timed.rows)?;
                        if current.board != invitation.board
                            || !timed.rows.iter().any(|row| current.matches_acceptance(row))
                        {
                            return Err(BoardError::Conflict);
                        }
                        self.access_records(&current.board, None, timed).await?;
                    }
                    Err(error) => return Err(error),
                }
            }
            Ok(json!({"board": invitation.board, "accepted": true}))
        })
        .await
        .map_err(crate::storage_error!())??;
        self.refresh_index().await;
        Ok(result)
    }

    /// Resolve a browser board selector against the Space covered by this grant.
    pub(super) fn invitation_board<'a>(&self, selector: &'a str) -> Result<&'a str, BoardError> {
        if !self.is_owner() || !self.manage_members {
            return Err(BoardError::Forbidden);
        }
        if let Some(scoped_key) = self.managed_workspace_key() {
            return (selector == scoped_key)
                .then_some("crate")
                .ok_or(BoardError::Forbidden);
        }
        if selector.starts_with(Self::OWNED_PREFIX) {
            return Err(BoardError::Forbidden);
        }
        Ok(selector)
    }

    pub(super) async fn issue_invitation(
        &self,
        board: &str,
        recipient: &str,
    ) -> Result<Value, BoardError> {
        if self.setup
            || !self.is_owner()
            || !self.manage_members
            || !key_is_safe(board)
            || recipient == self.actor
            || !member_records::member_did(recipient)
            || self
                .space
                .roster
                .get(recipient)
                .is_some_and(|p| p.role != Role::Agent)
        {
            return Err(BoardError::Forbidden);
        }
        let result = tokio::time::timeout(Duration::from_secs(25), async {
            let _transaction = self.space.transaction().lock().await;
            if self.managed_workspace_key().is_some() {
                let policy = self
                    .space
                    .durable_policy
                    .get()
                    .ok_or(BoardError::OwnerRequired)?;
                policy().await?;
            }
            let timed = self.timed_records().await?;
            timed.writable()?;
            let super::first_seen::Timed { rows, times, .. } = timed;
            let uri = self.space.space.to_string();
            let existing = rows.iter().find_map(|row| {
                if row.collection != INVITATION_COLLECTION {
                    return None;
                }
                let locator = format!("{uri}/{}/{INVITATION_COLLECTION}/{}", self.actor, row.rkey);
                verify_invitation(&self.space.space, &locator, recipient, row)
                    .filter(|invite| invite.board == board)
                    .map(|_| locator)
            });
            let (mut state, _) = self.replay_records(rows, &times)?;
            let now = chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now());
            let at = now.to_rfc3339();
            let snapshot = state.access(&self.actor, board, None, at.clone())?;
            let added = snapshot["participants"]
                .as_array()
                .ok_or(BoardError::Storage)?
                .iter()
                .any(|person| person["did"] == recipient && person["role"] == "agent");
            let key = if let Some(locator) = existing.as_deref() {
                RecordUri::parse(locator)
                    .map_err(crate::storage_error!())?
                    .rkey
            } else {
                atrium_api::types::string::Tid::from_datetime(
                    atrium_api::types::LimitedU32::try_from(0).expect("valid clock ID"),
                    now,
                )
                .as_str()
                .to_owned()
            };
            let locator = format!("{uri}/{}/{INVITATION_COLLECTION}/{key}", self.actor);
            let event = if added {
                None
            } else {
                if !state.members.iter().any(|member| member.did == recipient) {
                    if state.members.len() >= 16 {
                        return Err(BoardError::Conflict);
                    }
                    state.members.push(Member {
                        did: recipient.into(),
                        label: recipient.into(),
                        token: recipient.into(),
                        role: Role::Agent,
                        principal: Some(self.actor.as_str().to_owned()),
                    });
                }
                let revision = snapshot["revision"].as_u64().ok_or(BoardError::Storage)?;
                let change = Change::add_agent(
                    revision,
                    format!("{INVITATION_REQUEST_PREFIX}{key}"),
                    recipient.into(),
                );
                let projected = state.access_with_owner(
                    &self.actor,
                    board,
                    Some(change.clone()),
                    at.clone(),
                    Some(&self.space.space.space_did),
                )?;
                if projected["revision"].as_u64() != revision.checked_add(1) {
                    return Err(BoardError::Conflict);
                }
                #[cfg(test)]
                let fixture = self.space.fixture_records.lock().unwrap().is_some();
                #[cfg(not(test))]
                let fixture = false;
                if !fixture {
                    self.space
                        .sync
                        .check_projects_account(recipient)
                        .await
                        .map_err(space_error)?;
                }
                Some((
                    revision,
                    Event {
                        board: board.into(),
                        change,
                        at: at.clone(),
                    },
                ))
            };
            if existing.is_none() {
                self.create_record(
                    &uri,
                    INVITATION_COLLECTION,
                    &key,
                    json!({
                        "$type":INVITATION_COLLECTION, "board":board, "recipient":recipient,
                        "role":"agent","createdAt":at
                    }),
                )
                .await?;
            }
            if let Some((revision, event)) = event {
                self.put_space_member(recipient).await?;
                self.create_event(
                    &uri,
                    &format!("{board}-{revision}"),
                    json!({"$type":COLLECTION,"event":event}),
                )
                .await
                .map_err(|_| BoardError::InvitationIncomplete)?;
            }
            Ok(json!({"invitation":locator}))
        })
        .await
        .map_err(crate::storage_error!())??;
        self.refresh_index().await;
        Ok(result)
    }

    /// Rebuilds the Space's boards from every member's event records.
    ///
    /// Members can write records straight to their repos, around Projects,
    /// so an event that can't be read or that the board's rules refuse is
    /// skipped and counted rather than failing the board. Only the Space's
    /// own catalog, which no member can write, fails hard.
    fn replay_records(
        &self,
        rows: Vec<crate_projects::shared::SharedRecord>,
        times: &super::first_seen::Times,
    ) -> Result<(BoardState, usize), BoardError> {
        let space = &self.space.space;
        let owner = space.space_did.as_str();
        let members = self.space.members(&rows)?;
        let roles = RoleHistory::new(owner, &rows, times);
        let mut catalog: Option<BTreeMap<String, Board>> = None;
        let mut events = Vec::new();
        let mut ignored = 0;
        let mut ignore = |repo: &str, rkey: &str, reason: &str| {
            eprintln!("projects ignored event {repo}/{rkey}: {reason}");
            ignored += 1;
        };
        for row in rows.into_iter().filter(|row| row.collection == COLLECTION) {
            if row.rkey == "catalog" && row.repo == space.space_did {
                if row.value["$type"] != COLLECTION || catalog.is_some() {
                    return Err(BoardError::Storage);
                }
                catalog = Some(
                    serde_json::from_value(row.value["catalog"].clone())
                        .map_err(crate::storage_error!())?,
                );
                continue;
            }
            // Never applied untimed: it waits for a round that times it.
            let Some(seen) = times.of(&row).cloned() else {
                continue;
            };
            if row.value["$type"] != COLLECTION {
                ignore(&row.repo, &row.rkey, "unexpected record type");
                continue;
            }
            let Ok(event) = serde_json::from_value::<Event>(row.value["event"].clone()) else {
                ignore(&row.repo, &row.rkey, "unreadable event");
                continue;
            };
            if row.rkey != format!("{}-{}", event.board, event.change.revision) {
                ignore(&row.repo, &row.rkey, "record key does not match the event");
                continue;
            }
            events.push(Candidate {
                event,
                cid: row
                    .verified_cid
                    .as_ref()
                    .map(|cid| cid.as_ref().to_string())
                    .unwrap_or_default(),
                author: row.repo,
                seen,
            });
        }
        let boards = catalog.ok_or(BoardError::CatalogRequired)?;
        if boards.is_empty()
            || boards.iter().any(|(key, board)| {
                !key_is_safe(key)
                    || board.members.is_empty()
                    || !board.members.contains(&space.space_did)
                    || board
                        .members
                        .iter()
                        .any(|did| !members.iter().any(|member| &member.did == did))
            })
        {
            return Err(BoardError::Storage);
        }
        let mut state = BoardState {
            members,
            boards,
            crafts: Default::default(),
            space_uri: Some(space.to_string()),
        };
        let mut clocks: BTreeMap<String, chrono::DateTime<chrono::Utc>> = BTreeMap::new();
        for Candidate {
            mut event,
            author,
            seen,
            ..
        } in interleave_by_time(events)
        {
            event
                .change
                .drop_foreign_chat_room(state.space_uri.as_deref());
            let rkey = format!("{}-{}", event.board, event.change.revision);
            // Legacy rows keep main's rules; new rows are judged by the
            // roles in force when Projects first saw them.
            if !seen.legacy && author != owner {
                if roles.removed(&author, seen.batch) {
                    ignore(&author, &rkey, "author was removed before it was seen");
                    continue;
                }
                if event.change.edits_agent_guide() && !roles.admin(&author, seen.batch) {
                    ignore(&author, &rkey, "agent guide edit by a non-admin when seen");
                    continue;
                }
            }
            let (at, effective) = effective_at(&event.at, &seen, clocks.get(&event.board));
            let board = event.board.clone();
            match state.replay_change(&author, &board, event.change, at, Some(&space.space_did)) {
                Ok(()) => {
                    if let Some(effective) = effective {
                        clocks.insert(board, effective);
                    }
                }
                Err(error) => ignore(&author, &rkey, &format!("rejected by the board: {error:?}")),
            }
        }
        Ok((state, ignored))
    }

    async fn access_records(
        &self,
        board: &str,
        change: Option<Change>,
        timed: super::first_seen::Timed,
    ) -> Result<Value, BoardError> {
        if change.is_some() {
            timed.writable()?;
        }
        let notice = timed.notice();
        let super::first_seen::Timed { rows, times, .. } = timed;
        // Every read backfills the index, so people added before it existed,
        // or outside Projects, show up once anyone opens the Space.
        self.space.reindex_on_read(&rows).await;
        let space = &self.space.space;
        let uri = space.to_string();
        let invitations = if self.is_owner() && !self.setup && !board.is_empty() {
            rows.iter()
                .filter_map(|row| owner_invitation(space, row))
                .filter(|invite| invite.board == board)
                .map(|invite| {
                    json!({
                        "recipient": invite.recipient(),
                        "invitation": invite.locator(),
                        "accepted": rows.iter().any(|row| invite.matches_acceptance(row)),
                    })
                })
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        // Agent guide crafts steer every agent, so only the owner and admins
        // may change them. Replay can't tell admins from humans, so this is
        // checked here, before the change is recorded.
        let can_edit_agent_guide = self.role == Role::Human
            && (self.is_owner()
                || self
                    .space
                    .effective(&rows)
                    .get(self.actor.as_str())
                    .is_some_and(|member| member.role == MemberRole::Admin));
        if change.as_ref().is_some_and(Change::edits_agent_guide) && !can_edit_agent_guide {
            return Err(BoardError::Forbidden);
        }
        // A retry of a write whose record already landed (its reply was
        // lost): answer with the board as it is, without writing again.
        let change = change.filter(|change| {
            let rkey = format!("{board}-{}", change.revision);
            let sent = serde_json::to_value(change).ok();
            !rows.iter().any(|row| {
                row.repo == self.actor
                    && row.collection == COLLECTION
                    && row.rkey == rkey
                    && times.of(row).is_some()
                    && Some(&row.value["event"]["change"]) == sent.as_ref()
            })
        });
        let (mut state, ignored) = self.replay_records(rows, &times)?;
        let at = chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now()).to_rfc3339();
        let before = state.access(&self.actor, board, None, at.clone())?["revision"].as_u64();
        let mut view = state.access_with_owner(
            &self.actor,
            board,
            change.clone(),
            at.clone(),
            Some(&space.space_did),
        )?;
        if let Some(change) = change.filter(|_| view["revision"].as_u64() != before) {
            if let Some(did) = change.agent_to_add().filter(|_| self.manage_members) {
                self.add_space_member(did).await?;
            }
            let key = format!("{board}-{}", change.revision);
            let record =
                json!({"$type":COLLECTION,"event":Event { board: board.into(), change, at }});
            self.create_event(&uri, &key, record).await?;
        }
        if !board.is_empty() {
            view["can_edit_agent_guide"] = json!(can_edit_agent_guide);
            // Owners and admins can act on skipped events; others get nothing.
            if can_edit_agent_guide && ignored > 0 {
                view["ignored_events"] = json!(ignored);
            }
        }
        if let Some(notice) = notice.filter(|_| self.is_owner()) {
            view["timing_notice"] = json!(notice);
        }
        if self.is_owner() && !board.is_empty() {
            view["can_manage_space_members"] = json!(self.manage_members);
            view["agent_invitations"] = json!(invitations);
            let participants = view["participants"].as_array().ok_or(BoardError::Storage)?;
            view["eligible_agents"] = json!(
                self.space
                    .roster
                    .iter()
                    .filter(|(did, profile)| matches!(
                        profile.role,
                        Role::Agent | Role::FutureAgent
                    ) && !participants
                        .iter()
                        .any(|entry| entry["did"].as_str() == Some(did.as_str())))
                    .map(|(did, profile)| json!({"did":did,"label":profile.label}))
                    .collect::<Vec<_>>()
            );
        }
        Ok(view)
    }
    async fn add_space_member(&self, did: &str) -> Result<(), BoardError> {
        if self.setup
            || !self.manage_members
            || !self.is_owner()
            || !self
                .space
                .roster
                .get(did)
                .is_some_and(|profile| matches!(profile.role, Role::Agent | Role::FutureAgent))
        {
            return Err(BoardError::Forbidden);
        }
        self.put_space_member(did).await
    }

    async fn put_space_member(&self, did: &str) -> Result<(), BoardError> {
        (self.call)(
            "com.atproto.memberspace.putMembers",
            Method::POST,
            json!({
                "space": self.space.space.to_string(),
                "members": [{"did":did,"read":true,"write":true}]
            }),
        )
        .await?;
        Ok(())
    }

    async fn records(
        &self,
        token: &str,
    ) -> Result<Vec<crate_projects::shared::SharedRecord>, BoardError> {
        #[cfg(test)]
        if let Some(rows) = self.space.fixture_records.lock().unwrap().as_ref() {
            return Ok(rows.clone());
        }
        self.space
            .sync
            .pull_project_records(&self.space.space, token, |rows| {
                self.space
                    .members(rows)
                    .map(|members| members.into_iter().map(|member| member.did).collect())
                    .map_err(|_| "invalid Projects Space roster".into())
            })
            .await
            .map_err(space_error)
    }

    /// The actor's role from member records, if any.
    async fn record_role(&self) -> Result<Option<Role>, BoardError> {
        let rows = self.checked_records().await?;
        Ok(self
            .space
            .effective(&rows)
            .get(&self.actor)
            .map(|member| board_role(member.role)))
    }

    /// Spaces other owners added or invited this account to. Opening one still
    /// checks access against that owner's Space.
    pub(super) async fn my_spaces(&self) -> Result<Value, BoardError> {
        let Some(index) = self.space.index() else {
            return Ok(json!({"spaces": []}));
        };
        let entries = index
            .spaces_for(&self.actor)
            .await
            .map_err(crate::storage_error!())?;
        Ok(json!({"spaces": entries}))
    }

    /// Bring this Space's index entries up to date after a membership change.
    async fn refresh_index(&self) {
        if self.space.index().is_some()
            && let Ok(rows) = self.checked_records().await
        {
            self.space.reindex(&rows).await;
        }
    }

    pub(super) async fn list_members(&self) -> Result<Value, BoardError> {
        if self.setup {
            return Err(BoardError::Forbidden);
        }
        let rows = self.checked_records().await?;
        if self.is_owner() {
            // Owners open the People panel, which also backfills people added
            // before the index existed or changed outside Projects.
            self.space.reindex(&rows).await;
        }
        let members = self.space.effective(&rows);
        if !self.is_owner() && !members.contains_key(&self.actor) {
            return Err(BoardError::Forbidden);
        }
        let owner = self.space.space.space_did.as_str();
        let mut list = vec![json!({"did":owner,"role":"owner"})];
        list.extend(members.iter().map(|(did, member)| {
            json!({
                "did": did,
                "role": role_name(member.role),
                "label": member.label,
                "from_legacy_roster": member.granted_by.is_none(),
            })
        }));
        Ok(json!({
            "members": list,
            "can_manage": member_records::may_assign(&self.space.space, &members, &self.actor, MemberRole::Human),
            "can_manage_admins": self.is_owner(),
            "legacy_roster_pending": self.is_owner()
                && members.values().any(|member| member.granted_by.is_none()),
        }))
    }

    /// Add or change a member. The owner also updates Space membership on the
    /// PDS when this session can manage members; otherwise it waits for the owner.
    pub(super) async fn put_member(
        &self,
        did: &str,
        role: MemberRole,
        label: Option<&str>,
    ) -> Result<Value, BoardError> {
        if self.setup
            || role == MemberRole::Removed
            || did == self.space.space.space_did.as_str()
            || !member_records::member_did(did)
            || label.is_some_and(|label| label.trim().is_empty() || label.len() > 120)
        {
            return Err(BoardError::Invalid);
        }
        let result = tokio::time::timeout(Duration::from_secs(25), async {
            let _transaction = self.space.transaction().lock().await;
            let timed = self.timed_records().await?;
            timed.writable()?;
            let rows = timed.rows;
            let members = self.space.effective(&rows);
            if !member_records::may_assign(&self.space.space, &members, &self.actor, role)
                || members
                    .get(did)
                    .is_some_and(|existing| existing.role == MemberRole::Admin && !self.is_owner())
            {
                return Err(BoardError::Forbidden);
            }
            if !members.contains_key(did) && members.len() >= MAX_MEMBERS {
                return Err(BoardError::Conflict);
            }
            let uri = self.space.space.to_string();
            if rows.iter().any(|row| {
                row.repo == self.actor && row.collection == MEMBER_COLLECTION && row.rkey == did
            }) {
                self.delete_record(&uri, MEMBER_COLLECTION, did).await?;
            }
            let at =
                chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now()).to_rfc3339();
            let mut record = json!({"$type":MEMBER_COLLECTION,"member":did,
                "role":role_name(role),"createdAt":at});
            if let Some(label) = label {
                record["label"] = json!(label);
            }
            self.create_record(&uri, MEMBER_COLLECTION, did, record)
                .await?;
            let applied = self.is_owner() && self.manage_members;
            if applied {
                self.put_space_member(did).await?;
            }
            Ok(json!({"did":did,"role":role_name(role),
                "space_membership": if applied { "applied" } else { "pending_owner" }}))
        })
        .await
        .map_err(crate::storage_error!())??;
        self.refresh_index().await;
        Ok(result)
    }

    /// Owner-only: copy the legacy roster into owner member records, so the
    /// deployment roster secret can be removed later. Space membership on the
    /// PDS is left as it is. Returns the DIDs written.
    pub(super) async fn import_roster(&self) -> Result<Value, BoardError> {
        if self.setup || !self.is_owner() {
            return Err(BoardError::Forbidden);
        }
        let result = tokio::time::timeout(Duration::from_secs(25), async {
            let _transaction = self.space.transaction().lock().await;
            let timed = self.timed_records().await?;
            timed.writable()?;
            let rows = timed.rows;
            let owner = self.space.space.space_did.as_str();
            let decided: std::collections::BTreeSet<&str> = rows
                .iter()
                .filter(|row| row.repo == owner && row.collection == MEMBER_COLLECTION)
                .map(|row| row.rkey.as_str())
                .collect();
            let uri = self.space.space.to_string();
            let at =
                chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now()).to_rfc3339();
            let mut imported = Vec::new();
            for (did, profile) in &self.space.roster {
                let role = match profile.role {
                    Role::Human => "human",
                    Role::Agent => "agent",
                    Role::FutureAgent => continue,
                };
                if did == owner
                    || decided.contains(did.as_str())
                    || !member_records::member_did(did)
                {
                    continue;
                }
                if imported.len() >= MAX_MEMBERS {
                    return Err(BoardError::Conflict);
                }
                self.create_record(
                    &uri,
                    MEMBER_COLLECTION,
                    did,
                    json!({"$type":MEMBER_COLLECTION,"member":did,"role":role,
                        "label":profile.label,"createdAt":at}),
                )
                .await?;
                imported.push(did.clone());
            }
            Ok(json!({"imported": imported}))
        })
        .await
        .map_err(crate::storage_error!())??;
        self.refresh_index().await;
        Ok(result)
    }

    pub(super) async fn remove_member(&self, did: &str) -> Result<Value, BoardError> {
        if self.setup || did == self.space.space.space_did.as_str() {
            return Err(BoardError::Forbidden);
        }
        let result = tokio::time::timeout(Duration::from_secs(25), async {
            let _transaction = self.space.transaction().lock().await;
            let timed = self.timed_records().await?;
            timed.writable()?;
            let rows = timed.rows;
            let members = self.space.effective(&rows);
            let existing = members.get(did).ok_or(BoardError::Missing)?;
            if !member_records::may_assign(&self.space.space, &members, &self.actor, existing.role)
            {
                return Err(BoardError::Forbidden);
            }
            let uri = self.space.space.to_string();
            let own = rows.iter().any(|row| {
                row.repo == self.actor && row.collection == MEMBER_COLLECTION && row.rkey == did
            });
            if own {
                self.delete_record(&uri, MEMBER_COLLECTION, did).await?;
            }
            if self.is_owner() {
                let at = chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now())
                    .to_rfc3339();
                self.create_record(
                    &uri,
                    MEMBER_COLLECTION,
                    did,
                    json!({"$type":MEMBER_COLLECTION,"member":did,"role":"removed","createdAt":at}),
                )
                .await?;
            } else if !own || existing.granted_by.as_deref() != Some(self.actor.as_str()) {
                // Another admin's record or the legacy roster still applies.
                return Err(BoardError::Conflict);
            }
            let applied = self.is_owner() && self.manage_members;
            if applied {
                (self.call)(
                    "com.atproto.memberspace.removeMembers",
                    Method::POST,
                    json!({"space": uri, "dids": [did]}),
                )
                .await?;
            }
            Ok(json!({"did":did,"removed":true,
                "space_membership": if applied { "applied" } else { "pending_owner" }}))
        })
        .await
        .map_err(crate::storage_error!())??;
        self.refresh_index().await;
        Ok(result)
    }

    async fn delete_record(
        &self,
        uri: &str,
        collection: &str,
        key: &str,
    ) -> Result<(), BoardError> {
        #[cfg(test)]
        if let Some(rows) = self.space.fixture_records.lock().unwrap().as_mut() {
            rows.retain(|row| {
                !(row.repo == self.actor && row.collection == collection && row.rkey == key)
            });
            return Ok(());
        }
        (self.call)(
            "com.atproto.space.deleteRecord",
            Method::POST,
            json!({"space":uri,"repo":self.actor,"collection":collection,"rkey":key}),
        )
        .await?;
        Ok(())
    }

    async fn create_event(&self, uri: &str, key: &str, record: Value) -> Result<(), BoardError> {
        self.create_record(uri, COLLECTION, key, record).await
    }

    async fn create_record(
        &self,
        uri: &str,
        collection: &str,
        key: &str,
        record: Value,
    ) -> Result<(), BoardError> {
        let space = self.space.space.to_string();
        #[cfg(test)]
        let fixture = {
            let mut fixture = self.space.fixture_records.lock().unwrap();
            match fixture.as_mut() {
                Some(rows) => {
                    if rows.iter().any(|row| {
                        row.repo == self.actor && row.collection == collection && row.rkey == key
                    }) {
                        return Err(BoardError::Conflict);
                    }
                    let row = crate_projects::shared::SharedRecord {
                        repo: self.actor.clone(),
                        collection: collection.into(),
                        rkey: key.into(),
                        // Fixture records model an already verified snapshot.
                        verified_cid: matches!(
                            collection,
                            COLLECTION
                                | INVITATION_COLLECTION
                                | ACCEPTANCE_COLLECTION
                                | MEMBER_COLLECTION
                        )
                        .then(|| fixture_cid(&record)),
                        value: record.clone(),
                    };
                    rows.push(row.clone());
                    Some(row)
                }
                None => None,
            }
        };
        #[cfg(test)]
        if let Some(row) = fixture {
            return self
                .space
                .timing
                .record_live(&space, &row)
                .await
                .map_err(|refusal| refusal.error());
        }
        let created = (self.call)(
            "com.atproto.space.createRecord", Method::POST,
            json!({"space":uri,"repo":self.actor,"collection":collection,"rkey":key,"record":&record}),
        ).await?;
        if created["uri"] != format!("{uri}/{}/{collection}/{key}", self.actor)
            || created["cid"].as_str().is_none_or(str::is_empty)
        {
            return Err(BoardError::Storage);
        }
        // Accepted by the PDS: time it as its own batch before reporting
        // success. If that fails the client gets a retryable 503, and the
        // record stays unapplied until a later round times it.
        let cid = created["cid"]
            .as_str()
            .and_then(|cid| cid.parse().ok())
            .ok_or(BoardError::TimingUnavailable)?;
        let row = crate_projects::shared::SharedRecord {
            repo: self.actor.clone(),
            collection: collection.into(),
            rkey: key.into(),
            verified_cid: Some(cid),
            value: record,
        };
        self.space
            .timing
            .record_live(&space, &row)
            .await
            .map_err(|refusal| refusal.error())
    }
}

struct Candidate {
    event: Event,
    author: String,
    cid: String,
    seen: super::first_seen::Seen,
}

fn millis(ms: i64) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::from_timestamp_millis(ms).unwrap_or_default()
}

fn parse_at(at: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    chrono::DateTime::parse_from_rfc3339(at)
        .ok()
        .map(|at| at.with_timezone(&chrono::Utc))
}

/// `effective(e) = max(board_clock, min(e.at, first_seen(e)))`. Legacy rows
/// only cap `at` at the cutover, and keep their text when it isn't capped,
/// so existing histories replay as before.
fn effective_at(
    at: &str,
    seen: &super::first_seen::Seen,
    clock: Option<&chrono::DateTime<chrono::Utc>>,
) -> (String, Option<chrono::DateTime<chrono::Utc>>) {
    let first_seen = millis(seen.seen_ms);
    let parsed = parse_at(at);
    if seen.legacy {
        return match parsed {
            Some(parsed) if parsed > first_seen => (first_seen.to_rfc3339(), Some(first_seen)),
            parsed => (at.to_owned(), parsed),
        };
    }
    let mut effective = parsed.map_or(first_seen, |parsed| parsed.min(first_seen));
    if let Some(clock) = clock {
        effective = effective.max(*clock);
    }
    (effective.to_rfc3339(), Some(effective))
}

/// Orders events by revision within each board, and across boards by time.
/// Space-wide records such as crafts can be written from any board, so a
/// later link on one board must replay after the save on another.
///
/// Legacy rows (batch 0) keep main's order and tie-break exactly. Newer rows
/// follow in batch order, so a late batch can only append. Candidates for
/// the same revision are ordered by (batch, repo DID, CID).
fn interleave_by_time(mut events: Vec<Candidate>) -> Vec<Candidate> {
    let tie = |candidate: &Candidate| {
        (!candidate.seen.legacy).then(|| {
            (
                candidate.seen.batch,
                candidate.author.clone(),
                candidate.cid.clone(),
            )
        })
    };
    events.sort_by(|left, right| {
        (&left.event.board, left.event.change.revision, tie(left)).cmp(&(
            &right.event.board,
            right.event.change.revision,
            tie(right),
        ))
    });
    let mut queues: BTreeMap<String, std::collections::VecDeque<Candidate>> = BTreeMap::new();
    for entry in events {
        queues
            .entry(entry.event.board.clone())
            .or_default()
            .push_back(entry);
    }
    let time = |candidate: &Candidate| {
        let at = parse_at(&candidate.event.at);
        let batch = if candidate.seen.legacy {
            0
        } else {
            candidate.seen.batch
        };
        let first_seen = millis(candidate.seen.seen_ms);
        let at = match at {
            Some(at) => Some(at.min(first_seen)),
            None if candidate.seen.legacy => None,
            None => Some(first_seen),
        };
        (batch, at)
    };
    let mut ordered = Vec::new();
    while let Some(board) = queues
        .iter()
        .filter_map(|(board, queue)| Some((time(queue.front()?), board)))
        .min()
        .map(|(_, board)| board.clone())
    {
        let queue = queues.get_mut(&board).expect("board queue exists");
        ordered.extend(queue.pop_front());
        if queue.is_empty() {
            queues.remove(&board);
        }
    }
    ordered
}

/// Each member's owner-written role over time, from every member record
/// version the store has seen, including versions since replaced.
struct RoleHistory {
    versions: BTreeMap<String, Vec<(u64, String)>>,
}

impl RoleHistory {
    fn new(
        owner: &str,
        rows: &[crate_projects::shared::SharedRecord],
        times: &super::first_seen::Times,
    ) -> Self {
        let current: BTreeMap<super::first_seen::Key, &Value> = rows
            .iter()
            .filter_map(|row| Some((super::first_seen::Key::of(row)?, &row.value)))
            .collect();
        let mut versions: BTreeMap<String, Vec<(u64, String)>> = BTreeMap::new();
        for (key, seen) in &times.members {
            if key.repo != owner || key.collection != MEMBER_COLLECTION {
                continue;
            }
            let role = match current.get(key) {
                Some(value) => value["role"].as_str().map(str::to_owned),
                None => seen.role.clone(),
            };
            let batch = if seen.legacy { 0 } else { seen.batch };
            versions
                .entry(key.rkey.clone())
                .or_default()
                .push((batch, role.unwrap_or_default()));
        }
        for (did, list) in &mut versions {
            list.sort();
            // The latest version was deleted with nothing in its place, so
            // when its role ended is unknown: don't trust it.
            let latest = list.last().map(|(batch, _)| *batch);
            let present = |batch: u64| {
                times.members.iter().any(|(key, seen)| {
                    key.repo == owner
                        && &key.rkey == did
                        && (if seen.legacy { 0 } else { seen.batch }) == batch
                        && current.contains_key(key)
                })
            };
            if let Some(latest) = latest.filter(|batch| !present(*batch)) {
                for (batch, role) in list.iter_mut() {
                    if *batch == latest {
                        *role = "unknown".into();
                    }
                }
            }
        }
        Self { versions }
    }

    /// Admin for an event seen in `batch`: admin before the batch, and not
    /// changed to anything else within it. A grant in the same batch doesn't count.
    fn admin(&self, did: &str, batch: u64) -> bool {
        let Some(list) = self.versions.get(did) else {
            return false;
        };
        let Some(before) = list
            .iter()
            .filter(|(seen, _)| *seen < batch)
            .map(|(seen, _)| *seen)
            .max()
        else {
            return false;
        };
        list.iter()
            .filter(|(seen, _)| *seen == before || *seen == batch)
            .all(|(_, role)| role == "admin")
    }

    /// Removed by the owner in or before `batch`.
    fn removed(&self, did: &str, batch: u64) -> bool {
        let Some(list) = self.versions.get(did) else {
            return false;
        };
        let Some(latest) = list
            .iter()
            .filter(|(seen, _)| *seen <= batch)
            .map(|(seen, _)| *seen)
            .max()
        else {
            return false;
        };
        list.iter()
            .any(|(seen, role)| *seen == latest && role == "removed")
    }
}

/// A content-derived CIDv1 (raw, sha2-256) so fixture rewrites get new CIDs.
#[cfg(test)]
pub(super) fn fixture_cid(value: &Value) -> atrium_api::types::string::Cid {
    let digest = Sha256::digest(serde_json::to_vec(value).unwrap());
    let bytes = [&[0x01, 0x55, 0x12, 0x20][..], &digest[..]].concat();
    let alphabet = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut text = String::from("b");
    let (mut buffer, mut bits) = (0u32, 0);
    for byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            text.push(alphabet[((buffer >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        text.push(alphabet[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    text.parse().unwrap()
}

fn catalog_record(owner: &str, title: &str, icon: Option<&str>) -> Value {
    json!({"$type": COLLECTION, "catalog": {"crate": {
        "title": title, "icon": icon, "members": [owner], "revision": 1, "streams": {}
    }}})
}

fn space_error(error: String) -> BoardError {
    if error == "Space authority denied fresh access" {
        BoardError::Forbidden
    } else {
        eprintln!("projects: Space sync failed: {error}");
        BoardError::Storage
    }
}

/// What this process last wrote to the index for each Space, so reading a
/// Space only writes the index when its people changed.
static INDEXED: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<String, u64>>> =
    std::sync::LazyLock::new(Default::default);

/// Spaces with fixture records that `shared_space` uses instead of building
/// a sibling that would contact a PDS.
#[cfg(test)]
pub(super) static TEST_SPACES: std::sync::Mutex<Vec<Arc<ProjectsSpace>>> =
    std::sync::Mutex::new(Vec::new());

fn key_is_safe(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 48
        && key
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub(super) fn owner_policy_check(call: Call, space: SpaceUri) -> PolicyCheck {
    Arc::new(move || {
        let (call, space) = (call.clone(), space.clone());
        Box::pin(async move { verify_policy(&call, &space).await })
    })
}

async fn verify_policy(call: &Call, space: &SpaceUri) -> Result<(), BoardError> {
    let uri = space.to_string();
    let response = call(
        "com.atproto.space.getSpace",
        Method::GET,
        json!({"space":uri}),
    )
    .await?;
    let policy = &response["policy"];
    if response["space"] != uri
        || policy["$type"] != "com.atproto.memberspace.policy"
        || [
            "publicRead",
            "publicWrite",
            "publishPolicy",
            "publishMembers",
        ]
        .iter()
        .any(|flag| policy[*flag] != false)
    {
        return Err(BoardError::Forbidden);
    }
    Ok(())
}

pub(super) async fn xrpc(
    session: &(impl XrpcClient + Sync),
    nsid: &str,
    method: Method,
    value: Value,
) -> Result<Value, BoardError> {
    let get = method == Method::GET;
    let request = XrpcRequest {
        method,
        nsid: nsid.into(),
        parameters: get.then(|| value.clone()),
        input: (!get).then_some(InputDataOrBytes::Data(value)),
        encoding: (!get).then(|| "application/json".into()),
    };
    match session.send_xrpc::<Value, Value, Value, ()>(&request).await {
        Ok(OutputDataOrBytes::Data(data)) => Ok(data),
        Ok(OutputDataOrBytes::Bytes(body))
            if nsid == "com.atproto.memberspace.putMembers" && body.is_empty() =>
        {
            Ok(Value::Null)
        }
        Err(atrium_xrpc::Error::XrpcResponse(error)) => {
            let code = match error.error {
                Some(atrium_xrpc::error::XrpcErrorKind::Undefined(body)) => body.error,
                _ => None,
            };
            Err(match (error.status.as_u16(), code.as_deref()) {
                (401, _) => BoardError::Unauthorized,
                (403, Some("ScopeMissingError" | "InsufficientScope")) => {
                    eprintln!("projects: {nsid} refused for missing OAuth scope");
                    BoardError::Reauthorize
                }
                (403, _) => BoardError::Forbidden,
                (400 | 404, Some("SpaceNotFound")) => BoardError::SpaceAbsent,
                (400 | 409, Some("SpaceAlreadyExists" | "RecordAlreadyExists")) | (409, _) => {
                    BoardError::Conflict
                }
                (404, _) => BoardError::Missing,
                (status, code) => {
                    eprintln!("projects: {nsid} failed with HTTP {status} {code:?}");
                    BoardError::Storage
                }
            })
        }
        Ok(OutputDataOrBytes::Bytes(body)) => {
            eprintln!("projects: {nsid} returned {} unexpected bytes", body.len());
            Err(BoardError::Storage)
        }
        Err(error) => {
            eprintln!("projects: {nsid} transport error: {error:?}");
            Err(BoardError::Storage)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2100-01-01, later than any fixture's `at`.
    pub(super) const FAR_FUTURE_MS: i64 = 4_102_444_800_000;

    pub(super) fn legacy(
        rows: &[crate_projects::shared::SharedRecord],
    ) -> super::super::first_seen::Times {
        super::super::first_seen::Times::legacy(rows, FAR_FUTURE_MS)
    }

    fn authority() -> &'static str {
        "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
    }

    fn profile(role: Role) -> BTreeMap<String, Profile> {
        BTreeMap::from([(
            authority().into(),
            Profile {
                label: "Disposable authority".into(),
                role,
            },
        )])
    }

    fn policy(value: Value) -> Call {
        Arc::new(move |nsid, method, _| {
            assert_eq!((nsid, method), ("com.atproto.space.getSpace", Method::GET));
            let value = value.clone();
            Box::pin(async move { Ok(value) })
        })
    }

    #[tokio::test]
    async fn saved_owner_policy_survives_a_simulated_restart() {
        let key = "workspace-0123456789abcdef0123456789abcdef";
        let restored = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        // A "process" is a configured Space plus the saved-policy hook that
        // startup installs. Nothing in memory carries over between them.
        let start_process = || {
            let configured = ProjectsSpace::new(
                authority(),
                "projects",
                "https://pds.example",
                profile(Role::Human),
            )
            .unwrap();
            let counter = restored.clone();
            configured.set_saved_policy(Arc::new(move |space| {
                counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let saved = policy(json!({"space":space.space.to_string(),
                    "policy":{"$type":"com.atproto.memberspace.policy","publicRead":false,
                    "publicWrite":false,"publishPolicy":false,"publishMembers":false}}));
                let _ = space
                    .durable_policy
                    .set(owner_policy_check(saved, space.space.clone()));
            }));
            configured
        };
        let before = start_process();
        let first = before
            .sibling(authority(), key, "https://pds.example", "Owner".into())
            .unwrap();
        assert!(first.durable_policy.get().is_some());
        drop((before, first));

        let after = start_process();
        let rebuilt = after
            .sibling(authority(), key, "https://pds.example", "Owner".into())
            .unwrap();
        assert!(rebuilt.durable_policy.get().is_some());
        assert_eq!(restored.load(std::sync::atomic::Ordering::Relaxed), 2);
        assert!(
            after
                .sibling(
                    authority(),
                    "projects",
                    "https://pds.example",
                    "Owner".into()
                )
                .unwrap()
                .durable_policy
                .get()
                .is_none()
        );

        // The owner's live session is gone after the restart; the saved grant answers.
        let expired: Call = Arc::new(|_, _, _| Box::pin(async { Err(BoardError::OwnerRequired) }));
        let owner = rebuilt
            .bind_call(authority().into(), false, expired.clone())
            .unwrap();
        owner.activate_owner().await.unwrap();
        assert!(rebuilt.owner_policy.lock().await.is_some());

        // Without a saved grant the owner must still sign in.
        let bare = after
            .sibling(
                authority(),
                "projects",
                "https://pds.example",
                "Owner".into(),
            )
            .unwrap();
        let owner = bare.bind_call(authority().into(), false, expired).unwrap();
        assert_eq!(owner.activate_owner().await, Err(BoardError::OwnerRequired));
    }

    #[test]
    fn only_signed_owner_additions_extend_the_historical_writer_roster() {
        use crate_projects::shared::SharedRecord;
        let agent = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb";
        let space = ProjectsSpace::new(
            authority(),
            "projects",
            "https://pds.example",
            profile(Role::Human),
        )
        .unwrap();
        let cid = Some(
            "QmYwAPJzv5CZsnAzt8auVZRnGi2C7HHtT2pVnqAeAYwvyy"
                .parse()
                .unwrap(),
        );
        let invitation = SharedRecord {
            repo: authority().into(),
            collection: INVITATION_COLLECTION.into(),
            rkey: "3222222222222".into(),
            verified_cid: cid.clone(),
            value: json!({"$type":INVITATION_COLLECTION,"board":"crate","recipient":agent,
                "role":"agent","createdAt":"2026-11-30T00:00:00Z"}),
        };
        let mut addition = SharedRecord {
            repo: agent.into(),
            collection: COLLECTION.into(),
            rkey: "crate-1".into(),
            verified_cid: cid,
            value: json!({"$type":COLLECTION,"event":{"board":"crate","at":"2026-11-30T00:00:00Z",
                "change":{"revision":1,"request_id":"add-agent","operation":{"action":"add_agent","did":agent}}}}),
        };
        let contains_agent = |rows: &[SharedRecord]| {
            space
                .members(rows)
                .unwrap()
                .iter()
                .any(|member| member.did == agent && member.role == Role::Agent)
        };
        assert!(!contains_agent(std::slice::from_ref(&invitation)));
        assert!(!contains_agent(&[invitation.clone(), addition.clone()]));
        addition.repo = authority().into();
        assert!(contains_agent(&[invitation.clone(), addition.clone()]));
        assert!(contains_agent(std::slice::from_ref(&addition)));
        addition.verified_cid = None;
        assert!(!contains_agent(&[invitation, addition]));
    }

    #[tokio::test]
    async fn agent_outside_the_main_space_lists_only_its_other_spaces() {
        use super::super::space_index::{Entry, Status, temp_index};
        let agent = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb";
        let main = ProjectsSpace::new(
            authority(),
            "projects",
            "https://pds.example",
            profile(Role::Human),
        )
        .unwrap();
        let (_dir, index) = temp_index();
        let index = Arc::new(index);
        main.set_index(index.clone());
        // The main Space's PDS refuses this agent.
        let call: Call = Arc::new(|_, _, _| Box::pin(async { Err(BoardError::Forbidden) }));
        let grant = main.grant(agent.into(), Role::Agent, false, call);
        assert!(!grant.belongs_elsewhere().await);
        assert!(grant.browser_access("", None).await.is_err());

        let other = "did:plc:cccccccccccccccccccccccc";
        let space =
            format!("at:space/{other}/{SPACE_TYPE}/workspace-0123456789abcdef0123456789abcdef");
        index
            .replace_space(
                &space,
                BTreeMap::from([(
                    agent.to_owned(),
                    Entry {
                        space: space.clone(),
                        owner: other.into(),
                        status: Status::Member,
                        board: None,
                        invitation: None,
                        title: Some("Attie".into()),
                        icon: None,
                    },
                )]),
            )
            .await
            .unwrap();
        assert!(grant.belongs_elsewhere().await);
        let listing = grant.browser_access("", None).await.unwrap();
        let boards = listing["boards"].as_array().unwrap();
        assert_eq!(boards.len(), 1);
        assert_eq!(boards[0]["title"], "Attie");
        // The main board itself stays closed.
        assert!(grant.browser_access("crate", None).await.is_err());
    }

    #[tokio::test]
    async fn space_index_follows_member_changes_per_space() {
        use super::super::space_index::{Status, temp_index};
        use crate_projects::shared::SharedRecord;
        let member = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb";
        let (_dir, index) = temp_index();
        let index = Arc::new(index);
        let mut owners = Vec::new();
        for key in ["projects", "other"] {
            let space = ProjectsSpace::new(
                authority(),
                key,
                "https://pds.example",
                profile(Role::Human),
            )
            .unwrap();
            space.set_index(index.clone());
            let uri = space.space.to_string();
            *space.fixture_records.lock().unwrap() = Some(vec![SharedRecord {
                repo: authority().into(),
                collection: COLLECTION.into(),
                rkey: "catalog".into(),
                verified_cid: None,
                value: catalog_record(authority(), "Test board", None),
            }]);
            let owner_policy = policy(json!({"space":uri,
                "policy":{"$type":"com.atproto.memberspace.policy","publicRead":false,"publicWrite":false,
                "publishPolicy":false,"publishMembers":false}}));
            let call: Call = Arc::new(move |nsid, method, body| match nsid {
                "com.atproto.space.getDelegationToken" => {
                    Box::pin(async { Ok(json!({"token":"fixture"})) })
                }
                "com.atproto.memberspace.putMembers" | "com.atproto.memberspace.removeMembers" => {
                    Box::pin(async { Ok(Value::Null) })
                }
                _ => owner_policy(nsid, method, body),
            });
            let mut owner = space.bind_call(authority().into(), false, call).unwrap();
            owner.activate_owner().await.unwrap();
            owner.manage_members = true;
            owners.push((uri, owner));
        }
        let listed = |did: &'static str| {
            let index = index.clone();
            async move {
                index
                    .spaces_for(did)
                    .await
                    .unwrap()
                    .into_iter()
                    .map(|entry| (entry.space, entry.status))
                    .collect::<Vec<_>>()
            }
        };
        let (first, first_owner) = &owners[0];
        let (second, second_owner) = &owners[1];
        first_owner
            .put_member(member, MemberRole::Human, Some("Ada"))
            .await
            .unwrap();
        assert_eq!(listed(member).await, vec![(first.clone(), Status::Member)]);
        second_owner
            .put_member(member, MemberRole::Human, Some("Ada"))
            .await
            .unwrap();
        assert_eq!(listed(member).await.len(), 2);
        // Removal from one Space leaves the other listed.
        first_owner.remove_member(member).await.unwrap();
        assert_eq!(listed(member).await, vec![(second.clone(), Status::Member)]);
        assert!(listed(authority()).await.is_empty());
        // The owner's People panel rebuilds entries from the Space records.
        index
            .replace_space(second, Default::default())
            .await
            .unwrap();
        assert!(listed(member).await.is_empty());
        second_owner.list_members().await.unwrap();
        assert_eq!(listed(member).await, vec![(second.clone(), Status::Member)]);
    }

    #[tokio::test]
    async fn owner_and_admin_manage_member_records() {
        use crate_projects::shared::SharedRecord;
        let admin = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb";
        let agent = "did:web:agents.example.com";
        let space = ProjectsSpace::new(
            authority(),
            "projects",
            "https://pds.example",
            profile(Role::Human),
        )
        .unwrap();
        let uri = space.space.to_string();
        *space.fixture_records.lock().unwrap() = Some(vec![SharedRecord {
            repo: authority().into(),
            collection: COLLECTION.into(),
            rkey: "catalog".into(),
            verified_cid: None,
            value: catalog_record(authority(), "Test board", None),
        }]);
        let owner_policy = policy(json!({"space":uri,
            "policy":{"$type":"com.atproto.memberspace.policy","publicRead":false,"publicWrite":false,
            "publishPolicy":false,"publishMembers":false}}));
        let pds_writes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = pds_writes.clone();
        let call: Call = Arc::new(move |nsid, method, body| match nsid {
            "com.atproto.space.getDelegationToken" => {
                Box::pin(async { Ok(json!({"token":"fixture"})) })
            }
            "com.atproto.memberspace.putMembers" | "com.atproto.memberspace.removeMembers" => {
                seen.lock().unwrap().push((nsid, body));
                Box::pin(async { Ok(Value::Null) })
            }
            _ => owner_policy(nsid, method, body),
        });
        let mut owner = space
            .bind_call(authority().into(), false, call.clone())
            .unwrap();
        owner.activate_owner().await.unwrap();
        owner.manage_members = true;
        assert_eq!(
            owner
                .put_member(admin, MemberRole::Admin, Some("Pieter"))
                .await
                .unwrap()["space_membership"],
            "applied"
        );
        assert_eq!(
            owner.put_member(authority(), MemberRole::Agent, None).await,
            Err(BoardError::Invalid)
        );

        let mut admin_grant = space.grant(admin.into(), Role::Agent, false, call.clone());
        admin_grant.role = admin_grant.record_role().await.unwrap().unwrap();
        assert_eq!(admin_grant.role, Role::Human);
        assert_eq!(
            admin_grant.put_member(agent, MemberRole::Admin, None).await,
            Err(BoardError::Forbidden)
        );
        assert_eq!(
            admin_grant
                .put_member(agent, MemberRole::Agent, None)
                .await
                .unwrap()["space_membership"],
            "pending_owner"
        );
        let listed = admin_grant.list_members().await.unwrap();
        assert_eq!(listed["members"].as_array().unwrap().len(), 3, "{listed}");
        assert_eq!(listed["can_manage_admins"], false);
        let agent_grant = space.grant(agent.into(), Role::Agent, false, call.clone());
        assert_eq!(agent_grant.record_role().await.unwrap(), Some(Role::Agent));
        assert!(agent_grant.access("", None).await.is_ok());

        assert_eq!(
            owner.remove_member(agent).await.unwrap()["space_membership"],
            "applied"
        );
        assert_eq!(agent_grant.record_role().await.unwrap(), None);
        assert_eq!(
            admin_grant.put_member(agent, MemberRole::Agent, None).await,
            Ok(json!({"did":agent,"role":"agent","space_membership":"pending_owner"}))
        );
        assert_eq!(agent_grant.record_role().await.unwrap(), None);
        assert_eq!(
            pds_writes
                .lock()
                .unwrap()
                .iter()
                .map(|(nsid, _)| *nsid)
                .collect::<Vec<_>>(),
            [
                "com.atproto.memberspace.putMembers",
                "com.atproto.memberspace.removeMembers"
            ]
        );
    }

    #[tokio::test]
    async fn only_owner_and_admins_edit_the_agent_guide() {
        use crate_projects::shared::SharedRecord;
        let admin = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb";
        let human = "did:plc:cccccccccccccccccccccccc";
        let space = ProjectsSpace::new(
            authority(),
            "projects",
            "https://pds.example",
            profile(Role::Human),
        )
        .unwrap();
        let uri = space.space.to_string();
        let mut catalog = catalog_record(authority(), "Test board", None);
        catalog["catalog"]["crate"]["members"] = json!([authority(), admin, human]);
        catalog["catalog"]["ops"] = json!({
            "title": "Ops board", "members": [authority(), admin], "revision": 1, "streams": {}
        });
        *space.fixture_records.lock().unwrap() = Some(vec![SharedRecord {
            repo: authority().into(),
            collection: COLLECTION.into(),
            rkey: "catalog".into(),
            verified_cid: None,
            value: catalog,
        }]);
        let owner_policy = policy(json!({"space":uri,
            "policy":{"$type":"com.atproto.memberspace.policy","publicRead":false,"publicWrite":false,
            "publishPolicy":false,"publishMembers":false}}));
        let call: Call = Arc::new(move |nsid, method, body| match nsid {
            "com.atproto.space.getDelegationToken" => {
                Box::pin(async { Ok(json!({"token":"fixture"})) })
            }
            "com.atproto.memberspace.putMembers" | "com.atproto.memberspace.removeMembers" => {
                Box::pin(async { Ok(Value::Null) })
            }
            _ => owner_policy(nsid, method, body),
        });
        let mut owner = space
            .bind_call(authority().into(), false, call.clone())
            .unwrap();
        owner.activate_owner().await.unwrap();
        owner.manage_members = true;
        owner
            .put_member(admin, MemberRole::Admin, Some("Pieter"))
            .await
            .unwrap();
        owner
            .put_member(human, MemberRole::Human, Some("Sam"))
            .await
            .unwrap();
        let grant = |did: &str| space.grant(did.into(), Role::Human, false, call.clone());
        let save = |revision: u64, name: &str| -> Change {
            serde_json::from_value(json!({
                "revision": revision, "operation": {
                    "action": "save_craft", "name": name, "description": "Role summary.",
                    "version": "1", "body": "Follow the board."
                }
            }))
            .unwrap()
        };
        let viewed = grant(human).access("crate", None).await.unwrap();
        assert_eq!(viewed["can_edit_agent_guide"], false);
        assert_eq!(
            grant(human)
                .access("crate", Some(save(1, "agent-role-triage")))
                .await,
            Err(BoardError::Forbidden)
        );
        // Other crafts stay open to every member.
        grant(human)
            .access("crate", Some(save(1, "runbook")))
            .await
            .unwrap();
        let saved = grant(admin)
            .access("crate", Some(save(2, "agent-role-triage")))
            .await
            .unwrap();
        assert_eq!(saved["can_edit_agent_guide"], true);
        let saved = owner
            .access("crate", Some(save(3, "agent-guide")))
            .await
            .unwrap();
        assert_eq!(saved["can_edit_agent_guide"], true);
        assert_eq!(
            saved["crafts"]["agent-guide"]["revisions"][0]["author"],
            authority()
        );
    }

    #[tokio::test]
    async fn owner_imports_the_legacy_roster_into_member_records() {
        use crate_projects::shared::SharedRecord;
        let human = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb";
        let agent = "did:plc:cccccccccccccccccccccccc";
        let mut roster = profile(Role::Human);
        roster.insert(
            human.into(),
            Profile {
                label: "Pieter".into(),
                role: Role::Human,
            },
        );
        roster.insert(
            agent.into(),
            Profile {
                label: "Agent".into(),
                role: Role::Agent,
            },
        );
        let space =
            ProjectsSpace::new(authority(), "projects", "https://pds.example", roster).unwrap();
        let uri = space.space.to_string();
        *space.fixture_records.lock().unwrap() = Some(vec![SharedRecord {
            repo: authority().into(),
            collection: COLLECTION.into(),
            rkey: "catalog".into(),
            verified_cid: None,
            value: catalog_record(authority(), "Test board", None),
        }]);
        let owner_policy = policy(json!({"space":uri,
            "policy":{"$type":"com.atproto.memberspace.policy","publicRead":false,"publicWrite":false,
            "publishPolicy":false,"publishMembers":false}}));
        let call: Call = Arc::new(move |nsid, method, body| match nsid {
            "com.atproto.space.getDelegationToken" => {
                Box::pin(async { Ok(json!({"token":"fixture"})) })
            }
            _ => owner_policy(nsid, method, body),
        });
        let owner = space
            .bind_call(authority().into(), false, call.clone())
            .unwrap();
        owner.activate_owner().await.unwrap();
        assert_eq!(
            owner.list_members().await.unwrap()["legacy_roster_pending"],
            true
        );
        let human_grant = space.grant(human.into(), Role::Human, false, call.clone());
        assert_eq!(
            human_grant.import_roster().await,
            Err(BoardError::Forbidden)
        );
        let imported = owner.import_roster().await.unwrap();
        assert_eq!(
            imported["imported"].as_array().unwrap().len(),
            2,
            "{imported}"
        );
        let listed = owner.list_members().await.unwrap();
        assert_eq!(listed["legacy_roster_pending"], false, "{listed}");
        assert_eq!(owner.import_roster().await.unwrap()["imported"], json!([]));
        let records = space.fixture_records.lock().unwrap().clone().unwrap();
        let members: BTreeMap<_, _> = crate_projects::projects_members::effective_members(
            &space.space,
            &records,
            &BTreeMap::new(),
        )
        .into_iter()
        .map(|(did, member)| (did, member.role))
        .collect();
        assert_eq!(
            members,
            BTreeMap::from([
                (human.to_owned(), MemberRole::Human),
                (agent.to_owned(), MemberRole::Agent),
            ])
        );
    }

    #[tokio::test]
    async fn unconfigured_agent_must_accept_before_seeing_board() {
        use crate_projects::shared::SharedRecord;
        let agent = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb";
        let stranger = "did:plc:cccccccccccccccccccccccc";
        let space = ProjectsSpace::new(
            authority(),
            "projects",
            "https://pds.example",
            profile(Role::Human),
        )
        .unwrap();
        let uri = space.space.to_string();
        *space.fixture_records.lock().unwrap() = Some(vec![SharedRecord {
            repo: authority().into(),
            collection: COLLECTION.into(),
            rkey: "catalog".into(),
            verified_cid: None,
            value: catalog_record(authority(), "Test board", None),
        }]);
        let owner_policy = policy(json!({"space":uri,
            "policy":{"$type":"com.atproto.memberspace.policy","publicRead":false,"publicWrite":false,
            "publishPolicy":false,"publishMembers":false}}));
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let writes = attempts.clone();
        let owner_call: Call = Arc::new(move |nsid, method, body| match nsid {
            "com.atproto.space.getDelegationToken" => {
                Box::pin(async { Ok(json!({"token":"owner"})) })
            }
            "com.atproto.memberspace.putMembers" => {
                assert_eq!(method, Method::POST);
                assert_eq!(
                    body["members"],
                    json!([{"did":agent,"read":true,"write":true}])
                );
                let prior = writes.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Box::pin(async move {
                    if prior == 0 {
                        Err(BoardError::Storage)
                    } else {
                        Ok(Value::Null)
                    }
                })
            }
            _ => owner_policy(nsid, method, body),
        });
        let mut owner = space
            .bind_call(authority().into(), false, owner_call)
            .unwrap();
        owner.activate_owner().await.unwrap();
        owner.manage_members = true;
        assert!(matches!(
            owner.issue_invitation("crate", agent).await,
            Err(BoardError::Storage)
        ));
        let invitation_key = space.fixture_records.lock().unwrap().as_ref().unwrap()[1]
            .rkey
            .clone();
        let colliding_change: Change = serde_json::from_value(json!({
            "revision":1,"request_id":format!("invite-{invitation_key}"),
            "operation":{"action":"set_profile","title":"Existing board"}
        }))
        .unwrap();
        assert!(matches!(
            owner.access("crate", Some(colliding_change.clone())).await,
            Err(BoardError::Invalid)
        ));
        // An older version did not reserve this namespace. A historical
        // collision must be detected before attempting a membership grant.
        owner
            .create_event(
                &uri,
                "crate-1",
                json!({"$type":COLLECTION,"event":Event {
                    board:"crate".into(), change:colliding_change, at:"2026-11-30T00:00:00Z".into(),
                }}),
            )
            .await
            .unwrap();
        assert!(matches!(
            owner.issue_invitation("crate", agent).await,
            Err(BoardError::Conflict)
        ));
        assert_eq!(attempts.load(std::sync::atomic::Ordering::Relaxed), 1);
        space
            .fixture_records
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .pop();
        let issued = owner.issue_invitation("crate", agent).await.unwrap();
        assert_eq!(
            owner.issue_invitation("crate", agent).await.unwrap(),
            issued
        );
        assert_eq!(attempts.load(std::sync::atomic::Ordering::Relaxed), 2);
        let locator = issued["invitation"].as_str().unwrap();
        let call: Call = Arc::new(|nsid, _, _| {
            assert_eq!(nsid, "com.atproto.space.getDelegationToken");
            Box::pin(async { Ok(json!({"token":"fixture"})) })
        });
        let other = space.grant(stranger.into(), Role::Agent, false, call.clone());
        assert!(matches!(
            other.check_invitee_login().await,
            Err(BoardError::Forbidden)
        ));
        let grant = space.grant(agent.into(), Role::Agent, false, call);
        assert!(grant.check_invitee_login().await.is_ok());
        assert_eq!(grant.access("", None).await.unwrap()["boards"], json!([]));
        assert!(matches!(
            grant.access("crate", None).await,
            Err(BoardError::Forbidden)
        ));
        grant.accept_invitation(locator).await.unwrap();
        assert_eq!(
            grant.access("", None).await.unwrap()["boards"][0]["id"],
            "crate"
        );
        assert!(grant.access("crate", None).await.is_ok());
        space
            .fixture_records
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .retain(|row| row.collection != INVITATION_COLLECTION);
        assert!(matches!(
            grant.access("crate", None).await,
            Err(BoardError::Forbidden)
        ));
        assert!(matches!(
            grant.check_invitee_login().await,
            Err(BoardError::Forbidden)
        ));
        let owner_view = owner.access("crate", None).await.unwrap();
        assert_eq!(owner_view["revision"], 2);
        assert!(
            owner_view["participants"]
                .as_array()
                .unwrap()
                .iter()
                .any(|member| member["did"] == agent)
        );
    }

    #[tokio::test]
    async fn agent_accepts_an_owner_invitation_only_with_current_space_access() {
        exercise_invitation_with_current_access("projects").await;
    }

    #[tokio::test]
    async fn workspace_invitation_uses_saved_policy_and_denies_withdrawn_agent() {
        exercise_invitation_with_current_access("workspace-0123456789abcdef0123456789abcdef").await;
    }

    async fn exercise_invitation_with_current_access(space_key: &str) {
        use crate_projects::{projects_invitation::INVITATION_COLLECTION, shared::SharedRecord};
        let agent = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb";
        let mut roster = profile(Role::Human);
        roster.insert(
            agent.into(),
            Profile {
                label: "Agent".into(),
                role: Role::Agent,
            },
        );
        let space =
            ProjectsSpace::new(authority(), space_key, "https://pds.example", roster).unwrap();
        let (_index_dir, index) = super::super::space_index::temp_index();
        let index = Arc::new(index);
        space.set_index(index.clone());
        let uri = space.space.to_string();
        let key = "3222222222222";
        let locator = format!("{uri}/{}/{INVITATION_COLLECTION}/{key}", authority());
        *space.fixture_records.lock().unwrap() = Some(vec![
            SharedRecord {
                repo: authority().into(),
                collection: COLLECTION.into(),
                rkey: "catalog".into(),
                verified_cid: None,
                value: json!({"$type":COLLECTION,"catalog":{"crate":{
                    "title":"Shared board","members":[authority(),agent],"revision":1,"streams":{}
                }}}),
            },
            SharedRecord {
                repo: authority().into(),
                collection: INVITATION_COLLECTION.into(),
                rkey: key.into(),
                verified_cid: Some(
                    "QmYwAPJzv5CZsnAzt8auVZRnGi2C7HHtT2pVnqAeAYwvyy"
                        .parse()
                        .unwrap(),
                ),
                value: json!({"$type":INVITATION_COLLECTION,"board":"crate","recipient":agent,
                   "role":"agent","createdAt":"2026-11-30T00:00:00Z"}),
            },
        ]);
        let owner_policy = policy(json!({"space":uri,
            "policy":{"$type":"com.atproto.memberspace.policy","publicRead":false,"publicWrite":false,
            "publishPolicy":false,"publishMembers":false}}));
        let restored_policy = owner_policy_check(owner_policy.clone(), space.space.clone());
        let owner_call: Call = Arc::new(move |nsid, method, body| {
            if nsid == "com.atproto.space.getDelegationToken" {
                Box::pin(async { Ok(json!({"token":"owner-fixture"})) })
            } else {
                owner_policy(nsid, method, body)
            }
        });
        let mut owner = space
            .bind_call(authority().into(), false, owner_call)
            .unwrap();
        owner.activate_owner().await.unwrap();
        assert!(matches!(
            owner.issue_invitation("crate", agent).await,
            Err(BoardError::Forbidden)
        ));
        owner.manage_members = true;
        if owner.workspace_key().is_some() {
            assert_eq!(
                owner.issue_invitation("crate", agent).await,
                Err(BoardError::OwnerRequired)
            );
            assert!(space.durable_policy.set(restored_policy).is_ok());
            assert_eq!(owner.invitation_board(space_key), Ok("crate"));
        }

        assert_eq!(
            owner.issue_invitation("crate", agent).await.unwrap(),
            json!({"invitation":locator})
        );
        assert!(matches!(
            owner.issue_invitation("crate", authority()).await,
            Err(BoardError::Forbidden)
        ));

        let allowed = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let pds_access = allowed.clone();
        let revoked_space = uri.clone();
        let call: Call = Arc::new(move |nsid, _, params| {
            assert_eq!(nsid, "com.atproto.space.getDelegationToken");
            // Revocation applies only to this test's first Space.
            let access = pds_access.load(std::sync::atomic::Ordering::Relaxed)
                || params["space"] != revoked_space.as_str();
            Box::pin(async move {
                if access {
                    Ok(json!({"token":"fixture"}))
                } else {
                    Err(BoardError::Forbidden)
                }
            })
        });
        if owner.workspace_key().is_some() {
            *space.owner_policy.lock().await = None;
        }
        let grant = space.bind_call(agent.into(), false, call.clone()).unwrap();
        let statuses = || async {
            index
                .spaces_for(agent)
                .await
                .unwrap()
                .into_iter()
                .filter(|entry| entry.space == uri)
                .map(|entry| (entry.status, entry.invitation))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            statuses().await,
            vec![(
                super::super::space_index::Status::Invited,
                Some(locator.clone())
            )]
        );
        assert_eq!(grant.invitation_problem(&locator), None);
        let mut parts: Vec<&str> = locator.split('/').collect();
        parts[3] = if space_key == "projects" {
            "workspace-0123456789abcdef0123456789abcdef"
        } else {
            "projects"
        };
        let other_space = parts.join("/");
        // Another workspace Space is left to that Space's PDS; the main Space
        // can't be joined from a workspace connection.
        assert_eq!(
            grant.invitation_problem(&other_space).is_none(),
            space_key == "projects",
            "{other_space}"
        );
        let record_link = format!("at://{}/{INVITATION_COLLECTION}/{key}", authority());
        assert!(
            grant
                .invitation_problem(&record_link)
                .unwrap()
                .contains("at:space/")
        );
        assert!(
            grant
                .invitation_problem("nonsense")
                .unwrap()
                .contains("isn't a Projects invitation")
        );
        assert!(grant.verify_selected_invitation(&locator).await.is_ok());
        let shared_id = format!("shared:{}:{space_key}", authority());
        let mut home_grant = None;
        let mut second_id: Option<String> = None;
        let accepted = if space_key == "projects" {
            grant.accept_invitation(&locator).await.unwrap()
        } else {
            // The agent accepts from a session for a different Space.
            TEST_SPACES.lock().unwrap().push(space.clone());
            let home_owner = "did:plc:cccccccccccccccccccccccc";
            let home = ProjectsSpace::new(
                home_owner,
                "projects",
                "https://pds.example",
                BTreeMap::from([
                    (
                        home_owner.into(),
                        Profile {
                            label: "Home".into(),
                            role: Role::Human,
                        },
                    ),
                    (
                        agent.into(),
                        Profile {
                            label: "Agent".into(),
                            role: Role::Agent,
                        },
                    ),
                ]),
            )
            .unwrap();
            home.set_index(index.clone());
            let home = home.bind_call(agent.into(), false, call.clone()).unwrap();
            let (boards, invitations) = home.shared_listing().await.unwrap();
            assert!(boards.is_empty());
            assert_eq!(invitations.len(), 1);
            assert_eq!(invitations[0]["space"], shared_id);
            assert_eq!(invitations[0]["invitation"], locator);
            assert_eq!(invitations[0]["title"], "Shared board");
            let mut receipt = home.accept_any_invitation(&locator).await.unwrap();
            assert_eq!(receipt["board"], shared_id);
            let (boards, invitations) = home.shared_listing().await.unwrap();
            assert!(invitations.is_empty());
            assert_eq!(boards[0]["id"], shared_id);
            assert_eq!(
                home.browser_access(&shared_id, None).await.unwrap()["id"],
                shared_id
            );
            // A second Space the agent belongs to, for cross-Space isolation.
            let second_key = "workspace-fedcba9876543210fedcba9876543210";
            let second = ProjectsSpace::new(
                authority(),
                second_key,
                "https://pds.example",
                space
                    .roster
                    .iter()
                    .map(|(did, profile)| {
                        (
                            did.clone(),
                            Profile {
                                label: profile.label.clone(),
                                role: profile.role,
                            },
                        )
                    })
                    .collect(),
            )
            .unwrap();
            *second.fixture_records.lock().unwrap() = space.fixture_records.lock().unwrap().clone();
            *second.owner_policy.lock().await = space.owner_policy.lock().await.clone();
            if let Some(policy) = space.durable_policy.get() {
                let _ = second.durable_policy.set(policy.clone());
            }
            TEST_SPACES.lock().unwrap().push(second.clone());
            let second_uri = second.space.to_string();
            index
                .replace_space(
                    &second_uri,
                    BTreeMap::from([(
                        agent.to_owned(),
                        super::super::space_index::Entry {
                            space: second_uri.clone(),
                            owner: authority().into(),
                            status: super::super::space_index::Status::Member,
                            board: None,
                            invitation: None,
                            title: Some("Second".into()),
                            icon: None,
                        },
                    )]),
                )
                .await
                .unwrap();
            second_id = Some(format!("shared:{}:{second_key}", authority()));
            let ids: Vec<_> = home
                .shared_listing()
                .await
                .unwrap()
                .0
                .iter()
                .map(|board| board["id"].as_str().unwrap().to_owned())
                .collect();
            assert!(ids.contains(&shared_id), "{ids:?}");
            assert!(ids.contains(second_id.as_ref().unwrap()), "{ids:?}");
            // A selector naming the agent's own DID or a non-workspace key is refused.
            assert!(
                ProjectGrant::parse_shared(&format!("shared:{}:projects", authority())).is_none()
            );
            assert!(ProjectGrant::parse_shared("shared:nonsense").is_none());
            home_grant = Some(home);
            receipt["board"] = json!("crate");
            receipt
        };
        assert_eq!(accepted, json!({"board":"crate","accepted":true}));
        assert_eq!(
            statuses().await,
            vec![(super::super::space_index::Status::Member, None)]
        );
        {
            let mut snapshot = space.fixture_records.lock().unwrap();
            let rows = snapshot.as_mut().unwrap();
            assert_eq!(rows.len(), 3);
            assert_eq!(rows[2].collection, ACCEPTANCE_COLLECTION);
            assert_eq!(rows[2].repo, agent);
            rows[2].verified_cid = None;
        }
        assert!(matches!(
            grant.accept_invitation(&locator).await,
            Err(BoardError::Conflict)
        ));
        {
            let mut snapshot = space.fixture_records.lock().unwrap();
            let rows = snapshot.as_mut().unwrap();
            assert_eq!(rows.len(), 3);
            // Simulate the verified CID returned after the next repository sync.
            rows[2].verified_cid = rows[1].verified_cid.clone();
        }
        assert_eq!(
            grant.accept_invitation(&locator).await.unwrap(),
            json!({"board":"crate","accepted":true})
        );
        assert_eq!(
            space
                .fixture_records
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .len(),
            3
        );
        // An agent added only by invitation and acceptance (not on the
        // roster) is indexed as a member, so it can find this Space.
        let unrostered = ProjectsSpace::new(
            authority(),
            space_key,
            "https://pds.example",
            profile(Role::Human),
        )
        .unwrap();
        let rows = space.fixture_records.lock().unwrap().clone().unwrap();
        let entries = unrostered.index_entries(&rows);
        assert_eq!(
            entries.get(agent).map(|entry| entry.status),
            Some(super::super::space_index::Status::Member)
        );
        assert!(grant.access("crate", None).await.is_ok());
        allowed.store(false, std::sync::atomic::Ordering::Relaxed);
        assert!(matches!(
            grant.accept_invitation(&locator).await,
            Err(BoardError::Forbidden)
        ));
        if let Some(home) = &home_grant {
            // Losing access at that Space's PDS ends that shared board at once,
            // while the other Space and the home Space keep working.
            assert!(home.browser_access(&shared_id, None).await.is_err());
            assert!(
                home.browser_access(second_id.as_ref().unwrap(), None)
                    .await
                    .is_ok()
            );
            assert_eq!(home.shared_listing().await.unwrap().0.len(), 2);
        }
        assert!(matches!(
            grant.access("crate", None).await,
            Err(BoardError::Forbidden)
        ));
    }

    #[tokio::test]
    async fn separate_grants_serialize_writes_to_the_same_space() {
        let new_space = || {
            ProjectsSpace::new(
                authority(),
                "workspace-0123456789abcdef0123456789abcdef",
                "https://pds.example",
                profile(Role::Human),
            )
            .unwrap()
        };
        let first = new_space();
        let second = new_space();

        let guard = first.transaction().lock().await;
        assert!(second.transaction().try_lock().is_err());
        drop(guard);
        let _guard = second.transaction().lock().await;
    }

    #[tokio::test]
    async fn created_owned_space_is_discovered_in_a_fresh_grant() {
        let space = ProjectsSpace::new(
            authority(),
            "projects",
            "https://pds.example",
            profile(Role::Human),
        )
        .unwrap();
        let key = "workspace-0123456789abcdef0123456789abcdef";
        assert!(
            space
                .sibling(
                    authority(),
                    key,
                    "https://other-pds.example",
                    "Owner".into()
                )
                .is_err()
        );
        let uri = format!("at:space/{}/{SPACE_TYPE}/{key}", authority());
        let repository = Arc::new(std::sync::Mutex::new((false, None::<Value>)));
        let call: Call = Arc::new(move |method, _, body| {
            let mut state = repository.lock().unwrap();
            let value = match method {
                "com.atproto.space.getSpace" => {
                    assert_eq!(body["space"], uri);
                    if state.0 {
                        Ok(
                            json!({"space":uri,"policy":{"$type":"com.atproto.memberspace.policy","publicRead":false,"publicWrite":false,"publishPolicy":false,"publishMembers":false}}),
                        )
                    } else {
                        Err(BoardError::SpaceAbsent)
                    }
                }
                "com.atproto.space.createSpace" => {
                    assert_eq!(body["skey"], key);
                    assert_eq!(body["policy"]["publicRead"], false);
                    state.0 = true;
                    Ok(json!({"space":uri}))
                }
                "com.atproto.space.createRecord" => {
                    assert_eq!(body["space"], uri);
                    assert_eq!(body["repo"], authority());
                    assert_eq!(body["rkey"], "catalog");
                    state.1 = Some(body["record"].clone());
                    Ok(
                        json!({"uri":format!("{uri}/{}/{COLLECTION}/catalog", authority()),"cid":"QmYwAPJzv5CZsnAzt8auVZRnGi2C7HHtT2pVnqAeAYwvyy"}),
                    )
                }
                "com.atproto.space.listSpaces" => {
                    assert_eq!(body["spaceDid"], authority());
                    assert_eq!(body["spaceType"], SPACE_TYPE);
                    Ok(
                        json!({"spaces":[{"space":format!("at:space/did:plc:bbbbbbbbbbbbbbbbbbbbbbbb/{SPACE_TYPE}/{key}")},{"space":uri}]}),
                    )
                }
                "com.atproto.space.getRecord" => {
                    assert_eq!(body["space"], uri);
                    Ok(json!({"value":state.1.as_ref().unwrap()}))
                }
                _ => panic!("unexpected call {method}"),
            };
            Box::pin(async move { value })
        });
        let draft = super::super::projects::SpaceDraft {
            id: key.strip_prefix("workspace-").unwrap().into(),
            title: "Workspace".into(),
            icon: Some("rocket".into()),
        };
        let mut creator = space
            .bind_call(authority().into(), false, call.clone())
            .unwrap();
        assert_eq!(
            creator.create_owned_space(&draft).await,
            Err(BoardError::Forbidden)
        );
        creator.owned_spaces = true;
        assert_eq!(creator.create_owned_space(&draft).await.unwrap(), key);
        drop(creator);
        let mut returning = space.bind_call(authority().into(), false, call).unwrap();
        returning.owned_spaces = true;
        let runtime = returning.owned_space_runtime(key).unwrap();
        assert_eq!(
            runtime.members_scope(),
            format!(
                "space:{SPACE_TYPE}?authority={}&skey={key}&action=read&action=read_self&action=create&action=delete&collection={COLLECTION}&collection={INVITATION_COLLECTION}&collection={MEMBER_COLLECTION}&manage=update",
                authority(),
            ),
        );
        let mut selected = returning.owned_space(key).unwrap();
        assert_eq!(selected.invitation_board(key), Err(BoardError::Forbidden));
        selected.manage_members = true;
        assert_eq!(selected.invitation_board(key), Ok("crate"));
        assert_eq!(
            selected.invitation_board("crate"),
            Err(BoardError::Forbidden)
        );
        assert_eq!(
            selected.invitation_board("workspace-other"),
            Err(BoardError::Forbidden)
        );
        let boards = returning.browser_access("", None).await.unwrap();
        assert_eq!(
            boards["boards"],
            json!([{"id":key,"title":"Workspace","icon":"rocket"}])
        );
    }

    #[tokio::test]
    async fn empty_private_space_creates_one_named_board() {
        let space = ProjectsSpace::new(
            authority(),
            "projects",
            "https://pds.example",
            profile(Role::Human),
        )
        .unwrap();
        *space.fixture_records.lock().unwrap() = Some(vec![]);
        let uri = space.space.to_string();
        let call: Call = Arc::new(move |nsid, method, _| {
            assert_eq!(method, Method::GET);
            let value = match nsid {
                "com.atproto.space.listSpaces" => {
                    return Box::pin(async { Err(BoardError::Missing) });
                }
                "com.atproto.space.getSpace" => json!({
                    "space": uri, "policy": {"$type": "com.atproto.memberspace.policy",
                    "publicRead": false, "publicWrite": false, "publishPolicy": false, "publishMembers": false},
                }),
                "com.atproto.space.getDelegationToken" => json!({"token": "fixture"}),
                _ => panic!("unexpected bootstrap call: {nsid}"),
            };
            Box::pin(async move { Ok(value) })
        });
        let mut owner = space.bind_call(authority().into(), false, call).unwrap();
        owner.bootstrap_catalog("First board").await.unwrap();
        assert_eq!(
            owner.bootstrap_catalog("Replacement").await,
            Err(BoardError::Conflict)
        );
        owner.activate_owner().await.unwrap();
        let board = owner.access("crate", None).await.unwrap();
        assert_eq!(board["title"], "First board");
        assert_eq!(board["workstreams"], json!({}));
        assert_eq!(board["participants"].as_array().unwrap().len(), 1);
        assert_eq!(board["revision"], 1);
        owner.owned_spaces = true;
        let listing = owner.browser_access("", None).await.unwrap();
        assert_eq!(listing["boards"][0]["title"], "First board");
        assert_eq!(listing["can_create_space"], false);
    }

    #[test]
    fn replay_orders_boards_by_time_but_keeps_each_board_in_revision_order() {
        let event = |board: &str, revision: u64, at: &str| {
            let change: Change = serde_json::from_value(json!({
                "revision": revision,
                "operation": {"action": "answer", "text": "x"}
            }))
            .unwrap();
            Candidate {
                event: Event {
                    board: board.into(),
                    change,
                    at: at.into(),
                },
                author: String::new(),
                cid: String::new(),
                seen: super::super::first_seen::Seen {
                    seen_ms: FAR_FUTURE_MS,
                    batch: 0,
                    legacy: true,
                    role: None,
                },
            }
        };
        let ordered = interleave_by_time(vec![
            event("alpha", 2, "2026-12-01T00:00:03Z"),
            event("alpha", 1, "2026-12-01T00:00:02Z"),
            event("beta", 1, "2026-12-01T00:00:01Z"),
            event("beta", 2, "2026-12-01T00:00:04+00:00"),
        ]);
        let order: Vec<_> = ordered
            .iter()
            .map(|candidate| {
                format!(
                    "{}-{}",
                    candidate.event.board, candidate.event.change.revision
                )
            })
            .collect();
        assert_eq!(order, ["beta-1", "alpha-1", "alpha-2", "beta-2"]);
    }

    #[tokio::test]
    async fn replay_skips_and_counts_events_written_around_projects() {
        use crate_projects::shared::SharedRecord;
        let human = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb";
        let agent = "did:plc:dddddddddddddddddddddddd";
        let rival = "did:plc:cccccccccccccccccccccccc";
        let mut roster = profile(Role::Human);
        for (did, label, role) in [
            (human, "Sam", Role::Human),
            (agent, "Agent", Role::Agent),
            (rival, "Rival", Role::Agent),
        ] {
            roster.insert(
                did.into(),
                Profile {
                    label: label.into(),
                    role,
                },
            );
        }
        let space =
            ProjectsSpace::new(authority(), "projects", "https://pds.example", roster).unwrap();
        let row = |repo: &str, rkey: &str, value: Value| SharedRecord {
            repo: repo.into(),
            collection: COLLECTION.into(),
            rkey: rkey.into(),
            verified_cid: None,
            value,
        };
        let event = |revision: u64, operation: Value, at: &str| {
            json!({"$type": COLLECTION, "event": {"board": "crate", "at": at,
                "change": {"revision": revision, "operation": operation}}})
        };
        let lease = json!({"action": "future", "change": {"kind": "lease", "item": "fix-login", "minutes": 20}});
        let mut catalog = catalog_record(authority(), "Test board", None);
        catalog["catalog"]["crate"]["members"] = json!([authority(), human, agent, rival]);
        let rows = vec![
            row(authority(), "catalog", catalog),
            row(
                authority(),
                "crate-1",
                event(
                    1,
                    json!({"action": "future", "change": {"kind": "add", "item": "fix-login",
                        "title": "Fix login", "note": "Queued."}}),
                    "2026-12-15T10:00:00Z",
                ),
            ),
            row(
                agent,
                "crate-2",
                event(2, lease.clone(), "2026-12-15T10:01:00Z"),
            ),
            // A stale revision.
            row(
                rival,
                "crate-1",
                event(1, lease.clone(), "2026-12-15T10:02:00Z"),
            ),
            // The item is still leased by the agent at this event's time.
            row(
                rival,
                "crate-3",
                event(3, lease.clone(), "2026-12-15T10:03:00Z"),
            ),
            // Finishing needs an https link.
            row(
                agent,
                "crate-3",
                event(
                    3,
                    json!({"action": "future", "change": {"kind": "finish", "item": "fix-login",
                        "evidence": ["http://example.com/pr/1"]}}),
                    "2026-12-15T10:04:00Z",
                ),
            ),
            row(
                rival,
                "crate-9",
                json!({"$type": COLLECTION, "event": "not an event"}),
            ),
            row(
                rival,
                "crate-8",
                json!({"$type": "app.bsky.feed.post", "text": "hi"}),
            ),
            row(
                rival,
                "crate-7",
                event(5, lease.clone(), "2026-12-15T10:02:00Z"),
            ),
            // A good event after the bad ones still applies.
            row(
                human,
                "crate-3",
                event(
                    3,
                    json!({"action": "future", "change": {"kind": "add", "item": "docs",
                        "title": "Docs", "note": "Queued."}}),
                    "2026-12-15T10:04:30Z",
                ),
            ),
        ];
        let call: Call = Arc::new(|_, _, _| Box::pin(async { Ok(Value::Null) }));
        let owner = space.bind_call(authority().into(), false, call).unwrap();
        let (mut state, ignored) = owner.replay_records(rows.clone(), &legacy(&rows)).unwrap();
        assert_eq!(ignored, 6);
        let view = state
            .access(authority(), "crate", None, "2026-12-15T10:10:00Z".into())
            .unwrap();
        assert_eq!(view["revision"], 4);
        let item = &view["future"]["fix-login"];
        assert_eq!(item["claimed_by"], agent);
        assert!(item["done_at"].is_null());
        assert!(view["future"]["docs"].is_object());

        // Losing the catalog still fails the board.
        assert!(matches!(
            owner.replay_records(rows[1..].to_vec(), &legacy(&rows)),
            Err(BoardError::CatalogRequired)
        ));

        // The owner sees how many were skipped; other members don't.
        *space.fixture_records.lock().unwrap() = Some(rows);
        let uri = space.space.to_string();
        let call: Call = Arc::new(move |nsid, _, _| {
            let value = match nsid {
                "com.atproto.space.getSpace" => json!({
                    "space": uri, "policy": {"$type": "com.atproto.memberspace.policy",
                    "publicRead": false, "publicWrite": false, "publishPolicy": false, "publishMembers": false},
                }),
                "com.atproto.space.getDelegationToken" => json!({"token": "fixture"}),
                _ => Value::Null,
            };
            Box::pin(async move { Ok(value) })
        });
        let owner = space
            .bind_call(authority().into(), false, call.clone())
            .unwrap();
        owner.activate_owner().await.unwrap();
        assert_eq!(
            owner.access("crate", None).await.unwrap()["ignored_events"],
            6
        );
        let member = space.bind_call(human.into(), false, call).unwrap();
        let view = member.access("crate", None).await.unwrap();
        assert_eq!(view["revision"], 4);
        assert!(view.get("ignored_events").is_none());
    }

    #[tokio::test]
    async fn crafts_are_space_events_that_replay_for_board_members() {
        let space = ProjectsSpace::new(
            authority(),
            "projects",
            "https://pds.example",
            profile(Role::Human),
        )
        .unwrap();
        *space.fixture_records.lock().unwrap() = Some(vec![]);
        let uri = space.space.to_string();
        let call: Call = Arc::new(move |nsid, _, _| {
            let value = match nsid {
                "com.atproto.space.listSpaces" => {
                    return Box::pin(async { Err(BoardError::Missing) });
                }
                "com.atproto.space.getSpace" => json!({
                    "space": uri, "policy": {"$type": "com.atproto.memberspace.policy",
                    "publicRead": false, "publicWrite": false, "publishPolicy": false, "publishMembers": false},
                }),
                "com.atproto.space.getDelegationToken" => json!({"token": "fixture"}),
                _ => Value::Null,
            };
            Box::pin(async move { Ok(value) })
        });
        let owner = space.bind_call(authority().into(), false, call).unwrap();
        owner.bootstrap_catalog("First board").await.unwrap();
        owner.activate_owner().await.unwrap();
        let save: Change = serde_json::from_value(json!({
            "revision": 1, "request_id": "craft-1", "operation": {
                "action": "save_craft", "name": "attie-maintenance",
                "description": "Keep Attie healthy.", "tags": ["ops"],
                "version": "1.0.0", "body": "Check the logs first."
            }
        }))
        .unwrap();
        owner.access("crate", Some(save)).await.unwrap();
        let rows = space.fixture_records.lock().unwrap().clone().unwrap();
        let event = rows.iter().find(|row| row.rkey == "crate-1").unwrap();
        assert_eq!(event.collection, COLLECTION);
        assert_eq!(
            event.value["event"]["change"]["operation"]["action"],
            "save_craft"
        );
        let replayed = owner.access("crate", None).await.unwrap();
        assert_eq!(replayed["revision"], 2);
        assert_eq!(
            replayed["crafts"]["attie-maintenance"]["revisions"][0]["author"],
            authority()
        );
    }

    #[tokio::test]
    async fn projects_requires_the_exact_private_space_before_sync() {
        assert!(
            ProjectsSpace::new(
                authority(),
                "projects",
                "https://pds.example",
                profile(Role::Agent)
            )
            .is_err()
        );
        let runtime = ProjectsSpace::new(
            authority(),
            "projects",
            "https://pds.example",
            profile(Role::Human),
        )
        .unwrap();
        let mut response = json!({
            "space": runtime.space.to_string(),
            "policy": {"$type": "com.atproto.memberspace.policy",
                "publicRead": false, "publicWrite": false, "publishPolicy": false, "publishMembers": false},
        });
        assert!(
            verify_policy(&policy(response.clone()), &runtime.space)
                .await
                .is_ok()
        );
        response["policy"]["publicRead"] = json!(true);
        assert!(matches!(
            verify_policy(&policy(response.clone()), &runtime.space).await,
            Err(BoardError::Forbidden)
        ));
        response["policy"]["publicRead"] = json!(false);
        response["space"] = json!(format!("at:space/{}/{SPACE_TYPE}/another", authority()));
        assert!(matches!(
            verify_policy(&policy(response), &runtime.space).await,
            Err(BoardError::Forbidden)
        ));
        let grant = ProjectGrant {
            space: runtime,
            actor: authority().into(),
            role: Role::Human,
            setup: false,
            call: Arc::new(|_, _, _| panic!("no network call is allowed before owner sign-in")),
            selected_policy_slot: None,
            connector_seed: None,
            browser_seed: None,
            manage_members: false,
            owned_spaces: false,
        };
        assert!(matches!(
            grant.access("crate", None).await,
            Err(BoardError::OwnerRequired)
        ));
    }

    #[tokio::test]
    async fn owner_setup_creates_only_on_exact_absence_and_reuses_existing_private_space() {
        let space = ProjectsSpace::new(
            authority(),
            "projects",
            "https://pds.example",
            profile(Role::Human),
        )
        .unwrap();
        let uri = space.space.to_string();
        let private = json!({"space":uri,"policy":{"$type":"com.atproto.memberspace.policy",
            "publicRead":false,"publicWrite":false,"publishPolicy":false,"publishMembers":false}});
        let setup_scope = space.setup_scope();
        assert!(setup_scope.contains("skey=projects") && setup_scope.contains("manage=create"));
        assert!(!setup_scope.contains("action=create") && !space.scope().contains("manage="));
        let steps = Arc::new(std::sync::Mutex::new(std::collections::VecDeque::from([
            ("com.atproto.space.getSpace", Err(BoardError::SpaceAbsent)),
            ("com.atproto.space.createSpace", Ok(json!({"space":uri}))),
            ("com.atproto.space.getSpace", Ok(private.clone())),
            ("com.atproto.space.getSpace", Ok(private)),
        ])));
        let calls = steps.clone();
        let call: Call = Arc::new(move |nsid, method, body| {
            let (expected, value) = calls.lock().unwrap().pop_front().unwrap();
            assert_eq!(nsid, expected);
            if method == Method::POST {
                assert_eq!(body["skey"], "projects");
                assert_eq!(body["spaceType"], SPACE_TYPE);
                for flag in [
                    "publicRead",
                    "publicWrite",
                    "publishPolicy",
                    "publishMembers",
                ] {
                    assert_eq!(body["policy"][flag], false);
                }
            }
            Box::pin(async move { value })
        });
        let mut grant = ProjectGrant {
            space,
            actor: authority().into(),
            role: Role::Human,
            setup: true,
            call,
            selected_policy_slot: None,
            connector_seed: None,
            browser_seed: None,
            manage_members: false,
            owned_spaces: false,
        };
        assert!(matches!(
            grant.access("", None).await,
            Err(BoardError::Forbidden)
        ));
        assert!(matches!(
            grant.bootstrap_catalog("Projects").await,
            Err(BoardError::Forbidden)
        ));
        grant.install_space().await.unwrap();
        grant.install_space().await.unwrap();
        assert!(steps.lock().unwrap().is_empty());
        grant.setup = false;
        assert!(matches!(
            grant.install_space().await,
            Err(BoardError::Forbidden)
        ));
    }

    mod first_seen_times {
        use super::*;
        use crate::hosted_signin::first_seen::{self, MemoryStore, Seen, Store};
        use crate_projects::shared::SharedRecord;

        const ADMIN: &str = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb";
        const HUMAN: &str = "did:plc:cccccccccccccccccccccccc";

        struct Fixture {
            space: Arc<ProjectsSpace>,
            store: Arc<MemoryStore>,
            call: Call,
            _index: tempfile::TempDir,
        }

        impl Fixture {
            async fn new() -> Self {
                let space = ProjectsSpace::new(
                    authority(),
                    "projects",
                    "https://pds.example",
                    profile(Role::Human),
                )
                .unwrap();
                let store = Arc::new(MemoryStore::default());
                space.timing.set_store(store.clone());
                let (index_dir, index) = crate::hosted_signin::space_index::temp_index();
                space.set_index(Arc::new(index));
                let uri = space.space.to_string();
                let mut catalog = catalog_record(authority(), "Test board", None);
                catalog["catalog"]["crate"]["members"] = json!([authority(), ADMIN, HUMAN]);
                *space.fixture_records.lock().unwrap() = Some(vec![SharedRecord {
                    repo: authority().into(),
                    collection: COLLECTION.into(),
                    rkey: "catalog".into(),
                    verified_cid: None,
                    value: catalog,
                }]);
                let owner_policy = policy(json!({"space":uri,
                    "policy":{"$type":"com.atproto.memberspace.policy","publicRead":false,"publicWrite":false,
                    "publishPolicy":false,"publishMembers":false}}));
                let call: Call = Arc::new(move |nsid, method, body| match nsid {
                    "com.atproto.space.getDelegationToken" => {
                        Box::pin(async { Ok(json!({"token":"fixture"})) })
                    }
                    "com.atproto.memberspace.putMembers"
                    | "com.atproto.memberspace.removeMembers" => {
                        Box::pin(async { Ok(Value::Null) })
                    }
                    _ => owner_policy(nsid, method, body),
                });
                let fixture = Self {
                    space,
                    store,
                    call,
                    _index: index_dir,
                };
                fixture.owner().activate_owner().await.unwrap();
                fixture.set_role(ADMIN, MemberRole::Admin).await;
                fixture.set_role(HUMAN, MemberRole::Human).await;
                fixture
            }

            fn owner(&self) -> ProjectGrant {
                let mut owner = self
                    .space
                    .bind_call(authority().into(), false, self.call.clone())
                    .unwrap();
                owner.manage_members = true;
                owner
            }

            fn member(&self, did: &str) -> ProjectGrant {
                self.space
                    .grant(did.into(), Role::Human, false, self.call.clone())
            }

            async fn set_role(&self, did: &str, role: MemberRole) {
                self.owner().put_member(did, role, None).await.unwrap();
            }

            fn space_id(&self) -> String {
                first_seen::space_id(&self.space.space.to_string())
            }

            /// A record written straight to the member's repo, around Projects.
            fn write_around(&self, repo: &str, rkey: &str, value: Value) {
                let row = SharedRecord {
                    repo: repo.into(),
                    collection: COLLECTION.into(),
                    rkey: rkey.into(),
                    verified_cid: Some(fixture_cid(&value)),
                    value,
                };
                self.space
                    .fixture_records
                    .lock()
                    .unwrap()
                    .as_mut()
                    .unwrap()
                    .push(row);
            }

            async fn view(&self) -> Value {
                self.owner().access("crate", None).await.unwrap()
            }
        }

        fn save(revision: u64, version: &str) -> Change {
            serde_json::from_value(json!({
                "revision": revision, "operation": {
                    "action": "save_craft", "name": "agent-guide", "description": "Guide.",
                    "version": version, "body": format!("Guide {version}.")
                }
            }))
            .unwrap()
        }

        fn guide_event(revision: u64, version: &str, at: &str) -> Value {
            json!({"$type": COLLECTION, "event": {"board": "crate", "at": at,
                "change": serde_json::to_value(save(revision, version)).unwrap()}})
        }

        fn guide_versions(view: &Value) -> Vec<String> {
            view["crafts"]["agent-guide"]["revisions"]
                .as_array()
                .map(|revisions| {
                    revisions
                        .iter()
                        .map(|revision| revision["version"].as_str().unwrap_or("").to_owned())
                        .collect()
                })
                .unwrap_or_default()
        }

        #[tokio::test]
        async fn backdated_guide_edit_after_demotion_is_denied() {
            let fixture = Fixture::new().await;
            fixture
                .member(ADMIN)
                .access("crate", Some(save(1, "1")))
                .await
                .unwrap();
            fixture.set_role(ADMIN, MemberRole::Human).await;
            // Claims to predate the demotion, but Projects sees it after.
            fixture.write_around(
                ADMIN,
                "crate-2",
                guide_event(2, "2", "2020-01-01T00:00:00Z"),
            );
            let view = fixture.view().await;
            assert_eq!(guide_versions(&view), ["1"], "pre-demotion edit survives");
            assert_eq!(view["ignored_events"], 1);
        }

        #[tokio::test]
        async fn demotion_and_edit_in_one_batch_skip_the_edit() {
            let fixture = Fixture::new().await;
            fixture.view().await;
            // Both land between rounds, so one batch holds them.
            {
                let mut rows = fixture.space.fixture_records.lock().unwrap();
                let rows = rows.as_mut().unwrap();
                let member = rows
                    .iter_mut()
                    .find(|row| row.collection == MEMBER_COLLECTION && row.rkey == ADMIN)
                    .unwrap();
                member.value["role"] = json!("human");
                member.verified_cid = Some(fixture_cid(&member.value));
            }
            fixture.write_around(
                ADMIN,
                "crate-1",
                guide_event(1, "1", "2020-01-01T00:00:00Z"),
            );
            let view = fixture.view().await;
            assert!(guide_versions(&view).is_empty());
            assert_eq!(view["ignored_events"], 1);
        }

        #[tokio::test]
        async fn a_grant_is_not_retroactive_within_its_batch() {
            let fixture = Fixture::new().await;
            fixture.view().await;
            {
                let mut rows = fixture.space.fixture_records.lock().unwrap();
                let rows = rows.as_mut().unwrap();
                let member = rows
                    .iter_mut()
                    .find(|row| row.collection == MEMBER_COLLECTION && row.rkey == HUMAN)
                    .unwrap();
                member.value["role"] = json!("admin");
                member.verified_cid = Some(fixture_cid(&member.value));
            }
            fixture.write_around(
                HUMAN,
                "crate-1",
                guide_event(1, "1", "2026-12-01T00:00:00Z"),
            );
            assert!(guide_versions(&fixture.view().await).is_empty());
            // Rewritten in a later batch, the grant counts.
            fixture
                .space
                .fixture_records
                .lock()
                .unwrap()
                .as_mut()
                .unwrap()
                .retain(|row| !(row.repo == HUMAN && row.rkey == "crate-1"));
            fixture.write_around(
                HUMAN,
                "crate-1",
                guide_event(1, "2", "2026-12-01T00:00:00Z"),
            );
            assert_eq!(guide_versions(&fixture.view().await), ["2"]);
        }

        #[tokio::test]
        async fn retries_and_restarts_keep_the_same_times_and_board() {
            let fixture = Fixture::new().await;
            fixture
                .member(ADMIN)
                .access("crate", Some(save(1, "1")))
                .await
                .unwrap();
            fixture.write_around(HUMAN, "crate-2", json!({"$type": COLLECTION, "event": {"board": "crate",
                "at": "2026-12-01T00:00:00Z", "change": {"revision": 2, "operation": {"action": "future",
                "change": {"kind": "add", "item": "fix-login", "title": "Fix login"}}}}}));
            let first = fixture.view().await;
            let before = fixture.store.snapshot();
            assert_eq!(fixture.view().await, first, "a retry changes nothing");
            fixture.space.timing.restart();
            assert_eq!(
                fixture.view().await,
                first,
                "a restart replays the same board"
            );
            assert_eq!(
                format!("{:?}", fixture.store.snapshot().0.map(|t| t.debug())),
                format!("{:?}", before.0.map(|t| t.debug()))
            );
        }

        const SPACE: &str = "at:space/did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/x/timing";

        fn new_key(rkey: &str) -> first_seen::NewKey {
            first_seen::NewKey {
                key: first_seen::Key {
                    repo: ADMIN.into(),
                    collection: COLLECTION.into(),
                    rkey: rkey.into(),
                    cid: "c".into(),
                },
                role: None,
            }
        }

        fn records(count: usize) -> Vec<SharedRecord> {
            (0..count)
                .map(|index| {
                    let value = json!({"index": index});
                    SharedRecord {
                        repo: ADMIN.into(),
                        collection: COLLECTION.into(),
                        rkey: format!("crate-{index}"),
                        verified_cid: Some(fixture_cid(&value)),
                        value,
                    }
                })
                .collect()
        }

        /// A Timing with chunks small enough that ten records need several.
        fn chunked() -> (Arc<MemoryStore>, Arc<first_seen::Timing>, usize) {
            let store = Arc::new(MemoryStore::default());
            let timing = first_seen::Timing::new(store.clone());
            timing.set_chunk_bytes(400);
            let keys: Vec<_> = records(10)
                .iter()
                .filter_map(first_seen::Key::of)
                .map(|key| first_seen::NewKey { key, role: None })
                .collect();
            let count = first_seen::chunks(keys, 400).len();
            assert!(count > 2, "the test needs several chunks");
            (store, timing, count)
        }

        fn tables(store: &MemoryStore) -> first_seen::Tables {
            store.snapshot().0.expect("tables exist")
        }

        #[tokio::test]
        async fn concurrent_rounds_give_each_key_one_time() {
            let store = Arc::new(MemoryStore::default());
            let timing = first_seen::Timing::new(store.clone());
            timing.round(SPACE, records(1), true, false).await.unwrap();
            let id = first_seen::space_id(SPACE);
            let (left, right) = (
                first_seen::Request::round(vec![new_key("b"), new_key("c")], true, true, false),
                first_seen::Request::round(vec![new_key("c"), new_key("b")], true, true, false),
            );
            let (left, right) = tokio::join!(store.record(&id, &left), store.record(&id, &right));
            let rows = |reply: first_seen::Reply| match reply {
                first_seen::Reply::Ok { rows, .. } => rows
                    .into_iter()
                    .map(|row| (row.key.rkey, row.seen))
                    .collect::<BTreeMap<_, _>>(),
                other => panic!("not timed: {other:?}"),
            };
            let (left, right) = (rows(left.unwrap()), rows(right.unwrap()));
            assert_eq!(left, right);
            assert_eq!(left["b"].batch, left["c"].batch);
        }

        #[tokio::test]
        async fn a_partial_first_round_does_not_cut_over() {
            let store = MemoryStore::default();
            let round = |complete| first_seen::Request::round(vec![], complete, false, false);
            assert!(matches!(
                store.record("s", &round(false)).await.unwrap(),
                first_seen::Reply::Pending { .. }
            ));
            assert!(matches!(
                store.record("s", &round(true)).await.unwrap(),
                first_seen::Reply::NeedsSnapshot { .. }
            ));
            assert_eq!(tables(&store).cutover_ms("s"), None);
        }

        #[tokio::test]
        async fn a_retried_snapshot_chunk_is_idempotent() {
            let (store, timing, _) = chunked();
            store.fault("stage", 1, true);
            assert_eq!(
                timing.round(SPACE, records(10), true, false).await.err(),
                Some(BoardError::TimingUnavailable)
            );
            let id = first_seen::space_id(SPACE);
            assert_eq!(tables(&store).cutover_ms(&id), None);
            assert_eq!(tables(&store).legacy_rows(&id), 0, "nothing exposed");
            timing.round(SPACE, records(10), true, false).await.unwrap();
            assert_eq!(tables(&store).legacy_rows(&id), 10);
            assert_eq!(tables(&store).staged(), 0, "staging cleaned up");
        }

        #[tokio::test]
        async fn a_failed_final_chunk_exposes_nothing() {
            let (store, timing, count) = chunked();
            store.fault("stage", count - 1, false);
            assert!(timing.round(SPACE, records(10), true, false).await.is_err());
            let id = first_seen::space_id(SPACE);
            assert_eq!(tables(&store).legacy_rows(&id), 0);
            assert!(matches!(
                store
                    .record(&id, &first_seen::Request::round(vec![], true, false, false))
                    .await
                    .unwrap(),
                first_seen::Reply::NeedsSnapshot { .. }
            ));
            timing.round(SPACE, records(10), true, false).await.unwrap();
            assert_eq!(tables(&store).legacy_rows(&id), 10);
        }

        #[tokio::test]
        async fn a_failed_publish_exposes_nothing() {
            let (store, timing, _) = chunked();
            store.fault("publish", 0, false);
            assert!(timing.round(SPACE, records(10), true, false).await.is_err());
            let id = first_seen::space_id(SPACE);
            assert_eq!(tables(&store).cutover_ms(&id), None);
            assert_eq!(tables(&store).legacy_rows(&id), 0);
            timing.round(SPACE, records(10), true, false).await.unwrap();
            assert_eq!(tables(&store).legacy_rows(&id), 10);
        }

        #[tokio::test]
        async fn a_manifest_mismatch_drops_the_snapshot() {
            let store = MemoryStore::default();
            let snapshot = "ab".repeat(32);
            for request in [
                first_seen::Request::Manifest {
                    snapshot: snapshot.clone(),
                    chunks: 1,
                    hash: first_seen::manifest_hash(&[new_key("a"), new_key("b")]),
                },
                first_seen::Request::Stage {
                    snapshot: snapshot.clone(),
                    chunk: 0,
                    keys: vec![new_key("a")],
                },
            ] {
                store.record("s", &request).await.unwrap();
            }
            assert!(matches!(
                store
                    .record("s", &first_seen::Request::Publish { snapshot })
                    .await
                    .unwrap(),
                first_seen::Reply::Mismatch { .. }
            ));
            assert_eq!(tables(&store).cutover_ms("s"), None);
            assert_eq!(tables(&store).legacy_rows("s"), 0);
            assert_eq!(tables(&store).staged(), 0);
        }

        #[tokio::test]
        async fn a_publish_retry_after_success_changes_nothing() {
            let (store, timing, _) = chunked();
            *store.clock.lock().unwrap() = Some(1_000);
            store.fault("publish", 0, true);
            assert!(timing.round(SPACE, records(10), true, false).await.is_err());
            let id = first_seen::space_id(SPACE);
            assert_eq!(tables(&store).cutover_ms(&id), Some(1_000));
            *store.clock.lock().unwrap() = Some(2_000);
            timing.round(SPACE, records(10), true, false).await.unwrap();
            let snapshot = first_seen::manifest_hash(
                &records(10)
                    .iter()
                    .filter_map(first_seen::Key::of)
                    .map(|key| first_seen::NewKey { key, role: None })
                    .collect::<Vec<_>>(),
            );
            assert!(matches!(
                store
                    .record(&id, &first_seen::Request::Publish { snapshot })
                    .await
                    .unwrap(),
                first_seen::Reply::Published { .. }
            ));
            assert_eq!(tables(&store).cutover_ms(&id), Some(1_000));
            assert_eq!(tables(&store).legacy_rows(&id), 10);
            assert_eq!(tables(&store).seen(&id, "crate-3").unwrap().seen_ms, 1_000);
        }

        #[test]
        fn manifest_hash_matches_the_worker() {
            let key = |repo: &str, collection: &str, rkey: &str, cid: &str, role: Option<&str>| {
                first_seen::NewKey {
                    key: first_seen::Key {
                        repo: repo.into(),
                        collection: collection.into(),
                        rkey: rkey.into(),
                        cid: cid.into(),
                    },
                    role: role.map(str::to_owned),
                }
            };
            // The same keys and value as tests/projects-policy-worker.mjs.
            let keys = [
                key(
                    "did:plc:b",
                    MEMBER_COLLECTION,
                    "did:plc:z",
                    "c2",
                    Some("admin"),
                ),
                key("did:plc:a", COLLECTION, "crate-1", "c1", None),
            ];
            assert_eq!(
                first_seen::manifest_hash(&keys),
                "c0b7a646ce7fc7581c7962d61e1081737b34587fb50d5a585f538efdcd55cdc6"
            );
        }

        #[tokio::test]
        async fn abandoned_staging_expires() {
            let store = MemoryStore::default();
            *store.clock.lock().unwrap() = Some(1_000);
            store
                .record(
                    "s",
                    &first_seen::Request::Stage {
                        snapshot: "cd".repeat(32),
                        chunk: 0,
                        keys: vec![new_key("a")],
                    },
                )
                .await
                .unwrap();
            assert_eq!(tables(&store).staged(), 1);
            *store.clock.lock().unwrap() = Some(1_001 + first_seen::STAGING_TTL_MS);
            store
                .record(
                    "t",
                    &first_seen::Request::round(vec![], false, false, false),
                )
                .await
                .unwrap();
            assert_eq!(tables(&store).staged(), 0);
        }

        #[tokio::test]
        async fn table_loss_fails_closed_for_a_space_nobody_remembers() {
            let store = Arc::new(MemoryStore::default());
            let timing = first_seen::Timing::new(store.clone());
            timing.round(SPACE, records(2), true, false).await.unwrap();
            // Not in this process's memory, and not in the space index.
            timing.restart();
            store.lose_tables();
            assert_eq!(
                timing.round(SPACE, records(2), true, false).await.err(),
                Some(BoardError::TimingLost)
            );
            // A Space that never cut over still starts normally.
            timing
                .round("at:space/did:plc:x/y/new", records(1), true, false)
                .await
                .unwrap();
        }

        #[tokio::test]
        async fn a_live_write_whose_timing_fails_is_not_acknowledged_or_applied() {
            let fixture = Fixture::new().await;
            let good = fixture.view().await;
            fixture.store.fault("live", 0, false);
            assert_eq!(
                fixture
                    .member(ADMIN)
                    .access("crate", Some(save(1, "1")))
                    .await,
                Err(BoardError::TimingUnavailable)
            );
            // The PDS has the record, but it has no time, so it isn't applied.
            fixture
                .store
                .failing
                .store(true, std::sync::atomic::Ordering::SeqCst);
            assert_eq!(fixture.view().await, good);
            fixture
                .store
                .failing
                .store(false, std::sync::atomic::Ordering::SeqCst);
            // The client retries: one record, one time, a normal answer.
            let retried = fixture
                .member(ADMIN)
                .access("crate", Some(save(1, "1")))
                .await
                .unwrap();
            assert_eq!(guide_versions(&retried), ["1"]);
            let seen = tables(&fixture.store).seen(&fixture.space_id(), "crate-1");
            assert!(seen.is_some());
            assert_eq!(guide_versions(&fixture.view().await), ["1"]);
            assert_eq!(
                tables(&fixture.store).seen(&fixture.space_id(), "crate-1"),
                seen
            );
        }

        #[tokio::test]
        async fn a_retry_after_a_lost_acknowledgement_is_consistent() {
            let fixture = Fixture::new().await;
            // Timed, but the reply is lost, so the client sees a 503.
            fixture.store.fault("live", 0, true);
            assert_eq!(
                fixture
                    .member(ADMIN)
                    .access("crate", Some(save(1, "1")))
                    .await,
                Err(BoardError::TimingUnavailable)
            );
            let seen = tables(&fixture.store).seen(&fixture.space_id(), "crate-1");
            assert!(seen.is_some());
            let retried = fixture
                .member(ADMIN)
                .access("crate", Some(save(1, "1")))
                .await
                .unwrap();
            assert_eq!(guide_versions(&retried), ["1"]);
            assert_eq!(retried.get("ignored_events"), None);
            assert_eq!(
                tables(&fixture.store).seen(&fixture.space_id(), "crate-1"),
                seen
            );
            let records = fixture.space.fixture_records.lock().unwrap();
            assert_eq!(
                records
                    .as_ref()
                    .unwrap()
                    .iter()
                    .filter(|row| row.collection == COLLECTION && row.rkey == "crate-1")
                    .count(),
                1
            );
        }

        #[tokio::test]
        async fn an_outage_keeps_the_last_good_board_until_recovery() {
            let fixture = Fixture::new().await;
            let good = fixture.view().await;
            fixture
                .store
                .failing
                .store(true, std::sync::atomic::Ordering::SeqCst);
            fixture.write_around(
                ADMIN,
                "crate-1",
                guide_event(1, "1", "2026-12-01T00:00:00Z"),
            );
            assert_eq!(fixture.view().await, good, "untimed records wait");
            assert_eq!(
                fixture
                    .member(ADMIN)
                    .access("crate", Some(save(2, "2")))
                    .await,
                Err(BoardError::TimingUnavailable)
            );
            fixture
                .store
                .failing
                .store(false, std::sync::atomic::Ordering::SeqCst);
            assert_eq!(guide_versions(&fixture.view().await), ["1"]);
        }

        #[tokio::test]
        async fn without_a_last_good_board_an_outage_is_an_error() {
            let fixture = Fixture::new().await;
            fixture.space.timing.restart();
            fixture
                .store
                .failing
                .store(true, std::sync::atomic::Ordering::SeqCst);
            assert_eq!(
                fixture.owner().access("crate", None).await,
                Err(BoardError::TimingUnavailable)
            );
        }

        #[tokio::test]
        async fn table_loss_fails_closed_until_restored() {
            let fixture = Fixture::new().await;
            fixture
                .member(ADMIN)
                .access("crate", Some(save(1, "1")))
                .await
                .unwrap();
            let good = fixture.view().await;
            let snapshot = fixture.store.snapshot();
            fixture.store.lose_tables();
            let lost = fixture.view().await;
            assert_eq!(lost["timing_notice"], first_seen::LOST_NOTICE);
            assert_eq!(guide_versions(&lost), ["1"], "the last good board");
            assert_eq!(
                fixture
                    .member(ADMIN)
                    .access("crate", Some(save(2, "2")))
                    .await,
                Err(BoardError::TimingLost)
            );
            // After a restart there is no last good board: a clear error.
            fixture.space.timing.restart();
            assert_eq!(
                fixture.owner().access("crate", None).await,
                Err(BoardError::TimingLost)
            );
            // Point-in-time recovery brings the old history back.
            fixture.store.restore(snapshot);
            assert_eq!(fixture.view().await, good);
            fixture
                .member(ADMIN)
                .access("crate", Some(save(2, "2")))
                .await
                .unwrap();
        }

        #[tokio::test]
        async fn table_loss_then_an_operator_reset_shows_a_notice() {
            let fixture = Fixture::new().await;
            fixture.view().await;
            fixture.store.lose_tables();
            assert_eq!(
                fixture.view().await["timing_notice"],
                first_seen::LOST_NOTICE
            );
            // Still lost on every later round: never reinitialized by itself.
            assert_eq!(
                fixture.view().await["timing_notice"],
                first_seen::LOST_NOTICE
            );
            fixture
                .store
                .operator_reset(&fixture.space_id(), 1_765_843_200_000);
            let view = fixture.view().await;
            assert_eq!(
                view["timing_notice"],
                "timing history was reset on 2025-12-16"
            );
            fixture
                .member(ADMIN)
                .access("crate", Some(save(1, "1")))
                .await
                .unwrap();
            assert_eq!(
                fixture
                    .member(HUMAN)
                    .access("crate", None)
                    .await
                    .unwrap()
                    .get("timing_notice"),
                None
            );
        }

        #[test]
        fn effective_time_caps_backdating_and_never_moves_a_board_back() {
            let seen = |seen_ms, legacy| Seen {
                seen_ms,
                batch: if legacy { 0 } else { 3 },
                legacy,
                role: None,
            };
            let cutover = 1_765_843_200_000; // 2025-12-16T00:00:00Z
            let clock = millis(cutover + 60_000);
            // Legacy: text unchanged unless later than the cutover.
            assert_eq!(
                effective_at("2025-12-01T00:00:00Z", &seen(cutover, true), Some(&clock)).0,
                "2025-12-01T00:00:00Z"
            );
            assert_eq!(
                effective_at("2030-01-01T00:00:00Z", &seen(cutover, true), None).1,
                Some(millis(cutover))
            );
            // New: min(at, first seen), never before the board clock.
            assert_eq!(
                effective_at(
                    "2020-01-01T00:00:00Z",
                    &seen(cutover + 120_000, false),
                    Some(&clock)
                )
                .1,
                Some(clock)
            );
            assert_eq!(
                effective_at(
                    "2030-01-01T00:00:00Z",
                    &seen(cutover + 120_000, false),
                    None
                )
                .1,
                Some(millis(cutover + 120_000))
            );
            assert_eq!(
                effective_at("garbage", &seen(cutover + 5, false), None).1,
                Some(millis(cutover + 5))
            );
        }

        #[test]
        fn same_revision_candidates_order_stably_and_late_batches_append() {
            let candidate =
                |board: &str, revision: u64, author: &str, cid: &str, batch: u64, at: &str| {
                    let change: Change = serde_json::from_value(json!({
                        "revision": revision, "operation": {"action": "future",
                        "change": {"kind": "add", "item": "x", "title": "X", "note": "n"}}
                    }))
                    .unwrap();
                    Candidate {
                        event: Event {
                            board: board.into(),
                            change,
                            at: at.into(),
                        },
                        author: author.into(),
                        cid: cid.into(),
                        seen: Seen {
                            seen_ms: FAR_FUTURE_MS,
                            batch,
                            legacy: batch == 0,
                            role: None,
                        },
                    }
                };
            let make = || {
                vec![
                    candidate("a", 1, "did:plc:z", "c2", 2, "2026-01-01T00:00:00Z"),
                    candidate("a", 1, "did:plc:y", "c9", 2, "2026-01-01T00:00:00Z"),
                    candidate("a", 1, "did:plc:y", "c1", 2, "2026-01-01T00:00:00Z"),
                    candidate("a", 1, "did:plc:x", "c0", 3, "2026-01-01T00:00:00Z"),
                    // Delayed: seen in a late batch, claims an early time.
                    candidate("b", 1, "did:plc:x", "c0", 4, "2000-01-01T00:00:00Z"),
                    candidate("c", 1, "did:plc:x", "c0", 0, "2026-06-01T00:00:00Z"),
                ]
            };
            let order = |events: Vec<Candidate>| {
                interleave_by_time(events)
                    .into_iter()
                    .map(|c| format!("{}:{}:{}", c.event.board, c.author, c.cid))
                    .collect::<Vec<_>>()
            };
            let expected = order(make());
            let mut reversed = make();
            reversed.reverse();
            assert_eq!(order(reversed), expected);
            assert_eq!(
                expected,
                [
                    "c:did:plc:x:c0",
                    "a:did:plc:y:c1",
                    "a:did:plc:y:c9",
                    "a:did:plc:z:c2",
                    "a:did:plc:x:c0",
                    "b:did:plc:x:c0",
                ]
            );
        }
    }
}
