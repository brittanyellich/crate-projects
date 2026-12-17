//! Delegated, credential-verified pull of the household writer set.
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use atproto_identity::{
    key::{KeyData, KeyType, generate_key, to_public},
    model::Document,
};
use atproto_space::SpaceUri;
use atproto_space_client::{
    KemKeySource, RepoHead, RepoPull, SpaceAccess, SpaceCredentialGrant, WriterEntry,
    get_repo_streaming, kem_key_from_document, list_writers, pull_repo, reqwest,
};
use atrium_xrpc::XrpcClient;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use url::Url;

use crate::{
    diag::{Class, Stage},
    shared::{Household, SharedRecord, check_did},
};

const MAX_REPO_BYTES: u64 = 8 * 1024 * 1024;
const MAX_SNAPSHOT_BYTES: usize = 8 * 1024 * 1024;
const MAX_WRITERS: usize = 1000;
/// Projects reads keep only these collections. Other apps (for example
/// `chat.atagents.message`) share the Space and are folded for verification
/// but never decoded or held.
/// The error an `authorizeSpaceSync` refusal maps to. Callers match on it to
/// tell a rejected delegation from an outage.
pub const AUTHORITY_DENIED: &str = "Space authority denied fresh access";

/// How `authorizeSpaceSync`'s status is read: an explicit 400/401/403/404
/// is the authority refusing the delegation (a reused, expired or foreign
/// token, whatever its XRPC error name); 2xx goes on to parse the body;
/// anything else (5xx, 429, redirects) is an outage.
pub fn authority_response(status: u16) -> Result<(), String> {
    match status {
        400 | 401 | 403 | 404 => Err(AUTHORITY_DENIED.into()),
        200..=299 => Ok(()),
        _ => Err("unexpected shared Spaces server response".into()),
    }
}

const PROJECTS_PREFIX: &str = "social.crate.projects.";
/// The Space's agent guide pointer is also kept: the action API checks it
/// in the verified rows to know agents are enabled.
const GUIDE_POINTER: (&str, &str) = ("at.agentapps.space.guide", "self");

fn kept(collection: &str, rkey: &str) -> bool {
    collection.starts_with(PROJECTS_PREFIX) || (collection, rkey) == GUIDE_POINTER
}
const MAX_CACHED_REPOS: usize = 4096;

/// A writer repo's verified head and the Projects records it held there.
#[derive(Clone)]
struct ProjectRepo {
    head: RepoHead,
    rows: BTreeMap<(String, String), SharedRecord>,
}

type ProjectHeads = std::sync::Arc<std::sync::Mutex<BTreeMap<(String, String), ProjectRepo>>>;

#[derive(Clone)]
pub struct SharedSync {
    http: reqwest::Client,
    projects_snapshot_http: Option<reqwest::Client>,
    origins: BTreeSet<Url>,
    /// When set, member PDSes and `did:web` documents outside `origins` are
    /// reached through this public-only client.
    open_members: Option<reqwest::Client>,
    authority_origin: Url,
    plc_directory: Url,
    /// Per (Space, repo) sync position, so each Projects read follows the
    /// oplog from the last verified head instead of re-reading the repo.
    project_heads: ProjectHeads,
}

#[derive(Default)]
struct WriterSnapshot {
    rows: Vec<SharedRecord>,
    total_bytes: usize,
}

impl SharedSync {
    pub fn new(
        actor_origin: &str,
        authority_origin: &str,
        writer_origins: &[&str],
    ) -> Result<Self, String> {
        let authority_origin = https_origin(authority_origin)?;
        let mut origins = BTreeSet::from([https_origin(actor_origin)?, authority_origin.clone()]);
        for origin in writer_origins {
            origins.insert(https_origin(origin)?);
        }
        Ok(Self {
            http: reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(20))
                .build()
                .map_err(|_| "could not initialize shared Spaces transport")?,
            projects_snapshot_http: None,
            origins,
            open_members: None,
            authority_origin,
            plc_directory: Url::parse("https://plc.directory/").expect("valid PLC directory"),
            project_heads: ProjectHeads::default(),
        })
    }

    /// Pin DID lookups to a separately provisioned read-only HTTPS directory.
    pub fn with_plc_directory(mut self, directory: &str) -> Result<Self, String> {
        self.plc_directory = https_origin(directory)?;
        Ok(self)
    }

    /// Allow members whose PDS is any public HTTPS origin, and `did:web`
    /// members. The Space authority stays pinned to `authority_origin`.
    pub fn with_open_members(mut self) -> Result<Self, String> {
        self.open_members = Some(crate::net_guard::public_space_client(Duration::from_secs(
            20,
        ))?);
        Ok(self)
    }

    /// A copy pinned to another Space owner's verified PDS (the actor's
    /// bound PDS from sign-in). The configured authority keeps its pin; any
    /// other origin must be a bare public HTTPS origin, is reached only
    /// through the public-only client, and every exchange still checks that
    /// the owner's DID document resolves to exactly this origin.
    pub fn for_bound_authority(&self, origin: &str) -> Result<Self, String> {
        let origin = https_origin(origin)?;
        if origin == self.authority_origin {
            return Ok(self.clone());
        }
        crate::net_guard::public_origin(origin.as_str())?;
        let mut sync = self.clone();
        sync.http = crate::net_guard::public_space_client(Duration::from_secs(20))?;
        sync.projects_snapshot_http = None;
        sync.origins = BTreeSet::from([origin.clone()]);
        sync.authority_origin = origin;
        Ok(sync)
    }

    pub fn without_projects_snapshot_ingress(mut self) -> Self {
        self.projects_snapshot_http = None;
        self
    }

    pub fn with_projects_snapshot_ingress(mut self, capability: &str) -> Result<Self, String> {
        if self.authority_origin.as_str() != "https://pds-mcp-preview.crate.social/"
            || self.origins.len() != 1
            || capability.len() != 64
            || !capability.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err("invalid Projects preview snapshot ingress configuration".into());
        }
        let mut capability = reqwest::header::HeaderValue::from_str(capability)
            .map_err(|_| "invalid Projects preview snapshot ingress capability")?;
        capability.set_sensitive(true);
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert("x-projects-preview-ingress", capability);
        self.projects_snapshot_http = Some(
            reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(20))
                .default_headers(headers)
                .build()
                .map_err(|_| "could not initialize Projects preview snapshot transport")?,
        );
        Ok(self)
    }

    async fn document(&self, did: &str) -> Result<Document, String> {
        check_did(did)?;
        if let (Some(http), Some(host)) = (&self.open_members, did.strip_prefix("did:web:")) {
            if !crate::projects_members::member_did(did) {
                return Err("unsupported did:web identity".into());
            }
            let origin = crate::net_guard::public_origin(&format!("https://{host}/"))?;
            let response = http
                .get(origin.join("/.well-known/did.json").expect("bare origin"))
                .send()
                .await
                .map_err(|_| {
                    diag_fail(
                        Stage::DidResolve,
                        None,
                        Class::Network,
                        "could not resolve shared Spaces identity",
                    )
                })?;
            let doc: Document = bounded_json(response).await?;
            if doc.id != did {
                return Err("DID document does not match its requested identity".into());
            }
            return Ok(doc);
        }
        // Limit M5 resolution to PLC. The operator supplies the only allowed
        // PDS origins, and a DID document must agree before it receives a grant.
        if !did.strip_prefix("did:plc:").is_some_and(|id| {
            id.len() == 24
                && id
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
        }) {
            return Err("shared sync requires a did:plc identity".into());
        }
        let response = self
            .http
            .get(
                self.plc_directory
                    .join(&format!("./{did}"))
                    .map_err(|_| "invalid DID document URL")?,
            )
            .send()
            .await
            .map_err(|_| {
                diag_fail(
                    Stage::DidResolve,
                    None,
                    Class::Network,
                    "could not resolve shared Spaces identity",
                )
            })?;
        let doc: Document = bounded_json(response).await?;
        if doc.id != did {
            return Err("DID document does not match its requested identity".into());
        }
        Ok(doc)
    }

    async fn host(&self, did: &str) -> Result<Url, String> {
        let document = self
            .document(did)
            .await
            .map_err(|error| diag_fail(Stage::DidResolve, None, Class::Decode, error))?;
        let endpoint = document
            .service_endpoint("atproto_pds")
            .ok_or("DID document does not name its PDS")?;
        let origin =
            Url::parse(endpoint).map_err(|_| "DID document contains an invalid PDS URL")?;
        if !self.origins.contains(&origin)
            && (self.open_members.is_none()
                || crate::net_guard::public_origin(origin.as_str()).is_err())
        {
            return Err("resolved writer or authority PDS is outside the approved origins".into());
        }
        Ok(origin)
    }

    async fn authority_host(&self, household: &Household<'_>) -> Result<Url, String> {
        let host = self.host(household.authority()).await?;
        if host != self.authority_origin {
            return Err("resolved authority differs from its approved PDS origin".into());
        }
        Ok(host)
    }

    async fn credential(
        &self,
        pds: &(impl XrpcClient + Sync),
        household: &Household<'_>,
        host: &Url,
    ) -> Result<SpaceCredentialGrant, String> {
        let token = household.delegation(pds).await?;
        self.exchange_credential(household.uri(), household.authority(), host, &token)
            .await
    }

    async fn exchange_credential(
        &self,
        space: &str,
        authority: &str,
        host: &Url,
        token: &str,
    ) -> Result<SpaceCredentialGrant, String> {
        let key = generate_key(KeyType::P256Private)
            .map_err(|_| "could not generate Space binding key")?;
        let public_key = to_public(&key).map_err(|_| "could not encode Space binding key")?;
        let response = self.http.post(host.join("/xrpc/com.atproto.space.authorizeSpaceSync").expect("validated origin"))
            .json(&json!({"space": space, "delegationToken":token, "credentialKey":public_key.to_string()}))
            .send().await.map_err(|error| {
                let class = if error.is_timeout() { Class::Timeout } else { Class::Network };
                diag_fail(Stage::AuthorizeSpaceSync, None, class, "Space authorization request failed")
            })?;
        let status = response.status().as_u16();
        if !response.status().is_success() {
            let name = xrpc_error_name(response).await;
            crate::diag::record(
                Stage::AuthorizeSpaceSync,
                Some(status),
                name.as_deref(),
                Class::for_status(status),
                "authorizeSpaceSync",
            );
            return Err(authority_response(status)
                .err()
                .unwrap_or_else(|| "unexpected shared Spaces server response".into()));
        }
        let decode = |message: &'static str| {
            diag_fail(
                Stage::AuthorizeSpaceSync,
                Some(status),
                Class::Decode,
                message,
            )
        };
        let response: Value = bounded_json(response)
            .await
            .map_err(|_| decode("invalid shared Spaces response"))?;
        let token = response["credential"]
            .as_str()
            .ok_or_else(|| decode("Space authority omitted its credential"))?;
        let grant = SpaceCredentialGrant::from_parts(token.to_owned(), key)
            .map_err(|_| decode("Space authority returned an invalid bound credential"))?;
        if grant.claims.iss != authority || grant.claims.sub != space {
            return Err(decode("Space credential does not match the household"));
        }
        Ok(grant)
    }

    async fn verify_authority_policy(
        &self,
        authority_pds: &(impl XrpcClient + Sync),
        household: &Household<'_>,
        host: &Url,
    ) -> Result<(), String> {
        if Url::parse(&authority_pds.base_uri()).ok().as_ref() != Some(host) {
            return Err("policy session is outside the verified authority PDS origin".into());
        }
        household.verify_policy(authority_pds).await
    }

    pub async fn create_record(
        &self,
        pds: &(impl XrpcClient + Sync),
        authority_pds: &(impl XrpcClient + Sync),
        household: &Household<'_>,
        collection: &str,
        value: Value,
    ) -> Result<Value, String> {
        household.validate_record(collection, &value)?;
        let host = self.authority_host(household).await?;
        self.verify_authority_policy(authority_pds, household, &host)
            .await?;
        self.credential(pds, household, &host).await?;
        household.create_record(pds, collection, value).await
    }

    pub async fn pull(
        &self,
        pds: &(impl XrpcClient + Sync),
        authority_pds: &(impl XrpcClient + Sync),
        household: &Household<'_>,
    ) -> Result<Value, String> {
        tokio::time::timeout(
            Duration::from_secs(90),
            self.pull_snapshot(pds, authority_pds, household),
        )
        .await
        .map_err(|_| "shared Space sync timed out".to_owned())?
    }

    async fn pull_snapshot(
        &self,
        pds: &(impl XrpcClient + Sync),
        authority_pds: &(impl XrpcClient + Sync),
        household: &Household<'_>,
    ) -> Result<Value, String> {
        let space =
            SpaceUri::parse(household.uri()).map_err(|_| "invalid household Space reference")?;
        let host = self.authority_host(household).await?;
        self.verify_authority_policy(authority_pds, household, &host)
            .await?;
        let grant = self.credential(pds, household, &host).await?;
        let authority = self.access(&host, &grant);
        let mut writers = BTreeMap::new();
        let mut cursor: Option<String> = None;
        let mut seen_cursors = BTreeSet::new();
        for _ in 0..100 {
            let page = list_writers(authority, &space, cursor.as_deref(), Some(100))
                .await
                .map_err(|_| "could not synchronize the household writer set")?;
            for entry in page.repos {
                let repo = entry.repo().ok_or("unsupported household writer entry")?;
                check_did(repo)?;
                writers.insert(
                    repo.to_owned(),
                    matches!(entry, WriterEntry::RepoWrite { .. }),
                );
            }
            if writers.len() > MAX_WRITERS {
                return Err("household exceeded the writer limit".into());
            }
            match page.cursor {
                None => {
                    let rows = self
                        .read_writers(
                            &space,
                            &grant,
                            writers
                                .into_iter()
                                .filter_map(|(repo, active)| active.then_some(repo)),
                        )
                        .await?;
                    return household.checked_snapshot(rows);
                }
                Some(next) if !next.is_empty() && seen_cursors.insert(next.clone()) => {
                    cursor = Some(next)
                }
                _ => return Err("household writer cursor was empty or repeated".into()),
            }
        }
        Err("household exceeded the writer pagination limit".into())
    }

    /// Read the verified authority snapshot before choosing the other writer repos.
    /// The caller supplies the authenticated authority policy check.
    pub async fn pull_project_records(
        &self,
        space: &SpaceUri,
        delegation: &str,
        select_writers: impl FnOnce(&[SharedRecord]) -> Result<BTreeSet<String>, String>,
    ) -> Result<Vec<SharedRecord>, String> {
        let grant = self.projects_credential(space, delegation).await?;
        let mut snapshot = WriterSnapshot::default();
        self.read_projects_into(space, &grant, [space.space_did.clone()], &mut snapshot)
            .await?;
        let mut writers = select_writers(&snapshot.rows)?;
        writers.remove(&space.space_did);
        self.read_projects_into(space, &grant, writers, &mut snapshot)
            .await?;
        Ok(snapshot.rows)
    }

    pub async fn check_projects_account(&self, did: &str) -> Result<(), String> {
        let host = self.host(did).await?;
        if self.open_members.is_none() && host != self.authority_origin {
            return Err("Projects invitee is outside the configured PDS".into());
        }
        Ok(())
    }

    pub async fn check_projects_access(
        &self,
        space: &SpaceUri,
        delegation: &str,
    ) -> Result<(), String> {
        self.projects_credential(space, delegation)
            .await
            .map(|_| ())
    }

    async fn projects_credential(
        &self,
        space: &SpaceUri,
        delegation: &str,
    ) -> Result<SpaceCredentialGrant, String> {
        let authority = self.host(&space.space_did).await?;
        if authority != self.authority_origin {
            return Err("resolved authority differs from the approved Projects PDS".into());
        }
        self.exchange_credential(&space.to_string(), &space.space_did, &authority, delegation)
            .await
    }

    async fn read_writers(
        &self,
        space: &SpaceUri,
        grant: &SpaceCredentialGrant,
        writers: impl IntoIterator<Item = String>,
    ) -> Result<Vec<SharedRecord>, String> {
        let mut snapshot = WriterSnapshot::default();
        self.read_into(space, grant, writers, &mut snapshot).await?;
        Ok(snapshot.rows)
    }

    fn writer_http(&self, host: &Url) -> Result<&reqwest::Client, String> {
        // The preview ingress capability is only for the authority host.
        if host == &self.authority_origin {
            Ok(self.projects_snapshot_http.as_ref().unwrap_or(&self.http))
        } else if self.origins.contains(host) {
            Ok(&self.http)
        } else {
            self.open_members
                .as_ref()
                .ok_or_else(|| "unapproved writer host".into())
        }
    }

    /// Like [`Self::read_into`], but incremental and limited to Projects
    /// collections: a repo seen before is brought forward through its verified
    /// oplog (`com.atproto.space.listRepoOps`), so a read costs the ops since
    /// the last one rather than the whole repo, whatever else shares the Space.
    async fn read_projects_into(
        &self,
        space: &SpaceUri,
        grant: &SpaceCredentialGrant,
        writers: impl IntoIterator<Item = String>,
        output: &mut WriterSnapshot,
    ) -> Result<(), String> {
        for repo in writers {
            let host = self.host(&repo).await?;
            let mut access =
                SpaceAccess::credential(self.writer_http(&host)?, host.as_str(), grant)
                    .with_kem_keys(self);
            access.limits.timeout = Duration::from_secs(20);
            access.limits.max_response_bytes = MAX_REPO_BYTES;
            let key = (space.to_string(), repo.clone());
            let cached = self.project_heads.lock().unwrap().get(&key).cloned();
            let pulled =
                match pull_repo(access, space, &repo, cached.as_ref().map(|c| &c.head)).await {
                    Ok(pulled) => pulled,
                    // A host without a usable oplog still serves the archive.
                    Err(_) if cached.is_some() => pull_repo(access, space, &repo, None)
                        .await
                        .map_err(|_| replay_fail(Class::Decode))?,
                    Err(_) => return Err(replay_fail(Class::Decode)),
                };
            let current = match pulled {
                RepoPull::Empty => None,
                RepoPull::Snapshot { repo: full, head } => Some(ProjectRepo {
                    head,
                    rows: project_rows(&repo, *full).map_err(|error| {
                        diag_fail(Stage::ReplayVerify, None, Class::Decode, error)
                    })?,
                }),
                RepoPull::Changes { ops, head, .. } => {
                    let mut rows = cached.map(|cached| cached.rows).unwrap_or_default();
                    match apply_project_ops(&repo, &mut rows, &ops) {
                        Ok(()) => Some(ProjectRepo { head, rows }),
                        Err(()) => {
                            // An op's value could not be proven against its
                            // CID: drop the head and take the verified archive.
                            self.project_heads.lock().unwrap().remove(&key);
                            let full = pull_repo(access, space, &repo, None)
                                .await
                                .map_err(|_| replay_fail(Class::Decode))?;
                            let RepoPull::Snapshot { repo: full, head } = full else {
                                continue;
                            };
                            Some(ProjectRepo {
                                head,
                                rows: project_rows(&repo, *full).map_err(|error| {
                                    diag_fail(Stage::ReplayVerify, None, Class::Decode, error)
                                })?,
                            })
                        }
                    }
                }
            };
            let Some(current) = current else {
                self.project_heads.lock().unwrap().remove(&key);
                continue;
            };
            for row in current.rows.values() {
                output.total_bytes += row.collection.len()
                    + row.rkey.len()
                    + repo.len()
                    + row.value.to_string().len();
                if output.total_bytes > MAX_SNAPSHOT_BYTES || output.rows.len() >= 10_000 {
                    return Err(diag_fail(
                        Stage::ReplayVerify,
                        None,
                        Class::Internal,
                        "household snapshot exceeded the application limit",
                    ));
                }
                output.rows.push(row.clone());
            }
            let mut heads = self.project_heads.lock().unwrap();
            if heads.len() >= MAX_CACHED_REPOS && !heads.contains_key(&key) {
                heads.clear();
            }
            match heads.get(&key) {
                Some(existing) if existing.head.rev > current.head.rev => {}
                _ => {
                    heads.insert(key, current);
                }
            }
        }
        Ok(())
    }

    async fn read_into(
        &self,
        space: &SpaceUri,
        grant: &SpaceCredentialGrant,
        writers: impl IntoIterator<Item = String>,
        output: &mut WriterSnapshot,
    ) -> Result<(), String> {
        for repo in writers {
            let host = self.host(&repo).await?;
            // The preview ingress capability is only for the authority host.
            let http = if host == self.authority_origin {
                self.projects_snapshot_http.as_ref().unwrap_or(&self.http)
            } else if self.origins.contains(&host) {
                &self.http
            } else {
                self.open_members.as_ref().ok_or("unapproved writer host")?
            };
            let mut access =
                SpaceAccess::credential(http, host.as_str(), grant).with_kem_keys(self);
            access.limits.timeout = Duration::from_secs(20);
            access.limits.max_response_bytes = MAX_REPO_BYTES;
            let snapshot = get_repo_streaming(access, space, &repo).await;
            let mut snapshot = match snapshot {
                Ok(snapshot) => snapshot,
                Err(error) if error.is_repo_not_found() => continue,
                Err(_) => return Err("could not verify a household writer snapshot".into()),
            };
            while let Some(record) = snapshot
                .records
                .next_record()
                .await
                .map_err(|_| "household writer snapshot failed integrity verification")?
            {
                output.total_bytes +=
                    record.collection.len() + record.rkey.len() + repo.len() + record.value.len();
                if output.total_bytes > MAX_SNAPSHOT_BYTES || output.rows.len() >= 10_000 {
                    return Err("household snapshot exceeded the application limit".into());
                }
                let value = record
                    .decode_value()
                    .map_err(|_| "invalid verified household record")?;
                output.rows.push(SharedRecord {
                    repo: repo.clone(),
                    collection: record.collection,
                    rkey: record.rkey,
                    verified_cid: Some(atrium_api::types::string::Cid::new(*record.cid)),
                    value: serde_json::to_value(value)
                        .map_err(|_| "could not decode verified household record")?,
                });
            }
        }
        Ok(())
    }

    fn access<'a>(&'a self, host: &'a Url, grant: &'a SpaceCredentialGrant) -> SpaceAccess<'a> {
        let mut access = SpaceAccess::credential(&self.http, host.as_str(), grant);
        access.limits.timeout = Duration::from_secs(20);
        access.limits.max_response_bytes = MAX_REPO_BYTES;
        access
    }
}

#[async_trait::async_trait]
impl KemKeySource for SharedSync {
    async fn kem_key(&self, did: &str, _refresh: bool) -> anyhow::Result<KeyData> {
        let document = self.document(did).await.map_err(anyhow::Error::msg)?;
        Ok(kem_key_from_document(&document)?)
    }
}

fn project_rows(
    repo: &str,
    full: atproto_space::sync::FullRepo,
) -> Result<BTreeMap<(String, String), SharedRecord>, String> {
    let mut rows = BTreeMap::new();
    for record in full.records {
        if !kept(&record.collection, &record.rkey) {
            continue;
        }
        let value = record
            .decode_value()
            .map_err(|_| "invalid verified household record")?;
        rows.insert(
            (record.collection.clone(), record.rkey.clone()),
            SharedRecord {
                repo: repo.to_owned(),
                collection: record.collection,
                rkey: record.rkey,
                verified_cid: Some(atrium_api::types::string::Cid::new(*record.cid)),
                value: serde_json::to_value(value)
                    .map_err(|_| "could not decode verified household record")?,
            },
        );
    }
    Ok(rows)
}

/// Apply oplog ops, already folded and checked against the repo's MAC'd
/// commit by `pull_repo`, to the held Projects rows. Every kept value must
/// encode to its op's CID; anything unprovable is an `Err` that calls for the
/// archive.
fn apply_project_ops(
    repo: &str,
    rows: &mut BTreeMap<(String, String), SharedRecord>,
    ops: &[atproto_space_client::RepoOp],
) -> Result<(), ()> {
    let mut pending = BTreeSet::new();
    for op in ops {
        if !kept(&op.collection, &op.rkey) {
            continue;
        }
        let key = (op.collection.clone(), op.rkey.clone());
        let Some(cid) = &op.cid else {
            rows.remove(&key);
            pending.remove(&key);
            continue;
        };
        let Some(value) = &op.value else {
            // Superseded later in this list, or withheld: prove it below.
            rows.remove(&key);
            pending.insert(key);
            continue;
        };
        let encoded = atproto_space::SerializedRecord::encode(&op.collection, &op.rkey, value)
            .map_err(|_| ())?;
        if encoded.cid.to_string() != *cid {
            return Err(());
        }
        pending.remove(&key);
        rows.insert(
            key,
            SharedRecord {
                repo: repo.to_owned(),
                collection: op.collection.clone(),
                rkey: op.rkey.clone(),
                verified_cid: Some(atrium_api::types::string::Cid::new(*encoded.cid)),
                value: value.clone(),
            },
        );
    }
    if pending.is_empty() { Ok(()) } else { Err(()) }
}

/// Records a sanitized stage failure and returns its fixed message.
fn diag_fail(
    stage: Stage,
    status: Option<u16>,
    class: Class,
    message: impl Into<String>,
) -> String {
    crate::diag::record(stage, status, None, class, "shared sync");
    message.into()
}

fn replay_fail(class: Class) -> String {
    diag_fail(
        Stage::ReplayVerify,
        None,
        class,
        "could not verify a household writer snapshot",
    )
}

/// Only the XRPC `error` field of a small failure body; never its message.
async fn xrpc_error_name(mut response: reqwest::Response) -> Option<String> {
    let mut bytes = Vec::new();
    while let Ok(Some(chunk)) = response.chunk().await {
        if bytes.len() + chunk.len() > 4096 {
            return None;
        }
        bytes.extend(chunk);
    }
    let body: Value = serde_json::from_slice(&bytes).ok()?;
    Some(body["error"].as_str()?.to_owned())
}

async fn bounded_json<T: DeserializeOwned>(mut response: reqwest::Response) -> Result<T, String> {
    if !response.status().is_success() {
        return Err("unexpected shared Spaces server response".into());
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| "could not read shared Spaces response")?
    {
        if bytes.len() + chunk.len() > 64 * 1024 {
            return Err("shared Spaces response exceeded the size limit".into());
        }
        bytes.extend(chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| "invalid shared Spaces response".into())
}

fn https_origin(value: &str) -> Result<Url, String> {
    let url = Url::parse(value).map_err(|_| "invalid PDS origin")?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err("expected a bare HTTPS PDS origin".into());
    }
    Ok(url)
}

#[cfg(test)]
mod tests;
