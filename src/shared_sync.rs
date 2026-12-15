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
    KemKeySource, SpaceAccess, SpaceCredentialGrant, WriterEntry, get_repo_streaming,
    kem_key_from_document, list_writers, reqwest,
};
use atrium_xrpc::XrpcClient;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use url::Url;

use crate::shared::{Household, SharedRecord, check_did};

const MAX_REPO_BYTES: u64 = 8 * 1024 * 1024;
const MAX_SNAPSHOT_BYTES: usize = 8 * 1024 * 1024;
const MAX_WRITERS: usize = 1000;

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
                .map_err(|_| "could not resolve shared Spaces identity")?;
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
            .map_err(|_| "could not resolve shared Spaces identity")?;
        let doc: Document = bounded_json(response).await?;
        if doc.id != did {
            return Err("DID document does not match its requested identity".into());
        }
        Ok(doc)
    }

    async fn host(&self, did: &str) -> Result<Url, String> {
        let document = self.document(did).await?;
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
            .send().await.map_err(|_| "Space authorization request failed")?;
        if matches!(response.status().as_u16(), 400 | 401 | 403 | 404) {
            return Err("Space authority denied fresh access".into());
        }
        let response: Value = bounded_json(response).await?;
        let token = response["credential"]
            .as_str()
            .ok_or("Space authority omitted its credential")?;
        let grant = SpaceCredentialGrant::from_parts(token.to_owned(), key)
            .map_err(|_| "Space authority returned an invalid bound credential")?;
        if grant.claims.iss != authority || grant.claims.sub != space {
            return Err("Space credential does not match the household".into());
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
        self.read_into(space, &grant, [space.space_did.clone()], &mut snapshot)
            .await?;
        let mut writers = select_writers(&snapshot.rows)?;
        writers.remove(&space.space_did);
        self.read_into(space, &grant, writers, &mut snapshot)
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
