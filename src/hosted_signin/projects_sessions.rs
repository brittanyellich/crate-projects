//! Optional local browser sessions. Each OAuth session and DPoP key is bound to
//! an opaque cookie fingerprint and to this exact Projects deployment.
use crate_projects::diag::{Class, Stage};
use std::{
    fs,
    io::{self, ErrorKind},
    path::PathBuf,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use atrium_api::types::string::Did;
use atrium_common::store::Store;
use atrium_oauth::store::session::{Session, SessionStore};
use ring::aead::LessSafeKey;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::sync::Mutex;
use url::Url;

use crate::backup_job::storage::{
    atomic_private_write, encryption_key, lock_directory, read_private, seal, unseal,
};

use super::{URL_SAFE_NO_PAD, fingerprint, opaque};
use base64::Engine as _;

pub(super) const MAX_AGE: u64 = 400 * 24 * 60 * 60;
/// Agent connector lifetimes follow the Agent App Kit design defaults
/// (guides/mcp.md, "Choose OAuth session lifetimes"): a 30-day inactivity
/// window that each successful refresh advances, inside a 90-day cap measured
/// from the original grant that rotation never extends.
pub(super) const CONNECTOR_IDLE: u64 = 30 * 24 * 60 * 60;
pub(super) const CONNECTOR_ABSOLUTE: u64 = 90 * 24 * 60 * 60;
/// Releases before the absolute cap stored `created + 30 days` as the only
/// deadline, so an old record's creation time is `expires - LEGACY_MAX_AGE`.
const LEGACY_CONNECTOR_MAX_AGE: u64 = 30 * 24 * 60 * 60;
/// Only the immediately previous refresh secret is remembered. Presented
/// within this many seconds of its replacement it is a benign concurrent
/// refresh: refused as temporarily unavailable, the session kept. Presented
/// later, it revokes the session. Any older secret is simply unknown: refused
/// with invalid_grant, without revoking anything.
pub(super) const CONNECTOR_REUSE_GRACE: u64 = 60;

/// The connector's next deadline: the inactivity window from `now`, never past
/// the absolute cap from `issued`, nor past a known upstream ceiling (the
/// downstream PDS grant's own end, when the issuer discloses it).
pub(super) fn connector_deadline(now: u64, issued: u64, upstream: Option<u64>) -> u64 {
    let deadline = (now + CONNECTOR_IDLE).min(issued + CONNECTOR_ABSOLUTE);
    upstream.map_or(deadline, |ceiling| deadline.min(ceiling))
}

/// What a presented connector refresh secret matched.
#[derive(Debug, PartialEq)]
pub(super) enum ConnectorSecret {
    Current(Did),
    /// The immediately previous secret, replaced within
    /// [`CONNECTOR_REUSE_GRACE`]: a lost race, not theft.
    JustReplaced,
    /// The immediately previous secret, replaced earlier: a replay. The
    /// caller ends the session.
    Replayed,
    /// Anything else, including secrets older than the previous one.
    Unknown,
}
const HOSTED_BROWSER_MAX_AGE: u64 = 30 * 24 * 60 * 60;
const MAX_BYTES: usize = 64 * 1024;

pub(super) struct BrowserSessions(Arc<Storage>);

struct Storage {
    backend: Backend,
    key: LessSafeKey,
    pds: Url,
    scopes: Vec<String>,
    owned_browser_scopes: Option<Vec<String>>,
    binding: Vec<u8>,
    max_age: u64,
    // Restored SDK clients have independent refresh locks. Serialize operations
    // through the shared store, including logout, to prevent competing rotations.
    operations: Mutex<()>,
}

enum Backend {
    Directory {
        path: PathBuf,
        _process_lock: fs::File,
    },
    Worker {
        client: reqwest::Client,
    },
}

const POLICY_ENDPOINT: &str = "http://projects-policy-store.internal/grant";

/// A registered (DCR) client's sealed "has a live grant" marker, committed by
/// the Worker in the same storage transaction as the client's connector grant.
pub(super) struct ActiveMarker {
    /// base64url(sha256(client_id)), the `/dcr-client/<id>` slot.
    pub(super) id: String,
    pub(super) key: LessSafeKey,
    pub(super) aad: Vec<u8>,
}

const STORE_ORIGIN: &str = "http://projects-policy-store.internal";

/// A connector commit whose outcome is unknown: the request may have reached
/// the Worker and committed, but no definite answer came back (a transport
/// error, a lost reply, or a 5xx that may have come from outside the
/// Worker's own rollback path). Only a re-read can tell.
#[derive(Debug)]
struct AmbiguousCommit(String);

impl std::fmt::Display for AmbiguousCommit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Projects connector commit outcome unknown: {}", self.0)
    }
}

impl std::error::Error for AmbiguousCommit {}

fn ambiguous(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(AmbiguousCommit(error.to_string()))
}

fn is_ambiguous(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.is::<AmbiguousCommit>())
}

#[derive(Clone)]
pub(super) struct Slot {
    /// Set for DCR clients: connector grants are then only written together
    /// with the marker, through `/connector-commit`, never one without the other.
    active_marker: Option<Arc<ActiveMarker>>,
    storage: Arc<Storage>,
    id: String,
    worker_endpoint: Option<String>,
    worker_version: Arc<std::sync::Mutex<Option<reqwest::header::HeaderValue>>>,
    /// The PDS the actor's DID document named at sign-in, when it isn't the
    /// configured PDS (for example a bsky.network host).
    actor_pds: Option<Url>,
}

#[derive(Deserialize, Serialize)]
struct Record {
    expires: u64,
    session: Session,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    connector_secret: Option<[u8; 32]>,
    /// The actor's resolved PDS. Records without one belong to the configured PDS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pds: Option<String>,
    /// Start of the connector grant; the absolute cap counts from here.
    /// Absent on records from earlier releases (see [`Record::issued`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    issued: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous_connector_secret: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rotated: Option<u64>,
}

impl Record {
    fn issued(&self) -> u64 {
        self.issued
            .unwrap_or_else(|| self.expires.saturating_sub(LEGACY_CONNECTOR_MAX_AGE))
    }

    fn connector_secret(&self, secret: &str, now: u64) -> ConnectorSecret {
        if self.matches_connector_secret(secret) {
            return ConnectorSecret::Current(self.session.token_set.sub.clone());
        }
        let replaced = self
            .previous_connector_secret
            .is_some_and(|digest| opaque(secret) && bool::from(digest.ct_eq(&fingerprint(secret))));
        match (replaced, self.rotated) {
            (true, Some(at)) if now <= at + CONNECTOR_REUSE_GRACE => ConnectorSecret::JustReplaced,
            (true, _) => ConnectorSecret::Replayed,
            _ => ConnectorSecret::Unknown,
        }
    }

    fn pds(&self) -> Option<Url> {
        self.pds.as_deref().and_then(|pds| Url::parse(pds).ok())
    }
}

impl Record {
    fn matches_connector_secret(&self, secret: &str) -> bool {
        self.connector_secret
            .is_some_and(|digest| opaque(secret) && bool::from(digest.ct_eq(&fingerprint(secret))))
    }
}

#[cfg(test)]
thread_local! {
    /// Routes Worker policy-store requests opened on this test thread through
    /// an in-process fake of `projects-policy-store.internal`.
    pub(super) static TEST_POLICY_STORE: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(super) struct ConnectorBinding<'a> {
    pub(super) family: &'a str,
    pub(super) client: &'a str,
    pub(super) resource: &'a str,
    /// `None` for an agent of the configured Space; serialized as `null`, so
    /// invited bindings keep their existing bytes.
    pub(super) invitation: Option<&'a str>,
}

impl BrowserSessions {
    pub(super) fn open(
        path: PathBuf,
        key: PathBuf,
        pds: Url,
        client: &str,
        scopes: Vec<String>,
    ) -> io::Result<Self> {
        use std::os::unix::fs::MetadataExt;
        if fs::symlink_metadata(&path)?.uid() != rustix::process::geteuid().as_raw() {
            return Err(io::Error::other(
                "browser session directory must be owned by Projects",
            ));
        }
        let lock = lock_directory(&path)?;
        let binding = serde_json::to_vec(&("projects-browser-v1", pds.as_str(), client, &scopes))
            .map_err(io::Error::other)?;
        Ok(Self(Arc::new(Storage {
            backend: Backend::Directory {
                path,
                _process_lock: lock,
            },
            key: encryption_key(&key)?,
            pds,
            scopes,
            owned_browser_scopes: None,
            binding,
            max_age: MAX_AGE,
            operations: Mutex::new(()),
        })))
    }

    pub(super) fn open_worker_policy(
        key: PathBuf,
        pds: Url,
        client: &str,
        scopes: Vec<String>,
    ) -> io::Result<Self> {
        Self::open_worker(
            key,
            pds,
            client,
            scopes,
            "projects-policy-worker-v1",
            MAX_AGE,
        )
    }

    pub(super) fn open_worker_browser(
        key: PathBuf,
        pds: Url,
        client: &str,
        scopes: Vec<String>,
        owned_scopes: Vec<String>,
    ) -> io::Result<Self> {
        let mut store = Self::open_worker(
            key,
            pds,
            client,
            scopes,
            "projects-browser-worker-v1",
            HOSTED_BROWSER_MAX_AGE,
        )?;
        Arc::get_mut(&mut store.0)
            .expect("new browser store")
            .owned_browser_scopes = Some(owned_scopes);
        Ok(store)
    }

    fn open_worker(
        key: PathBuf,
        pds: Url,
        client: &str,
        scopes: Vec<String>,
        purpose: &str,
        max_age: u64,
    ) -> io::Result<Self> {
        let builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(5));
        #[cfg(test)]
        let builder = match TEST_POLICY_STORE.with(|proxy| proxy.borrow().clone()) {
            Some(proxy) => builder.proxy(reqwest::Proxy::http(proxy).map_err(io::Error::other)?),
            None => builder,
        };
        let backend = Backend::Worker {
            client: builder.build().map_err(io::Error::other)?,
        };
        let binding = serde_json::to_vec(&(purpose, pds.as_str(), client, &scopes))
            .map_err(io::Error::other)?;
        Ok(Self(Arc::new(Storage {
            backend,
            key: encryption_key(&key)?,
            pds,
            scopes,
            owned_browser_scopes: None,
            binding,
            max_age,
            operations: Mutex::new(()),
        })))
    }

    pub(super) fn connector_slot(
        key: PathBuf,
        pds: Url,
        upstream_client: &str,
        scopes: Vec<String>,
        binding: ConnectorBinding<'_>,
    ) -> io::Result<Slot> {
        if !opaque(binding.family) {
            return Err(io::Error::other("invalid Projects connector family"));
        }
        let mut store = Self::open_worker_policy(key, pds, upstream_client, scopes)?;
        let storage = Arc::get_mut(&mut store.0).expect("newly opened Projects store");
        storage.binding = serde_json::to_vec(&(
            "projects-connector-v1",
            &storage.binding,
            binding.client,
            binding.resource,
            binding.invitation,
        ))
        .map_err(io::Error::other)?;
        let id = URL_SAFE_NO_PAD.encode(fingerprint(binding.family));
        Ok(Slot {
            active_marker: None,
            storage: store.0,
            worker_endpoint: Some(format!(
                "http://projects-policy-store.internal/connector-session/{id}"
            )),
            worker_version: Default::default(),
            actor_pds: None,
            id,
        })
    }

    pub(super) fn is_worker(&self) -> bool {
        matches!(self.0.backend, Backend::Worker { .. })
    }

    #[cfg(test)]
    pub(super) fn with_test_owned_browser_scopes(mut self, scopes: Vec<String>) -> Self {
        let storage = Arc::get_mut(&mut self.0).expect("new browser store");
        storage.owned_browser_scopes = Some(scopes);
        storage.max_age = HOSTED_BROWSER_MAX_AGE;
        self
    }

    pub(super) fn owner_policy_slot(&self, space: &str, scoped: bool) -> Slot {
        let id = format!("policy-{}", URL_SAFE_NO_PAD.encode(fingerprint(space)));
        Slot {
            active_marker: None,
            storage: self.0.clone(),
            worker_endpoint: scoped.then(|| format!("{POLICY_ENDPOINT}/{id}")),
            worker_version: Default::default(),
            actor_pds: None,
            id,
        }
    }

    pub(super) fn slot(&self, cookie: &str) -> Option<Slot> {
        opaque(cookie).then(|| {
            let id = URL_SAFE_NO_PAD.encode(fingerprint(cookie));
            let worker_endpoint = matches!(self.0.backend, Backend::Worker { .. })
                .then(|| format!("http://projects-policy-store.internal/browser-session/{id}"));
            Slot {
                active_marker: None,
                storage: self.0.clone(),
                id,
                worker_endpoint,
                worker_version: Default::default(),
                actor_pds: None,
            }
        })
    }
}

impl Slot {
    #[cfg(test)]
    pub(super) async fn connector_expiry_for_test(&self) -> Option<u64> {
        self.read().await.unwrap().map(|record| record.expires)
    }

    /// Moves the connector's clocks back by `seconds`, as if it was granted
    /// and last refreshed that long ago. `legacy` drops the fields earlier
    /// releases didn't write.
    #[cfg(test)]
    pub(super) async fn age_connector_for_test(&self, seconds: u64, legacy: bool) {
        let mut record = self.read().await.unwrap().expect("fixture session");
        record.issued = Some(record.issued() - seconds);
        record.rotated = record.rotated.map(|at| at - seconds);
        record.expires -= seconds;
        if legacy {
            record.issued = None;
            record.previous_connector_secret = None;
            record.rotated = None;
        }
        self.write(record, true).await.unwrap();
    }

    /// Turns a published connector back into its staged, unpublished form.
    #[cfg(test)]
    pub(super) async fn unpublish_for_test(&self) {
        let mut record = self.read().await.unwrap().expect("fixture session");
        record.connector_secret = None;
        self.write(record, true).await.unwrap();
    }

    #[cfg(test)]
    pub(super) async fn connector_issued_for_test(&self) -> Option<u64> {
        self.read().await.unwrap().map(|record| record.issued())
    }

    #[cfg(test)]
    pub(super) async fn expire_for_test(&self) {
        let mut record = self.read().await.unwrap().expect("fixture session");
        record.expires = now();
        self.write(record, true).await.unwrap();
    }

    fn is_owned_browser_session(&self, session: &Session) -> bool {
        self.storage
            .owned_browser_scopes
            .as_ref()
            .is_some_and(|scopes| {
                crate::oauth_scopes::same_scopes(
                    scopes.iter().map(String::as_str),
                    session.token_set.scope.as_deref().unwrap_or_default(),
                    session.token_set.sub.as_str(),
                )
            })
    }

    /// A saved session exists but cannot be used with this release's client
    /// and scopes, so the person must approve access again.
    pub(super) async fn has_outdated_scopes(&self) -> bool {
        matches!(self.read().await, Err(error) if error.kind() == ErrorKind::InvalidData)
    }

    pub(super) async fn browser_identity(&self) -> io::Result<Option<(Did, bool)>> {
        Ok(self.read().await?.map(|record| {
            let owned = self.is_owned_browser_session(&record.session);
            (record.session.token_set.sub, owned)
        }))
    }

    /// The actor's PDS this session was bound to at sign-in, if it is not
    /// the configured PDS. Legacy and same-PDS sessions have none.
    pub(super) async fn bound_pds(&self) -> io::Result<Option<Url>> {
        Ok(self.read().await?.and_then(|record| record.pds()))
    }

    pub(super) fn max_age(&self) -> u64 {
        self.storage.max_age
    }

    fn path(&self, directory: &std::path::Path) -> PathBuf {
        directory.join(format!("{}.enc", self.id))
    }

    fn aad(&self) -> Vec<u8> {
        [self.storage.binding.as_slice(), self.id.as_bytes()].concat()
    }

    pub(super) async fn lock(&self) -> tokio::sync::MutexGuard<'_, ()> {
        if self.worker_endpoint.is_some() {
            // OAuth rotation must be serialized before contacting the PDS,
            // even when separate requests reconstruct the same workspace slot.
            const STRIPES: usize = 64;
            static POLICY_LOCKS: [Mutex<()>; STRIPES] = [const { Mutex::const_new(()) }; STRIPES];
            static CONNECTOR_LOCKS: [Mutex<()>; STRIPES] =
                [const { Mutex::const_new(()) }; STRIPES];
            // Connector restoration can run a policy read while holding its lock.
            let locks = if self.id.starts_with("policy-") {
                &POLICY_LOCKS
            } else {
                &CONNECTOR_LOCKS
            };
            let digest = fingerprint(&self.id);
            return locks[usize::from(digest[0]) % STRIPES].lock().await;
        }
        self.storage.operations.lock().await
    }

    pub(super) fn with_active_marker(mut self, marker: Option<ActiveMarker>) -> Self {
        self.active_marker = marker.map(Arc::new);
        self
    }

    /// Writes a connector record: on its own, or for a DCR client together
    /// with the client's active marker in one Worker storage transaction.
    async fn write_connector(&self, record: Record, replace: bool) -> io::Result<()> {
        match self.active_marker.clone() {
            Some(marker) => self.commit_with_marker(record, &marker).await,
            None => self.write(record, replace).await,
        }
    }

    /// Mirrors crate-planner #13: the grant (CAS on its If-Match) and the
    /// marker (CAS on its own If-Match, moved forward only) commit in one
    /// transaction, or neither does. The grant version is the one read just
    /// before under the slot lock. A lost marker race is retried; anything
    /// else, including a Worker without the route (404), is an error the
    /// caller reports as 503, and nothing was written.
    async fn commit_with_marker(&self, record: Record, marker: &ActiveMarker) -> io::Result<()> {
        let Backend::Worker { client } = &self.storage.backend else {
            return Err(io::Error::other("DCR markers need the Worker store"));
        };
        let bytes = serde_json::to_vec(&record).map_err(io::Error::other)?;
        let ciphertext = seal(&self.storage.key, &self.aad(), bytes)?;
        if ciphertext.len() > MAX_BYTES {
            return Err(io::Error::other("Projects connector session is too large"));
        }
        let grant_version = self.require_worker_version()?;
        let marker_url = format!("{STORE_ORIGIN}/dcr-client/{}", marker.id);
        for _ in 0..3 {
            let current = client
                .get(&marker_url)
                .send()
                .await
                .map_err(io::Error::other)?;
            if !matches!(current.status().as_u16(), 200 | 404) {
                return Err(io::Error::other("DCR marker read failed"));
            }
            let marker_version = current
                .headers()
                .get(reqwest::header::ETAG)
                .cloned()
                .ok_or_else(|| io::Error::other("missing DCR marker version"))?;
            let found = current.status().as_u16() == 200;
            let mut sealed = current.bytes().await.map_err(io::Error::other)?.to_vec();
            let previous = if found && sealed.len() <= 1024 {
                unseal(&marker.key, &marker.aad, &mut sealed)
                    .ok()
                    .and_then(|plain| serde_json::from_slice::<serde_json::Value>(plain).ok())
                    .and_then(|value| value["until"].as_u64())
            } else {
                None
            };
            let until = previous.unwrap_or(0).max(record.expires);
            let sealed = seal(
                &marker.key,
                &marker.aad,
                serde_json::to_vec(&serde_json::json!({ "until": until }))
                    .map_err(io::Error::other)?,
            )?;
            let response = client
                .put(format!("{STORE_ORIGIN}/connector-commit/{}", self.id))
                .header(reqwest::header::IF_MATCH, grant_version.clone())
                .header("content-type", "application/octet-stream")
                .header("x-dcr-marker-id", &marker.id)
                .header("x-dcr-marker-if-match", marker_version)
                .header("x-dcr-marker-until", until)
                .header("x-dcr-marker", URL_SAFE_NO_PAD.encode(sealed))
                .body(ciphertext.clone())
                .send()
                .await
                .map_err(ambiguous)?;
            // The Worker answers 4xx only before writing anything and 503
            // only after its transaction rolled back, but a 5xx may also come
            // from the platform after a commit, so any 5xx is ambiguous.
            match response.status().as_u16() {
                204 => return Ok(()),
                412 if response
                    .headers()
                    .get("x-conflict")
                    .is_some_and(|value| value == "marker") => {}
                status @ 500.. => return Err(ambiguous(format!("status {status}"))),
                _ => return Err(io::Error::other("Projects connector commit failed")),
            }
        }
        Err(io::Error::other(
            "Projects connector commit kept conflicting",
        ))
    }

    /// Binds sessions this slot saves to the PDS the actor's DID document
    /// named at sign-in. Restoring a session checks that PDS again.
    pub(super) fn with_actor_pds(mut self, pds: Url) -> Self {
        self.actor_pds = (pds != self.storage.pds).then_some(pds);
        self
    }

    fn validate(&self, session: &Session, subject: &Did, pds: Option<&Url>) -> io::Result<()> {
        let token = &session.token_set;
        let audience = Url::parse(&token.aud).ok();
        if &token.sub == subject
            // Sign-in pinned the issuer the PDS names; bsky.network PDSes name
            // the bsky.social entryway, so only the audience must be the PDS.
            && Url::parse(&token.iss).is_ok_and(|issuer| {
                issuer == self.storage.pds
                    || (issuer.path() == "/"
                        && crate_projects::net_guard::public_origin(issuer.as_str()).is_ok())
            })
            && audience.as_ref() == Some(pds.unwrap_or(&self.storage.pds))
            && (self.is_owned_browser_session(session)
                || crate::oauth_scopes::same_scopes(
                    self.storage.scopes.iter().map(String::as_str),
                    token.scope.as_deref().unwrap_or_default(),
                    subject.as_str(),
                ))
            && serde_json::to_value(&token.token_type).ok() == Some(serde_json::json!("DPoP"))
            && !token.access_token.is_empty()
            && token
                .refresh_token
                .as_ref()
                .is_some_and(|value| !value.is_empty())
        {
            Ok(())
        } else {
            eprintln!(
                "projects: refused a session for {}: issuer {:?}, audience {:?}, expected PDS {:?}",
                subject.as_str(),
                token.iss,
                token.aud,
                pds.unwrap_or(&self.storage.pds).as_str()
            );
            Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "invalid Projects browser grant",
            ))
        }
    }

    fn worker_version(&self) -> Option<reqwest::header::HeaderValue> {
        self.worker_version.lock().unwrap().clone()
    }

    fn is_browser_session(&self) -> bool {
        self.worker_endpoint
            .as_deref()
            .is_some_and(|endpoint| endpoint.contains("/browser-session/"))
    }

    fn diag_read(&self, status: Option<u16>, class: Class) {
        crate_projects::diag::record(Stage::PolicyRead, status, None, class, "policy store read");
    }

    fn diag_decode(&self) {
        let stage = if self.is_browser_session() {
            Stage::BrowserSessionDecode
        } else {
            Stage::PolicyDecode
        };
        crate_projects::diag::record(stage, None, None, Class::Decode, "sealed record");
    }

    fn worker_endpoint(&self) -> &str {
        self.worker_endpoint.as_deref().unwrap_or(POLICY_ENDPOINT)
    }

    async fn worker_read(&self, client: &reqwest::Client) -> io::Result<reqwest::Response> {
        let response = client
            .get(self.worker_endpoint())
            .send()
            .await
            .map_err(|error| {
                self.diag_read(None, Class::Network);
                io::Error::other(error)
            })?;
        if !matches!(response.status().as_u16(), 200 | 404) {
            self.diag_read(Some(response.status().as_u16()), Class::XrpcOther);
            return Err(io::Error::other("Projects policy store read failed"));
        }
        let tag = response
            .headers()
            .get(reqwest::header::ETAG)
            .cloned()
            .ok_or_else(|| io::Error::other("missing Projects policy store version"))?;
        *self.worker_version.lock().unwrap() = Some(tag);
        Ok(response)
    }

    pub(super) async fn prepare_policy_mutation(&self) -> io::Result<()> {
        if let Backend::Worker { client, .. } = &self.storage.backend {
            self.worker_read(client).await?;
        }
        Ok(())
    }

    fn require_worker_version(&self) -> io::Result<reqwest::header::HeaderValue> {
        self.worker_version()
            .ok_or_else(|| io::Error::other("missing Projects policy store version"))
    }

    async fn read(&self) -> io::Result<Option<Record>> {
        let mut ciphertext = match &self.storage.backend {
            Backend::Directory { path, .. } => match read_private(&self.path(path), MAX_BYTES) {
                Ok(value) => value,
                Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(error),
            },
            Backend::Worker { client, .. } => {
                let mut response = self.worker_read(client).await?;
                if response.status().as_u16() == 404 {
                    return Ok(None);
                }
                let mut bytes = Vec::new();
                while let Some(chunk) = response.chunk().await.map_err(io::Error::other)? {
                    if bytes.len() + chunk.len() > MAX_BYTES {
                        return Err(io::Error::other("Projects policy grant is too large"));
                    }
                    bytes.extend_from_slice(&chunk);
                }
                bytes
            }
        };
        // A grant sealed or scoped for another configuration (for example a
        // release that requests new scopes) is unusable rather than unavailable.
        let unusable = |error: io::Error| {
            self.diag_decode();
            io::Error::new(ErrorKind::InvalidData, error)
        };
        let plaintext =
            unseal(&self.storage.key, &self.aad(), &mut ciphertext).map_err(unusable)?;
        let record: Record =
            serde_json::from_slice(plaintext).map_err(|error| unusable(io::Error::other(error)))?;
        self.validate(
            &record.session,
            &record.session.token_set.sub,
            record.pds().as_ref(),
        )
        .map_err(unusable)?;
        if record.expires <= now() {
            self.remove().await?;
            return Ok(None);
        }
        Ok(Some(record))
    }

    async fn write(&self, record: Record, replace: bool) -> io::Result<()> {
        let bytes = serde_json::to_vec(&record).map_err(io::Error::other)?;
        let ciphertext = seal(&self.storage.key, &self.aad(), bytes)?;
        if ciphertext.len() > MAX_BYTES {
            return Err(io::Error::other("Projects browser session is too large"));
        }
        match &self.storage.backend {
            Backend::Directory { path, .. } => {
                atomic_private_write(&self.path(path), &ciphertext, replace)
            }
            Backend::Worker { client, .. } => {
                if !replace && self.worker_read(client).await?.status().is_success() {
                    return Err(io::Error::new(
                        ErrorKind::AlreadyExists,
                        "Projects session already exists",
                    ));
                }
                let response = client
                    .put(self.worker_endpoint())
                    .header(reqwest::header::IF_MATCH, self.require_worker_version()?)
                    .header("content-type", "application/octet-stream")
                    .body(ciphertext)
                    .send()
                    .await
                    .map_err(io::Error::other)?;
                if response.status().as_u16() != 204 {
                    return Err(io::Error::other("Projects policy store write failed"));
                }
                Ok(())
            }
        }
    }

    /// Saves a new connector session and returns its deadline (Unix seconds).
    /// Saves a new connector's upstream session unpublished: no connector
    /// secret, so no refresh token, revocation or `/mcp` grant can use it,
    /// and no DCR marker. Upstream restoration may update the session in
    /// place. [`Slot::publish_connector`] makes it a live grant. Returns its
    /// deadline.
    pub(super) async fn stage_connector(&self, session: Session, subject: &Did) -> io::Result<u64> {
        self.validate(&session, subject, self.actor_pds.as_ref())?;
        let worker = matches!(self.storage.backend, Backend::Worker { .. });
        if worker && self.read().await?.is_some() {
            return Err(io::Error::other("Projects connector family already exists"));
        }
        let now = now();
        let expires = connector_deadline(now, now, None);
        self.write(
            Record {
                expires,
                session,
                connector_secret: None,
                pds: self.actor_pds.as_ref().map(Url::to_string),
                issued: Some(now),
                previous_connector_secret: None,
                rotated: None,
            },
            worker,
        )
        .await?;
        Ok(expires)
    }

    /// Stage and publish at once (no restoration in between).
    #[cfg(test)]
    pub(super) async fn create_connector(
        &self,
        session: Session,
        subject: &Did,
        secret: &str,
    ) -> io::Result<u64> {
        if !opaque(secret) {
            return Err(io::Error::other("invalid Projects connector secret"));
        }
        let expires = self.stage_connector(session, subject).await?;
        self.publish_connector(secret).await?;
        Ok(expires)
    }

    /// The last fallible step of issuing a connector: binds `secret` to the
    /// staged session and, for a DCR client, commits it together with the
    /// client's active marker. Hold the slot lock.
    ///
    /// `Ok` means the grant is committed, including when the commit's reply
    /// was lost and a re-read shows it. On `Err` nothing usable was
    /// committed; the staged record is removed only by a CAS on the exact
    /// staged version, and left alone (unusable, expiring) if that can't be
    /// established. A marker is never removed.
    pub(super) async fn publish_connector(&self, secret: &str) -> io::Result<()> {
        if !opaque(secret) {
            return Err(io::Error::other("invalid Projects connector secret"));
        }
        let Some(mut record) = self
            .read()
            .await?
            .filter(|record| record.connector_secret.is_none() && record.issued.is_some())
        else {
            return Err(io::Error::other("Projects connector is not staged"));
        };
        let staged = self.worker_version();
        let published = fingerprint(secret);
        record.connector_secret = Some(published);
        let Err(error) = self.write_connector(record, true).await else {
            return Ok(());
        };
        let unknown = is_ambiguous(&error);
        match self.read().await {
            Ok(Some(record)) if record.connector_secret == Some(published) => {
                eprintln!("projects: a connector commit's reply was lost; it had committed");
                Ok(())
            }
            Ok(Some(record))
                if record.connector_secret.is_none() && self.worker_version() == staged =>
            {
                // `remove` is a CAS on the version just read, the staged one.
                let _ = self.remove().await;
                Err(error)
            }
            Ok(_) => Err(error),
            Err(_) if unknown => Err(error),
            Err(_) => {
                // Definitely not committed: CAS on the staged version.
                *self.worker_version.lock().unwrap() = staged;
                let _ = self.remove().await;
                Err(error)
            }
        }
    }

    /// Removes this connector's session only while it is still unpublished,
    /// by a CAS on the version read here; a published grant is never removed.
    pub(super) async fn discard_staged(&self) -> io::Result<()> {
        match self.read().await? {
            Some(record) if record.connector_secret.is_none() => self.remove().await,
            _ => Ok(()),
        }
    }

    // Hold the slot lock across proof validation, upstream restoration, and rotation.
    pub(super) async fn connector_subject(&self, secret: &str) -> io::Result<Option<Did>> {
        Ok(self
            .read()
            .await?
            .filter(|record| record.matches_connector_secret(secret))
            .map(|record| record.session.token_set.sub))
    }

    /// Classifies a presented refresh secret. Hold the slot lock.
    pub(super) async fn connector_secret(&self, secret: &str) -> io::Result<ConnectorSecret> {
        Ok(self
            .read()
            .await?
            .map_or(ConnectorSecret::Unknown, |record| {
                record.connector_secret(secret, now())
            }))
    }

    /// Replaces the refresh secret, returning the session's new deadline
    /// (Unix seconds), or `None` when `secret` is not the current one.
    pub(super) async fn rotate_connector(
        &self,
        secret: &str,
        replacement: &str,
    ) -> io::Result<Option<u64>> {
        if !opaque(replacement) || secret == replacement {
            return Err(io::Error::other(
                "invalid Projects connector replacement secret",
            ));
        }
        let Some(mut record) = self
            .read()
            .await?
            .filter(|record| record.matches_connector_secret(secret))
        else {
            return Ok(None);
        };
        let now = now();
        record.issued = Some(record.issued());
        record.previous_connector_secret = record.connector_secret;
        record.rotated = Some(now);
        let rotated = fingerprint(replacement);
        record.connector_secret = Some(rotated);
        record.expires = connector_deadline(now, record.issued(), None);
        let expires = record.expires;
        let Err(error) = self.write_connector(record, true).await else {
            return Ok(Some(expires));
        };
        // The reply may be lost after the rotation committed. Then the old
        // secret is spent, so report success and let the caller hand out
        // the new tokens it already holds; otherwise nothing changed.
        match self.read().await {
            Ok(Some(record)) if record.connector_secret == Some(rotated) => {
                eprintln!("projects: a connector rotation's reply was lost; it had committed");
                Ok(Some(record.expires))
            }
            _ => Err(error),
        }
    }

    pub(super) async fn revoke_connector(&self, secret: &str) -> io::Result<bool> {
        let _lock = self.lock().await;
        if self.connector_subject(secret).await?.is_none() {
            return Ok(false);
        }
        self.remove().await?;
        Ok(true)
    }

    pub(super) async fn create(&self, session: Session, subject: &Did) -> io::Result<()> {
        self.validate(&session, subject, self.actor_pds.as_ref())?;
        self.write(
            Record {
                expires: now() + self.max_age(),
                session,
                connector_secret: None,
                pds: self.actor_pds.as_ref().map(Url::to_string),
                issued: None,
                previous_connector_secret: None,
                rotated: None,
            },
            false,
        )
        .await
    }

    pub(super) async fn replace(&self, session: Session, subject: &Did) -> io::Result<()> {
        self.validate(&session, subject, self.actor_pds.as_ref())?;
        self.write(
            Record {
                expires: now() + self.max_age(),
                session,
                connector_secret: None,
                pds: self.actor_pds.as_ref().map(Url::to_string),
                issued: None,
                previous_connector_secret: None,
                rotated: None,
            },
            true,
        )
        .await
    }

    pub(super) async fn subject(&self) -> io::Result<Option<Did>> {
        Ok(self
            .read()
            .await?
            .map(|record| record.session.token_set.sub))
    }

    pub(super) async fn remove_browser(&self) -> io::Result<()> {
        if let Backend::Worker { client, .. } = &self.storage.backend
            && self.worker_read(client).await?.status().as_u16() == 404
        {
            return Ok(());
        }
        self.remove().await
    }

    pub(super) async fn remove(&self) -> io::Result<()> {
        match &self.storage.backend {
            Backend::Directory { path, .. } => match fs::remove_file(self.path(path)) {
                Ok(()) => fs::File::open(path)?.sync_all(),
                Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error),
            },
            Backend::Worker { client, .. } => {
                let response = client
                    .delete(self.worker_endpoint())
                    .header(reqwest::header::IF_MATCH, self.require_worker_version()?)
                    .send()
                    .await
                    .map_err(io::Error::other)?;
                if response.status().as_u16() != 204 {
                    return Err(io::Error::other("Projects policy store removal failed"));
                }
                Ok(())
            }
        }
    }
}

impl Store<Did, Session> for Slot {
    type Error = io::Error;

    async fn get(&self, key: &Did) -> io::Result<Option<Session>> {
        Ok(self
            .read()
            .await?
            .filter(|record| record.session.token_set.sub == *key)
            .map(|record| record.session))
    }

    async fn set(&self, key: Did, session: Session) -> io::Result<()> {
        let expected_version = self.worker_version();
        let Some(record) = self.read().await?.filter(|record| {
            record.session.token_set.sub == key
                && self.is_owned_browser_session(&record.session)
                    == self.is_owned_browser_session(&session)
        }) else {
            return Err(io::Error::other(
                "Projects browser session expired or signed out",
            ));
        };
        self.validate(&session, &key, record.pds().as_ref())?;
        if self.worker_version() != expected_version {
            return Err(io::Error::other(
                "Projects policy grant changed during refresh",
            ));
        }
        self.write(Record { session, ..record }, true).await
    }

    async fn del(&self, key: &Did) -> io::Result<()> {
        let expected_version = self.worker_version();
        if self.subject().await?.as_ref() == Some(key) && self.worker_version() == expected_version
        {
            self.remove().await?;
        }
        Ok(())
    }

    async fn clear(&self) -> io::Result<()> {
        self.remove().await
    }
}

impl SessionStore for Slot {}
