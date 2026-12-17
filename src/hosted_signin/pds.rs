use std::{
    convert::Infallible,
    fs::{self, File},
    io::Read,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use atrium_api::{
    agent::SessionManager,
    types::string::{Did, Handle},
};
use atrium_common::{resolver::Resolver, store::Store};
use atrium_identity::{
    did::{CommonDidResolver, CommonDidResolverConfig, DEFAULT_PLC_DIRECTORY_URL},
    handle::{WellKnownHandleResolver, WellKnownHandleResolverConfig},
};
use atrium_oauth::{
    AtprotoClientMetadata, AuthMethod, AuthorizeOptions, GrantType, KnownScope, OAuthClient,
    OAuthClientConfig, OAuthResolverConfig, OAuthSession, Scope,
    store::{
        session::{MemorySessionStore, Session, SessionStore},
        state::{InternalStateData, StateStore},
    },
};
use atrium_xrpc::{HttpClient, XrpcClient};
use base64::Engine as _;
use serde_json::{Value, json};
use url::Url;

use crate::{dev_cli::HttpsClient, hosted::endpoint};

use super::{
    AT_CLIENT, CALLBACK, LoginResult, Upstream, UpstreamFlow, VerifiedLogin, private, weekly,
};

// Each OAuth client is used for exactly one upstream transaction.
#[derive(Clone, Default)]
struct TransactionState(Arc<tokio::sync::Mutex<Option<(String, InternalStateData)>>>);

impl Store<String, InternalStateData> for TransactionState {
    type Error = Infallible;

    async fn get(&self, key: &String) -> Result<Option<InternalStateData>, Self::Error> {
        Ok(self
            .0
            .lock()
            .await
            .as_ref()
            .filter(|(stored, _)| stored == key)
            .map(|(_, value)| value.clone()))
    }

    async fn set(&self, key: String, value: InternalStateData) -> Result<(), Self::Error> {
        *self.0.lock().await = Some((key, value));
        Ok(())
    }

    async fn del(&self, key: &String) -> Result<(), Self::Error> {
        let mut state = self.0.lock().await;
        if state.as_ref().is_some_and(|(stored, _)| stored == key) {
            state.take();
        }
        Ok(())
    }

    async fn clear(&self) -> Result<(), Self::Error> {
        self.0.lock().await.take();
        Ok(())
    }
}

impl StateStore for TransactionState {}

#[derive(Clone)]
enum AccountSelection {
    Invited(Arc<std::collections::BTreeSet<String>>),
    Open,
}

#[derive(Clone)]
pub(crate) struct PdsLogin<T = HttpsClient> {
    transport: T,
    plc: Url,
    pds: Url,
    did: Did,
    metadata: AtprotoClientMetadata,
    key: jose_jwk::Jwk,
    public_metadata: Value,
    goal_config: Option<private::GoalConfig>,
    weekly_config: Option<weekly::WeeklyConfig>,
    setup_scope: Option<String>,
    weekly_accounts: Option<AccountSelection>,
    rhythms: bool,
    rhythm_agent: bool,
    browser_store: Option<Arc<BrowserStore>>,
    /// Projects members may sign in from any public PDS named by their DID document.
    open_members: bool,
}

pub(super) fn plc_did(did: &str) -> Result<Did, String> {
    let did = Did::new(did.to_owned()).map_err(|_| "invalid account DID")?;
    if !did.as_str().strip_prefix("did:plc:").is_some_and(|part| {
        part.len() == 24
            && part
                .bytes()
                .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
    }) {
        return Err("Planner requires a PLC account DID".into());
    }
    Ok(did)
}

impl PdsLogin {
    pub(crate) fn new(issuer: &str, did: &str, pds: &str, key_path: &str) -> Result<Self, String> {
        let key = File::open(key_path).map_err(|_| "could not read login signing key")?;
        Self::with_signing_key(issuer, did, pds, key)
    }

    pub(crate) fn new_private(
        issuer: &str,
        did: &str,
        pds: &str,
        key_path: &str,
    ) -> Result<Self, String> {
        let key = crate::backup_job::storage::private_file(Path::new(key_path))
            .map_err(|_| "could not open a private signing key owned by the process")?;
        Self::with_signing_key(issuer, did, pds, key)
    }

    /// Let Projects members sign in from their own PDS. The configured PDS
    /// and PLC directory stay pinned; other hosts must be public HTTPS origins.
    pub(super) fn with_public_members(mut self) -> Result<Self, String> {
        self.transport = HttpsClient::pinned_with_public_members(&self.pds, &self.plc)?;
        self.open_members = true;
        Ok(self)
    }

    pub(super) fn with_projects_plc(
        mut self,
        directory: Url,
        capability: Option<&str>,
    ) -> Result<Self, String> {
        self.transport = HttpsClient::pinned(&self.pds, &directory)?;
        if let Some(capability) = capability {
            self.transport = self.transport.with_projects_ingress(capability)?;
        }
        self.plc = directory;
        Ok(self)
    }

    fn with_signing_key(
        issuer: &str,
        did: &str,
        pds: &str,
        key_file: File,
    ) -> Result<Self, String> {
        let pds = endpoint(pds)?;
        if pds.path() != "/" {
            return Err("expected a bare HTTPS login PDS origin".into());
        }
        let did = plc_did(did)?;
        let plc = Url::parse(DEFAULT_PLC_DIRECTORY_URL).expect("valid PLC directory");
        let transport = HttpsClient::pinned(&pds, &plc)?;

        let mut encoded = Vec::new();
        key_file
            .take(8193)
            .read_to_end(&mut encoded)
            .map_err(|_| "could not read login signing key")?;
        if encoded.len() > 8192 {
            return Err("login signing key file exceeds 8 KiB".into());
        }
        let fields: Value =
            serde_json::from_slice(&encoded).map_err(|_| "invalid login signing JWK")?;
        let key: jose_jwk::Jwk =
            serde_json::from_value(fields.clone()).map_err(|_| "invalid login signing JWK")?;
        if fields["kty"] != "EC"
            || fields["crv"] != "P-256"
            || ["kid", "d", "x", "y"]
                .iter()
                .any(|field| fields[*field].as_str().is_none_or(str::is_empty))
        {
            return Err("login signing JWK must be a private P-256 key with a key ID".into());
        }
        let client_id = format!("{issuer}{AT_CLIENT}");
        let redirect_uri = format!("{issuer}{CALLBACK}");
        let public_metadata = json!({
            "client_id":client_id,"client_uri":issuer,"client_name":"Planner preview sign-in",
            "application_type":"web","redirect_uris":[redirect_uri],"grant_types":["authorization_code"],
            "response_types":["code"],"scope":"atproto","token_endpoint_auth_method":"private_key_jwt",
            "token_endpoint_auth_signing_alg":"ES256","dpop_bound_access_tokens":true,
            "jwks":{"keys":[{"kty":"EC","crv":"P-256","kid":fields["kid"],"x":fields["x"],"y":fields["y"],"alg":"ES256"}]}
        });
        Ok(Self {
            transport,
            plc,
            pds,
            did,
            key,
            public_metadata,
            goal_config: None,
            weekly_config: None,
            setup_scope: None,
            weekly_accounts: None,
            rhythms: false,
            rhythm_agent: false,
            browser_store: None,
            open_members: false,
            metadata: AtprotoClientMetadata {
                client_id,
                client_uri: Some(issuer.to_owned()),
                redirect_uris: vec![redirect_uri],
                token_endpoint_auth_method: AuthMethod::PrivateKeyJwt,
                grant_types: vec![GrantType::AuthorizationCode],
                scopes: vec![Scope::Known(KnownScope::Atproto)],
                jwks_uri: None,
                token_endpoint_auth_signing_alg: Some("ES256".into()),
            },
        })
    }
}

use crate::backup_job::{
    Role,
    storage::{self, Binding, GrantStore},
};

struct BrowserStore {
    directory: PathBuf,
    key: PathBuf,
    _lock: File,
    #[cfg(test)]
    clock_offset: Arc<std::sync::atomic::AtomicU64>,
}

fn browser_slot(token: &str) -> String {
    super::URL_SAFE_NO_PAD.encode(super::fingerprint(token))
}

fn unix_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl BrowserStore {
    fn now(&self) -> u64 {
        let now = unix_seconds();
        #[cfg(test)]
        let now = now + self.clock_offset.load(Ordering::Relaxed);
        now
    }

    fn remove_expired_slots(&self) -> std::io::Result<()> {
        let now = self.now();
        for entry in fs::read_dir(&self.directory)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(slot) = name.to_str().filter(|slot| super::opaque(slot)) else {
                continue;
            };
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let Ok(marker) = storage::read_private(&entry.path().join("owner"), 128) else {
                continue;
            };
            let expires = std::str::from_utf8(&marker)
                .ok()
                .and_then(|marker| marker.split_once('\n'))
                .and_then(|(expires, _)| expires.parse::<u64>().ok());
            if expires.is_some_and(|expires| expires <= now) {
                self.remove_slot(slot)?;
            }
        }
        Ok(())
    }

    fn remove_slot(&self, slot: &str) -> std::io::Result<()> {
        fs::remove_dir_all(self.directory.join(slot))?;
        File::open(&self.directory)?.sync_all()
    }
}

impl<T> PdsLogin<T> {
    pub(super) fn with_browser_store(
        mut self,
        directory: &Path,
        key: &Path,
    ) -> Result<Self, String> {
        storage::encryption_key(key).map_err(|_| "invalid browser store encryption key")?;
        let lock =
            storage::lock_directory(directory).map_err(|_| "could not lock browser store")?;
        let store = BrowserStore {
            directory: directory.to_owned(),
            key: key.to_owned(),
            _lock: lock,
            #[cfg(test)]
            clock_offset: Default::default(),
        };
        store
            .remove_expired_slots()
            .map_err(|_| "could not clean expired browser sessions")?;
        self.browser_store = Some(Arc::new(store));
        Ok(self)
    }

    #[cfg(test)]
    pub(super) fn with_browser_clock(mut self, clock: Arc<std::sync::atomic::AtomicU64>) -> Self {
        Arc::get_mut(
            self.browser_store
                .as_mut()
                .expect("browser store configured"),
        )
        .expect("browser store uniquely owned")
        .clock_offset = clock;
        self
    }

    fn weekly_browser_client(&mut self) -> Result<(), ()>
    where
        T: HttpClient + Clone + Send + Sync + 'static,
    {
        let metadata = self.weekly_browser_metadata().ok_or(())?;
        self.metadata.client_id = metadata["client_id"].as_str().ok_or(())?.into();
        if self.rhythm_agent {
            let scope = self
                .weekly_config
                .as_ref()
                .ok_or(())?
                .reflection_scope()
                .map_err(|_| ())?;
            self.metadata.scopes = std::iter::once(Scope::Known(KnownScope::Atproto))
                .chain(
                    scope
                        .split_whitespace()
                        .map(|scope| Scope::Unknown(scope.into())),
                )
                .collect();
            self.rhythm_agent = false;
        }
        if self.browser_store.is_some() {
            self.metadata.grant_types.push(GrantType::RefreshToken);
        }
        Ok(())
    }

    fn browser_binding(&self, did: Did, space: String, slot: &str, expires: u64) -> Binding {
        Binding {
            did,
            client: self.metadata.client_id.clone(),
            pds: self.pds.to_string(),
            space,
            role: Role::Browser,
            scopes: self
                .metadata
                .scopes
                .iter()
                .map(|scope| scope.as_ref().to_owned())
                .collect(),
            browser_slot: Some(format!("{slot}:{expires}")),
        }
    }
}

// Atrium 0.2 retains the previous subject when constructing a refreshed
// TokenSet. Check an explicit response subject before handing it to Atrium.
#[derive(Clone)]
struct RecoveryTransport<T> {
    inner: T,
    did: Did,
    browser: Option<super::projects_sessions::Slot>,
    revoked: Option<Arc<AtomicBool>>,
    /// Set when the upstream proved unreachable or failing (a transport
    /// error, a 5xx, or a refresh refused only for a DPoP nonce), and cleared
    /// by a successful refresh, so callers can tell an outage from a lost
    /// grant.
    outage: Option<Arc<AtomicBool>>,
}

impl<T> RecoveryTransport<T> {
    fn mark_outage(&self, down: bool) {
        if let Some(outage) = &self.outage {
            outage.store(down, Ordering::Release);
        }
    }
}

#[derive(serde::Deserialize)]
struct RefreshSubject {
    #[serde(default, deserialize_with = "present_subject")]
    sub: Option<String>,
}

fn present_subject<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Option<String>, D::Error> {
    <String as serde::Deserialize>::deserialize(de).map(Some)
}

impl<T: HttpClient + Sync> HttpClient for RecoveryTransport<T> {
    async fn send_http(
        &self,
        request: atrium_xrpc::http::Request<Vec<u8>>,
    ) -> Result<atrium_xrpc::http::Response<Vec<u8>>, Box<dyn std::error::Error + Send + Sync>>
    {
        let refresh = request.method() == atrium_xrpc::http::Method::POST
            && request
                .headers()
                .get(atrium_xrpc::http::header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.split(';').next())
                == Some("application/x-www-form-urlencoded")
            && url::form_urlencoded::parse(request.body())
                .any(|(key, value)| key == "grant_type" && value == "refresh_token");
        let response = match self.inner.send_http(request).await {
            Ok(response) => response,
            Err(error) => {
                self.mark_outage(true);
                return Err(error);
            }
        };
        if response.status().is_server_error() {
            self.mark_outage(true);
        }
        if refresh
            && response.status().as_u16() == 400
            && serde_json::from_slice::<Value>(response.body())
                .ok()
                .is_some_and(|body| body["error"] == "use_dpop_nonce")
        {
            self.mark_outage(true);
        }
        if refresh
            && !response.status().is_success()
            && serde_json::from_slice::<Value>(response.body())
                .ok()
                .is_some_and(|body| body["error"] == "invalid_grant")
        {
            if let Some(slot) = &self.browser {
                slot.remove().await?;
            }
            if let Some(revoked) = &self.revoked {
                revoked.store(true, Ordering::Release);
            }
        }
        if refresh && response.status().is_success() {
            self.mark_outage(false);
            let subject: RefreshSubject = serde_json::from_slice(response.body())
                .map_err(|_| std::io::Error::other("invalid recovery refresh response subject"))?;
            if subject
                .sub
                .as_deref()
                .is_some_and(|sub| sub != self.did.as_str())
            {
                return Err(
                    std::io::Error::other("recovery refresh response targets another DID").into(),
                );
            }
        }
        Ok(response)
    }
}

type JobClient<T> = OAuthClient<
    TransactionState,
    GrantStore,
    CommonDidResolver<RecoveryTransport<T>>,
    WellKnownHandleResolver<RecoveryTransport<T>>,
    RecoveryTransport<T>,
>;

impl PdsLogin {
    pub(crate) fn configure_job(&mut self, scopes: &[String]) {
        self.metadata.scopes = scopes
            .iter()
            .map(|scope| {
                if scope == "atproto" {
                    Scope::Known(KnownScope::Atproto)
                } else {
                    Scope::Unknown(scope.clone())
                }
            })
            .collect();
        self.metadata.grant_types.push(GrantType::RefreshToken);
        self.public_metadata["scope"] = json!(scopes.join(" "));
        self.public_metadata["grant_types"] = json!(["authorization_code", "refresh_token"]);
        self.public_metadata["client_name"] = json!("Planner scheduled recovery");
    }
}

impl<T: HttpClient + Clone + Send + Sync + 'static> PdsLogin<T> {
    pub(crate) fn job_metadata(&self) -> &Value {
        &self.public_metadata
    }

    async fn job_client(
        self,
        sessions: GrantStore,
        transaction: TransactionState,
        revoked: Option<Arc<AtomicBool>>,
    ) -> Result<(JobClient<T>, Did, Url), String> {
        sessions
            .check_client(
                &self.did,
                &self.pds,
                &self.metadata.client_id,
                self.metadata.scopes.iter().map(AsRef::as_ref),
            )
            .map_err(|_| "configured OAuth client does not match the recovery profile")?;
        let transport = RecoveryTransport {
            inner: self.transport,
            did: self.did.clone(),
            browser: None,
            revoked,
            outage: None,
        };
        let http = Arc::new(transport.clone());
        let resolver = CommonDidResolver::new(CommonDidResolverConfig {
            plc_directory_url: self.plc.to_string(),
            http_client: http.clone(),
        });
        let doc = resolver
            .resolve(&self.did)
            .await
            .map_err(|_| "could not resolve the configured DID")?;
        if doc.id != self.did.as_str()
            || doc
                .get_pds_endpoint()
                .and_then(|uri| Url::parse(&uri).ok())
                .as_ref()
                != Some(&self.pds)
        {
            return Err("configured DID no longer resolves to the pinned PDS".into());
        }
        let client = OAuthClient::new(OAuthClientConfig {
            http_client: transport,
            client_metadata: self.metadata,
            keys: Some(vec![self.key]),
            resolver: OAuthResolverConfig {
                did_resolver: resolver,
                handle_resolver: WellKnownHandleResolver::new(WellKnownHandleResolverConfig {
                    http_client: http,
                }),
                authorization_server_metadata: Default::default(),
                protected_resource_metadata: Default::default(),
            },
            state_store: transaction,
            session_store: sessions,
        })
        .map_err(|_| "could not initialize the scheduled OAuth client")?;
        Ok((client, self.did, self.pds))
    }

    pub(crate) async fn resume_job(
        self,
        sessions: GrantStore,
    ) -> Result<impl XrpcClient + Sync + use<T>, String> {
        self.resume_grant(sessions, None).await
    }

    async fn resume_grant(
        self,
        sessions: GrantStore,
        revoked: Option<Arc<AtomicBool>>,
    ) -> Result<impl XrpcClient + Sync + use<T>, String> {
        let (client, did, pds) = self
            .job_client(sessions, TransactionState::default(), revoked)
            .await?;
        let session = client
            .restore(&did)
            .await
            .map_err(|_| "could not resume the approved job grant")?;
        if session.did().await.as_ref() != Some(&did)
            || Url::parse(&session.base_uri()).ok().as_ref() != Some(&pds)
        {
            return Err("resumed job grant targets another DID or PDS".into());
        }
        Ok(session)
    }

    pub(crate) async fn enroll_job(self, sessions: GrantStore, port: u16) -> Result<(), String> {
        use tokio::io::AsyncWriteExt as _;
        let scopes = self.metadata.scopes.clone();
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .map_err(|_| "could not bind the loopback enrollment callback")?;
        let transaction = TransactionState::default();
        let (client, did, pds) = self.job_client(sessions, transaction.clone(), None).await?;
        let authorize = client
            .authorize(
                did.as_str(),
                AuthorizeOptions {
                    scopes,
                    ..Default::default()
                },
            )
            .await
            .map_err(|_| "could not start job enrollment")?;
        let target = Url::parse(&authorize).map_err(|_| "invalid enrollment URL")?;
        if target.origin() != pds.origin()
            || !target.username().is_empty()
            || target.password().is_some()
        {
            return Err("job authorization must stay on its pinned PDS".into());
        }
        let (state, issuer) = transaction
            .0
            .lock()
            .await
            .as_ref()
            .map(|(state, payload)| (state.clone(), payload.iss.clone()))
            .ok_or("job state is missing")?;
        if Url::parse(&issuer).ok().as_ref() != Some(&pds) {
            return Err("job OAuth issuer differs from its pinned PDS".into());
        }
        eprintln!("Open this URL to approve the scheduled grant:\n{authorize}");
        let (params, mut socket) = tokio::time::timeout(
            std::time::Duration::from_secs(300),
            wait_for_job_callback(&listener, &state, &issuer),
        )
        .await
        .map_err(|_| "scheduled OAuth callback timed out")??;
        let (session, _) = tokio::spawn(async move { client.callback(params).await })
            .await
            .map_err(|_| "scheduled OAuth callback failed")?
            .map_err(|_| "scheduled OAuth callback failed")?;
        if session.did().await.as_ref() != Some(&did)
            || Url::parse(&session.base_uri()).ok().as_ref() != Some(&pds)
        {
            return Err("enrolled job grant targets another DID or PDS".into());
        }
        let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nGrant enrolled. Return to the terminal.").await;
        Ok(())
    }
}

async fn wait_for_job_callback(
    listener: &tokio::net::TcpListener,
    state: &str,
    issuer: &str,
) -> Result<(atrium_oauth::CallbackParams, tokio::net::TcpStream), String> {
    use tokio::io::AsyncWriteExt as _;
    loop {
        let (params, mut socket) = crate::dev_cli::wait_for_callback(listener, CALLBACK).await?;
        if params.state.as_deref() == Some(state) && params.iss.as_deref() == Some(issuer) {
            return Ok((params, socket));
        }
        let _ = socket
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            )
            .await;
    }
}

pub(super) struct SelectedHandle {
    handle: Option<Handle>,
    did: Did,
}

impl Resolver for SelectedHandle {
    type Input = Handle;
    type Output = Did;
    type Error = atrium_identity::Error;

    async fn resolve(&self, handle: &Handle) -> Result<Did, Self::Error> {
        if self.handle.as_ref() == Some(handle) {
            Ok(self.did.clone())
        } else {
            Err(atrium_identity::Error::AtIdentifier(handle.as_str().into()))
        }
    }
}

type PdsSession<T, S> = OAuthSession<T, CommonDidResolver<T>, SelectedHandle, S>;

type FinishSession<T, S> =
    Box<dyn FnOnce(atrium_oauth::CallbackParams) -> LoginResult<(String, PdsSession<T, S>)> + Send>;

pub(super) struct PdsTransaction<
    T: HttpClient + Send + Sync + 'static,
    S: SessionStore + Send + Sync + 'static = MemorySessionStore,
> {
    pub(super) authorize: String,
    pub(super) state: String,
    pub(super) issuer: String,
    /// The PDS the account's DID document names.
    pub(super) pds: Url,
    pub(super) sessions: S,
    pub(super) finish: FinishSession<T, S>,
}

impl<T: HttpClient + Clone + Send + Sync + 'static> PdsLogin<T> {
    #[cfg(test)]
    pub(super) fn open_members_for_test(mut self) -> Self {
        self.open_members = true;
        self
    }

    #[cfg(test)]
    pub(super) fn accepts_member_pds(&self, endpoint: &str) -> bool {
        self.member_origin(Some(endpoint.to_owned())).is_ok()
    }

    /// The PDS a member's DID document names, when this login accepts it.
    fn member_origin(&self, endpoint: Option<String>) -> Result<Url, ()> {
        let origin = endpoint.and_then(|uri| Url::parse(&uri).ok()).ok_or(())?;
        if origin == self.pds {
            return Ok(origin);
        }
        if self.open_members && crate_projects::net_guard::public_origin(origin.as_str()).is_ok() {
            return Ok(origin);
        }
        Err(())
    }

    async fn resolved_member_origin(
        &self,
        did: &Did,
        outage: Option<Arc<AtomicBool>>,
    ) -> Result<Url, ()> {
        let resolver = CommonDidResolver::new(CommonDidResolverConfig {
            plc_directory_url: self.plc.to_string(),
            http_client: Arc::new(RecoveryTransport {
                inner: self.transport.clone(),
                did: did.clone(),
                browser: None,
                revoked: None,
                outage,
            }),
        });
        let doc = resolver.resolve(did).await.map_err(|_| ())?;
        if doc.id != did.as_str() {
            return Err(());
        }
        self.member_origin(doc.get_pds_endpoint())
    }

    pub(super) async fn restore_projects(
        self,
        slot: super::projects_sessions::Slot,
        did: Did,
    ) -> Result<impl XrpcClient + Sync + use<T>, ()> {
        self.restore_projects_watched(slot, did, Default::default(), Default::default())
            .await
    }

    /// [`Self::restore_projects`], setting `outage` whenever the upstream
    /// (PLC, PDS or its authorization server) fails transiently, during the
    /// restore or any later call on the session, and `revoked` when an
    /// upstream refresh is refused with `invalid_grant` (which also removes
    /// the saved session).
    pub(super) async fn restore_projects_watched(
        self,
        slot: super::projects_sessions::Slot,
        did: Did,
        outage: Arc<AtomicBool>,
        revoked: Arc<AtomicBool>,
    ) -> Result<impl XrpcClient + Sync + use<T>, ()> {
        let expected = if self.open_members {
            Some(
                self.resolved_member_origin(&did, Some(outage.clone()))
                    .await?,
            )
        } else {
            None
        };
        let transport = RecoveryTransport {
            inner: self.transport,
            did: did.clone(),
            browser: Some(slot.clone()),
            revoked: Some(revoked),
            outage: Some(outage),
        };
        let http = Arc::new(transport.clone());
        let client = OAuthClient::new(OAuthClientConfig {
            http_client: transport,
            client_metadata: self.metadata,
            keys: Some(vec![self.key]),
            resolver: OAuthResolverConfig {
                did_resolver: CommonDidResolver::new(CommonDidResolverConfig {
                    plc_directory_url: self.plc.to_string(),
                    http_client: http,
                }),
                handle_resolver: SelectedHandle {
                    handle: None,
                    did: did.clone(),
                },
                authorization_server_metadata: Default::default(),
                protected_resource_metadata: Default::default(),
            },
            state_store: TransactionState::default(),
            session_store: slot,
        })
        .map_err(|_| ())?;
        let session = client.restore(&did).await.map_err(|_| ())?;
        let base = Url::parse(&session.base_uri()).map_err(|_| ())?;
        if session.did().await.as_ref() != Some(&did) {
            return Err(());
        }
        if base != self.pds && Some(&base) != expected.as_ref() {
            return Err(());
        }
        Ok(session)
    }

    pub(super) async fn begin_session(self) -> Result<PdsTransaction<T>, ()> {
        self.begin_session_with_store(MemorySessionStore::default(), false)
            .await
    }

    pub(super) async fn begin_projects_session(self) -> Result<PdsTransaction<T>, ()> {
        self.begin_session_with_store(MemorySessionStore::default(), true)
            .await
    }

    async fn begin_session_with_store<S>(
        mut self,
        sessions: S,
        use_handle: bool,
    ) -> Result<PdsTransaction<T, S>, ()>
    where
        S: SessionStore + Clone + Send + Sync + 'static,
        S::Error: Send + Sync + 'static,
    {
        let http = Arc::new(self.transport.clone());
        let resolver = CommonDidResolver::new(CommonDidResolverConfig {
            plc_directory_url: self.plc.to_string(),
            http_client: http.clone(),
        });
        let doc = resolver.resolve(&self.did).await.map_err(|_| ())?;
        if doc.id != self.did.as_str() {
            return Err(());
        }
        // A member on another PDS is checked against that PDS from here on.
        self.pds = self.member_origin(doc.get_pds_endpoint())?;
        let authority = self.authorization_server().await.map_err(|problem| {
            eprintln!(
                "projects: sign-in for {} couldn't find {}'s authorization server: {problem}",
                self.did.as_str(),
                self.pds
            );
        })?;
        let mut handle = None;
        if use_handle {
            for alias in doc.also_known_as.iter().flatten() {
                let Some(candidate) = alias
                    .strip_prefix("at://")
                    .and_then(|name| Handle::new(name.to_owned()).ok())
                else {
                    continue;
                };
                if self.resolve_handle(&candidate).await.as_ref() == Ok(&self.did) {
                    handle = Some(candidate);
                    break;
                }
            }
        }
        let login_hint = handle
            .as_ref()
            .map_or(self.did.as_str(), Handle::as_str)
            .to_owned();
        // Each transaction owns its own state and session stores, so concurrent
        // logins cannot overwrite each other and expired transactions drop both.
        let transaction = TransactionState::default();
        let scopes = self.metadata.scopes.clone();
        let client = OAuthClient::new(OAuthClientConfig {
            http_client: self.transport,
            client_metadata: self.metadata,
            keys: Some(vec![self.key]),
            resolver: OAuthResolverConfig {
                did_resolver: resolver,
                handle_resolver: SelectedHandle {
                    handle,
                    did: self.did.clone(),
                },
                authorization_server_metadata: Default::default(),
                protected_resource_metadata: Default::default(),
            },
            state_store: transaction.clone(),
            session_store: sessions.clone(),
        })
        .map_err(|_| ())?;
        let authorize = client
            .authorize(
                login_hint,
                AuthorizeOptions {
                    scopes: scopes.clone(),
                    ..Default::default()
                },
            )
            .await
            .map_err(|error| {
                eprintln!(
                    "projects: authorization request for {} at {authority} failed: {error}",
                    self.did.as_str()
                );
            })?;
        let target = Url::parse(&authorize).map_err(|_| ())?;
        if target.origin() != authority.origin()
            || !target.username().is_empty()
            || target.password().is_some()
        {
            eprintln!(
                "projects: authorization URL for {} is not on {authority}",
                self.did.as_str()
            );
            return Err(());
        }
        let (state, issuer) = transaction
            .0
            .lock()
            .await
            .as_ref()
            .map(|(state, payload)| (state.clone(), payload.iss.clone()))
            .ok_or(())?;
        if Url::parse(&issuer).ok().as_ref() != Some(&authority) {
            eprintln!(
                "projects: OAuth issuer {issuer} for {} is not {authority}",
                self.did.as_str()
            );
            return Err(());
        }
        let did = self.did;
        let pds = self.pds;
        Ok(PdsTransaction {
            authorize,
            state,
            issuer,
            pds: pds.clone(),
            sessions: sessions.clone(),
            finish: Box::new(move |params| {
                Box::pin(async move {
                    // Atrium 0.2 panics if the code exchange is rejected. Isolate
                    // it in a task and translate failure to a rejected login.
                    let result = tokio::spawn(async move { client.callback(params).await })
                        .await
                        .map_err(|_| ())?;
                    let (session, _) = result.map_err(|error| {
                        eprintln!("projects: PDS rejected the code exchange: {error}");
                        super::projects::record_failure(
                            did.as_str(),
                            super::projects::SignInFailure::CodeRejected,
                        );
                    })?;
                    if session.did().await.as_ref() != Some(&did)
                        || Url::parse(&session.base_uri()).ok().as_ref() != Some(&pds)
                    {
                        return Err(());
                    }
                    // Atrium verifies the token subject's issuer during exchange.
                    let grant = sessions.get(&did).await.map_err(|_| ())?.ok_or(())?;
                    let granted = grant.token_set.scope.as_deref().unwrap_or_default();
                    let requested: Vec<&str> = scopes.iter().map(AsRef::as_ref).collect();
                    if !crate::oauth_scopes::same_scopes(
                        requested.iter().copied(),
                        granted,
                        did.as_str(),
                    ) {
                        eprintln!(
                            "projects: granted scope differs from the request: requested {requested:?}, granted {granted:?}"
                        );
                        super::projects::record_failure(
                            did.as_str(),
                            super::projects::SignInFailure::ScopeMismatch,
                        );
                        return Err(());
                    }
                    if serde_json::to_value(&grant.token_set.token_type).ok() != Some(json!("DPoP"))
                        || Url::parse(&grant.token_set.iss).ok().as_ref() != Some(&authority)
                        || Url::parse(&grant.token_set.aud).ok().as_ref() != Some(&pds)
                    {
                        return Err(());
                    }
                    Ok((did.as_str().to_owned(), session))
                })
            }),
        })
    }
}

impl<T: HttpClient + Clone + Send + Sync + 'static> Upstream for PdsLogin<T> {
    fn browser_pds_origin(&self) -> Option<String> {
        Some(self.pds.origin().ascii_serialization())
    }

    fn start(&self) -> LoginResult<UpstreamFlow> {
        let login = self.clone();
        let goal_config = login.goal_config.clone();
        let rhythm_agent = login.rhythm_agent;
        let weekly_config = login.weekly_config.clone();
        let persist = login.browser_store.is_some()
            && login.metadata.client_id.ends_with(weekly::BROWSER_METADATA);
        // Atrium 0.2 also panics if a provider omits PAR metadata.
        Box::pin(async move {
            let did = login.did.as_str().to_owned();
            let sessions = MemorySessionStore::default();
            let txn = tokio::spawn(login.begin_session_with_store(sessions.clone(), false))
                .await
                .map_err(|_| ())??;
            Ok(UpstreamFlow {
                did,
                authorize: txn.authorize,
                state: txn.state,
                issuer: txn.issuer,
                finish: Box::new(move |params| {
                    Box::pin(async move {
                        let (did, session) = (txn.finish)(params).await?;
                        if rhythm_agent {
                            let grant = weekly_config
                                .ok_or(())?
                                .bind_rhythm_agent(&did, session)
                                .await
                                .map_err(|_| ())?;
                            return Ok(VerifiedLogin {
                                did,
                                goals: None,
                                weekly: None,
                                rhythms: None,
                                weekly_setup: None,
                                weekly_session: None,
                                rhythm_agent: grant,
                                project: None,
                            });
                        }
                        let (goals, weekly) = match (goal_config, weekly_config) {
                            (Some(config), None) => {
                                config.verify_space(&did, &session).await.map_err(|_| ())?;
                                (
                                    Some(
                                        private::GoalGrant::new(config, did.clone(), session)
                                            .map_err(|_| ())?,
                                    ),
                                    None,
                                )
                            }
                            (None, Some(config)) => {
                                (None, config.bind(&did, session).await.map_err(|_| ())?)
                            }
                            (None, None) => (None, None),
                            (Some(_), Some(_)) => return Err(()),
                        };
                        let weekly_session = if persist && weekly.is_some() {
                            let owner = plc_did(&did).map_err(|_| ())?;
                            Some(sessions.get(&owner).await.map_err(|_| ())?.ok_or(())?)
                        } else {
                            None
                        };
                        Ok(VerifiedLogin {
                            did,
                            goals,
                            weekly,
                            weekly_setup: None,
                            project: None,
                            rhythms: None,
                            weekly_session,
                            rhythm_agent: None,
                        })
                    })
                }),
            })
        })
    }

    fn weekly_browser_metadata(&self) -> Option<Value> {
        // The invited release uses a distinct upstream client so browser renewal
        // can never extend an MCP or setup authorization.
        self.setup_scope.as_ref()?;
        if self.browser_store.is_none() && !self.rhythm_agent {
            return None;
        }
        let origin = self.metadata.client_uri.as_deref()?;
        let mut metadata = self.public_metadata.clone();
        metadata["client_id"] = json!(format!("{origin}{}", weekly::BROWSER_METADATA));
        metadata["client_name"] = json!("Planner Weekly Review browser");
        if self.rhythm_agent {
            let scope = self.weekly_config.as_ref()?.reflection_scope().ok()?;
            metadata["scope"] = json!(format!("atproto {scope}"));
        }
        metadata["grant_types"] = if self.browser_store.is_some() {
            json!(["authorization_code", "refresh_token"])
        } else {
            json!(["authorization_code"])
        };
        Some(metadata)
    }

    fn start_weekly_browser(&self, account: Option<String>) -> LoginResult<UpstreamFlow> {
        let mut login = self.clone();
        Box::pin(async move {
            if login.browser_store.is_some() || login.rhythm_agent {
                login.weekly_browser_client()?;
            }
            match account {
                Some(account) => login.start_for(account, false).await,
                None => login.start().await,
            }
        })
    }

    fn durable_weekly(&self) -> bool {
        self.browser_store.is_some()
    }

    fn persist_weekly(&self, token: &str, login: VerifiedLogin) -> LoginResult<()> {
        let mut client = self.clone();
        let slot = browser_slot(token);
        Box::pin(async move {
            let storage = client.browser_store.clone().ok_or(())?;
            let session: Session = login.weekly_session.ok_or(())?;
            let did = plc_did(&login.did).map_err(|_| ())?;
            let config = client
                .weekly_config
                .take()
                .ok_or(())?
                .for_owner(&login.did)
                .map_err(|_| ())?;
            let space = config
                .space_for(&login.did)
                .map_err(|_| ())?
                .uri()
                .to_owned();
            client.weekly_browser_client()?;
            let expires = storage.now() + weekly::BROWSER_TTL_SECONDS;
            let directory = storage.directory.join(&slot);
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&directory)
                .map_err(|_| ())?;
            let save = async {
                let grant = GrantStore::open(
                    &directory,
                    &storage.key,
                    client.browser_binding(did.clone(), space, &slot, expires),
                )
                .map_err(|_| ())?;
                grant.set(did, session).await.map_err(|_| ())?;
                storage::atomic_private_write(
                    &directory.join("owner"),
                    format!("{expires}\n{}", login.did).as_bytes(),
                    false,
                )
                .map_err(|_| ())?;
                File::open(&storage.directory)
                    .and_then(|root| root.sync_all())
                    .map_err(|_| ())
            }
            .await;
            if save.is_err() {
                let _ = fs::remove_dir_all(directory);
            }
            save
        })
    }

    fn restore_weekly(&self, token: &str) -> LoginResult<(VerifiedLogin, u64)> {
        let mut client = self.clone();
        let slot = browser_slot(token);
        Box::pin(async move {
            let storage = client.browser_store.clone().ok_or(())?;
            let directory = storage.directory.join(&slot);
            let owner = storage::read_private(&directory.join("owner"), 128).map_err(|_| ())?;
            let (expires, owner) = std::str::from_utf8(&owner)
                .map_err(|_| ())?
                .split_once('\n')
                .ok_or(())?;
            let expires = expires.parse::<u64>().map_err(|_| ())?;
            let now = storage.now();
            let did = plc_did(owner).map_err(|_| ())?;
            if client.weekly_accounts.is_some() && !client.permits_account(owner)
                || client.weekly_accounts.is_none() && did != client.did
            {
                return Err(());
            }
            let config = client
                .weekly_config
                .take()
                .ok_or(())?
                .for_owner(owner)
                .map_err(|_| ())?;
            let space = config.space_for(owner).map_err(|_| ())?.uri().to_owned();
            client.weekly_browser_client()?;
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            let grant = loop {
                let binding = client.browser_binding(did.clone(), space.clone(), &slot, expires);
                match GrantStore::open(&directory, &storage.key, binding) {
                    Ok(grant) => break grant,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            && std::time::Instant::now() < deadline =>
                    {
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    }
                    Err(_) => return Err(()),
                }
            };
            if expires <= now {
                storage.remove_slot(&slot).map_err(|_| ())?;
                return Err(());
            }
            client.did = did.clone();
            let revoked = Arc::new(AtomicBool::new(false));
            let pds = client
                .resume_grant(grant.clone(), Some(revoked.clone()))
                .await
                .map_err(|_| ())?;
            let weekly = config.bind(owner, pds).await;
            if revoked.load(Ordering::Acquire) {
                grant.del(&did).await.map_err(|_| ())?;
                return Err(());
            }
            let weekly = weekly.map_err(|_| ())?;
            Ok((
                VerifiedLogin {
                    did: owner.to_owned(),
                    goals: None,
                    weekly,
                    weekly_setup: None,
                    rhythms: None,
                    weekly_session: None,
                    rhythm_agent: None,
                    project: None,
                },
                expires - now,
            ))
        })
    }

    fn remove_weekly(&self, token: &str) -> Result<(), ()> {
        let storage = self.browser_store.as_ref().ok_or(())?;
        storage.remove_slot(&browser_slot(token)).map_err(|_| ())
    }

    fn setup_metadata(&self) -> Option<Value> {
        let scope = self.setup_scope.as_ref()?;
        let mut meta = self.public_metadata.clone();
        let origin = self.metadata.client_uri.as_deref()?;
        meta["client_id"] = json!(format!("{origin}{}", weekly::SETUP_METADATA));
        meta["client_name"] = json!("Planner Space setup");
        meta["scope"] = json!(format!("atproto {scope}"));
        Some(meta)
    }

    fn start_setup(&self) -> LoginResult<UpstreamFlow> {
        let mut login = self.clone();
        Box::pin(async move {
            let public = login.setup_metadata().ok_or(())?;
            let config = login.weekly_config.take().ok_or(())?;
            let scope = login.setup_scope.take().ok_or(())?;
            login.metadata.client_id = public["client_id"].as_str().ok_or(())?.into();
            login.metadata.scopes = std::iter::once(Scope::Known(KnownScope::Atproto))
                .chain(
                    scope
                        .split_whitespace()
                        .map(|scope| Scope::Unknown(scope.into())),
                )
                .collect();
            let did = login.did.as_str().to_owned();
            let txn = tokio::spawn(login.begin_session())
                .await
                .map_err(|_| ())??;
            Ok(UpstreamFlow {
                did,
                authorize: txn.authorize,
                state: txn.state,
                issuer: txn.issuer,
                finish: Box::new(move |params| {
                    Box::pin(async move {
                        let (did, session) = (txn.finish)(params).await?;
                        let weekly_setup =
                            Some(config.setup_grant(did.clone(), session).map_err(|_| ())?);
                        Ok(VerifiedLogin {
                            did,
                            goals: None,
                            weekly: None,
                            weekly_setup,
                            project: None,
                            rhythms: None,
                            weekly_session: None,
                            rhythm_agent: None,
                        })
                    })
                }),
            })
        })
    }

    fn rhythms_metadata(&self) -> Option<Value> {
        if !self.rhythms {
            return None;
        }
        let config = self.weekly_config.as_ref()?;
        let scopes = config.rhythms_scopes().ok()?;
        let mut meta = self.public_metadata.clone();
        let origin = self.metadata.client_uri.as_deref()?;
        meta["client_id"] = json!(format!("{origin}{}", super::rhythms::METADATA));
        meta["client_name"] = json!("Planner browser workspace");
        meta["scope"] = json!(format!("atproto {}", scopes.join(" ")));
        Some(meta)
    }

    fn start_rhythms(&self, account: String) -> LoginResult<UpstreamFlow> {
        let mut login = self.clone();
        Box::pin(async move {
            let public = login.rhythms_metadata().ok_or(())?;
            let did = login.resolve_selected_account(&account).await?;
            let label = account.trim_start_matches('@').to_ascii_lowercase();
            if !login.permits_account(did.as_str()) {
                return Err(());
            }
            let config = login
                .weekly_config
                .take()
                .ok_or(())?
                .for_owner(did.as_str())
                .map_err(|_| ())?;
            let scopes = config.rhythms_scopes().map_err(|_| ())?;
            login.did = did;
            login.metadata.client_id = public["client_id"].as_str().ok_or(())?.into();
            login.metadata.scopes = std::iter::once(Scope::Known(KnownScope::Atproto))
                .chain(scopes.into_iter().map(Scope::Unknown))
                .collect();
            let did = login.did.as_str().to_owned();
            let txn = tokio::spawn(login.begin_session())
                .await
                .map_err(|_| ())??;
            Ok(UpstreamFlow {
                did,
                authorize: txn.authorize,
                state: txn.state,
                issuer: txn.issuer,
                finish: Box::new(move |params| {
                    Box::pin(async move {
                        let (did, session) = (txn.finish)(params).await?;
                        let rhythms = config
                            .bind_rhythms(&did, label, session)
                            .await
                            .map_err(|_| ())?;
                        Ok(VerifiedLogin {
                            did,
                            goals: None,
                            weekly: None,
                            weekly_setup: None,
                            rhythms,
                            weekly_session: None,
                            rhythm_agent: None,
                            project: None,
                        })
                    })
                }),
            })
        })
    }

    fn selects_account(&self) -> bool {
        self.weekly_accounts.is_some()
    }

    fn permits_account(&self, did: &str) -> bool {
        match &self.weekly_accounts {
            Some(AccountSelection::Invited(accounts)) => accounts.contains(did),
            Some(AccountSelection::Open) => plc_did(did).is_ok(),
            None => false,
        }
    }

    fn start_for(&self, account: String, setup: bool) -> LoginResult<UpstreamFlow> {
        let mut login = self.clone();
        Box::pin(async move {
            let did = login.resolve_selected_account(&account).await?;
            if !login.permits_account(did.as_str()) {
                return Err(());
            }
            let config = login.weekly_config.take().ok_or(())?;
            login.weekly_config = Some(config.for_owner(did.as_str()).map_err(|_| ())?);
            login.did = did;
            if setup {
                login.start_setup().await
            } else {
                login.start().await
            }
        })
    }

    fn metadata(&self) -> Value {
        self.public_metadata.clone()
    }
}

impl<T: HttpClient + Sync> PdsLogin<T> {
    pub(super) async fn resolve_selected_account(&self, account: &str) -> Result<Did, ()> {
        if account.starts_with("did:") {
            if self.open_members && crate_projects::projects_members::member_did(account) {
                return Did::new(account.to_owned()).map_err(|_| ());
            }
            return plc_did(account).map_err(|_| ());
        }
        let normalized = account.trim_start_matches('@').to_ascii_lowercase();
        let handle = Handle::new(normalized).map_err(|_| ())?;
        self.resolve_handle(&handle).await
    }

    /// The authorization server the PDS advertises. Self-hosted PDSes name
    /// themselves; bsky.network PDSes name the bsky.social entryway.
    async fn authorization_server(&self) -> Result<Url, String> {
        let endpoint = self
            .pds
            .join("/.well-known/oauth-protected-resource")
            .map_err(|error| error.to_string())?;
        let request = atrium_xrpc::http::Request::get(endpoint.as_str())
            .body(Vec::new())
            .map_err(|error| error.to_string())?;
        let response = self
            .transport
            .send_http(request)
            .await
            .map_err(|error| error.to_string())?;
        if !response.status().is_success() {
            return Err(format!(
                "protected resource metadata returned {}",
                response.status()
            ));
        }
        let body: Value =
            serde_json::from_slice(response.body()).map_err(|error| error.to_string())?;
        if body["resource"]
            .as_str()
            .and_then(|uri| Url::parse(uri).ok())
            .as_ref()
            != Some(&self.pds)
        {
            return Err("protected resource metadata names another resource".into());
        }
        let server = body["authorization_servers"][0]
            .as_str()
            .and_then(|uri| Url::parse(uri).ok())
            .ok_or("protected resource metadata names no authorization server")?;
        if server != self.pds
            && (server.scheme() != "https"
                || server.path() != "/"
                || crate_projects::net_guard::public_origin(server.as_str()).is_err())
        {
            return Err(format!(
                "authorization server {server} is not a public https origin"
            ));
        }
        Ok(server)
    }

    async fn resolve_handle(&self, handle: &Handle) -> Result<Did, ()> {
        let mut endpoint = self
            .pds
            .join("/xrpc/com.atproto.identity.resolveHandle")
            .map_err(|_| ())?;
        endpoint
            .query_pairs_mut()
            .append_pair("handle", handle.as_str());
        let request = atrium_xrpc::http::Request::get(endpoint.as_str())
            .body(Vec::new())
            .map_err(|_| ())?;
        let response = self.transport.send_http(request).await.map_err(|_| ())?;
        if !response.status().is_success() {
            return Err(());
        }
        let body: Value = serde_json::from_slice(response.body()).map_err(|_| ())?;
        plc_did(body["did"].as_str().ok_or(())?).map_err(|_| ())
    }
}

impl<T> PdsLogin<T> {
    pub(super) fn with_projects_scope(mut self, scope: String) -> Self {
        self.public_metadata["client_name"] = json!("Projects");
        self.public_metadata["scope"] = json!(format!("atproto {scope}"));
        self.metadata.scopes.extend(
            scope
                .split_whitespace()
                .map(|scope| Scope::Unknown(scope.into())),
        );
        self
    }

    pub(super) fn with_projects_setup(self, path: &str, scope: String) -> Result<Self, ()> {
        self.with_projects_client(path, "Projects Space setup", scope)
    }

    pub(super) fn with_projects_client(
        mut self,
        path: &str,
        name: &str,
        scope: String,
    ) -> Result<Self, ()> {
        let origin = self.metadata.client_uri.as_deref().ok_or(())?;
        let client_id = format!("{origin}{path}");
        self.public_metadata["client_id"] = json!(client_id);
        self.public_metadata["client_name"] = json!(name);
        self.public_metadata["scope"] = json!(format!("atproto {scope}"));
        self.metadata.client_id = client_id;
        self.metadata.scopes = std::iter::once(Scope::Known(KnownScope::Atproto))
            .chain(
                scope
                    .split_whitespace()
                    .map(|scope| Scope::Unknown(scope.into())),
            )
            .collect();
        Ok(self)
    }

    pub(super) fn with_projects_browser(mut self, path: &str) -> Result<Self, ()> {
        let origin = self.metadata.client_uri.as_deref().ok_or(())?;
        let client_id = format!("{origin}{path}");
        self.public_metadata["client_id"] = json!(client_id);
        self.public_metadata["grant_types"] = json!(["authorization_code", "refresh_token"]);
        self.metadata.client_id = client_id;
        self.metadata.grant_types.push(GrantType::RefreshToken);
        Ok(self)
    }

    pub(super) fn for_projects_did(mut self, did: Did) -> Self {
        self.did = did;
        self
    }

    pub(super) fn with_rhythm_agent(mut self) -> Result<Self, String> {
        let config = self
            .weekly_config
            .as_ref()
            .ok_or("missing Planner Space configuration")?;
        let scopes = config.rhythm_agent_scopes()?;
        self.metadata.scopes = std::iter::once(Scope::Known(KnownScope::Atproto))
            .chain(scopes.iter().cloned().map(Scope::Unknown))
            .collect();
        self.public_metadata["scope"] = json!(format!("atproto {}", scopes.join(" ")));
        self.public_metadata["client_name"] = json!("Planner agent");
        self.rhythm_agent = true;
        self.with_hosted_rhythms()
    }

    pub(super) fn with_hosted_rhythms(mut self) -> Result<Self, String> {
        if self.weekly_accounts.is_none() || self.setup_scope.is_none() {
            return Err(
                "hosted Planner rhythms require account selection on the weekly release profile"
                    .into(),
            );
        }
        self.weekly_config
            .as_ref()
            .ok_or("Planner package is unavailable")?
            .rhythms_scopes()?;
        self.rhythms = true;
        Ok(self)
    }

    pub(super) fn with_weekly_accounts(mut self, list: &str) -> Result<Self, String> {
        if self.setup_scope.is_none() {
            return Err("account selection requires the weekly release profile".into());
        }
        let accounts = list
            .split(',')
            .map(str::trim)
            .map(plc_did)
            .map(|did| did.map(|did| did.as_str().to_owned()))
            .collect::<Result<std::collections::BTreeSet<_>, String>>()?;
        self.weekly_accounts = Some(AccountSelection::Invited(Arc::new(accounts)));
        Ok(self)
    }

    pub(super) fn with_open_signup(mut self) -> Result<Self, String> {
        if self.setup_scope.is_none() {
            return Err("open sign-up requires the weekly release profile".into());
        }
        self.weekly_accounts = Some(AccountSelection::Open);
        Ok(self)
    }

    pub(super) fn with_weekly_access(
        mut self,
        package: crate_projects::TemplatePackage,
        space_key: &str,
    ) -> Result<Self, String> {
        let (config, scope) = weekly::WeeklyConfig::new(package, self.did.as_str(), space_key)?;
        self.public_metadata["scope"] = json!(format!("atproto {scope}"));
        self.public_metadata["client_name"] = json!("Planner weekly reflection preview");
        self.metadata.scopes.push(Scope::Unknown(scope));
        self.weekly_config = Some(config);
        Ok(self)
    }

    pub(super) fn with_weekly_release(
        mut self,
        package: crate_projects::TemplatePackage,
        space_key: &str,
    ) -> Result<Self, String> {
        let (config, reflection, setup) =
            weekly::WeeklyConfig::release(package, self.did.as_str(), space_key)?;
        self.public_metadata["scope"] = json!(format!("atproto {reflection}"));
        self.public_metadata["client_name"] = json!("Planner Weekly Review");
        self.metadata.scopes.push(Scope::Unknown(reflection));
        self.weekly_config = Some(config);
        self.setup_scope = Some(setup);
        Ok(self)
    }

    pub(super) fn with_goal_access(
        mut self,
        package: crate_projects::TemplatePackage,
        space_key: &str,
        editing: bool,
    ) -> Result<Self, String> {
        use crate_projects::{
            personal::{PersonalSpace, WriteAction},
            planner::GOAL,
        };
        if package.manifest().id != "planner" {
            return Err("private goal access requires the planner package".into());
        }
        super::validate_pilot_key(space_key)?;
        let space = PersonalSpace::with_key(&package, self.did.as_str(), space_key)?;
        let action = if editing {
            WriteAction::Put
        } else {
            WriteAction::Create
        };
        let scope = space.scope(false, Some((GOAL, action)))?;
        self.public_metadata["scope"] = json!(format!("atproto {scope}"));
        self.public_metadata["client_name"] = json!("Planner private goal access");
        self.metadata.scopes.push(Scope::Unknown(scope));
        self.goal_config = Some(private::GoalConfig::new(
            package,
            self.metadata
                .client_uri
                .as_deref()
                .ok_or("missing planner origin")?,
            space_key,
            editing,
        ));
        Ok(self)
    }
}

#[cfg(test)]
impl<T> PdsLogin<T> {
    pub(super) fn with_private_scope(mut self, scope: String) -> Self {
        self.public_metadata["scope"] = json!(format!("atproto {scope}"));
        self.metadata.scopes.push(Scope::Unknown(scope));
        self
    }
}

#[cfg(test)]
impl PdsLogin {
    pub(crate) fn with_transport<T>(self, transport: T) -> PdsLogin<T> {
        PdsLogin {
            transport,
            plc: self.plc,
            pds: self.pds,
            did: self.did,
            metadata: self.metadata,
            key: self.key,
            public_metadata: self.public_metadata,
            goal_config: self.goal_config,
            weekly_config: self.weekly_config,
            setup_scope: self.setup_scope,
            weekly_accounts: self.weekly_accounts,
            rhythms: self.rhythms,
            rhythm_agent: self.rhythm_agent,
            browser_store: self.browser_store,
            open_members: self.open_members,
        }
    }
}

#[cfg(test)]
mod job_callback_tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        time::{Duration, timeout},
    };

    #[tokio::test]
    async fn rejects_mismatched_job_callbacks_without_consuming_enrollment() {
        timeout(Duration::from_secs(5), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let issuer = "https://fixture.example";
            let pending = tokio::spawn(async move {
                wait_for_job_callback(&listener, "expected", issuer).await.unwrap()
            });
            for (state, issuer) in [("unrelated", issuer), ("expected", "https://other.example")] {
                let mut socket = TcpStream::connect(address).await.unwrap();
                let request = format!("GET {CALLBACK}?code=sample&state={state}&iss={issuer} HTTP/1.1\r\nHost: localhost\r\n\r\n");
                socket.write_all(request.as_bytes()).await.unwrap();
                let mut response = String::new();
                socket.read_to_string(&mut response).await.unwrap();
                assert!(response.starts_with("HTTP/1.1 400 Bad Request\r\n"));
            }
            let mut socket = TcpStream::connect(address).await.unwrap();
            let request = format!("GET {CALLBACK}?code=approved&state=expected&iss={issuer} HTTP/1.1\r\nHost: localhost\r\n\r\n");
            socket.write_all(request.as_bytes()).await.unwrap();
            let (params, _socket) = pending.await.unwrap();
            assert_eq!(params.code, "approved");
        }).await.unwrap();
    }
}

#[cfg(test)]
#[test]
fn only_equivalent_subject_bound_space_scope_is_accepted() {
    let did = "did:plc:abcdefghijklmnopqrstuvwx";
    let expected = "space:social.crate.planner.notebook?skey=pilot-aaaaaaaaaaaaaaa3&action=read_self&action=create&collection=social.crate.planner.goal";
    let normalized = format!(
        "atproto space:social.crate.planner.notebook?authority={did}&skey=pilot-aaaaaaaaaaaaaaa3&collection=social.crate.planner.goal&action=read_self&action=create"
    );
    let accepts = |grant: &str| {
        crate::oauth_scopes::same_scopes(["atproto", expected].into_iter(), grant, did)
    };
    assert!(accepts(&normalized));
    assert!(accepts(&format!("atproto {expected}")));
    for changed in [
        normalized.replace(did, "*"),
        normalized.replace(did, "did:plc:zyxwvutsrqponmlkjihgfedc"),
        normalized.replace("pilot-aaaaaaaaaaaaaaa3", "self"),
        normalized.replace("social.crate.planner.goal", "*"),
        normalized.replace("action=read_self", "action=read"),
        normalized.replace("&action=create", ""),
        format!("{normalized}&action=update"),
        format!("{normalized}&authority=self"),
        format!("{normalized}&manage=create"),
        format!("{normalized} transition:generic"),
        "atproto".into(),
    ] {
        assert!(!accepts(&changed), "{changed}");
    }
}

#[cfg(test)]
#[test]
fn refresh_subject_allows_omission_and_rejects_malformed_subjects() {
    let omitted: RefreshSubject = serde_json::from_str("{}").unwrap();
    assert!(omitted.sub.is_none());
    for invalid in [
        r#"{"sub":null}"#,
        r#"{"sub":5}"#,
        r#"{"sub":"a","sub":"b"}"#,
    ] {
        assert!(serde_json::from_str::<RefreshSubject>(invalid).is_err());
    }
}
