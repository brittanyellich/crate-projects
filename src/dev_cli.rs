use std::{
    error::Error,
    fs,
    io::{self, BufRead, IsTerminal},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use atrium_api::{agent::SessionManager, types::string::Did};
use atrium_common::resolver::Resolver;
use atrium_common::store::Store;
use atrium_identity::{
    did::{CommonDidResolver, CommonDidResolverConfig, DEFAULT_PLC_DIRECTORY_URL},
    handle::{WellKnownHandleResolver, WellKnownHandleResolverConfig},
};
use atrium_oauth::{
    AtprotoLocalhostClientMetadata, AuthorizeOptions, CallbackParams, KnownScope, OAuthClient,
    OAuthClientConfig, OAuthResolverConfig, Scope,
    store::{
        session::{MemorySessionStore, Session as OAuthGrant},
        state::MemoryStateStore,
    },
};
use atrium_xrpc::{
    HttpClient, XrpcClient,
    http::{Request, Response},
};
use crate_projects::{
    TemplatePackage,
    personal::{BatchWrite, PersonalSpace, RecordWrite, WriteAction},
};
use serde_json::Value;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    time::timeout,
};
use url::Url;

pub const USAGE: &str =
    "Usage: space-templates dev <package-dir> <https-dev-pds> <test-account-did> [--pilot-space-key KEY] <operation>
Operations:
  install
  install-fresh <pilot-space-key>
  list <collection> [<cursor>]
  list-where <collection> <field> <json-value> [<cursor>]
  get <collection> <rkey>
  create <collection> <record.json> [<rkey>]
  update <collection> <rkey> <record.json>
  put <collection> <rkey> <record.json>
  batch <collection> <writes.json>
  delete <collection> <rkey>
Use a disposable Spaces dev PDS account and synthetic records.
Use install-fresh to provision a pilot before specifying --pilot-space-key.";

type HttpError = Box<dyn Error + Send + Sync>;

#[derive(Clone)]
pub(crate) struct HttpsClient {
    http: reqwest::Client,
    allowed: Option<[url::Origin; 2]>,
    /// With `allowed`, also permit any public HTTPS origin (member PDSes and
    /// `did:web` hosts), reached through a resolver that refuses non-public IPs.
    public_members: bool,
    projects_ingress: Option<reqwest::header::HeaderValue>,
}

impl HttpsClient {
    pub(crate) fn pinned(pds: &Url, plc: &Url) -> Result<Self, String> {
        Self::new(Some([pds.origin(), plc.origin()]), false)
    }

    pub(crate) fn pinned_with_public_members(pds: &Url, plc: &Url) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(20))
            .no_proxy()
            .https_only(true)
            .dns_resolver(std::sync::Arc::new(
                crate_projects::net_guard::PublicResolver,
            ))
            .build()
            .map_err(|_| "could not initialize HTTPS transport")?;
        Ok(Self {
            http,
            allowed: Some([pds.origin(), plc.origin()]),
            public_members: true,
            projects_ingress: None,
        })
    }

    pub(crate) fn with_projects_ingress(mut self, capability: &str) -> Result<Self, String> {
        if capability.len() != 64 || !capability.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid Projects preview ingress capability".into());
        }
        let mut header = reqwest::header::HeaderValue::from_str(capability)
            .map_err(|_| "invalid Projects preview ingress capability")?;
        header.set_sensitive(true);
        self.projects_ingress = Some(header);
        Ok(self)
    }

    fn new(allowed: Option<[url::Origin; 2]>, no_retry: bool) -> Result<Self, String> {
        let builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(20));
        let builder = if no_retry {
            builder.retry(reqwest::retry::never())
        } else {
            builder
        };
        let http = if allowed.is_some() {
            builder.no_proxy()
        } else {
            builder
        }
        .build()
        .map_err(|_| "could not initialize HTTPS transport")?;
        Ok(Self {
            http,
            allowed,
            public_members: false,
            projects_ingress: None,
        })
    }
}

// Shared across all Atrium transport clones for one interactive drill grant.
#[derive(Clone)]
pub(crate) struct LoopbackTransport<T> {
    inner: T,
    delete_sent: Option<Arc<AtomicBool>>,
}

impl<T> LoopbackTransport<T> {
    pub(crate) fn new(inner: T, one_delete: bool) -> Self {
        Self {
            inner,
            delete_sent: one_delete.then(|| Arc::new(AtomicBool::new(false))),
        }
    }
}

impl<T: HttpClient + Sync> HttpClient for LoopbackTransport<T> {
    async fn send_http(&self, request: Request<Vec<u8>>) -> Result<Response<Vec<u8>>, HttpError> {
        if let Some(sent) = &self.delete_sent
            && request.method() == atrium_xrpc::http::Method::POST
            && request.uri().path() == "/xrpc/com.atproto.space.deleteRecord"
            && sent.swap(true, Ordering::Relaxed)
        {
            return Err(io::Error::other("drill delete was already dispatched").into());
        }
        self.inner.send_http(request).await
    }
}

impl HttpClient for HttpsClient {
    async fn send_http(&self, request: Request<Vec<u8>>) -> Result<Response<Vec<u8>>, HttpError> {
        let mut request: reqwest::Request = request.try_into()?;
        if !is_https_endpoint(request.url()) {
            return Err(
                "OAuth and PDS requests require HTTPS endpoints without user information".into(),
            );
        }
        if let Some([pds, plc]) = &self.allowed {
            let url = request.url();
            let origin = url.origin();
            let is_did_resolution = &origin == plc
                && request.method() == reqwest::Method::GET
                && url.path().starts_with("/did:plc:")
                && url.query().is_none();
            let public_member = self.public_members
                && crate_projects::net_guard::public_origin(&format!(
                    "{}/",
                    origin.ascii_serialization()
                ))
                .is_ok();
            if &origin != pds && !is_did_resolution && !public_member {
                return Err("OAuth endpoint is outside the pinned origins".into());
            }
        }
        if let Some(capability) = &self.projects_ingress
            && request.url().origin().ascii_serialization()
                == "https://pds-mcp-preview.crate.social"
            && matches!(
                (request.method().as_str(), request.url().path()),
                ("GET", "/xrpc/com.atproto.space.getSpace")
                    | ("GET", "/xrpc/com.atproto.space.listSpaces")
                    | ("POST", "/xrpc/com.atproto.space.createSpace")
                    | ("POST", "/xrpc/com.atproto.memberspace.putMembers")
            )
        {
            request
                .headers_mut()
                .insert("x-projects-preview-ingress", capability.clone());
        }
        let mut inbound = self.http.execute(request).await?;
        let mut response = Response::builder().status(inbound.status());
        *response.headers_mut().ok_or("invalid response builder")? = inbound.headers().clone();
        let mut body = Vec::new();
        while let Some(chunk) = inbound.chunk().await? {
            if body.len() + chunk.len() > 8 * 1024 * 1024 {
                return Err("OAuth or PDS response exceeded 8 MiB".into());
            }
            body.extend_from_slice(&chunk);
        }
        Ok(response.body(body)?)
    }
}

fn is_https_endpoint(url: &Url) -> bool {
    url.scheme() == "https" && url.username().is_empty() && url.password().is_none()
}

pub async fn run(args: &[String]) -> Result<(), String> {
    let [root, endpoint, did, operations @ ..] = args else {
        return Err(USAGE.into());
    };
    let package = TemplatePackage::load(Path::new(root))?;
    if let [command, key] = operations
        && command == "install-fresh"
    {
        crate::hosted_signin::validate_pilot_key(key)?;
        if package.manifest().id != "planner" {
            return Err("a hosted pilot requires the planner package".into());
        }
        let space = PersonalSpace::with_key(&package, did, key)?;
        let pds = authorize(endpoint, did, space.scope(true, None)?).await?;
        space.require_uninstalled(&pds).await?;
        let receipt = space.install_fresh(&pds).await?;
        println!(
            "{}",
            serde_json::to_string(&receipt).map_err(|_| "invalid install receipt")?
        );
        return Ok(());
    }
    let pilot_maintenance = matches!(operations, [flag, ..] if flag == "--pilot-space-key");
    let (personal, operation) = match operations {
        [flag, key, operations @ ..] if flag == "--pilot-space-key" => {
            crate::hosted_signin::validate_pilot_key(key)?;
            if package.manifest().id != "planner" {
                return Err("a hosted pilot requires the planner package".into());
            }
            let operation = Operation::parse(operations)?;
            if !matches!(
                operation,
                Operation::List { .. } | Operation::Get { .. } | Operation::Delete { .. }
            ) {
                return Err(
                    "pilot maintenance supports list, list-where, get, and exact-key delete".into(),
                );
            }
            (PersonalSpace::with_key(&package, did, key)?, operation)
        }
        _ => (
            PersonalSpace::new(&package, did)?,
            Operation::parse(operations)?,
        ),
    };
    let scope = personal.scope(
        matches!(operation, Operation::Install),
        operation.write_scope()?,
    )?;

    let confirmation = if let Operation::Delete { collection, key } = &operation {
        if !io::stdin().is_terminal() {
            return Err("delete confirmation requires an interactive terminal".into());
        }
        let target = personal.request_delete(collection, key)?;
        eprintln!("Type the exact URI to confirm deletion of {target}");
        let mut input = String::new();
        io::stdin()
            .lock()
            .read_line(&mut input)
            .map_err(|_| "could not read confirmation")?;
        if input.trim() != target {
            return Err("delete was not confirmed".into());
        }
        Some(target)
    } else {
        None
    };

    let exact_delete = pilot_maintenance && confirmation.is_some();
    let session = authorize_loopback(endpoint, did, scope, exact_delete).await?;
    let result = match operation {
        Operation::Install => serde_json::to_value(personal.install(&session).await?)
            .map_err(|_| "could not encode the verified install receipt")?,
        Operation::List {
            collection,
            filter,
            cursor,
        } => {
            personal
                .list(
                    &session,
                    collection,
                    cursor,
                    filter.as_ref().map(|(field, value)| (*field, value)),
                )
                .await?
        }
        Operation::Get { collection, key } => personal.get(&session, collection, key).await?,
        Operation::Write {
            action,
            collection,
            key,
            value,
        } => {
            personal
                .write(
                    &session,
                    RecordWrite {
                        action,
                        collection,
                        key,
                        value: &value,
                    },
                )
                .await?
        }
        Operation::Batch { collection, writes } => {
            personal.apply_writes(&session, collection, &writes).await?
        }
        Operation::Delete { collection, key } => {
            personal
                .delete(
                    &session,
                    collection,
                    key,
                    confirmation.as_deref().ok_or("missing confirmation")?,
                )
                .await?;
            serde_json::json!({"deleted": true})
        }
    };
    println!("{result}");
    Ok(())
}

pub async fn authorize(
    endpoint: &str,
    did: &str,
    scope: String,
) -> Result<impl XrpcClient + Sync + use<>, String> {
    authorize_loopback(endpoint, did, scope, false).await
}

pub(crate) async fn authorize_exact(
    endpoint: &str,
    did: &str,
    scope: String,
) -> Result<impl XrpcClient + Sync + use<>, String> {
    authorize_loopback(endpoint, did, scope, true).await
}

async fn authorize_loopback(
    endpoint: &str,
    did: &str,
    scope: String,
    exact: bool,
) -> Result<impl XrpcClient + Sync + use<>, String> {
    let endpoint = Url::parse(endpoint).map_err(|_| "invalid dev PDS URL")?;
    if !is_https_endpoint(&endpoint)
        || endpoint.path() != "/"
        || endpoint.query().is_some()
        || endpoint.fragment().is_some()
    {
        return Err("expected a bare HTTPS dev PDS origin".into());
    }
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|_| "could not bind OAuth callback")?;
    let port = listener
        .local_addr()
        .map_err(|_| "could not find OAuth callback port")?
        .port();
    let redirect = format!("http://127.0.0.1:{port}/callback");
    let mut scopes = vec![Scope::Known(KnownScope::Atproto)];
    scopes.extend(
        scope
            .split_ascii_whitespace()
            .map(|entry| Scope::Unknown(entry.into())),
    );
    let transport = if exact {
        let plc = Url::parse(DEFAULT_PLC_DIRECTORY_URL).expect("valid PLC directory URL");
        HttpsClient::new(Some([endpoint.origin(), plc.origin()]), true)?
    } else {
        HttpsClient::new(None, false)?
    };
    let transport = LoopbackTransport::new(transport, exact);
    let http = Arc::new(transport.clone());
    let identity = Did::new(did.to_owned()).map_err(|_| "invalid test-account DID")?;
    let did_resolver = CommonDidResolver::new(CommonDidResolverConfig {
        plc_directory_url: DEFAULT_PLC_DIRECTORY_URL.into(),
        http_client: Arc::clone(&http),
    });
    let document = did_resolver
        .resolve(&identity)
        .await
        .map_err(|_| "could not resolve the test-account DID")?;
    if document
        .get_pds_endpoint()
        .and_then(|url| Url::parse(&url).ok())
        .as_ref()
        != Some(&endpoint)
    {
        return Err("the test account DID does not resolve to the supplied dev PDS".into());
    }
    let sessions = MemorySessionStore::default();
    let client = OAuthClient::new(OAuthClientConfig {
        http_client: transport,
        client_metadata: AtprotoLocalhostClientMetadata {
            redirect_uris: Some(vec![redirect]),
            scopes: Some(scopes.clone()),
        },
        keys: None,
        resolver: OAuthResolverConfig {
            did_resolver,
            handle_resolver: WellKnownHandleResolver::new(WellKnownHandleResolverConfig {
                http_client: http,
            }),
            authorization_server_metadata: Default::default(),
            protected_resource_metadata: Default::default(),
        },
        state_store: MemoryStateStore::default(),
        session_store: sessions.clone(),
    })
    .map_err(|_| "could not configure loopback OAuth")?;
    let authorization = client
        .authorize(
            did,
            AuthorizeOptions {
                scopes: scopes.clone(),
                ..Default::default()
            },
        )
        .await
        .map_err(
            |_| "OAuth discovery or PAR failed for the test account; verify dev PDS scope support",
        )?;
    let authorization =
        Url::parse(&authorization).map_err(|_| "invalid OAuth authorization URL")?;
    if !is_https_endpoint(&authorization) || (exact && authorization.origin() != endpoint.origin())
    {
        return Err("OAuth authorization requires an HTTPS endpoint".into());
    }
    eprintln!(
        "Use the disposable test account. Its PDS and authorized apps can read Space records."
    );
    eprintln!("Open this URL to grant access\n{authorization}");
    let (params, mut callback) = timeout(
        Duration::from_secs(180),
        wait_for_callback(&listener, "/callback"),
    )
    .await
    .map_err(|_| "OAuth callback timed out")??;
    let outcome = client.callback(params).await;
    let (session, _) = outcome.map_err(|_| "OAuth callback could not be verified")?;
    if session.did().await.as_ref().map(|did| did.as_str()) != Some(did)
        || Url::parse(&session.base_uri()).ok().as_ref() != Some(&endpoint)
    {
        return Err("OAuth session account or PDS differs from the requested test account".into());
    }
    if exact {
        let mut grant = sessions
            .get(&identity)
            .await
            .map_err(|_| "could not verify the exact grant")?
            .ok_or("missing drill grant")?;
        verify_and_limit_exact_grant(&mut grant, &identity, &endpoint, &scopes)?;
        sessions
            .set(identity, grant)
            .await
            .map_err(|_| "could not limit the exact grant to the initial token")?;
    }
    let _ = callback.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\nContent-Length: 42\r\n\r\nAuthorization received. Return to the CLI.").await;
    drop(callback);
    Ok(session)
}

fn verify_and_limit_exact_grant(
    grant: &mut OAuthGrant,
    identity: &Did,
    endpoint: &Url,
    scopes: &[Scope],
) -> Result<(), String> {
    let token = &mut grant.token_set;
    if &token.sub != identity
        || Url::parse(&token.iss).ok().as_ref() != Some(endpoint)
        || Url::parse(&token.aud).ok().as_ref() != Some(endpoint)
        || serde_json::to_value(&token.token_type).ok() != Some(serde_json::json!("DPoP"))
        || !crate::oauth_scopes::same_scopes(
            scopes.iter().map(AsRef::as_ref),
            token.scope.as_deref().unwrap_or_default(),
            identity.as_str(),
        )
    {
        return Err("the exact OAuth grant differs from the requested permissions".into());
    }
    // This interactive grant can issue one bounded attempt. Never refresh it.
    token.refresh_token = None;
    Ok(())
}

pub(crate) async fn wait_for_callback(
    listener: &TcpListener,
    path: &str,
) -> Result<(CallbackParams, tokio::net::TcpStream), String> {
    loop {
        let (mut socket, _) = listener
            .accept()
            .await
            .map_err(|_| "could not accept OAuth callback")?;
        let mut line = String::new();
        let read = timeout(Duration::from_secs(3), async {
            let mut request = BufReader::new((&mut socket).take(8192));
            request.read_line(&mut line).await?;
            let mut header = Vec::new();
            loop {
                header.clear();
                if request.read_until(b'\n', &mut header).await? == 0 {
                    return Ok::<bool, io::Error>(false);
                }
                if header == b"\r\n" {
                    return Ok(true);
                }
            }
        })
        .await;
        if !matches!(read, Ok(Ok(true))) || !line.ends_with("\r\n") {
            continue;
        }
        let mut parts = line.split_ascii_whitespace();
        if let (Some("GET"), Some(target), Some("HTTP/1.1"), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
            && let Some(query) = target
                .strip_prefix(path)
                .and_then(|suffix| suffix.strip_prefix('?'))
            && let Ok(params) = serde_html_form::from_str::<CallbackParams>(query)
            && params.state.is_some()
            && params.iss.is_some()
        {
            return Ok((params, socket));
        }
        let _ = socket
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            )
            .await;
    }
}

enum Operation<'a> {
    Install,
    List {
        collection: &'a str,
        filter: Option<(&'a str, Value)>,
        cursor: Option<&'a str>,
    },
    Get {
        collection: &'a str,
        key: &'a str,
    },
    Write {
        action: WriteAction,
        collection: &'a str,
        key: Option<&'a str>,
        value: Value,
    },
    Batch {
        collection: &'a str,
        writes: Vec<BatchWrite>,
    },
    Delete {
        collection: &'a str,
        key: &'a str,
    },
}

impl<'a> Operation<'a> {
    fn parse(args: &'a [String]) -> Result<Self, String> {
        let [verb, rest @ ..] = args else {
            return Err(USAGE.into());
        };
        match (verb.as_str(), rest) {
            ("install", []) => Ok(Self::Install),
            ("list", [collection, cursor @ ..]) if cursor.len() <= 1 => Ok(Self::List {
                collection,
                filter: None,
                cursor: cursor.first().map(String::as_str),
            }),
            ("list-where", [collection, field, value, cursor @ ..]) if cursor.len() <= 1 => {
                Ok(Self::List {
                    collection,
                    filter: Some((
                        field,
                        serde_json::from_str(value).map_err(|_| "invalid JSON filter value")?,
                    )),
                    cursor: cursor.first().map(String::as_str),
                })
            }
            ("get", [collection, key]) => Ok(Self::Get { collection, key }),
            ("batch", [collection, file]) => Ok(Self::Batch {
                collection,
                writes: read_json(file)?,
            }),
            ("delete", [collection, key]) => Ok(Self::Delete { collection, key }),
            ("create", [collection, file, key @ ..]) if key.len() <= 1 => Self::write(
                WriteAction::Create,
                collection,
                key.first().map(String::as_str),
                file,
            ),
            ("update", [collection, key, file]) => {
                Self::write(WriteAction::Update, collection, Some(key), file)
            }
            ("put", [collection, key, file]) => {
                Self::write(WriteAction::Put, collection, Some(key), file)
            }
            _ => Err(USAGE.into()),
        }
    }

    fn write(
        action: WriteAction,
        collection: &'a str,
        key: Option<&'a str>,
        file: &str,
    ) -> Result<Self, String> {
        let value = read_json(file)?;
        Ok(Self::Write {
            action,
            collection,
            key,
            value,
        })
    }

    fn write_scope(&self) -> Result<Option<(&str, WriteAction)>, String> {
        Ok(match self {
            Self::Write {
                action, collection, ..
            } => Some((collection, *action)),
            Self::Delete { collection, .. } => Some((collection, WriteAction::Delete)),
            Self::Batch { collection, writes } => {
                let creates = writes
                    .iter()
                    .any(|write| matches!(write, BatchWrite::Create { .. }));
                let updates = writes
                    .iter()
                    .any(|write| matches!(write, BatchWrite::Update { .. }));
                let action = match (creates, updates) {
                    (true, true) => WriteAction::Put,
                    (true, false) => WriteAction::Create,
                    (false, true) => WriteAction::Update,
                    (false, false) => return Err("batch must include at least one write".into()),
                };
                Some((collection, action))
            }
            _ => None,
        })
    }
}

fn read_json<T: serde::de::DeserializeOwned>(file: &str) -> Result<T, String> {
    let json =
        fs::read_to_string(file).map_err(|error| format!("could not read JSON file: {error}"))?;
    serde_json::from_str(&json).map_err(|error| {
        format!(
            "invalid JSON input at line {}, column {}",
            error.line(),
            error.column()
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn batch_consent_requests_only_actions_used_by_the_batch() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("templates/planner");
        let package = TemplatePackage::load(&root).unwrap();
        let space = PersonalSpace::new(&package, "did:plc:abcdefghijklmnopqrstuvwx").unwrap();
        let collection = "social.crate.planner.goal";
        let create = || BatchWrite::Create {
            rkey: None,
            value: json!({}),
        };
        let update = || BatchWrite::Update {
            rkey: "fixture".into(),
            value: json!({}),
        };
        for (writes, expected) in [
            (vec![create(), create()], vec!["read_self", "create"]),
            (vec![update(), update()], vec!["read_self", "update"]),
            (
                vec![create(), update()],
                vec!["read_self", "create", "update"],
            ),
            (
                vec![update(), create()],
                vec!["read_self", "create", "update"],
            ),
        ] {
            let operation = Operation::Batch { collection, writes };
            let scope = space
                .scope(false, operation.write_scope().unwrap())
                .unwrap();
            let pairs = url::form_urlencoded::parse(scope.split_once('?').unwrap().1.as_bytes());
            let actions: Vec<_> = pairs
                .filter(|(key, _)| key == "action")
                .map(|(_, value)| value)
                .collect();
            assert_eq!(actions, expected);
        }
    }

    #[test]
    fn exact_pilot_delete_rejects_broader_or_mismatched_grants_before_session_use() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("templates/planner");
        let package = TemplatePackage::load(&root).unwrap();
        let identity = Did::new("did:plc:abcdefghijklmnopqrstuvwx".into()).unwrap();
        let endpoint = Url::parse("https://fixture-pds.example").unwrap();
        let key = "pilot-aaaaaaaaaaaaaaa2";
        let space = PersonalSpace::with_key(&package, identity.as_str(), key).unwrap();
        let scope = space
            .scope(
                false,
                Some((crate_projects::planner::REFLECTION, WriteAction::Delete)),
            )
            .unwrap();
        let scopes = [
            Scope::Known(KnownScope::Atproto),
            Scope::Unknown(scope.clone()),
        ];
        let grant = |issued: String| -> OAuthGrant {
            serde_json::from_value(json!({
                "dpop_key":{"kty":"EC","crv":"P-256","x":"axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY",
                    "y":"T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU","d":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE"},
                "token_set":{"iss":endpoint.as_str(),"aud":endpoint.as_str(),"sub":identity,"scope":issued,
                    "refresh_token":"fixture-refresh","access_token":"fixture-access","token_type":"DPoP"}
            })).unwrap()
        };
        for mismatch in [
            scope.replace(key, "self"),
            scope.replace("action=delete", "action=create"),
            format!("{scope}&action=create"),
            scope.replace("planner.reflection", "planner.goal"),
        ] {
            let mut rejected = grant(format!("atproto {mismatch}"));
            assert!(
                verify_and_limit_exact_grant(&mut rejected, &identity, &endpoint, &scopes).is_err()
            );
        }
        let issued = scope.replace('?', &format!("?authority={}&", identity.as_str()));
        let mut exact = grant(format!("atproto {issued}"));
        verify_and_limit_exact_grant(&mut exact, &identity, &endpoint, &scopes).unwrap();
        assert!(exact.token_set.refresh_token.is_none());
    }

    #[tokio::test]
    async fn empty_batch_fails_before_oauth() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("templates/planner");
        let file = tempfile::NamedTempFile::new().unwrap();
        fs::write(file.path(), "[]").unwrap();
        let args = [
            root.display().to_string(),
            "https://unused.invalid".into(),
            "did:plc:abcdefghijklmnopqrstuvwx".into(),
            "batch".into(),
            "social.crate.planner.goal".into(),
            file.path().display().to_string(),
        ];
        assert_eq!(
            run(&args).await.unwrap_err(),
            "batch must include at least one write"
        );
    }
}
