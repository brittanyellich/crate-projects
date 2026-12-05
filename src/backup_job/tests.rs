use super::*;
use atrium_oauth::store::session::Session;
use atrium_xrpc::{
    HttpClient,
    http::{Request, Response},
};
use std::{
    io::Write,
    sync::{Arc, Mutex},
};

const DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";
const PDS: &str = "https://job-fixture.example";
const READ_ORIGIN: &str = "https://read-fixture.example";
const RESTORE_ORIGIN: &str = "https://restore-fixture.example";
const GOAL: &str = "social.crate.planner.goal";
const RKEY: &str = "3jzfcijpj2z2a";

const KEY: &str = r#"{"kty":"EC","crv":"P-256","kid":"synthetic","x":"axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY","y":"T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU","d":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE"}"#;

fn package() -> TemplatePackage {
    TemplatePackage::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("templates/planner")).unwrap()
}

fn binding(role: Role) -> Binding {
    binding_at(role, "self")
}

fn binding_at(role: Role, space_key: &str) -> Binding {
    let package = package();
    let space = PersonalSpace::with_key(&package, DID, space_key).unwrap();
    let mut scopes = vec!["atproto".into(), space.scope(false, None).unwrap()];
    let origin = if role == Role::Read {
        READ_ORIGIN
    } else {
        scopes.push(
            space
                .scope(false, Some((GOAL, WriteAction::Create)))
                .unwrap(),
        );
        RESTORE_ORIGIN
    };
    Binding {
        did: Did::new(DID.into()).unwrap(),
        client: format!("{origin}/oauth/atproto/client-metadata.json"),
        pds: PDS.into(),
        space: space.uri().to_owned(),
        role,
        scopes,
        browser_slot: None,
    }
}

fn session(binding: &Binding, prefix: &str) -> Session {
    serde_json::from_value(json!({
        "dpop_key":serde_json::from_str::<Value>(KEY).unwrap(),
        "token_set":{"iss":PDS,"sub":DID,"aud":PDS,"scope":binding.scopes.join(" "),"token_type":"DPoP",
        "access_token":format!("{prefix}-old-access"),"refresh_token":format!("{prefix}-old-refresh"),
        "expires_at":"2000-01-01T00:00:00Z"}
    })).unwrap()
}

fn provider_scopes(binding: &Binding) -> String {
    binding
        .scopes
        .iter()
        .map(|scope| {
            let Some((prefix, query)) = scope.split_once('?') else {
                return scope.clone();
            };
            let params: Vec<_> = url::form_urlencoded::parse(query.as_bytes()).collect();
            let mut concrete = format!("{prefix}?authority={}", binding.did.as_str());
            for field in ["skey", "collection", "action"] {
                for (name, value) in &params {
                    if name == field {
                        concrete.push_str(&format!("&{name}={value}"));
                    }
                }
            }
            concrete
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn key_file() -> tempfile::NamedTempFile {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(&rand::random::<[u8; 32]>()).unwrap();
    file
}

#[derive(Default)]
struct Provider {
    record: Option<Value>,
    pilot_record: Option<Value>,
    pilot_key: Option<String>,
    targets: Vec<String>,
    refreshes: Vec<String>,
    refresh_scope: Option<String>,
    refresh_subject: Option<String>,
    refreshed_requests: usize,
    writes: usize,
    deletes: usize,
    outbound_deletes: usize,
    fail_delete_auth: bool,
    cid: Option<String>,
}

#[derive(Clone, Default)]
struct SyntheticPds(Arc<Mutex<Provider>>);

impl HttpClient for SyntheticPds {
    async fn send_http(
        &self,
        request: Request<Vec<u8>>,
    ) -> Result<Response<Vec<u8>>, Box<dyn std::error::Error + Send + Sync>> {
        let url = url::Url::parse(&request.uri().to_string())?;
        let mut state = self.0.lock().unwrap();
        let mut status = 200;
        let result = match url.path() {
            path if url.host_str() == Some("plc.directory") => {
                assert_eq!(path.trim_start_matches('/'), DID);
                json!({"id":DID,"alsoKnownAs":[],"service":[{"id":"#atproto_pds","type":"AtprotoPersonalDataServer","serviceEndpoint":PDS}]})
            }
            "/.well-known/oauth-protected-resource" => {
                json!({"resource":PDS,"authorization_servers":[PDS],"scopes_supported":["atproto"]})
            }
            "/.well-known/oauth-authorization-server" => json!({
                "issuer":PDS,"authorization_endpoint":format!("{PDS}/authorize"),"token_endpoint":format!("{PDS}/token"),
                "scopes_supported":["atproto"],"response_types_supported":["code"],
                "dpop_signing_alg_values_supported":["ES256"],
                "token_endpoint_auth_methods_supported":["private_key_jwt"],"token_endpoint_auth_signing_alg_values_supported":["ES256"]
            }),
            "/token" => {
                let body: std::collections::BTreeMap<_, _> =
                    url::form_urlencoded::parse(request.body()).collect();
                if state.fail_delete_auth {
                    return Ok(Response::builder()
                        .status(400)
                        .header("content-type", "application/json")
                        .body(serde_json::to_vec(&json!({"error":"invalid_grant"}))?)?);
                }
                assert_eq!(body["grant_type"], "refresh_token");
                assert!(request.headers().contains_key("dpop"));
                let (role, prefix) = if body["client_id"].starts_with(READ_ORIGIN) {
                    (Role::Read, "read")
                } else {
                    (Role::Restore, "restore")
                };
                let expected = binding_at(role, state.pilot_key.as_deref().unwrap_or("self"));
                assert_eq!(body["client_id"], expected.client);
                assert_eq!(body["refresh_token"], format!("{prefix}-old-refresh"));
                assert!(!state.refreshes.contains(&prefix.to_owned()));
                state.refreshes.push(prefix.into());
                json!({"access_token":format!("{prefix}-access"),"refresh_token":format!("{prefix}-new-refresh"),
                    "expires_in":300,"scope":state.refresh_scope.clone().unwrap_or_else(|| provider_scopes(&expected)),"sub":state.refresh_subject.as_deref().unwrap_or(DID),"token_type":"DPoP"})
            }
            path if path.starts_with("/xrpc/com.atproto.space.") => {
                assert_eq!(url.host_str(), Some("job-fixture.example"));
                assert!(request.headers().contains_key("dpop"));
                let auth = request
                    .headers()
                    .get("authorization")
                    .unwrap()
                    .to_str()
                    .unwrap();
                let space =
                    binding_at(Role::Read, state.pilot_key.as_deref().unwrap_or("self")).space;
                let query: std::collections::BTreeMap<_, _> = url.query_pairs().collect();
                let method = path.rsplit('.').next().unwrap();
                if method == "deleteRecord" {
                    state.outbound_deletes += 1;
                    if state.fail_delete_auth {
                        return Ok(Response::builder()
                            .status(401)
                            .header("www-authenticate", "DPoP error=\"invalid_token\"")
                            .header("content-type", "application/json")
                            .body(serde_json::to_vec(&json!({"error":"ExpiredToken"}))?)?);
                    }
                }
                let target = if matches!(method, "createRecord" | "deleteRecord") {
                    serde_json::from_slice::<Value>(request.body())?["space"]
                        .as_str()
                        .unwrap()
                        .to_owned()
                } else {
                    query["space"].to_string()
                };
                assert_eq!(target, space);
                state.targets.push(target);
                if matches!(auth, "DPoP read-old-access" | "DPoP restore-old-access") {
                    return Ok(Response::builder()
                        .status(401)
                        .header("www-authenticate", "DPoP error=\"invalid_token\"")
                        .header("content-type", "application/json")
                        .body(serde_json::to_vec(&json!({"error":"ExpiredToken"}))?)?);
                }
                assert!(matches!(
                    auth,
                    "DPoP read-access" | "DPoP restore-access" | "DPoP delete-access"
                ));
                state.refreshed_requests += 1;
                let cid = state.cid.clone().unwrap_or_else(|| "fixture".into());
                let record = if state.pilot_key.is_some() {
                    &mut state.pilot_record
                } else {
                    &mut state.record
                };
                match method {
                    "getSpace" => {
                        assert_eq!(query["space"], space);
                        json!({"space":space,"policy":{"$type":"com.atproto.personalspace.policy"}})
                    }
                    "listRecords" => {
                        assert_eq!(query["space"], space);
                        assert_eq!(query["repo"], DID);
                        let rows = record
                            .as_ref()
                            .filter(|_| query["collection"] == GOAL)
                            .map(|record| {
                                vec![json!({"collection":GOAL,"rkey":RKEY,"value":record})]
                            })
                            .unwrap_or_default();
                        json!({"records":rows})
                    }
                    "getRecord" => {
                        assert_eq!(query["space"], space);
                        if let Some(record) = record {
                            json!({"uri":format!("{space}/{DID}/{GOAL}/{RKEY}"),"value":record,"cid":cid})
                        } else {
                            status = 400;
                            json!({"error":"RecordNotFound"})
                        }
                    }
                    "createRecord" => {
                        assert_eq!(auth, "DPoP restore-access");
                        let body: Value = serde_json::from_slice(request.body())?;
                        assert_eq!(body["space"], space);
                        assert_eq!(body["repo"], DID);
                        assert_eq!(body["collection"], GOAL);
                        assert_eq!(body["rkey"], RKEY);
                        assert!(record.replace(body["record"].clone()).is_none());
                        state.writes += 1;
                        json!({"uri":format!("{space}/{DID}/{GOAL}/{RKEY}"),"cid":"fixture"})
                    }
                    "deleteRecord" => {
                        assert_eq!(auth, "DPoP delete-access");
                        let body: Value = serde_json::from_slice(request.body())?;
                        assert_eq!(body["space"], space);
                        assert_eq!(body["repo"], DID);
                        assert_eq!(body["collection"], GOAL);
                        assert_eq!(body["rkey"], RKEY);
                        assert!(record.take().is_some());
                        state.deletes += 1;
                        json!({})
                    }
                    _ => panic!("unexpected backup action"),
                }
            }
            _ => panic!("unexpected synthetic PDS endpoint"),
        };
        Ok(Response::builder()
            .status(status)
            .header("content-type", "application/json")
            .body(serde_json::to_vec(&result)?)?)
    }
}

#[tokio::test]
async fn encrypted_grants_reopen_refresh_and_revoke_independently() {
    let read_dir = tempfile::tempdir().unwrap();
    let restore_dir = tempfile::tempdir().unwrap();
    for directory in [&read_dir, &restore_dir] {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let read_key = key_file();
    let restore_key = key_file();
    let artifact_key = key_file();
    let mut client_key = tempfile::NamedTempFile::new().unwrap();
    client_key.write_all(KEY.as_bytes()).unwrap();
    let did = Did::new(DID.into()).unwrap();
    let space = binding(Role::Read).space;
    let pds = SyntheticPds::default();
    let original = json!(package().manifest().collections[GOAL].examples[0]);
    pds.0.lock().unwrap().record = Some(original.clone());
    let artifact = read_dir.path().join("first.enc");

    for (role, path, key, label) in [
        (Role::Read, read_dir.path(), read_key.path(), "read"),
        (
            Role::Restore,
            restore_dir.path(),
            restore_key.path(),
            "restore",
        ),
    ] {
        let profile = binding(role);
        let mut initial = session(&profile, label);
        initial.token_set.scope = Some(provider_scopes(&profile));
        let store = GrantStore::open(path, key, binding(role)).unwrap();
        assert!(
            GrantStore::open(path, key, binding(role)).is_err(),
            "overlap must fail closed"
        );
        store.set(did.clone(), initial.clone()).await.unwrap();
        let bytes = std::fs::read(path.join("session.enc")).unwrap();
        assert!(
            !bytes
                .windows(initial.token_set.access_token.len())
                .any(|w| w == initial.token_set.access_token.as_bytes())
        );
    }
    let wrong_role =
        GrantStore::open(read_dir.path(), read_key.path(), binding(Role::Restore)).unwrap();
    assert!(wrong_role.get(&did).await.is_err());
    drop(wrong_role);
    let private_key = encryption_key(artifact_key.path()).unwrap();
    let login = |role, origin| {
        let mut client =
            PdsLogin::new_private(origin, DID, PDS, client_key.path().to_str().unwrap()).unwrap();
        client.configure_job(&binding(role).scopes);
        client.with_transport(pds.clone())
    };
    let read_store =
        GrantStore::open(read_dir.path(), read_key.path(), binding(Role::Read)).unwrap();
    let reader = login(Role::Read, READ_ORIGIN)
        .resume_job(read_store)
        .await
        .unwrap();
    let reader =
        AccountServer::from_package(package(), DID.into(), BTreeSet::new(), reader, false).unwrap();
    let receipt = execute_job(&reader, Role::Read, &artifact, &private_key, &space)
        .await
        .unwrap();
    assert_eq!(receipt["records"], 1);
    assert_eq!(
        receipt["ciphertextSha256"],
        format!("{:x}", Sha256::digest(std::fs::read(&artifact).unwrap()))
    );
    assert!(
        execute_job(&reader, Role::Read, &artifact, &private_key, &space)
            .await
            .is_err()
    );
    assert!(GrantStore::open(read_dir.path(), read_key.path(), binding(Role::Read)).is_err());
    drop(reader);

    let read_store =
        GrantStore::open(read_dir.path(), read_key.path(), binding(Role::Read)).unwrap();
    let rotated = read_store.get(&did).await.unwrap().unwrap();
    assert_eq!(
        rotated.token_set.refresh_token.as_deref(),
        Some("read-new-refresh")
    );
    read_store.del(&did).await.unwrap();
    drop(read_store);
    let reopened = GrantStore::open(read_dir.path(), read_key.path(), binding(Role::Read)).unwrap();
    assert!(reopened.get(&did).await.unwrap().is_none());
    assert!(
        login(Role::Read, READ_ORIGIN)
            .resume_job(reopened)
            .await
            .is_err()
    );

    pds.0.lock().unwrap().record = None;
    let restore_store = GrantStore::open(
        restore_dir.path(),
        restore_key.path(),
        binding(Role::Restore),
    )
    .unwrap();
    let restore = login(Role::Restore, RESTORE_ORIGIN)
        .resume_job(restore_store)
        .await
        .unwrap();
    let restore = AccountServer::from_package(
        package(),
        DID.into(),
        BTreeSet::from([GOAL.to_owned()]),
        restore,
        false,
    )
    .unwrap();
    assert!(
        execute_job(
            &restore,
            Role::Restore,
            &artifact,
            &private_key,
            "another-space"
        )
        .await
        .is_err()
    );
    assert_eq!(pds.0.lock().unwrap().writes, 0);
    assert_eq!(
        execute_job(&restore, Role::Restore, &artifact, &private_key, &space)
            .await
            .unwrap(),
        json!({"created":1,"unchanged":0})
    );
    assert_eq!(
        execute_job(&restore, Role::Restore, &artifact, &private_key, &space)
            .await
            .unwrap(),
        json!({"created":0,"unchanged":1})
    );
    let state = pds.0.lock().unwrap();
    assert_eq!(state.writes, 1);
    assert_eq!(state.record.as_ref(), Some(&original));
    assert_eq!(state.refreshes, ["read", "restore"]);
}

#[test]
fn scheduled_signing_key_requires_a_private_regular_file() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let directory = tempfile::tempdir().unwrap();
    let mut key = tempfile::NamedTempFile::new_in(directory.path()).unwrap();
    key.write_all(KEY.as_bytes()).unwrap();
    let load = |path: &Path| PdsLogin::new_private(READ_ORIGIN, DID, PDS, path.to_str().unwrap());
    assert!(load(key.path()).is_ok());

    let link = directory.path().join("linked.jwk");
    symlink(key.path(), &link).unwrap();
    assert!(load(&link).is_err());

    key.as_file()
        .set_permissions(std::fs::Permissions::from_mode(0o644))
        .unwrap();
    assert!(load(key.path()).is_err());
}

#[tokio::test]
async fn dispatch_quarantines_only_the_verified_profile_and_can_enroll_again() {
    let reader = tempfile::tempdir().unwrap();
    let sibling = tempfile::tempdir().unwrap();
    let read_key = key_file();
    let sibling_key = key_file();
    let mut signer = tempfile::NamedTempFile::new().unwrap();
    signer.write_all(KEY.as_bytes()).unwrap();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("templates/planner");
    let did = Did::new(DID.into()).unwrap();
    for (dir, key, role) in [
        (&reader, &read_key, Role::Read),
        (&sibling, &sibling_key, Role::Restore),
    ] {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let profile = binding(role);
        let grant = session(&profile, "initial");
        GrantStore::open(dir.path(), key.path(), profile)
            .unwrap()
            .set(did.clone(), grant)
            .await
            .unwrap();
    }

    let options = |origin: &str, key: &Path| {
        std::collections::BTreeMap::from([
            ("SPACE_BACKUP_ROLE", "read".into()),
            ("SPACE_BACKUP_DID", DID.into()),
            ("SPACE_BACKUP_PDS", PDS.into()),
            ("SPACE_BACKUP_ORIGIN", origin.into()),
            (
                "SPACE_BACKUP_STORE_DIR",
                reader.path().display().to_string(),
            ),
            ("SPACE_BACKUP_STORE_KEY_FILE", key.display().to_string()),
            (
                "SPACE_BACKUP_CLIENT_JWK",
                signer.path().display().to_string(),
            ),
            ("SPACE_BACKUP_CALLBACK_PORT", "12345".into()),
        ])
    };
    let cli = async |op: &str, config: std::collections::BTreeMap<&str, String>| {
        dispatch(
            &[op.into(), root.clone().into_os_string()],
            |name| {
                config
                    .get(name)
                    .cloned()
                    .ok_or_else(|| format!("missing {name}"))
            },
            std::convert::identity,
            async |_: PdsLogin, store: GrantStore, port: u16| {
                assert_eq!(op, "enroll");
                assert_eq!(port, 12345);
                assert!(store.get(&did).await.unwrap().is_none());
                store
                    .set(did.clone(), session(&binding(Role::Read), "reenrolled"))
                    .await
                    .map_err(|err| err.to_string())
            },
        )
        .await
    };
    let current = reader.path().join("session.enc");
    let sibling_session = sibling.path().join("session.enc");
    let untouched = std::fs::read(&sibling_session).unwrap();
    assert!(
        cli("reset", options(READ_ORIGIN, read_key.path()))
            .await
            .is_err()
    );
    let corrupt = b"synthetic damaged ciphertext";
    std::fs::write(&current, corrupt).unwrap();
    assert!(
        cli("enroll", options(READ_ORIGIN, read_key.path()))
            .await
            .is_err()
    );
    assert!(
        cli("revoke", options(READ_ORIGIN, read_key.path()))
            .await
            .is_err()
    );
    assert!(
        cli("reset", options(RESTORE_ORIGIN, read_key.path()))
            .await
            .is_err()
    );
    assert!(
        cli("reset", options(READ_ORIGIN, sibling_key.path()))
            .await
            .is_err()
    );
    assert_eq!(std::fs::read(&current).unwrap(), corrupt);
    cli("reset", options(READ_ORIGIN, read_key.path()))
        .await
        .unwrap();
    assert!(!current.exists());
    let quarantine = std::fs::read_dir(reader.path())
        .unwrap()
        .map(Result::unwrap)
        .find(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("quarantined-grant-")
        })
        .unwrap();
    assert_eq!(
        std::fs::read(quarantine.path().join("session.enc")).unwrap(),
        corrupt
    );
    cli("enroll", options(READ_ORIGIN, read_key.path()))
        .await
        .unwrap();

    let store = GrantStore::open(reader.path(), read_key.path(), binding(Role::Read)).unwrap();
    assert_eq!(
        store
            .get(&did)
            .await
            .unwrap()
            .unwrap()
            .token_set
            .access_token,
        "reenrolled-old-access"
    );
    assert_eq!(std::fs::read(sibling_session).unwrap(), untouched);
}

#[tokio::test]
async fn cli_recovery_uses_only_the_disposable_space_even_with_matching_record_keys() {
    use std::os::unix::fs::PermissionsExt;

    const PILOT: &str = "pilot-aaaaaaaaaaaaaaa3";
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("templates/planner");
    let output = tempfile::tempdir().unwrap();
    let artifact_key = key_file();
    let self_profile = tempfile::tempdir().unwrap();
    let pilot_read = tempfile::tempdir().unwrap();
    let pilot_restore = tempfile::tempdir().unwrap();
    let store_key = key_file();
    let mut signer = tempfile::NamedTempFile::new().unwrap();
    signer.write_all(KEY.as_bytes()).unwrap();
    for profile in [&self_profile, &pilot_read, &pilot_restore] {
        std::fs::set_permissions(profile.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    let pds = SyntheticPds::default();
    let mut self_goal = json!(package().manifest().collections[GOAL].examples[0]);
    self_goal["title"] = json!("Existing self goal");
    let mut pilot_goal = self_goal.clone();
    pilot_goal["title"] = json!("Disposable pilot goal");
    {
        let mut provider = pds.0.lock().unwrap();
        provider.record = Some(self_goal.clone());
        provider.pilot_record = Some(pilot_goal.clone());
    }

    let cli = async |space_key: Option<&str>,
                     op: &str,
                     role: Role,
                     profile: &Path,
                     artifact: Option<&Path>| {
        let mut args = Vec::<OsString>::new();
        if let Some(key) = space_key {
            args.extend(["--space-key".into(), key.into()]);
        }
        args.extend([op.into(), root.clone().into_os_string()]);
        args.extend(artifact.map(|path| path.as_os_str().to_owned()));
        let (name, origin) = match role {
            Role::Read => ("read", READ_ORIGIN),
            Role::Restore => ("restore", RESTORE_ORIGIN),
            Role::Browser => unreachable!("recovery test profile"),
        };
        let config = std::collections::BTreeMap::from([
            ("SPACE_BACKUP_ROLE", name.into()),
            ("SPACE_BACKUP_DID", DID.into()),
            ("SPACE_BACKUP_PDS", PDS.into()),
            ("SPACE_BACKUP_ORIGIN", origin.into()),
            ("SPACE_BACKUP_STORE_DIR", profile.display().to_string()),
            (
                "SPACE_BACKUP_STORE_KEY_FILE",
                store_key.path().display().to_string(),
            ),
            (
                "SPACE_BACKUP_CLIENT_JWK",
                signer.path().display().to_string(),
            ),
            (
                "SPACE_BACKUP_ARTIFACT_KEY_FILE",
                artifact_key.path().display().to_string(),
            ),
            ("SPACE_BACKUP_RESTORE_COLLECTIONS", GOAL.into()),
            ("SPACE_BACKUP_CALLBACK_PORT", "12345".into()),
        ]);
        dispatch(
            &args,
            |setting| {
                config
                    .get(setting)
                    .cloned()
                    .ok_or_else(|| format!("missing {setting}"))
            },
            |login| login.with_transport(pds.clone()),
            async |login: PdsLogin<SyntheticPds>, store: GrantStore, _| {
                let expected = binding_at(role, space_key.unwrap_or("self"));
                assert_eq!(login.job_metadata()["scope"], expected.scopes.join(" "));
                let mut grant = session(&expected, name);
                grant.token_set.scope = Some(provider_scopes(&expected));
                store
                    .set(expected.did.clone(), grant)
                    .await
                    .map_err(|err| err.to_string())
            },
        )
        .await
    };

    let self_artifact = output.path().join("self.enc");
    let pilot_artifact = output.path().join("pilot.enc");
    cli(None, "enroll", Role::Read, self_profile.path(), None)
        .await
        .unwrap();
    cli(
        None,
        "run",
        Role::Read,
        self_profile.path(),
        Some(&self_artifact),
    )
    .await
    .unwrap();
    {
        let mut provider = pds.0.lock().unwrap();
        provider.pilot_key = Some(PILOT.into());
        provider.targets.clear();
        provider.refreshes.clear();
    }

    assert!(
        cli(
            Some("self"),
            "run",
            Role::Read,
            self_profile.path(),
            Some(&pilot_artifact)
        )
        .await
        .is_err()
    );
    assert!(
        cli(
            Some(PILOT),
            "run",
            Role::Read,
            self_profile.path(),
            Some(&pilot_artifact)
        )
        .await
        .is_err()
    );
    assert!(pds.0.lock().unwrap().targets.is_empty());
    cli(Some(PILOT), "enroll", Role::Read, pilot_read.path(), None)
        .await
        .unwrap();
    cli(
        Some(PILOT),
        "enroll",
        Role::Restore,
        pilot_restore.path(),
        None,
    )
    .await
    .unwrap();
    cli(
        Some(PILOT),
        "run",
        Role::Read,
        pilot_read.path(),
        Some(&pilot_artifact),
    )
    .await
    .unwrap();

    let pilot_space = binding_at(Role::Read, PILOT).space;
    let cipher = encryption_key(artifact_key.path()).unwrap();
    let mut bytes = std::fs::read(&pilot_artifact).unwrap();
    let decoded: Value = serde_json::from_slice(
        unseal(&cipher, &artifact_binding(&pilot_space), &mut bytes).unwrap(),
    )
    .unwrap();
    assert_eq!(decoded["space"], pilot_space);
    assert_eq!(
        decoded["collections"][GOAL],
        json!([{"rkey":RKEY,"value":pilot_goal}])
    );

    let reads = {
        let mut provider = pds.0.lock().unwrap();
        provider.pilot_record = None;
        provider.targets.len()
    };
    let error = cli(
        Some(PILOT),
        "restore",
        Role::Restore,
        pilot_restore.path(),
        Some(&self_artifact),
    )
    .await
    .unwrap_err();
    assert!(
        error.contains("failed authentication for this Space"),
        "{error}"
    );
    {
        let provider = pds.0.lock().unwrap();
        assert_eq!(provider.targets.len(), reads);
        assert_eq!(provider.writes, 0);
    }

    cli(
        Some(PILOT),
        "restore",
        Role::Restore,
        pilot_restore.path(),
        Some(&pilot_artifact),
    )
    .await
    .unwrap();
    assert_eq!(pds.0.lock().unwrap().writes, 1);
    cli(
        Some(PILOT),
        "restore",
        Role::Restore,
        pilot_restore.path(),
        Some(&pilot_artifact),
    )
    .await
    .unwrap();
    let provider = pds.0.lock().unwrap();
    assert_eq!(provider.writes, 1);
    assert_eq!(provider.pilot_record.as_ref(), Some(&pilot_goal));
    assert_eq!(provider.record.as_ref(), Some(&self_goal));
    assert!(provider.targets.len() > reads);
    assert!(provider.targets.iter().all(|space| space == &pilot_space));
}

#[tokio::test]
async fn recovery_refuses_mismatched_issued_and_rotated_grants() {
    use std::os::unix::fs::PermissionsExt;

    const PILOT: &str = "pilot-aaaaaaaaaaaaaaa3";
    const FOREIGN: &str = "did:plc:zyxwvutsrqponmlkjihgfedc";
    let mut signer = tempfile::NamedTempFile::new().unwrap();
    signer.write_all(KEY.as_bytes()).unwrap();
    let key = key_file();
    let did = Did::new(DID.into()).unwrap();
    let planner = package();
    let space = PersonalSpace::with_key(&planner, DID, PILOT).unwrap();
    let approved = binding_at(Role::Read, PILOT);
    let exact = provider_scopes(&approved);
    let invalid_scopes = [
        exact.replace(DID, FOREIGN),
        exact.replace(DID, "*"),
        exact.replace(PILOT, "self"),
        exact.replace("action=read_self", "action=read"),
        provider_scopes(&binding_at(Role::Restore, PILOT)),
        format!("{exact} offline_access"),
        "atproto".into(),
    ];
    for (scope, subject) in invalid_scopes
        .into_iter()
        .map(|scope| (scope, DID))
        .chain([(exact.clone(), FOREIGN)])
    {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let store =
            GrantStore::open(dir.path(), key.path(), binding_at(Role::Read, PILOT)).unwrap();
        let mut grant = session(&approved, "read");
        grant.token_set.scope = Some(scope.clone());
        grant.token_set.sub = Did::new(subject.into()).unwrap();
        assert!(store.set(did.clone(), grant).await.is_err());
        assert!(store.get(&did).await.unwrap().is_none());

        // Simulate the code-exchange token being stored, then restart the worker.
        let mut valid = session(&approved, "read");
        valid.token_set.scope = Some(exact.clone());
        valid.token_set.refresh_token = None;
        assert!(store.set(did.clone(), valid.clone()).await.is_err());
        valid.token_set.refresh_token = Some("read-old-refresh".into());
        let mut wrong_subject = valid.clone();
        wrong_subject.token_set.sub = Did::new(FOREIGN.into()).unwrap();
        assert!(store.set(did.clone(), wrong_subject).await.is_err());
        store.set(did.clone(), valid).await.unwrap();
        drop(store);
        let before = std::fs::read(dir.path().join("session.enc")).unwrap();
        let pds = SyntheticPds::default();
        {
            let mut fixture = pds.0.lock().unwrap();
            fixture.pilot_key = Some(PILOT.into());
            fixture.refresh_scope = Some(scope);
            fixture.refresh_subject = Some(subject.into());
        }
        let login = |origin| {
            let mut login =
                PdsLogin::new_private(origin, DID, PDS, signer.path().to_str().unwrap()).unwrap();
            login.configure_job(&approved.scopes);
            login.with_transport(pds.clone())
        };
        let store =
            GrantStore::open(dir.path(), key.path(), binding_at(Role::Read, PILOT)).unwrap();
        assert!(login(RESTORE_ORIGIN).resume_job(store).await.is_err());
        assert!(pds.0.lock().unwrap().targets.is_empty());
        let store =
            GrantStore::open(dir.path(), key.path(), binding_at(Role::Read, PILOT)).unwrap();
        let session = login(READ_ORIGIN).resume_job(store).await.unwrap();
        assert!(space.check_installed(&session).await.is_err());
        assert_eq!(pds.0.lock().unwrap().refreshes, ["read"]);
        assert_eq!(
            pds.0.lock().unwrap().refreshed_requests,
            0,
            "must not use rejected refreshed token"
        );
        drop(session);
        assert_eq!(
            std::fs::read(dir.path().join("session.enc")).unwrap(),
            before
        );
    }
}

#[tokio::test]
async fn drill_delete_verifies_exact_target_backup_and_live_value() {
    const PILOT: &str = "pilot-aaaaaaaaaaaaaaa3";
    let planner = package();
    let pilot = PersonalSpace::with_key(&planner, DID, PILOT).unwrap();
    let owner = PersonalSpace::new(&planner, DID).unwrap();
    let expected = json!(planner.manifest().collections[GOAL].examples[0]);
    let uri = pilot.request_delete(GOAL, RKEY).unwrap();
    let self_uri = owner.request_delete(GOAL, RKEY).unwrap();
    let mut self_goal = expected.clone();
    self_goal["title"] = json!("Distinct self goal");
    let backup = |space: &str, key: &str| {
        crate_projects::planner::Backup::parse(
            json!({
                "formatVersion":1,"template":"planner","space":space,
                "collections":{GOAL:[{"rkey":key,"value":expected}]}
            }),
            &planner,
        )
        .unwrap()
    };
    assert!(drill::only_goal(backup(owner.uri(), RKEY), pilot.uri(), RKEY).is_err());
    assert!(drill::only_goal(backup(pilot.uri(), RKEY), pilot.uri(), "another").is_err());
    let mut linked = expected.clone();
    linked["horizon"] = json!("monthly");
    linked["period"] = json!("2027-01");
    linked["parentGoal"] = json!("3jzfcijpj2z2e");
    let linked_backup = crate_projects::planner::Backup::parse(
        json!({
            "formatVersion":1,"template":"planner","space":pilot.uri(),
            "collections":{GOAL:[{"rkey":RKEY,"value":linked}]}
        }),
        &planner,
    )
    .unwrap();
    assert!(
        drill::only_goal(linked_backup, pilot.uri(), RKEY)
            .unwrap_err()
            .contains("cannot be restored independently")
    );
    let expected = drill::only_goal(backup(pilot.uri(), RKEY), pilot.uri(), RKEY).unwrap();

    let pds = SyntheticPds::default();
    {
        let mut fixture = pds.0.lock().unwrap();
        fixture.pilot_key = Some(PILOT.into());
        fixture.record = Some(self_goal.clone());
        fixture.pilot_record = Some(expected.clone());
    }
    // The deletion helper sees a fixture token. Production uses a fresh
    // read+delete-only loopback grant and never the restore app's grant.
    let client = DeleteFixture(pds.clone());
    let linked_result = drill::remove_verified_goal(&pilot, &client, RKEY, &uri, &linked, |_| {
        panic!("linked backup cannot reach confirmation")
    })
    .await;
    assert!(
        linked_result
            .unwrap_err()
            .contains("cannot be restored independently")
    );
    assert_eq!(pds.0.lock().unwrap().outbound_deletes, 0);

    for (space, target) in [(&owner, self_uri.as_str()), (&pilot, self_uri.as_str())] {
        assert!(
            drill::remove_verified_goal(space, &client, RKEY, target, &expected, |_| {
                panic!("wrong target cannot reach confirmation")
            })
            .await
            .is_err()
        );
    }
    assert!(pds.0.lock().unwrap().targets.is_empty());
    assert!(
        drill::remove_verified_goal(&pilot, &client, RKEY, &uri, &self_goal, |_| {
            panic!("different content cannot reach confirmation")
        })
        .await
        .is_err()
    );
    assert!(
        drill::remove_verified_goal(&pilot, &client, RKEY, &uri, &expected, |_| Ok(false))
            .await
            .is_err()
    );
    assert!(
        drill::remove_verified_goal(&pilot, &client, RKEY, &uri, &expected, |_| {
            pds.0.lock().unwrap().pilot_record = Some(self_goal.clone());
            Ok(true)
        })
        .await
        .is_err()
    );
    pds.0.lock().unwrap().pilot_record = Some(expected.clone());
    assert!(
        drill::remove_verified_goal(&pilot, &client, RKEY, &uri, &expected, |_| {
            pds.0.lock().unwrap().cid = Some("differentcid".into());
            Ok(true)
        })
        .await
        .is_err()
    );
    pds.0.lock().unwrap().cid = None;
    assert_eq!(pds.0.lock().unwrap().deletes, 0);
    pds.0.lock().unwrap().pilot_record = Some(expected.clone());
    let cid = drill::remove_verified_goal(&pilot, &client, RKEY, &uri, &expected, |confirmation| {
        assert_eq!(confirmation, format!("{uri} fixture"));
        Ok(true)
    })
    .await
    .unwrap();
    assert_eq!(cid, "fixture");
    let fixture = pds.0.lock().unwrap();
    assert_eq!(fixture.deletes, 1);
    assert!(fixture.pilot_record.is_none());
    assert_eq!(fixture.record.as_ref(), Some(&self_goal));
    assert!(fixture.targets.iter().all(|target| target == pilot.uri()));
}

struct DeleteFixture(SyntheticPds);

impl atrium_xrpc::XrpcClient for DeleteFixture {
    fn base_uri(&self) -> String {
        PDS.into()
    }
}

impl HttpClient for DeleteFixture {
    async fn send_http(
        &self,
        mut request: Request<Vec<u8>>,
    ) -> Result<Response<Vec<u8>>, Box<dyn std::error::Error + Send + Sync>> {
        request.headers_mut().insert("dpop", "fixture".parse()?);
        request
            .headers_mut()
            .insert("authorization", "DPoP delete-access".parse()?);
        self.0.send_http(request).await
    }
}

#[tokio::test]
async fn atrium_cannot_dispatch_drill_delete_twice_after_invalid_token() {
    use std::os::unix::fs::PermissionsExt;

    const PILOT: &str = "pilot-aaaaaaaaaaaaaaa3";
    let planner = package();
    let pilot = PersonalSpace::with_key(&planner, DID, PILOT).unwrap();
    let uri = pilot.request_delete(GOAL, RKEY).unwrap();
    let value = json!(planner.manifest().collections[GOAL].examples[0]);
    let state = SyntheticPds::default();
    {
        let mut fixture = state.0.lock().unwrap();
        fixture.pilot_key = Some(PILOT.into());
        fixture.pilot_record = Some(value.clone());
        fixture.fail_delete_auth = true;
    }

    // Resume an actual Atrium session over the same single-dispatch transport
    // as the drill. The fixture rejects refresh and reports an invalid token
    // on the first delete, which makes Atrium attempt a second XRPC call.
    let profile = tempfile::tempdir().unwrap();
    std::fs::set_permissions(profile.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let key = key_file();
    let mut signer = tempfile::NamedTempFile::new().unwrap();
    signer.write_all(KEY.as_bytes()).unwrap();
    let binding = binding_at(Role::Read, PILOT);
    let mut grant = session(&binding, "read");
    grant.token_set.access_token = "delete-access".into();
    let mut login =
        PdsLogin::new_private(READ_ORIGIN, DID, PDS, signer.path().to_str().unwrap()).unwrap();
    login.configure_job(&binding.scopes);
    let store = GrantStore::open(profile.path(), key.path(), binding).unwrap();
    store
        .set(Did::new(DID.into()).unwrap(), grant)
        .await
        .unwrap();
    let session = login
        .with_transport(crate::dev_cli::LoopbackTransport::new(state.clone(), true))
        .resume_job(store)
        .await
        .unwrap();
    let error = drill::remove_verified_goal(&pilot, &session, RKEY, &uri, &value, |_| Ok(true))
        .await
        .unwrap_err();
    assert!(error.contains("may have committed"), "{error}");
    let fixture = state.0.lock().unwrap();
    assert_eq!(fixture.outbound_deletes, 1);
    assert_eq!(fixture.deletes, 0);
    assert_eq!(fixture.pilot_record.as_ref(), Some(&value));
}

#[tokio::test]
async fn encrypted_grant_survives_process_exit() {
    use std::os::unix::fs::PermissionsExt;

    const DIRECTORY: &str = "PLANNER_TEST_RESTART_GRANT_DIR";
    const KEY_PATH: &str = "PLANNER_TEST_RESTART_GRANT_KEY";
    const PHASE: &str = "PLANNER_TEST_RESTART_GRANT_PHASE";
    let profile = || binding_at(Role::Read, "weekly");
    if let Some(directory) = std::env::var_os(DIRECTORY) {
        let key = std::env::var_os(KEY_PATH).unwrap();
        let store = GrantStore::open(Path::new(&directory), Path::new(&key), profile()).unwrap();
        let did = profile().did;
        match std::env::var(PHASE).unwrap().as_str() {
            "write" => store
                .set(did, session(&profile(), "restart"))
                .await
                .unwrap(),
            "read" => {
                let grant = store.get(&did).await.unwrap().unwrap();
                assert_eq!(
                    grant.token_set.refresh_token.as_deref(),
                    Some("restart-old-refresh")
                );
                let other = Did::new("did:plc:bbbbbbbbbbbbbbbbbbbbbbbb".into()).unwrap();
                assert!(store.get(&other).await.unwrap().is_none());
                store.del(&did).await.unwrap();
            }
            "revoked" => assert!(store.get(&did).await.unwrap().is_none()),
            phase => panic!("unexpected test phase {phase}"),
        }
        return;
    }

    let directory = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let key = key_file();
    for phase in ["write", "read", "revoked"] {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "backup_job::tests::encrypted_grant_survives_process_exit",
            ])
            .env(DIRECTORY, directory.path())
            .env(KEY_PATH, key.path())
            .env(PHASE, phase)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "grant store subprocess {phase} failed: {} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
