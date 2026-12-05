use std::{collections::BTreeSet, env, ffi::OsString, path::Path, time::Duration};

use atrium_api::types::string::Did;
use atrium_common::store::Store;
use atrium_xrpc::HttpClient;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use crate_projects::{
    TemplatePackage,
    personal::{PersonalSpace, WriteAction},
};
use url::Host;

use crate::{hosted::endpoint, hosted_signin::pds::PdsLogin, mcp_account::AccountServer};
use storage::{
    Binding, GrantStore, atomic_private_write, encryption_key, read_private, seal, unseal,
};

mod drill;
pub(crate) mod storage;

const USAGE: &str = "planner-backup [--space-key PILOT_KEY] <metadata|enroll|run|restore|revoke|reset> <planner-package> [encrypted-artifact]";
const MAX_ARTIFACT: usize = 9 * 1024 * 1024;

#[derive(Clone, Copy, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Role {
    Read,
    Restore,
    Browser,
}

fn setting(name: &str) -> Result<String, String> {
    env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| format!("set {name}"))
}

fn operation_role(value: &str) -> Result<Role, String> {
    match value {
        "read" => Ok(Role::Read),
        "restore" => Ok(Role::Restore),
        _ => Err("SPACE_BACKUP_ROLE must be read or restore".into()),
    }
}

fn read_write_collections(
    role: Role,
    setting: &impl Fn(&str) -> Result<String, String>,
) -> Result<BTreeSet<String>, String> {
    match role {
        Role::Read => Ok(BTreeSet::new()),
        Role::Browser => Err("browser grants are not recovery profiles".into()),
        Role::Restore => Ok(setting("SPACE_BACKUP_RESTORE_COLLECTIONS")?
            .split_ascii_whitespace()
            .map(str::to_owned)
            .collect()),
    }
}

fn artifact_binding(space: &str) -> Vec<u8> {
    format!("planner-backup-v1\n{space}").into_bytes()
}

pub(crate) async fn run(args: &[OsString]) -> Result<(), String> {
    dispatch(
        args,
        setting,
        std::convert::identity,
        async |login: PdsLogin, store, port| login.enroll_job(store, port).await,
    )
    .await
}

async fn dispatch<T: HttpClient + Clone + Send + Sync + 'static>(
    args: &[OsString],
    setting: impl Fn(&str) -> Result<String, String>,
    transport: impl FnOnce(PdsLogin) -> PdsLogin<T>,
    enroll: impl AsyncFnOnce(PdsLogin<T>, GrantStore, u16) -> Result<(), String>,
) -> Result<(), String> {
    let (space_key, args) = match args {
        [flag, key, rest @ ..] if flag == "--space-key" => {
            let key = key.to_str().ok_or(USAGE)?;
            crate::hosted_signin::validate_pilot_key(key)?;
            (key, rest)
        }
        _ => ("self", args),
    };
    let [operation, root, arguments @ ..] = args else {
        return Err(USAGE.into());
    };
    let op = operation.to_str().ok_or(USAGE)?;
    if op == "delete-backed-up-goal" {
        let [artifact, rkey] = arguments else {
            return Err(drill::USAGE.into());
        };
        crate::hosted_signin::validate_pilot_key(space_key)?;
        return drill::run(
            Path::new(root),
            Path::new(artifact),
            rkey.to_str().ok_or(drill::USAGE)?,
            space_key,
            &setting,
        )
        .await;
    }
    let artifact = match (op, arguments) {
        ("run" | "restore", [artifact]) => Some(Path::new(artifact)),
        ("metadata" | "enroll" | "revoke" | "reset", []) => None,
        _ => return Err(USAGE.into()),
    };
    let role = operation_role(&setting("SPACE_BACKUP_ROLE")?)?;
    if (op == "run" && role != Role::Read) || (op == "restore" && role != Role::Restore) {
        return Err("operation does not match the approved job role".into());
    }
    let package = TemplatePackage::load(Path::new(root))?;
    if package.manifest().id != "planner" {
        return Err("scheduled recovery requires the planner package".into());
    }
    let did = setting("SPACE_BACKUP_DID")?;
    let space = PersonalSpace::with_key(&package, &did, space_key)?;
    let space_uri = space.uri().to_owned();
    let write_collections = read_write_collections(role, &setting)?;
    let mut scopes = vec!["atproto".to_owned(), space.scope(false, None)?];
    for collection in &write_collections {
        scopes.push(space.scope(false, Some((collection, WriteAction::Create)))?);
    }
    let pds = setting("SPACE_BACKUP_PDS")?;
    let origin = endpoint(&setting("SPACE_BACKUP_ORIGIN")?)?;
    if origin.path() != "/" || !matches!(origin.host(), Some(Host::Domain(_))) {
        return Err("expected the job application's HTTPS hostname".into());
    }
    let origin = origin.origin().ascii_serialization();
    let client = format!("{origin}/oauth/atproto/client-metadata.json");
    if op == "metadata" {
        let mut login =
            PdsLogin::new_private(&origin, &did, &pds, &setting("SPACE_BACKUP_CLIENT_JWK")?)?;
        login.configure_job(&scopes);
        println!("{}", login.job_metadata());
        return Ok(());
    }
    let identity = Did::new(did.clone()).map_err(|_| "invalid job DID")?;
    let store = GrantStore::open(
        Path::new(&setting("SPACE_BACKUP_STORE_DIR")?),
        Path::new(&setting("SPACE_BACKUP_STORE_KEY_FILE")?),
        Binding {
            did: identity.clone(),
            client,
            pds: pds.clone(),
            space: space_uri.clone(),
            role,
            scopes: scopes.clone(),
            browser_slot: None,
        },
    )
    .map_err(|err| format!("could not open grant profile: {err}"))?;
    if op == "reset" {
        let path = store
            .reset_unreadable(&identity)
            .await
            .map_err(|err| format!("could not reset local grant profile: {err}"))?;
        println!(
            "Quarantined local grant in {}. Upstream authorization is unchanged.",
            path.display()
        );
        return Ok(());
    }
    store
        .check_profile_if_present()
        .map_err(|_| "could not verify the grant profile")?;
    let saved = store
        .get(&identity)
        .await
        .map_err(|_| "could not read the approved grant")?;
    if op == "revoke" {
        store
            .del(&identity)
            .await
            .map_err(|_| "could not revoke the local grant profile")?;
        return Ok(());
    }
    let mut login =
        PdsLogin::new_private(&origin, &did, &pds, &setting("SPACE_BACKUP_CLIENT_JWK")?)?;
    login.configure_job(&scopes);
    let login = transport(login);
    if op == "enroll" {
        if saved.is_some() {
            return Err("a local grant already exists for this profile".into());
        }
        let port = setting("SPACE_BACKUP_CALLBACK_PORT")?
            .parse::<u16>()
            .ok()
            .filter(|port| *port > 0)
            .ok_or("invalid loopback callback port")?;
        return enroll(login, store, port).await;
    }
    if saved.is_none() {
        return Err("no approved grant is stored for this profile".into());
    }
    drop(saved);

    let artifact = artifact.expect("validated job artifact path");
    let key = encryption_key(Path::new(&setting("SPACE_BACKUP_ARTIFACT_KEY_FILE")?))
        .map_err(|_| "could not read the backup encryption key")?;
    let receipt = tokio::time::timeout(Duration::from_secs(120), async {
        let session = login.resume_job(store).await?;
        let account = AccountServer::from_package_at(
            package,
            did,
            space_key.into(),
            write_collections,
            session,
            false,
        )?;
        execute_job(&account, role, artifact, &key, &space_uri).await
    })
    .await
    .map_err(|_| "job timed out; retry with the same authenticated backup if restoring")??;
    println!("{receipt}");
    Ok(())
}

async fn execute_job<X: atrium_xrpc::XrpcClient + Sync + 'static>(
    account: &AccountServer<X>,
    role: Role,
    artifact: &Path,
    key: &ring::aead::LessSafeKey,
    space_uri: &str,
) -> Result<Value, String> {
    let aad = artifact_binding(space_uri);
    if role == Role::Read {
        let export = account
            .account_tool(
                "export_space",
                Some(serde_json::Map::from_iter([(
                    "id".into(),
                    json!("planner"),
                )])),
            )
            .await
            .map_err(|_| "could not export the consented planner Space")?;
        let encoded = serde_json::to_vec(&export).map_err(|_| "could not encode backup")?;
        let bytes = seal(key, &aad, encoded).map_err(|_| "could not encrypt backup")?;
        if bytes.len() > MAX_ARTIFACT {
            return Err("encrypted backup exceeds the local artifact limit".into());
        }
        atomic_private_write(artifact, &bytes, false)
            .map_err(|_| "could not publish a new backup artifact")?;
        let rows: usize = export["collections"]
            .as_object()
            .into_iter()
            .flat_map(|map| map.values())
            .filter_map(Value::as_array)
            .map(Vec::len)
            .sum();
        Ok(json!({"records":rows,"ciphertextSha256":format!("{:x}", Sha256::digest(&bytes))}))
    } else {
        let backup = read_backup(artifact, key, space_uri)?;
        account
            .account_tool(
                "import_space",
                Some(serde_json::Map::from_iter([
                    ("id".into(), json!("planner")),
                    ("backup".into(), backup),
                ])),
            )
            .await
            .map_err(|_| "could not restore the consented planner Space".into())
    }
}

fn read_backup(
    artifact: &Path,
    key: &ring::aead::LessSafeKey,
    space_uri: &str,
) -> Result<Value, String> {
    let mut bytes = read_private(artifact, MAX_ARTIFACT)
        .map_err(|_| "could not read the private backup artifact")?;
    let plaintext = unseal(key, &artifact_binding(space_uri), &mut bytes)
        .map_err(|_| "backup failed authentication for this Space")?;
    serde_json::from_slice(plaintext).map_err(|_| "invalid backup JSON".into())
}

#[cfg(test)]
mod tests;
