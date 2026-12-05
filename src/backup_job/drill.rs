use std::{
    io::{self, IsTerminal},
    path::Path,
};

use atrium_xrpc::XrpcClient;
use serde_json::{Value, json};
use crate_projects::{
    TemplatePackage,
    personal::{PersonalSpace, WriteAction},
    planner::{Backup, GOAL},
};

pub(super) const USAGE: &str = "planner-backup --space-key PILOT_KEY delete-backed-up-goal <planner-package> <encrypted-artifact> <rkey>";

pub(super) async fn run(
    root: &Path,
    artifact: &Path,
    rkey: &str,
    space_key: &str,
    setting: &impl Fn(&str) -> Result<String, String>,
) -> Result<(), String> {
    if !io::stdin().is_terminal() {
        return Err("drill deletion requires interactive confirmation".into());
    }
    let package = TemplatePackage::load(root)?;
    if package.manifest().id != "planner" {
        return Err("drill deletion requires the planner package".into());
    }
    let did = setting("SPACE_BACKUP_DID")?;
    let space = PersonalSpace::with_key(&package, &did, space_key)?;
    let expected_uri = space.request_delete(GOAL, rkey)?;
    let key = super::encryption_key(Path::new(&setting("SPACE_BACKUP_ARTIFACT_KEY_FILE")?))
        .map_err(|_| "could not read the backup encryption key")?;
    let raw = super::read_backup(artifact, &key, space.uri())?;
    let expected = only_goal(Backup::parse(raw, &package)?, space.uri(), rkey)?;
    let scope = space.scope(false, Some((GOAL, WriteAction::Delete)))?;
    let session =
        crate::dev_cli::authorize_exact(&setting("SPACE_BACKUP_PDS")?, &did, scope).await?;
    let cid = remove_verified_goal(
        &space,
        &session,
        rkey,
        &expected_uri,
        &expected,
        |confirmation| {
            eprintln!("Keep all other writers paused. Type this exact URI and CID to confirm:");
            eprintln!("{confirmation}");
            let mut input = String::new();
            io::stdin()
                .read_line(&mut input)
                .map_err(|_| "could not read deletion confirmation")?;
            Ok(input.trim() == confirmation)
        },
    )
    .await?;
    println!(
        "{}",
        json!({"deleted":true,"uri":expected_uri,"previousCid":cid})
    );
    Ok(())
}

pub(super) fn only_goal(backup: Backup, uri: &str, rkey: &str) -> Result<Value, String> {
    if backup.space != uri || backup.collections.values().map(Vec::len).sum::<usize>() != 1 {
        return Err("backup must contain exactly one record in the target Space".into());
    }
    let Some([goal]) = backup.collections.get(GOAL).map(Vec::as_slice) else {
        return Err("backup must contain exactly one planner goal".into());
    };
    if goal.rkey != rkey {
        return Err("the backup goal key differs from the requested key".into());
    }
    require_independently_restorable(&goal.value)?;
    Ok(goal.value.clone())
}

fn require_independently_restorable(goal: &Value) -> Result<(), String> {
    if crate_projects::planner::goal_parent(goal)?.is_some() {
        return Err(
            "the backup goal depends on a parent and cannot be restored independently".into(),
        );
    }
    Ok(())
}

pub(super) async fn remove_verified_goal(
    space: &PersonalSpace<'_>,
    pds: &(impl XrpcClient + Sync),
    rkey: &str,
    uri: &str,
    expected: &Value,
    confirm: impl FnOnce(&str) -> Result<bool, String>,
) -> Result<String, String> {
    require_independently_restorable(expected)?;
    let key = space.uri().rsplit('/').next().ok_or("missing Space key")?;
    crate::hosted_signin::validate_pilot_key(key)?;
    if space.request_delete(GOAL, rkey)? != uri {
        return Err("the deletion URI differs from the exact pilot goal".into());
    }
    let current = space.get(pds, GOAL, rkey).await?;
    let cid = current["cid"]
        .as_str()
        .filter(|value| !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_alphanumeric()))
        .ok_or("live goal did not return a usable CID")?;
    if current.get("value") != Some(expected) {
        return Err("live goal differs from the backup".into());
    }
    if !confirm(&format!("{uri} {cid}"))? {
        return Err("exact goal deletion was not confirmed".into());
    }
    let refreshed = space.get(pds, GOAL, rkey).await?;
    if refreshed["cid"].as_str() != Some(cid) || refreshed.get("value") != Some(expected) {
        return Err("live goal changed after confirmation".into());
    }
    // The Spaces delete contract has no atomic CID precondition. This
    // final read detects intervening changes before dispatch, not later races.
    space.delete(pds, GOAL, rkey, uri).await.map_err(|_| {
        "the delete may have committed; preserve the backup and read the exact key before proceeding"
    })?;
    match space.get(pds, GOAL, rkey).await {
        Err(error)
            if matches!(
                error.as_str(),
                "getRecord failed with HTTP 400 (RecordNotFound)"
                    | "getRecord failed with HTTP 404 (RecordNotFound)"
            ) =>
        {
            Ok(cid.into())
        }
        _ => Err("could not verify the goal is absent; preserve the encrypted backup".into()),
    }
}
