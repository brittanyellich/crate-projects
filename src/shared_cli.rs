use std::{fs::File, io::Read, path::Path};

use serde_json::Value;
use crate_projects::{
    TemplatePackage,
    shared::{Household, Permission, SPACE_KEY},
    shared_sync::SharedSync,
};

use crate::dev_cli;

pub async fn run(args: &[String]) -> Result<(), String> {
    let mut key = None;
    let mut writer_origins = Vec::new();
    let mut args = args;
    while let [flag, value, rest @ ..] = args {
        match flag.as_str() {
            "--space-key" if key.is_none() => key = Some(value.as_str()),
            "--allow-writer-pds" => writer_origins.push(value.as_str()),
            _ => break,
        }
        args = rest;
    }
    let [
        root,
        actor_pds,
        actor,
        authority_pds,
        authority,
        operation @ ..,
    ] = args
    else {
        return Err("usage: dev-shared [--space-key KEY] [--allow-writer-pds ORIGIN]... <package> <actor-pds> <actor-did> <authority-pds> <authority-did> <install|install-fresh|list-members|add-member DID|remove-member DID CONFIRMATION|create COLLECTION JSON-FILE|sync>".into());
    };
    let package = TemplatePackage::load(Path::new(root))?;
    let household = Household::new(&package, actor, authority, key.unwrap_or(SPACE_KEY))?;
    let sync = SharedSync::new(actor_pds, authority_pds, &writer_origins)?;
    let [name, params @ ..] = operation else {
        return Err("missing shared operation".into());
    };
    let permission = match (name.as_str(), params) {
        ("install" | "install-fresh", []) => Permission::Install,
        ("list-members", []) => Permission::List,
        ("add-member", [_]) => Permission::ManageMembers,
        ("remove-member", [member, confirmation]) => {
            let target = household.removal_target(member)?;
            if *confirmation != target {
                return Err(format!("To confirm, supply this exact argument: {target}"));
            }
            Permission::ManageMembers
        }
        ("create", [collection, _]) => Permission::Create(collection),
        ("sync", []) => Permission::Read,
        _ => return Err("invalid shared operation or arguments".into()),
    };
    let scope = household.scope(permission)?;
    let value = if let ("create", [collection, path]) = (name.as_str(), params) {
        let file = File::open(path).map_err(|_| "could not open record file")?;
        let mut input = Vec::new();
        file.take(64 * 1024 + 1)
            .read_to_end(&mut input)
            .map_err(|_| "could not read record file")?;
        if input.len() > 64 * 1024 {
            return Err("record file exceeds 64 KiB".into());
        }
        let value: Value = serde_json::from_slice(&input).map_err(|_| "invalid record JSON")?;
        household.validate_record(collection, &value)?;
        Some(value)
    } else {
        None
    };
    let pds = dev_cli::authorize(actor_pds, actor, scope).await?;
    // getSpace is owner-only even when the actor and authority share a PDS.
    let owner_session = if actor != authority
        && matches!(permission, Permission::Read | Permission::Create(_))
    {
        let owner = Household::new(&package, authority, authority, key.unwrap_or(SPACE_KEY))?;
        eprintln!("Approve the household authority's read-only policy check.");
        Some(dev_cli::authorize(authority_pds, authority, owner.scope(Permission::List)?).await?)
    } else {
        None
    };
    let authority_session = owner_session.as_ref().unwrap_or(&pds);
    let result = match (name.as_str(), params) {
        ("install" | "install-fresh", []) => {
            household.install(&pds, name == "install-fresh").await?
        }
        ("list-members", []) => household.list_members(&pds).await?,
        ("add-member", [member]) => household.add_member(&pds, member).await?,
        ("remove-member", [member, confirmation]) => {
            household.remove_member(&pds, member, confirmation).await?
        }
        ("create", [collection, _]) => {
            sync.create_record(
                &pds,
                authority_session,
                &household,
                collection,
                value.ok_or("missing record")?,
            )
            .await?
        }
        ("sync", []) => sync.pull(&pds, authority_session, &household).await?,
        _ => return Err("invalid shared operation or arguments".into()),
    };
    println!("{result}");
    Ok(())
}
