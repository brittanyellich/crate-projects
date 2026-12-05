use atrium_xrpc::XrpcClient;
use serde_json::{Value, json};
use crate_projects::{
    personal::{PersonalSpace, RecordWrite, WriteAction},
    planner::{self, Backup},
};

use super::AccountServer;

impl<X: XrpcClient + Sync + 'static> AccountServer<X> {
    pub(super) async fn ensure_imported(
        &self,
        space: &PersonalSpace<'_>,
        collection: &str,
        row: &planner::Record,
    ) -> Result<bool, String> {
        match space
            .write(
                &self.0.pds,
                RecordWrite {
                    action: WriteAction::Create,
                    collection,
                    key: Some(&row.rkey),
                    value: &row.value,
                },
            )
            .await
        {
            Ok(_) => Ok(true),
            Err(error) if error.ends_with("(RecordAlreadyExists)") => {
                if self.existing(space, collection, &row.rkey).await?.as_ref() == Some(&row.value) {
                    Ok(false)
                } else {
                    Err(format!("import conflict at {collection}/{}", row.rkey))
                }
            }
            Err(error) => Err(error),
        }
    }

    pub(super) async fn import(
        &self,
        space: &PersonalSpace<'_>,
        backup: Value,
    ) -> Result<Value, String> {
        let backup = Backup::parse(backup, &self.0.package)?;
        if backup.space != space.uri() {
            return Err("backup does not identify this account and space".into());
        }
        if backup.collections.values().all(Vec::is_empty) {
            space.check_installed(&self.0.pds).await?;
            return Ok(json!({"created":0,"unchanged":0}));
        }
        for (collection, rows) in &backup.collections {
            if !rows.is_empty() {
                self.require_write(collection)?;
            }
        }
        let goals: std::collections::BTreeMap<_, _> = backup
            .collections
            .get(planner::GOAL)
            .into_iter()
            .flatten()
            .map(|row| (row.rkey.as_str(), &row.value))
            .collect();
        let mut to_create = Vec::new();
        let mut unchanged = 0;
        for (collection, rows) in &backup.collections {
            for row in rows {
                if collection == planner::GOAL
                    && let Some(key) = planner::goal_parent(&row.value)?
                {
                    let parent = match goals.get(key) {
                        Some(parent) => (*parent).clone(),
                        None => self
                            .existing(space, planner::GOAL, key)
                            .await?
                            .ok_or("imported goal's parent was not found")?,
                    };
                    planner::check_goal_link(&row.value, &parent)?;
                }
                if collection == planner::CHECKPOINT {
                    planner::checkpoint_parts(&row.value, &row.rkey)?;
                    backup.annual_state(
                        row.value["year"]
                            .as_u64()
                            .ok_or("invalid checkpoint year")?,
                    )?;
                }
                match self.existing(space, collection, &row.rkey).await? {
                    Some(value) if value == row.value => unchanged += 1,
                    Some(_) => return Err(format!("import conflict at {collection}/{}", row.rkey)),
                    None => to_create.push((collection, row)),
                }
            }
        }
        to_create.sort_by_key(|(collection, row)| {
            if collection.as_str() == planner::GOAL {
                match row.value["horizon"].as_str() {
                    Some("monthly") => return (1, 0),
                    Some("weekly") => return (2, 0),
                    _ => {}
                }
            }
            if collection.as_str() == planner::CHECKPOINT {
                return (3, planner::checkpoint_order(&row.value));
            }
            if collection.as_str() == crate_projects::realign::DRAFT {
                return (4, 0);
            }
            (0, 0)
        });
        let mut created = 0;
        for (collection, row) in to_create {
            if self.ensure_imported(space, collection, row).await? {
                created += 1;
            } else {
                unchanged += 1;
            }
        }
        Ok(json!({"created":created, "unchanged":unchanged}))
    }

    pub(super) async fn validate_planner_record(
        &self,
        space: &PersonalSpace<'_>,
        collection: &str,
        key: Option<&str>,
        record: &Value,
    ) -> Result<(), String> {
        // Validate first so malformed values cannot trigger any PDS request.
        self.0.package.validate_record(collection, record)?;
        planner::validate_daily_record(collection, key, record)?;
        if collection == planner::GOAL
            && let Some(parent) = planner::goal_parent(record)?
        {
            let value = self
                .existing(space, planner::GOAL, parent)
                .await?
                .ok_or("parent goal was not found")?;
            planner::check_goal_link(record, &value)?;
        }
        if collection == planner::CHECKPOINT {
            let key = key.ok_or("annual checkpoint requires its deterministic record key")?;
            let (path, step) = planner::checkpoint_parts(record, key)?;
            let backup = Backup::parse(self.export(space).await?, &self.0.package)?;
            let state =
                backup.annual_state(record["year"].as_u64().ok_or("invalid checkpoint year")?)?;
            if state["path"].as_str().is_some_and(|saved| saved != path)
                || state["next"].as_str() != Some(step)
            {
                return Err("checkpoint must be the next step on the saved annual path".into());
            }
        }
        Ok(())
    }
}
