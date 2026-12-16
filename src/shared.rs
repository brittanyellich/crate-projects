//! Scope and operations for the household memberspace.
use std::collections::BTreeSet;

use atproto_space::RecordUri;
use atrium_xrpc::{XrpcClient, http::Method};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    SpacePolicy, TemplatePackage,
    personal::{CallError, call_nsid, check_key},
};

pub const SPACE_TYPE: &str = "social.crate.meal.household";
pub const SPACE_KEY: &str = "self";
const MEAL: &str = "social.crate.meal.meal";
const GROCERY: &str = "social.crate.meal.grocery";
const POLICY: &str = "com.atproto.memberspace.policy";

pub struct Household<'a> {
    package: &'a TemplatePackage,
    actor: &'a str,
    authority: &'a str,
    key: &'a str,
    uri: String,
}

#[derive(Clone, Copy)]
pub enum Permission<'a> {
    Read,
    Create(&'a str),
    Install,
    List,
    ManageMembers,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct SharedRecord {
    pub repo: String,
    pub collection: String,
    pub rkey: String,
    #[serde(skip)]
    pub verified_cid: Option<atrium_api::types::string::Cid>,
    /// The writer repo's verified head revision when this row was read, a
    /// TID its PDS assigned: no record in the repo was committed after it.
    #[serde(skip)]
    pub committed_rev: Option<String>,
    pub value: Value,
}

pub fn check_did(did: &str) -> Result<(), String> {
    atrium_api::types::string::Did::new(did.to_owned())
        .ok()
        .filter(|did| !did.as_str().contains(['/', '?', '#']))
        .map(|_| ())
        .ok_or_else(|| "expected a DID without a path or fragment".into())
}

impl<'a> Household<'a> {
    pub fn new(
        package: &'a TemplatePackage,
        actor: &'a str,
        authority: &'a str,
        key: &'a str,
    ) -> Result<Self, String> {
        if package.manifest().space_type != SPACE_TYPE
            || !matches!(package.manifest().policy, SpacePolicy::MemberSpace)
        {
            return Err("shared operations require the household meal package".into());
        }
        check_did(actor)?;
        check_did(authority)?;
        check_key(key)?;
        Ok(Self {
            package,
            actor,
            authority,
            key,
            uri: format!("at:space/{authority}/{SPACE_TYPE}/{key}"),
        })
    }

    pub fn uri(&self) -> &str {
        &self.uri
    }
    pub fn authority(&self) -> &str {
        self.authority
    }

    fn owner(&self) -> Result<(), String> {
        if self.actor != self.authority {
            return Err("only the household authority can manage membership or install".into());
        }
        Ok(())
    }

    pub fn scope(&self, permission: Permission<'_>) -> Result<String, String> {
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        query
            .append_pair("authority", self.authority)
            .append_pair("skey", self.key);
        match permission {
            Permission::Read => {
                query.append_pair("action", "read");
            }
            Permission::Create(collection) => {
                if !self.package.manifest().collections.contains_key(collection) {
                    return Err("write collection is outside the meal package".into());
                }
                query
                    .append_pair("action", "read")
                    .append_pair("action", "create")
                    .append_pair("collection", collection);
            }
            Permission::Install | Permission::ManageMembers | Permission::List => {
                self.owner()?;
                query.append_pair("action", "read_self");
                match permission {
                    Permission::Install => {
                        query.append_pair("manage", "create");
                    }
                    Permission::ManageMembers => {
                        query.append_pair("manage", "update");
                    }
                    _ => {}
                }
            }
        }
        if self.actor == self.authority
            && matches!(permission, Permission::Read | Permission::Create(_))
        {
            query.append_pair("action", "read_self");
        }
        Ok(format!("space:{SPACE_TYPE}?{}", query.finish()))
    }

    pub(crate) async fn verify_policy(&self, pds: &(impl XrpcClient + Sync)) -> Result<(), String> {
        let result = self
            .request(
                pds,
                "com.atproto.space.getSpace",
                Method::GET,
                json!({"space": self.uri}),
            )
            .await?;
        // Both the reference PDS and vlpds normalize omitted inputs to false
        // and return all four effective flags. Require those flags in readback.
        let policy = &result["policy"];
        if result["space"] != self.uri
            || policy["$type"] != POLICY
            || [
                "publicRead",
                "publicWrite",
                "publishPolicy",
                "publishMembers",
            ]
            .iter()
            .any(|field| policy.get(field).and_then(Value::as_bool) != Some(false))
        {
            return Err("expected the exact private household memberspace".into());
        }
        Ok(())
    }

    pub async fn install(
        &self,
        pds: &(impl XrpcClient + Sync),
        fresh: bool,
    ) -> Result<Value, String> {
        self.owner()?;
        let nsid = "com.atproto.space.createSpace";
        match call_nsid(pds, nsid, Method::POST, json!({
            "spaceType": SPACE_TYPE, "skey": self.key,
            "policy":{"$type":POLICY,"publicRead":false,"publicWrite":false,"publishMembers":false,"publishPolicy":false}
        })).await {
            Ok(value) if value["space"] == self.uri => {}
            Ok(_) => return Err("PDS returned a different space".into()),
            Err(CallError::Response { code: Some(code), .. }) if code == "SpaceAlreadyExists" && !fresh => {}
            Err(error) => return Err(error.message(nsid)),
        }
        self.verify_policy(pds).await?;
        Ok(json!({"space": self.uri}))
    }

    pub async fn list_members(&self, pds: &(impl XrpcClient + Sync)) -> Result<Value, String> {
        self.owner()?;
        self.verify_policy(pds).await?;
        let mut members = Vec::new();
        let mut cursor = None;
        let mut seen = BTreeSet::new();
        for _ in 0..100 {
            let mut params = json!({"space":self.uri, "limit":100});
            if let Some(cursor) = cursor {
                params["cursor"] = json!(cursor);
            }
            let page = self
                .request(
                    pds,
                    "com.atproto.memberspace.listMembers",
                    Method::GET,
                    params,
                )
                .await?;
            members.extend(
                page["members"]
                    .as_array()
                    .ok_or("invalid member list")?
                    .iter()
                    .cloned(),
            );
            match page.get("cursor") {
                None | Some(Value::Null) => return Ok(json!({"members":members})),
                Some(Value::String(next)) if !next.is_empty() && seen.insert(next.clone()) => {
                    cursor = Some(next.clone())
                }
                _ => return Err("invalid member pagination".into()),
            }
        }
        Err("member list exceeded pagination limit".into())
    }

    pub async fn add_member(
        &self,
        pds: &(impl XrpcClient + Sync),
        member: &str,
    ) -> Result<Value, String> {
        self.check_member(member)?;
        self.verify_policy(pds).await?;
        self.request(
            pds,
            "com.atproto.memberspace.putMembers",
            Method::POST,
            json!({"space":self.uri,"members":[{"did":member,"read":true,"write":true}]}),
        )
        .await?;
        Ok(json!({"member":member,"read":true,"write":true}))
    }

    pub fn removal_target(&self, member: &str) -> Result<String, String> {
        self.check_member(member)?;
        Ok(format!("remove {} {}", self.uri, member))
    }

    pub async fn remove_member(
        &self,
        pds: &(impl XrpcClient + Sync),
        member: &str,
        confirmation: &str,
    ) -> Result<Value, String> {
        if self.removal_target(member)? != confirmation {
            return Err("member removal confirmation does not match this Space and DID".into());
        }
        self.verify_policy(pds).await?;
        self.request(
            pds,
            "com.atproto.memberspace.removeMembers",
            Method::POST,
            json!({"space":self.uri,"dids":[member]}),
        )
        .await?;
        Ok(json!({"removed":member}))
    }

    fn check_member(&self, member: &str) -> Result<(), String> {
        self.owner()?;
        check_did(member)?;
        if member == self.authority {
            return Err("the authority is not a removable member".into());
        }
        Ok(())
    }

    pub fn validate_record(&self, collection: &str, value: &Value) -> Result<(), String> {
        self.package.validate_record(collection, value)?;
        if collection == MEAL {
            let date = value["date"].as_str().ok_or("meal date is missing")?;
            let parsed = chrono::NaiveDate::parse_from_str(date, "%Y-%m-%d")
                .map_err(|_| "meal date must be a valid YYYY-MM-DD date")?;
            if parsed.format("%Y-%m-%d").to_string() != date {
                return Err("meal date must be a valid YYYY-MM-DD date".into());
            }
        }
        Ok(())
    }

    pub(crate) async fn create_record(
        &self,
        pds: &(impl XrpcClient + Sync),
        collection: &str,
        value: Value,
    ) -> Result<Value, String> {
        self.validate_record(collection, &value)?;
        let receipt = self
            .request(
                pds,
                "com.atproto.space.createRecord",
                Method::POST,
                json!({"space":self.uri,"repo":self.actor,"collection":collection,"record":value}),
            )
            .await?;
        let matches_target = receipt["uri"]
            .as_str()
            .and_then(|uri| RecordUri::parse(uri).ok())
            .is_some_and(|uri| {
                uri.space.to_string() == self.uri
                    && uri.author_did == self.actor
                    && uri.collection == collection
                    && atrium_api::types::string::Tid::new(uri.rkey).is_ok()
            });
        if !matches_target {
            return Err(
                "PDS returned an invalid shared create receipt; the write may have committed"
                    .into(),
            );
        }
        Ok(receipt)
    }

    pub async fn delegation(&self, pds: &(impl XrpcClient + Sync)) -> Result<String, String> {
        let response = self
            .request(
                pds,
                "com.atproto.space.getDelegationToken",
                Method::GET,
                json!({"space":self.uri}),
            )
            .await?;
        response["token"]
            .as_str()
            .filter(|text| !text.is_empty() && text.len() <= 8192)
            .map(str::to_owned)
            .ok_or_else(|| "PDS returned an invalid delegation token".into())
    }

    pub fn checked_snapshot(&self, mut rows: Vec<SharedRecord>) -> Result<Value, String> {
        rows.retain(|row| {
            self.package
                .manifest()
                .collections
                .contains_key(&row.collection)
        });
        let mut keys = BTreeSet::new();
        for row in &rows {
            check_did(&row.repo)?;
            check_key(&row.rkey)?;
            if matches!(row.collection.as_str(), MEAL | GROCERY)
                && atrium_api::types::string::Tid::new(row.rkey.clone()).is_err()
            {
                return Err("meal and grocery snapshot records require TID keys".into());
            }
            self.validate_record(&row.collection, &row.value)?;
            if !keys.insert((&row.repo, &row.collection, &row.rkey)) {
                return Err("duplicate shared record in the snapshot".into());
            }
        }
        rows.sort_by(|left, right| {
            (&left.repo, &left.collection, &left.rkey).cmp(&(
                &right.repo,
                &right.collection,
                &right.rkey,
            ))
        });
        Ok(json!({"space":self.uri,"records":rows}))
    }

    async fn request(
        &self,
        pds: &(impl XrpcClient + Sync),
        nsid: &str,
        method: Method,
        input: Value,
    ) -> Result<Value, String> {
        call_nsid(pds, nsid, method, input)
            .await
            .map_err(|error| error.message(nsid))
    }
}
