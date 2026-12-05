//! Personal-space application scope and validated record operations.

use atrium_xrpc::{
    Error, InputDataOrBytes, OutputDataOrBytes, XrpcClient, XrpcRequest, error::XrpcErrorKind,
    http::Method,
};
use serde::Deserialize;
use serde_json::{Value, json};
use url::form_urlencoded;

use crate::{SpacePolicy, TemplatePackage};

const PERSONAL_POLICY: &str = "com.atproto.personalspace.policy";

#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallReceipt {
    pub space: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canonical_space: Option<String>,
}

pub struct PersonalSpace<'a> {
    package: &'a TemplatePackage,
    did: &'a str,
    key: &'a str,
    space: String,
}

impl<'a> PersonalSpace<'a> {
    pub fn new(package: &'a TemplatePackage, did: &'a str) -> Result<Self, String> {
        Self::with_key(package, did, "self")
    }

    pub fn with_key(
        package: &'a TemplatePackage,
        did: &'a str,
        key: &'a str,
    ) -> Result<Self, String> {
        check_key(key)?;
        if !matches!(package.manifest().policy, SpacePolicy::PersonalSpace) {
            return Err("personal operations require a personalspace package".into());
        }
        let did_type = atrium_api::types::string::Did::new(did.to_owned())
            .map_err(|_| "expected a valid test-account DID")?;
        if did_type.as_str().contains(['/', '?', '#']) {
            return Err("DID must be a single space URI segment".into());
        }
        let space = format!("at:space/{}/{}/{key}", did, package.manifest().space_type);
        Ok(Self {
            package,
            did,
            key,
            space,
        })
    }

    pub fn uri(&self) -> &str {
        &self.space
    }

    /// Builds a per-operation scope. Reads are repository-wide at the PDS;
    /// collection restrictions are also applied by the application.
    pub fn scope(
        &self,
        manage_create: bool,
        write: Option<(&str, WriteAction)>,
    ) -> Result<String, String> {
        let mut params = form_urlencoded::Serializer::new(String::new());
        params
            .append_pair("skey", self.key)
            .append_pair("action", "read_self");
        if manage_create {
            params.append_pair("manage", "create");
        }
        if let Some((collection, action)) = write {
            self.check_collection(collection)?;
            // The app needs read_self to verify the installed space policy.
            for action in action.scopes() {
                params.append_pair("action", action);
            }
            params.append_pair("collection", collection);
        }
        Ok(format!(
            "space:{}?{}",
            self.package.manifest().space_type,
            params.finish()
        ))
    }

    pub fn read_collection_scope(&self, collection: &str) -> Result<String, String> {
        self.check_collection(collection)?;
        let params = form_urlencoded::Serializer::new(String::new())
            .append_pair("skey", self.key)
            .append_pair("action", "read_self")
            .append_pair("collection", collection)
            .finish();
        Ok(format!(
            "space:{}?{params}",
            self.package.manifest().space_type
        ))
    }

    pub async fn install(&self, pds: &(impl XrpcClient + Sync)) -> Result<InstallReceipt, String> {
        self.install_with_policy(pds, false).await
    }

    pub async fn install_fresh(
        &self,
        pds: &(impl XrpcClient + Sync),
    ) -> Result<InstallReceipt, String> {
        self.install_with_policy(pds, true).await
    }

    async fn install_with_policy(
        &self,
        pds: &(impl XrpcClient + Sync),
        fresh_only: bool,
    ) -> Result<InstallReceipt, String> {
        let input = json!({
            "spaceType": self.package.manifest().space_type,
            "skey": self.key,
            "policy": {"$type": PERSONAL_POLICY}
        });
        match call(pds, "createSpace", Method::POST, input).await {
            Ok(value) if self.matches_space(value["space"].as_str()) => {}
            Ok(_) => return Err("createSpace returned an unexpected space".into()),
            Err(CallError::Response {
                code: Some(code), ..
            }) if code == "SpaceAlreadyExists" && !fresh_only => {}
            Err(error) => return Err(error.message("createSpace")),
        }
        let (_, space) = self.verify_installed(pds).await?;
        let canonical_space = (space != self.space).then(|| self.space.clone());
        Ok(InstallReceipt {
            space,
            canonical_space,
        })
    }

    pub async fn list(
        &self,
        pds: &(impl XrpcClient + Sync),
        collection: &str,
        cursor: Option<&str>,
        filter: Option<(&str, &Value)>,
    ) -> Result<Value, String> {
        self.check_collection(collection)?;
        let space = self.check_installed(pds).await?;
        let mut input = self.record_target(&space, collection, None);
        if let Some(cursor) = cursor {
            input["cursor"] = json!(cursor);
        }
        let mut page = call(pds, "listRecords", Method::GET, input)
            .await
            .map_err(|error| error.message("listRecords"))?;
        let records = page["records"]
            .as_array_mut()
            .ok_or("listRecords returned an invalid page")?;
        if records
            .iter()
            .any(|record| record["collection"].as_str() != Some(collection))
        {
            return Err("listRecords returned a record outside the requested collection".into());
        }
        if let Some((field, expected)) = filter {
            records.retain(|record| record["value"].get(field) == Some(expected));
        }
        Ok(page)
    }

    pub async fn get(
        &self,
        pds: &(impl XrpcClient + Sync),
        collection: &str,
        key: &str,
    ) -> Result<Value, String> {
        self.check_collection(collection)?;
        check_key(key)?;
        let space = self.check_installed(pds).await?;
        let result = call(
            pds,
            "getRecord",
            Method::GET,
            self.record_target(&space, collection, Some(key)),
        )
        .await
        .map_err(|error| error.message("getRecord"))?;
        if !self.matches_record_uri(&result, &space, collection, key) {
            return Err("getRecord returned an unexpected record URI".into());
        }
        Ok(result)
    }

    pub async fn write(
        &self,
        pds: &(impl XrpcClient + Sync),
        operation: RecordWrite<'_>,
    ) -> Result<Value, String> {
        self.write_with_dispatch(pds, operation, || {}).await
    }

    /// Invoke the observer immediately before issuing the PDS write, after local checks and policy lookup.
    pub async fn write_with_dispatch(
        &self,
        pds: &(impl XrpcClient + Sync),
        operation: RecordWrite<'_>,
        on_dispatch: impl FnOnce(),
    ) -> Result<Value, String> {
        let RecordWrite {
            action,
            collection,
            key,
            value,
        } = operation;
        self.check_collection(collection)?;
        if let Some(key) = key {
            check_key(key)?;
        }
        match action {
            WriteAction::Delete => return Err("use a confirmed delete request".into()),
            WriteAction::Create | WriteAction::Update | WriteAction::Put => {
                self.package.validate_record(collection, value)?;
            }
        }
        if matches!(action, WriteAction::Put | WriteAction::Update) && key.is_none() {
            return Err("put and update require a record key".into());
        }
        let space = self.check_installed(pds).await?;
        let mut input = self.record_target(&space, collection, key);
        let method = match action {
            WriteAction::Create => {
                input["record"] = value.clone();
                "createRecord"
            }
            WriteAction::Put => {
                input["record"] = value.clone();
                "putRecord"
            }
            WriteAction::Update => {
                let key = key.ok_or("update requires a record key")?;
                input = json!({
                    "space": space, "repo": self.did, "writes": [{
                        "$type": "com.atproto.space.applyWrites#update",
                        "collection": collection, "rkey": key, "value": value
                    }]
                });
                "applyWrites"
            }
            WriteAction::Delete => unreachable!(),
        };
        on_dispatch();
        let receipt = call(pds, method, Method::POST, input)
            .await
            .map_err(|error| error.message(method))?;
        if matches!(action, WriteAction::Create)
            && key.is_some_and(|key| !self.matches_record_uri(&receipt, &space, collection, key))
        {
            return Err("createRecord returned an invalid receipt; the write may have committed. Check the record key before retrying.".into());
        }
        Ok(receipt)
    }

    pub async fn apply_writes(
        &self,
        pds: &(impl XrpcClient + Sync),
        collection: &str,
        writes: &[BatchWrite],
    ) -> Result<Value, String> {
        self.check_collection(collection)?;
        if writes.is_empty() {
            return Err("batch must include at least one write".into());
        }
        let entries = writes
            .iter()
            .enumerate()
            .map(|(index, write)| {
                let (kind, key, value) = match write {
                    BatchWrite::Create { rkey, value } => ("create", rkey.as_deref(), value),
                    BatchWrite::Update { rkey, value } => ("update", Some(rkey.as_str()), value),
                };
                self.package
                    .validate_record(collection, value)
                    .map_err(|error| format!("writes[{index}]: {error}"))?;
                let mut entry = json!({
                    "$type": format!("com.atproto.space.applyWrites#{kind}"),
                    "collection": collection,
                    "value": value,
                });
                if let Some(key) = key {
                    check_key(key).map_err(|error| format!("writes[{index}]: {error}"))?;
                    entry["rkey"] = json!(key);
                }
                Ok(entry)
            })
            .collect::<Result<Vec<_>, String>>()?;
        let space = self.check_installed(pds).await?;
        call(
            pds,
            "applyWrites",
            Method::POST,
            json!({
                "space": space, "repo": self.did, "writes": entries
            }),
        )
        .await
        .map_err(|error| error.message("applyWrites"))
    }

    /// Produce a specific target for human confirmation before deletion.
    pub fn request_delete(&self, collection: &str, key: &str) -> Result<String, String> {
        self.check_collection(collection)?;
        check_key(key)?;
        Ok(self.record_uri(collection, key))
    }

    pub async fn delete(
        &self,
        pds: &(impl XrpcClient + Sync),
        collection: &str,
        key: &str,
        confirmation: &str,
    ) -> Result<(), String> {
        if self.request_delete(collection, key)? != confirmation {
            return Err("confirmation must match the exact record URI".into());
        }
        let space = self.check_installed(pds).await?;
        call(
            pds,
            "deleteRecord",
            Method::POST,
            self.record_target(&space, collection, Some(key)),
        )
        .await
        .map_err(|error| error.message("deleteRecord"))?;
        Ok(())
    }

    fn check_collection(&self, collection: &str) -> Result<(), String> {
        if !self.package.manifest().collections.contains_key(collection) {
            return Err(format!("undeclared collection {collection}"));
        }
        Ok(())
    }

    pub async fn check_installed(&self, pds: &(impl XrpcClient + Sync)) -> Result<String, String> {
        self.verify_installed(pds).await.map(|(target, _)| target)
    }

    /// Check for the exact private Space without interpreting other failures as absence.
    pub async fn is_installed(&self, pds: &(impl XrpcClient + Sync)) -> Result<bool, String> {
        Ok(self.lookup_space(pds).await?.is_some())
    }

    /// Read only the Space descriptor and require an explicit not-found response.
    pub async fn require_uninstalled(&self, pds: &(impl XrpcClient + Sync)) -> Result<(), String> {
        if self.lookup_space(pds).await?.is_some() {
            return Err(
                "this account already has the template space; fresh-space mode stopped".into(),
            );
        }
        Ok(())
    }

    async fn verify_installed(
        &self,
        pds: &(impl XrpcClient + Sync),
    ) -> Result<(String, String), String> {
        self.lookup_space(pds)
            .await?
            .ok_or_else(|| "getSpace returned SpaceNotFound".into())
    }

    async fn lookup_space(
        &self,
        pds: &(impl XrpcClient + Sync),
    ) -> Result<Option<(String, String)>, String> {
        let legacy = self.legacy_space();
        let (target, response) =
            match call(pds, "getSpace", Method::GET, json!({"space": self.space})).await {
                Err(CallError::Response {
                    status: 400,
                    code: Some(code),
                }) if code == "InvalidRequest" => {
                    // Some alpha PDS builds only accept the earlier Space URI syntax.
                    let response =
                        call(pds, "getSpace", Method::GET, json!({"space": legacy})).await;
                    (legacy.as_str(), response)
                }
                response => (self.space.as_str(), response),
            };
        let result = match response {
            Err(CallError::Response {
                status: 400 | 404,
                code: Some(code),
            }) if code == "SpaceNotFound" => return Ok(None),
            response => response.map_err(|error| error.message("getSpace"))?,
        };
        let actual = result["space"]
            .as_str()
            .ok_or("getSpace did not return a space URI")?;
        if !self.matches_space(Some(actual))
            || result["policy"]["$type"].as_str() != Some(PERSONAL_POLICY)
        {
            return Err("the installed space does not match the requested personal space".into());
        }
        Ok(Some((target.to_owned(), actual.to_owned())))
    }

    fn legacy_space(&self) -> String {
        format!(
            "at://{}/space/{}/{}",
            self.did,
            self.package.manifest().space_type,
            self.key
        )
    }

    fn matches_space(&self, uri: Option<&str>) -> bool {
        uri.is_some_and(|uri| uri == self.space || uri == self.legacy_space())
    }

    fn record_target(&self, space: &str, collection: &str, key: Option<&str>) -> Value {
        let mut target = json!({"space": space, "repo": self.did, "collection": collection});
        if let Some(key) = key {
            target["rkey"] = json!(key);
        }
        target
    }

    fn matches_record_uri(
        &self,
        result: &Value,
        target: &str,
        collection: &str,
        key: &str,
    ) -> bool {
        result["uri"].as_str().is_some_and(|uri| {
            // These strings are built from validated path segments. Exact matching
            // accepts the modern URI and, after fallback, the negotiated legacy URI.
            uri == self.record_uri(collection, key)
                || (target != self.space
                    && uri == format!("{target}/{}/{collection}/{key}", self.did))
        })
    }

    fn record_uri(&self, collection: &str, key: &str) -> String {
        format!("{}/{}/{}/{}", self.space, self.did, collection, key)
    }
}

#[derive(Clone, Copy)]
pub enum WriteAction {
    Create,
    Update,
    Put,
    Delete,
}

impl WriteAction {
    fn scopes(self) -> &'static [&'static str] {
        match self {
            Self::Create => &["create"],
            Self::Update => &["update"],
            Self::Put => &["create", "update"],
            Self::Delete => &["delete"],
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "lowercase", deny_unknown_fields)]
pub enum BatchWrite {
    Create { rkey: Option<String>, value: Value },
    Update { rkey: String, value: Value },
}

pub struct RecordWrite<'a> {
    pub action: WriteAction,
    pub collection: &'a str,
    pub key: Option<&'a str>,
    pub value: &'a Value,
}

pub(crate) fn check_key(key: &str) -> Result<(), String> {
    if key.is_empty()
        || key.len() > 512
        || matches!(key, "." | "..")
        || !key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._~:-".contains(&byte))
    {
        return Err("invalid record key".into());
    }
    Ok(())
}

pub(crate) enum CallError {
    Response { status: u16, code: Option<String> },
    Transport,
}

impl CallError {
    pub(crate) fn message(self, method: &str) -> String {
        match self {
            Self::Response { status, code } => match code {
                Some(code) => format!("{method} failed with HTTP {status} ({code})"),
                None => format!("{method} failed with HTTP {status}"),
            },
            Self::Transport => format!("{method} failed or returned an unreadable response"),
        }
    }
}

async fn call(
    pds: &(impl XrpcClient + Sync),
    method: &str,
    verb: Method,
    value: Value,
) -> Result<Value, CallError> {
    call_nsid(pds, &format!("com.atproto.space.{method}"), verb, value).await
}

pub(crate) async fn call_nsid(
    pds: &(impl XrpcClient + Sync),
    nsid: &str,
    verb: Method,
    value: Value,
) -> Result<Value, CallError> {
    let is_query = verb == Method::GET;
    let request = XrpcRequest {
        method: verb,
        nsid: nsid.to_owned(),
        parameters: is_query.then(|| value.clone()),
        input: (!is_query).then_some(InputDataOrBytes::Data(value)),
        encoding: (!is_query).then(|| "application/json".into()),
    };
    match pds.send_xrpc::<Value, Value, Value, ()>(&request).await {
        Ok(OutputDataOrBytes::Data(value)) => Ok(value),
        Ok(OutputDataOrBytes::Bytes(bytes)) if bytes.is_empty() => Ok(Value::Null),
        Err(Error::XrpcResponse(response)) => {
            let code = match response.error {
                Some(XrpcErrorKind::Undefined(body)) => body.error.filter(|code| {
                    code.len() <= 64 && code.bytes().all(|byte| byte.is_ascii_alphanumeric())
                }),
                _ => None,
            };
            Err(CallError::Response {
                status: response.status.as_u16(),
                code,
            })
        }
        _ => Err(CallError::Transport),
    }
}
