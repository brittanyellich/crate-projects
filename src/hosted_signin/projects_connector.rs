use std::path::PathBuf;

use ring::aead::LessSafeKey;
use serde::{Deserialize, Serialize};

use super::{
    projects_sessions::{BrowserSessions, ConnectorBinding, Slot},
    *,
};
use crate::backup_job::storage::{encryption_key, seal, unseal};

#[derive(Deserialize, Serialize)]
pub(super) struct Refresh {
    pub(super) family: String,
    pub(super) secret: String,
    /// The invited workspace; `None` for an agent of the configured Space.
    /// Tokens issued before ambient connectors always name one.
    #[serde(default)]
    pub(super) invitation: Option<String>,
}

pub(super) fn key_path(broker: &Broker) -> Option<PathBuf> {
    if broker.scope != projects::SCOPE || !broker.upstream.selects_account() {
        return None;
    }
    #[cfg(test)]
    if let Some(path) = TEST_KEY_PATH.with(|path| path.borrow().clone()) {
        return Some(path);
    }
    env::var_os("PROJECTS_MCP_SESSION_KEY_PATH").map(PathBuf::from)
}

#[cfg(test)]
thread_local! {
    /// Enables connector refresh for brokers used on this test thread without
    /// touching the process environment other tests read.
    pub(super) static TEST_KEY_PATH: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

fn binding(resource: &Url, client: &str) -> Vec<u8> {
    serde_json::to_vec(&("projects-mcp-refresh-v1", resource.as_str(), client))
        .expect("string tuple is serializable")
}

impl Refresh {
    pub(super) fn encode(&self, broker: &Broker, client: &str) -> Result<String, ()> {
        let key = encryption_key(&key_path(broker).ok_or(())?).map_err(|_| ())?;
        self.encode_bound(&key, &broker.resource, client)
    }

    pub(super) fn decode(broker: &Broker, client: &str, token: &str) -> Result<Self, ()> {
        let key = encryption_key(&key_path(broker).ok_or(())?).map_err(|_| ())?;
        Self::decode_bound(&key, &broker.resource, client, token)
    }

    fn encode_bound(&self, key: &LessSafeKey, resource: &Url, client: &str) -> Result<String, ()> {
        let bytes = serde_json::to_vec(self).map_err(|_| ())?;
        let encrypted = seal(key, &binding(resource, client), bytes).map_err(|_| ())?;
        Ok(URL_SAFE_NO_PAD.encode(encrypted))
    }

    fn decode_bound(
        key: &LessSafeKey,
        resource: &Url,
        client: &str,
        token: &str,
    ) -> Result<Self, ()> {
        if token.len() > 4096 {
            return Err(());
        }
        let mut bytes = URL_SAFE_NO_PAD.decode(token).map_err(|_| ())?;
        let plaintext = unseal(key, &binding(resource, client), &mut bytes).map_err(|_| ())?;
        serde_json::from_slice(plaintext).map_err(|_| ())
    }

    pub(super) fn slot(&self, broker: &Broker, client: &str) -> Result<Slot, ()> {
        let metadata = match &self.invitation {
            Some(invitation) => {
                let address =
                    projects_space::ProjectGrant::invitation_address(invitation).map_err(|_| ())?;
                broker.upstream.projects_owned_agent_metadata(
                    address.space.space_did.as_str(),
                    address.space.space_key.as_str(),
                )
            }
            None => broker.upstream.projects_agent_metadata(),
        }
        .ok_or(())?;
        let scopes = metadata["scope"]
            .as_str()
            .ok_or(())?
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        BrowserSessions::connector_slot(
            key_path(broker).ok_or(())?,
            endpoint(&broker.upstream.browser_pds_origin().ok_or(())?).map_err(|_| ())?,
            metadata["client_id"].as_str().ok_or(())?,
            scopes,
            ConnectorBinding {
                family: &self.family,
                client,
                resource: broker.resource.as_str(),
                invitation: self.invitation.as_deref(),
            },
        )
        .map(|slot| slot.with_active_marker(super::dcr::active_marker(broker, client)))
        .map_err(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::aead::{AES_256_GCM, UnboundKey};

    #[test]
    fn refresh_envelope_is_bound_to_client_and_resource() {
        let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &[42; 32]).unwrap());
        let resource = Url::parse("https://projects.example/mcp").unwrap();
        let other_resource = Url::parse("https://projects-preview.example/mcp").unwrap();
        let grant = Refresh {
            family: nonce(),
            secret: nonce(),
            invitation: Some("synthetic-private-invitation".into()),
        };
        let token = grant.encode_bound(&key, &resource, "client-a").unwrap();
        let restored = Refresh::decode_bound(&key, &resource, "client-a", &token).unwrap();
        assert_eq!(restored.family, grant.family);
        assert_eq!(restored.secret, grant.secret);
        assert_eq!(restored.invitation, grant.invitation);
        assert!(Refresh::decode_bound(&key, &resource, "client-b", &token).is_err());
        assert!(Refresh::decode_bound(&key, &other_resource, "client-a", &token).is_err());

        let mut tampered = URL_SAFE_NO_PAD.decode(&token).unwrap();
        let last = tampered.last_mut().unwrap();
        *last ^= 1;
        assert!(
            Refresh::decode_bound(
                &key,
                &resource,
                "client-a",
                &URL_SAFE_NO_PAD.encode(tampered)
            )
            .is_err()
        );
    }

    #[test]
    fn invited_refresh_tokens_from_earlier_releases_still_decode() {
        #[derive(Serialize)]
        struct Earlier {
            family: String,
            secret: String,
            invitation: String,
        }
        let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &[42; 32]).unwrap());
        let resource = Url::parse("https://projects.example/mcp").unwrap();
        let earlier = Earlier {
            family: nonce(),
            secret: nonce(),
            invitation: "synthetic-private-invitation".into(),
        };
        let bytes = serde_json::to_vec(&earlier).unwrap();
        let token =
            URL_SAFE_NO_PAD.encode(seal(&key, &binding(&resource, "client-a"), bytes).unwrap());
        let restored = Refresh::decode_bound(&key, &resource, "client-a", &token).unwrap();
        assert_eq!(restored.family, earlier.family);
        assert_eq!(restored.secret, earlier.secret);
        assert_eq!(
            restored.invitation.as_deref(),
            Some("synthetic-private-invitation")
        );
        let ambient = Refresh {
            family: nonce(),
            secret: nonce(),
            invitation: None,
        };
        let token = ambient.encode_bound(&key, &resource, "client-a").unwrap();
        let restored = Refresh::decode_bound(&key, &resource, "client-a", &token).unwrap();
        assert!(restored.invitation.is_none());
        assert!(Refresh::decode_bound(&key, &resource, "client-b", &token).is_err());
    }
}
