//! Which Projects Spaces each DID has been added to or invited into.
//!
//! Member and invitation records live in the owner's Space, and a member's PDS
//! only lists Spaces its user has written to, so nothing on the member's side
//! says "you were added here". Every membership change goes through Projects,
//! which rewrites that Space's entries here. Entries only decide what to list:
//! opening a Space still checks access against the owner's Space.
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, ErrorKind},
    path::PathBuf,
};

use ring::aead::LessSafeKey;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::sync::Mutex;

use crate::backup_job::storage::{
    atomic_private_write, encryption_key, read_private, seal, unseal,
};

use super::{URL_SAFE_NO_PAD, fingerprint};
use base64::Engine as _;

const ENDPOINT: &str = "http://projects-policy-store.internal/space-index";
const MAX_BYTES: usize = 64 * 1024;
const PURPOSE: &[u8] = b"projects-space-index-v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Status {
    Invited,
    Member,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Entry {
    pub(super) space: String,
    pub(super) owner: String,
    pub(super) status: Status,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) board: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) invitation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) icon: Option<String>,
}

enum Backend {
    Directory(PathBuf),
    Worker(reqwest::Client),
}

pub(super) struct SpaceIndex {
    backend: Backend,
    key: LessSafeKey,
    // Updates read, change and write a document. The Worker store also checks
    // versions, so this only spares conflicts within one process.
    writes: Mutex<()>,
}

impl SpaceIndex {
    pub(super) fn open_directory(path: PathBuf, key: PathBuf) -> io::Result<Self> {
        Ok(Self {
            backend: Backend::Directory(path),
            key: encryption_key(&key)?,
            writes: Mutex::new(()),
        })
    }

    pub(super) fn open_worker(key: PathBuf) -> io::Result<Self> {
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .map_err(io::Error::other)?;
        Ok(Self {
            backend: Backend::Worker(client),
            key: encryption_key(&key)?,
            writes: Mutex::new(()),
        })
    }

    /// Spaces this DID was added to or invited into, as last recorded.
    pub(super) async fn spaces_for(&self, did: &str) -> io::Result<Vec<Entry>> {
        let (entries, _): (BTreeMap<String, Entry>, _) = self.read(&doc_id("did", did)).await?;
        Ok(entries.into_values().collect())
    }

    /// Whether the index has ever listed anyone for this Space.
    pub(super) async fn knows_space(&self, space: &str) -> io::Result<bool> {
        let (dids, _): (BTreeSet<String>, _) = self.read(&doc_id("space", space)).await?;
        Ok(!dids.is_empty())
    }

    /// Replace one Space's entries with `entries` (keyed by DID). DIDs that
    /// were listed before and are missing now lose this Space.
    pub(super) async fn replace_space(
        &self,
        space: &str,
        entries: BTreeMap<String, Entry>,
    ) -> io::Result<()> {
        let _writes = self.writes.lock().await;
        let space_id = doc_id("space", space);
        for _ in 0..5 {
            let (previous, version): (BTreeSet<String>, _) = self.read(&space_id).await?;
            let dids: BTreeSet<String> = entries.keys().cloned().collect();
            for did in previous.union(&dids) {
                self.update_did(did, space, entries.get(did)).await?;
            }
            if previous == dids {
                return Ok(());
            }
            match self.write(&space_id, &dids, version).await {
                Err(error) if error.kind() == ErrorKind::WouldBlock => continue,
                result => return result,
            }
        }
        Err(io::Error::other("Projects Space index kept changing"))
    }

    async fn update_did(&self, did: &str, space: &str, entry: Option<&Entry>) -> io::Result<()> {
        let id = doc_id("did", did);
        for _ in 0..5 {
            let (mut entries, version): (BTreeMap<String, Entry>, _) = self.read(&id).await?;
            let changed = match entry {
                Some(entry) => {
                    entries.insert(space.to_owned(), entry.clone()).as_ref() != Some(entry)
                }
                None => entries.remove(space).is_some(),
            };
            if !changed {
                return Ok(());
            }
            match self.write(&id, &entries, version).await {
                Err(error) if error.kind() == ErrorKind::WouldBlock => continue,
                result => return result,
            }
        }
        Err(io::Error::other("Projects Space index kept changing"))
    }

    fn aad(id: &str) -> Vec<u8> {
        [PURPOSE, id.as_bytes()].concat()
    }

    async fn read<T: DeserializeOwned + Default>(
        &self,
        id: &str,
    ) -> io::Result<(T, Option<reqwest::header::HeaderValue>)> {
        let (mut bytes, version) = match &self.backend {
            Backend::Directory(path) => {
                match read_private(&path.join(format!("{id}.enc")), MAX_BYTES) {
                    Ok(bytes) => (bytes, None),
                    Err(error) if error.kind() == ErrorKind::NotFound => {
                        return Ok((T::default(), None));
                    }
                    Err(error) => return Err(error),
                }
            }
            Backend::Worker(client) => {
                let response = client
                    .get(format!("{ENDPOINT}/{id}"))
                    .send()
                    .await
                    .map_err(io::Error::other)?;
                let version = response.headers().get(reqwest::header::ETAG).cloned();
                match response.status().as_u16() {
                    404 => return Ok((T::default(), version)),
                    200 => {}
                    _ => return Err(io::Error::other("Projects Space index read failed")),
                }
                let bytes = response.bytes().await.map_err(io::Error::other)?;
                if bytes.len() > MAX_BYTES {
                    return Err(io::Error::other("Projects Space index entry is too large"));
                }
                (bytes.to_vec(), version)
            }
        };
        let plaintext = unseal(&self.key, &Self::aad(id), &mut bytes)?;
        Ok((
            serde_json::from_slice(plaintext).map_err(io::Error::other)?,
            version,
        ))
    }

    async fn write<T: Serialize>(
        &self,
        id: &str,
        value: &T,
        version: Option<reqwest::header::HeaderValue>,
    ) -> io::Result<()> {
        let bytes = seal(
            &self.key,
            &Self::aad(id),
            serde_json::to_vec(value).map_err(io::Error::other)?,
        )?;
        if bytes.len() > MAX_BYTES {
            return Err(io::Error::other("Projects Space index entry is too large"));
        }
        match &self.backend {
            Backend::Directory(path) => {
                atomic_private_write(&path.join(format!("{id}.enc")), &bytes, true)
            }
            Backend::Worker(client) => {
                let version = version
                    .ok_or_else(|| io::Error::other("missing Projects Space index version"))?;
                let response = client
                    .put(format!("{ENDPOINT}/{id}"))
                    .header(reqwest::header::IF_MATCH, version)
                    .header("content-type", "application/octet-stream")
                    .body(bytes)
                    .send()
                    .await
                    .map_err(io::Error::other)?;
                match response.status().as_u16() {
                    204 => Ok(()),
                    412 => Err(ErrorKind::WouldBlock.into()),
                    _ => Err(io::Error::other("Projects Space index write failed")),
                }
            }
        }
    }
}

pub(super) fn doc_id(kind: &str, value: &str) -> String {
    URL_SAFE_NO_PAD.encode(fingerprint(&format!("{kind}\0{value}")))
}

#[cfg(test)]
pub(super) fn temp_index() -> (tempfile::TempDir, SpaceIndex) {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let key = dir.path().join("key");
    std::fs::write(&key, [7u8; 32]).unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let store = dir.path().join("index");
    std::fs::create_dir(&store).unwrap();
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o700)).unwrap();
    let index = SpaceIndex::open_directory(store, key).unwrap();
    (dir, index)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn index() -> (tempfile::TempDir, SpaceIndex) {
        temp_index()
    }

    fn entry(space: &str, status: Status) -> Entry {
        Entry {
            space: space.into(),
            owner: "did:plc:owner".into(),
            status,
            board: None,
            invitation: None,
            title: None,
            icon: None,
        }
    }

    #[tokio::test]
    async fn replacing_a_space_adds_updates_and_removes_only_that_space() {
        let (_dir, index) = index();
        let (a, b) = ("at:space/a", "at:space/b");
        index
            .replace_space(
                a,
                BTreeMap::from([("did:plc:ada".into(), entry(a, Status::Invited))]),
            )
            .await
            .unwrap();
        index
            .replace_space(
                b,
                BTreeMap::from([("did:plc:ada".into(), entry(b, Status::Member))]),
            )
            .await
            .unwrap();
        assert_eq!(
            index.spaces_for("did:plc:ada").await.unwrap(),
            vec![entry(a, Status::Invited), entry(b, Status::Member)]
        );
        index
            .replace_space(
                a,
                BTreeMap::from([("did:plc:ada".into(), entry(a, Status::Member))]),
            )
            .await
            .unwrap();
        index.replace_space(b, BTreeMap::new()).await.unwrap();
        assert_eq!(
            index.spaces_for("did:plc:ada").await.unwrap(),
            vec![entry(a, Status::Member)]
        );
        assert!(index.spaces_for("did:plc:other").await.unwrap().is_empty());
    }
}
