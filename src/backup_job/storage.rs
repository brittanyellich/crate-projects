use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};

use atrium_api::types::string::Did;
use atrium_common::store::Store;
use atrium_oauth::store::session::{Session, SessionStore};
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
};
use rustix::fs::{FlockOperation, flock};
use serde::Serialize;

const MAX_GRANT: usize = 64 * 1024;
const NONCE_LEN: usize = 12;
const GRANT: &str = "session.enc";
const PROFILE: &str = "profile.enc";

#[derive(Clone)]
pub(crate) struct GrantStore(Arc<LockedStore>);

struct LockedStore {
    directory: PathBuf,
    _lock: File,
    key: LessSafeKey,
    binding: Binding,
    aad: Vec<u8>,
}

#[derive(Serialize)]
pub(crate) struct Binding {
    pub(crate) did: Did,
    pub(crate) client: String,
    pub(crate) pds: String,
    pub(crate) space: String,
    pub(crate) role: super::Role,
    pub(crate) scopes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) browser_slot: Option<String>,
}

fn denied(message: &'static str) -> io::Error {
    io::Error::other(message)
}

pub(crate) fn private_file(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(
            rustix::fs::OFlags::NOFOLLOW.bits() as i32 | rustix::fs::OFlags::NONBLOCK.bits() as i32,
        )
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != rustix::process::geteuid().as_raw()
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.nlink() != 1
    {
        return Err(denied("expected a private regular file"));
    }
    Ok(file)
}

pub(crate) fn encryption_key(path: &Path) -> io::Result<LessSafeKey> {
    let mut key = [0; 32];
    let mut file = private_file(path)?;
    file.read_exact(&mut key)?;
    let mut extra = [0];
    if file.read(&mut extra)? != 0 {
        return Err(denied("expected a 32-byte encryption key"));
    }
    let value =
        UnboundKey::new(&AES_256_GCM, &key).map_err(|_| denied("invalid encryption key"))?;
    Ok(LessSafeKey::new(value))
}

pub(crate) fn seal(key: &LessSafeKey, aad: &[u8], mut body: Vec<u8>) -> io::Result<Vec<u8>> {
    let mut iv = [0; NONCE_LEN];
    SystemRandom::new()
        .fill(&mut iv)
        .map_err(|_| denied("random nonce unavailable"))?;
    key.seal_in_place_append_tag(Nonce::assume_unique_for_key(iv), Aad::from(aad), &mut body)
        .map_err(|_| denied("could not encrypt data"))?;
    let mut output = iv.to_vec();
    output.extend_from_slice(&body);
    Ok(output)
}

pub(crate) fn unseal<'a>(
    key: &LessSafeKey,
    aad: &[u8],
    body: &'a mut [u8],
) -> io::Result<&'a [u8]> {
    let (iv, ciphertext) = body
        .split_at_mut_checked(NONCE_LEN)
        .ok_or_else(|| denied("incomplete encrypted data"))?;
    let nonce =
        Nonce::try_assume_unique_for_key(iv).map_err(|_| denied("invalid encrypted data"))?;
    key.open_in_place(nonce, Aad::from(aad), ciphertext)
        .map(|plaintext| &*plaintext)
        .map_err(|_| denied("encrypted data failed authentication"))
}

pub(crate) fn read_private(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    private_file(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(denied("private file exceeds its size limit"));
    }
    Ok(bytes)
}

pub(crate) fn atomic_private_write(path: &Path, bytes: &[u8], replace: bool) -> io::Result<()> {
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temp = tempfile::NamedTempFile::new_in(directory)?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    if replace {
        temp.persist(path)?;
    } else {
        temp.persist_noclobber(path)?;
    }
    File::open(directory)?.sync_all()
}

pub(crate) fn lock_directory(directory: &Path) -> io::Result<File> {
    let directory_meta = fs::symlink_metadata(directory)?;
    if !directory_meta.is_dir() || directory_meta.permissions().mode() & 0o077 != 0 {
        return Err(denied("grant directory must be a private directory"));
    }
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(
            rustix::fs::OFlags::NOFOLLOW.bits() as i32 | rustix::fs::OFlags::NONBLOCK.bits() as i32,
        )
        .open(directory.join("session.lock"))?;
    let meta = lock.metadata()?;
    if !meta.is_file() || meta.permissions().mode() & 0o077 != 0 || meta.nlink() != 1 {
        return Err(denied("grant lock must be a private regular file"));
    }
    flock(&lock, FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "grant profile is busy"))?;
    Ok(lock)
}

fn remove_grant(directory: &Path) -> io::Result<()> {
    match fs::remove_file(directory.join(GRANT)) {
        Ok(()) => File::open(directory)?.sync_all(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

impl GrantStore {
    pub(crate) fn open(directory: &Path, key_path: &Path, binding: Binding) -> io::Result<Self> {
        let lock = lock_directory(directory)?;
        let aad = serde_json::to_vec(&("planner-grant-v1", &binding))
            .map_err(|_| denied("invalid grant binding"))?;
        Ok(Self(Arc::new(LockedStore {
            directory: directory.to_owned(),
            _lock: lock,
            key: encryption_key(key_path)?,
            binding,
            aad,
        })))
    }

    pub(crate) fn check_profile_if_present(&self) -> io::Result<()> {
        match self.verify_profile() {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }

    fn profile_aad(&self) -> Vec<u8> {
        [b"planner-recovery-profile-v1\n".as_slice(), &self.0.aad].concat()
    }

    fn verify_profile(&self) -> io::Result<()> {
        let mut marker = read_private(&self.0.directory.join(PROFILE), MAX_GRANT)?;
        if unseal(&self.0.key, &self.profile_aad(), &mut marker)? != b"planner-profile" {
            return Err(denied("invalid recovery profile"));
        }
        Ok(())
    }

    pub(crate) async fn reset_unreadable(&self, did: &Did) -> io::Result<PathBuf> {
        self.verify_profile()?;
        if did != &self.0.binding.did || self.read_session().is_ok() {
            return Err(denied(
                "reset requires an unreadable session in this profile",
            ));
        }
        let session = self.0.directory.join(GRANT);
        // Refuse unsafe filesystem objects. Retain the original bytes even when
        // they cannot be authenticated with this profile.
        private_file(&session)?;
        let quarantine = tempfile::Builder::new()
            .prefix("quarantined-grant-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(&self.0.directory)?;
        fs::rename(session, quarantine.path().join(GRANT))?;
        let path = quarantine.keep();
        File::open(&path)?.sync_all()?;
        File::open(&self.0.directory)?.sync_all()?;
        Ok(path)
    }

    fn read_session(&self) -> io::Result<Option<Session>> {
        let mut bytes = match read_private(&self.0.directory.join(GRANT), MAX_GRANT) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let plaintext = unseal(&self.0.key, &self.0.aad, &mut bytes)?;
        let session =
            serde_json::from_slice(plaintext).map_err(|_| denied("invalid encrypted grant"))?;
        Ok(Some(session))
    }

    pub(crate) fn check_client<'a>(
        &self,
        did: &Did,
        pds: &url::Url,
        client: &str,
        scopes: impl Iterator<Item = &'a str>,
    ) -> io::Result<()> {
        let binding = &self.0.binding;
        if did != &binding.did
            || binding.client != client
            || url::Url::parse(&binding.pds).ok().as_ref() != Some(pds)
            || !scopes.eq(binding.scopes.iter().map(String::as_str))
        {
            return Err(denied(
                "OAuth client does not match the approved recovery profile",
            ));
        }
        Ok(())
    }

    fn check(&self, did: &Did, session: &Session) -> io::Result<()> {
        let set = &session.token_set;
        let binding = &self.0.binding;
        let expected_origin = url::Url::parse(&binding.pds).ok();
        if did != &binding.did
            || &set.sub != did
            || url::Url::parse(&set.iss).ok() != expected_origin
            || url::Url::parse(&set.aud).ok() != expected_origin
            || !crate::oauth_scopes::same_scopes(
                binding.scopes.iter().map(String::as_str),
                set.scope.as_deref().unwrap_or_default(),
                did.as_str(),
            )
            || serde_json::to_value(&set.token_type).ok() != Some(serde_json::json!("DPoP"))
            || set.access_token.is_empty()
            || set.refresh_token.as_ref().is_none_or(String::is_empty)
        {
            return Err(denied("session does not match the approved grant binding"));
        }
        Ok(())
    }

    fn revoke_local(&self) -> io::Result<()> {
        remove_grant(&self.0.directory)
    }
}

impl Store<Did, Session> for GrantStore {
    type Error = io::Error;

    async fn get(&self, did: &Did) -> io::Result<Option<Session>> {
        if did != &self.0.binding.did {
            return Ok(None);
        }
        let Some(session) = self.read_session()? else {
            return Ok(None);
        };
        self.check(did, &session)?;
        Ok(Some(session))
    }

    async fn set(&self, did: Did, session: Session) -> io::Result<()> {
        self.check(&did, &session)?;
        match self.verify_profile() {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                // An older session may predate the marker. Bind it only after
                // authenticating the existing session, or when the slot is empty.
                self.get(&did).await?;
                let marker = seal(
                    &self.0.key,
                    &self.profile_aad(),
                    b"planner-profile".to_vec(),
                )?;
                atomic_private_write(&self.0.directory.join(PROFILE), &marker, false)?;
            }
            Err(error) => return Err(error),
        }
        let bytes = serde_json::to_vec(&session).map_err(|_| denied("could not encode grant"))?;
        let encrypted = seal(&self.0.key, &self.0.aad, bytes)?;
        if encrypted.len() > MAX_GRANT {
            return Err(denied("encrypted grant exceeds its size limit"));
        }
        atomic_private_write(&self.0.directory.join(GRANT), &encrypted, true)
    }

    async fn del(&self, did: &Did) -> io::Result<()> {
        if did == &self.0.binding.did {
            self.revoke_local()?;
        }
        Ok(())
    }

    async fn clear(&self) -> io::Result<()> {
        self.revoke_local()
    }
}

impl SessionStore for GrantStore {}
