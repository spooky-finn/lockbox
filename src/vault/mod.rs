//! Encrypted vault file.
//!
//! Layout (little-endian), 90-byte base header followed by the ciphertext.
//! Version 8 inserts two authenticated 72-byte key slots after the base header:
//!
//! | offset | size | field                                   |
//! |--------|------|-----------------------------------------|
//! | 0      | 4    | magic `LBX1`                            |
//! | 4      | 2    | format version                          |
//! | 6      | 12   | Argon2id memory (KiB), passes, lanes    |
//! | 18     | 16   | salt                                    |
//! | 34     | 32   | password check value                    |
//! | 66     | 24   | XChaCha20-Poly1305 nonce                |
//!
//! The whole header is authenticated as associated data, so no field can be
//! changed without the vault failing to open.
//!
//! Shared-space commands live in `shared`; receive commits live in `exchange`.
//! Format/crypto live in `format`; process locks and replacement live in `file`.
//! This facade keeps file-generation and witness commit ordering explicit.
//! The public [`Vault`] facade retains the existing import paths for both modes.

use crate::sync::identity::{Key, hex};
#[cfg(test)]
use std::fs;
use std::{
    cell::RefCell,
    io,
    path::{Path, PathBuf},
    sync::Arc,
};

use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub use crate::vault::profile::ProviderConfiguration;
use crate::vault::profile::{BootstrapProfile, VersionedProfile};

use crate::{
    records::{
        entry::Entry,
        folder::{self, Folder},
    },
    vault::witness::WitnessStore,
};

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("vault file is unavailable: {0}")]
    Io(#[from] io::Error),
    #[error("could not obtain random data from the operating system")]
    Random,
    #[error("vault is already open in another window or process")]
    ProfileInUse,
    #[error("vault already exists: {0}")]
    AlreadyExists(PathBuf),
    #[error("enter a valid vault filename")]
    InvalidVaultFilename,
    #[error("enter a name of at most 256 bytes with no control characters")]
    InvalidDisplayName,
    #[error("only local vault files can be renamed")]
    RenameRequiresLocalVault,
    #[error("only open local vault files can be deleted")]
    DeleteRequiresLocalVault,
    #[error("history and trash of a shared vault cannot be erased from one device")]
    SharedHistoryKept,
    #[error("this is not a lockbox file or it is truncated")]
    NotAVault,
    #[error("format version {0} is not supported")]
    UnsupportedVersion(u16),
    #[error("invalid Argon2id parameters in the header")]
    InvalidKdfParams,
    #[error("file exceeds supported resource limits")]
    ResourceLimit,
    #[error("incorrect passphrase")]
    WrongPassword,
    #[error("vault file is corrupted")]
    Corrupted,
    #[error("saved key does not match this file — open the vault with the passphrase")]
    KeyMismatch,
    #[error("participant name must contain at most 256 bytes and no control characters")]
    InvalidParticipantName,
    #[error("{0}")]
    Pairing(&'static str),
    #[error(
        "Choose the member’s current access level for their additional device. For the owner’s device, use a file invitation."
    )]
    InvitationRoleMismatch,
    #[error("invalid folder structure: {0}")]
    InvalidFolders(&'static str),
    #[error("sync: {0}")]
    Sync(#[from] crate::sync::protocol::Error),
    #[error("Storj: {0}")]
    Transport(#[from] crate::sync::transport::TransportError),
    #[error("could not unlock the mnemonic: check the recovery password")]
    RecoveryFailed,
    #[error("Mnemonic does not match this vault")]
    WrongRecoveryPhrase,
    #[error("This vault does not have a mnemonic")]
    RecoveryUnavailable,
    #[error("A different mnemonic is already saved on this device")]
    IdentityMismatch,
    #[error("No cloud recovery backup was found for this mnemonic and bucket")]
    CloudRecoveryMissing,
    #[error("Cloud recovery backups have conflicting signed heads; recovery stopped")]
    CloudRecoveryConflict,
    #[error("{0}")]
    Mnemonic(#[from] crate::access::mnemonic::Error),
    #[error("received changes await a durable commit; retry synchronization")]
    PendingSyncCommit,
    #[error("{0}")]
    ProfileProtection(#[from] anchor::Error),
}

pub type Result<T> = std::result::Result<T, VaultError>;

/// Argon2id cost. Stored in the header so stronger settings can be adopted later.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub passes: u32,
    pub lanes: u32,
}

impl Default for KdfParams {
    /// About half a second to unlock on a current laptop.
    fn default() -> Self {
        Self {
            memory_kib: 256 * 1024,
            passes: 3,
            lanes: 4,
        }
    }
}

impl KdfParams {
    /// Bound both peak allocation and combined work before authentication.
    pub(crate) fn validate(self) -> Result<Self> {
        let ok = (8 * 1024..=512 * 1024).contains(&self.memory_kib)
            && (1..=6).contains(&self.passes)
            && (1..=16).contains(&self.lanes)
            && u64::from(self.memory_kib) * u64::from(self.passes) <= 768 * 1024;
        ok.then_some(self).ok_or(VaultError::InvalidKdfParams)
    }
}

/// An unlocked vault. The derived key is wiped when it is dropped. Records
/// are wiped when the writer and its last display snapshot release them.
pub struct Vault {
    // In-memory invalidation only; never serialized or used for commit ordering.
    records_revision: u64,
    journal_check: JournalCheck,
    path: PathBuf,
    kdf: KdfParams,
    salt: [u8; SALT_LEN],
    check: [u8; CHECK_LEN],
    key: Zeroizing<Key>,
    recovery: Option<recovery::RecoverySlots>,
    pub(in crate::vault) entries: Arc<Vec<Entry>>,
    history: RefCell<Vec<crate::records::history::RecordChange>>,
    /// In memory only: the editor session whose local revision later saves
    /// of the same record replace instead of appending another one.
    history_session: Option<history::HistorySession>,
    saved_entries: RefCell<Arc<Vec<Entry>>>,
    pub(in crate::vault) folders: Arc<Vec<Folder>>,
    local_icon: Option<crate::sync::protocol::SpaceIcon>,
    profile: VersionedProfile,
    pending_exchange: Option<exchange::PendingExchange>,
    editor_view: Option<EditorView>,
    _profile_lock: Option<crate::vault::lease::ExclusiveFile>,
    witnesses: Arc<dyn WitnessStore>,
    protection: Option<RefCell<protection::Protection>>,
}

#[derive(Default)]
enum JournalCheck {
    #[default]
    Unchecked,
    PendingCommit,
    Ready,
}

mod exchange;
mod file;
mod format;

#[cfg(target_os = "macos")]
#[doc(hidden)]
pub use file::desktop_file_process;
use file::lock_profile;
#[cfg(test)]
use format::HEADER_LEN;
use format::{
    CHECK_LEN, Contents, ContentsRef, Header, NONCE_LEN, PROFILE_VERSION, RECOVERY_VERSION,
    SALT_LEN, decrypt, derive,
};
mod authority;
mod editor_view;
mod edits;
use editor_view::EditorView;
mod metadata;
pub use metadata::ProfileSummary;
mod cloud_recovery;
mod history;
pub(crate) mod identity;
pub(crate) mod move_records;
mod protection;
mod records;
mod recovery;
pub use crate::sync::protocol::cloud_recovery::CloudSpace;
pub use cloud_recovery::{CloudRecoveryTrust, CloudRestore};
pub(crate) mod pairing;
mod root_journal;
mod shared;
mod sharing;
mod store;

pub use crate::vault::profile::AcceptedInvitationInfo;
pub use crate::vault::profile::InvitationStatus;
pub use crate::vault::profile::IssuedInvitationInfo;
pub use records::Records;
pub use store::{ControllerRecovery, DeviceRecovery, ProfileStore, SharedProfile};

enum Unlock<'a> {
    Password(&'a SecretString),
    Key(&'a Key),
    Recovery(&'a crate::access::mnemonic::RecoveryPhrase),
}

impl Vault {
    /// Creates and saves an empty vault. Never overwrites an existing file.
    pub fn create(path: impl AsRef<Path>, password: &SecretString, kdf: KdfParams) -> Result<Self> {
        Self::create_local(path.as_ref(), password, kdf, None)
    }

    /// Creates a local vault with password and twelve-word recovery key slots.
    pub fn create_with_recovery_phrase(
        path: impl AsRef<Path>,
        password: &SecretString,
        kdf: KdfParams,
        phrase: &crate::access::mnemonic::RecoveryPhrase,
    ) -> Result<Self> {
        Self::create_local(path.as_ref(), password, kdf, Some(phrase))
    }

    fn create_local(
        path: &Path,
        password: &SecretString,
        kdf: KdfParams,
        phrase: Option<&crate::access::mnemonic::RecoveryPhrase>,
    ) -> Result<Self> {
        let path = path.to_path_buf();

        if path.exists() {
            return Err(VaultError::AlreadyExists(path));
        }

        // Local vaults are locked like profiles: two windows editing one file
        // would otherwise silently overwrite each other's saves.
        let file_lock = lock_profile(&path)?;
        let kdf = kdf.validate()?;
        let mut salt = [0u8; SALT_LEN];
        random(&mut salt);
        let (mut key, check) = derive(password, &salt, kdf)?;
        let recovery = if let Some(phrase) = phrase {
            let mut data_key = Zeroizing::new([0u8; 32]);
            getrandom::fill(data_key.as_mut()).map_err(|_| VaultError::Random)?;
            let slots = recovery::RecoverySlots::create(&data_key, &key, phrase, &salt)?;
            key = data_key;
            Some(slots)
        } else {
            None
        };
        let vault = Self {
            records_revision: 0,
            journal_check: Default::default(),
            path,
            kdf,
            salt,
            check,
            key,
            recovery,
            entries: Default::default(),
            history: RefCell::default(),
            history_session: None,
            saved_entries: RefCell::default(),
            folders: Default::default(),
            local_icon: None,
            profile: None.into(),
            pending_exchange: None,
            editor_view: None,
            _profile_lock: Some(file_lock),
            witnesses: witness::system(),
            protection: None,
        };
        // Exclusive create: a file that appeared at this path during the key
        // derivation above (a sync client, say) must never be replaced.
        vault.save_inner(true)?;
        Ok(vault)
    }

    /// Saves device-local bootstrap state. This file is never a shared sync object.
    pub(crate) fn create_profile(
        path: impl AsRef<Path>,
        password: &SecretString,
        kdf: KdfParams,
        profile: BootstrapProfile,
    ) -> Result<Self> {
        ProfileStore::default().create_profile(path, password, kdf, profile)
    }

    fn create_profile_using(
        path: &Path,
        password: &SecretString,
        kdf: KdfParams,
        profile: BootstrapProfile,
        witnesses: Arc<dyn WitnessStore>,
    ) -> Result<Self> {
        Self::create_profile_snapshot(
            path,
            password,
            kdf,
            profile,
            witnesses,
            (Vec::new(), Vec::new(), None),
        )
    }

    fn create_profile_snapshot(
        path: &Path,
        password: &SecretString,
        kdf: KdfParams,
        profile: BootstrapProfile,
        witnesses: Arc<dyn WitnessStore>,
        snapshot: (
            Vec<Entry>,
            Vec<crate::records::folder::Folder>,
            Option<&crate::access::mnemonic::RecoveryPhrase>,
        ),
    ) -> Result<Self> {
        let path = path.to_path_buf();

        if path.exists() {
            return Err(VaultError::AlreadyExists(path));
        }

        if !profile.validate() {
            return Err(VaultError::Corrupted);
        }

        let profile_lock = lock_profile(&path)?;
        let kdf = kdf.validate()?;
        let mut salt = [0; SALT_LEN];
        getrandom::fill(&mut salt).map_err(|_| VaultError::Random)?;
        let (mut key, check) = derive(password, &salt, kdf)?;
        let recovery = if let Some(phrase) = snapshot.2 {
            let mut data_key = Zeroizing::new([0u8; 32]);
            getrandom::fill(data_key.as_mut()).map_err(|_| VaultError::Random)?;
            let slots = recovery::RecoverySlots::create(&data_key, &key, phrase, &salt)?;
            key = data_key;
            Some(slots)
        } else {
            None
        };
        let protection = if profile.requires_witness() {
            Some(RefCell::new(protection::Protection::create(
                witnesses.clone(),
                profile.sync_secret().id(),
                &salt,
            )?))
        } else {
            None
        };

        let entries = Arc::new(snapshot.0);
        let vault = Self {
            records_revision: 0,
            journal_check: Default::default(),
            path,
            kdf,
            salt,
            check,
            key,
            recovery,
            history: RefCell::default(),
            history_session: None,
            saved_entries: RefCell::new(entries.clone()),
            entries,
            folders: Arc::new(snapshot.1),
            local_icon: None,
            profile: Some(profile).into(),
            pending_exchange: None,
            editor_view: None,
            _profile_lock: Some(profile_lock),
            witnesses,
            protection,
        };
        vault.save_inner(true)?;
        Ok(vault)
    }

    pub fn open(path: impl AsRef<Path>, password: &SecretString) -> Result<Self> {
        ProfileStore::default().open(path, password)
    }

    /// Opens with a key exported earlier, skipping Argon2id (used for Touch ID).
    pub fn open_with_key(path: impl AsRef<Path>, key: &Key) -> Result<Self> {
        ProfileStore::default().open_with_key(path, key)
    }

    fn open_using(
        path: &Path,
        unlock: Unlock<'_>,
        witnesses: Arc<dyn WitnessStore>,
    ) -> Result<Self> {
        let canonical =
            |header: &Header| matches!(header.version, 3 | 5 | PROFILE_VERSION | RECOVERY_VERSION);
        let mut canonical_path = canonical(&Header::parse(&file::read_header(path)?)?);
        #[cfg(test)]
        run_before_lock();
        // The unlocked peek only guesses; the locked header decides. If the file
        // changed format in between, retry once with the locked decision.
        let mut retried = false;
        let (path, profile_lock, data, header) = loop {
            // Saves rename over this path, which would replace a symlink with a
            // regular file and detach it from the lock taken on its target.
            let symlink = std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink());
            let path = if canonical_path || symlink {
                path.canonicalize()?
            } else {
                path.to_path_buf()
            };
            let profile_lock = lock_profile(&path)?;
            // Read under the lease so a concurrent rename cannot leave an opener
            // with an old snapshot and permission to write to the vacated path.
            let data = file::read_bounded(&path, file::MAX_VAULT_BYTES)?;
            let header = Header::parse(&data)?;
            if canonical(&header) == canonical_path {
                break (path, Some(profile_lock), data, header);
            }
            if retried {
                return Err(VaultError::Corrupted);
            }
            retried = true;
            canonical_path = !canonical_path;
        };
        let (key, failed_decryption) = match unlock {
            Unlock::Password(password) => (header.password_key(password)?, VaultError::Corrupted),
            Unlock::Recovery(phrase) => (
                header
                    .recovery
                    .as_ref()
                    .ok_or(VaultError::RecoveryUnavailable)?
                    .phrase_key(phrase, &header.salt)?,
                VaultError::Corrupted,
            ),
            Unlock::Key(key) => (Zeroizing::new(*key), VaultError::KeyMismatch),
        };

        let contents = decrypt(&data, &key).ok_or(failed_decryption)?;
        let generation = contents.generation;
        let header_len = header.len();
        let mut vault = header.into_vault(path, key, contents, profile_lock, witnesses.clone());

        if let Some(generation) = generation {
            let device = vault
                .profile
                .as_ref()
                .ok_or(VaultError::Corrupted)?
                .sync_secret()
                .id();
            let digest = protection::digest_parts(&data[..header_len], &data[header_len..]);
            vault.protection = Some(RefCell::new(protection::Protection::open(
                witnesses,
                device,
                &vault.salt,
                generation,
                digest,
                &vault.path,
                vault._profile_lock.as_ref(),
            )?));
        }

        if vault.ensure_profile_writable().is_ok() {
            vault.recover_sync()?;
        }

        crate::browser::index::refresh(&vault);
        Ok(vault)
    }

    pub fn open_with_recovery_phrase(
        path: impl AsRef<Path>,
        phrase: &crate::access::mnemonic::RecoveryPhrase,
    ) -> Result<Self> {
        ProfileStore::default().open_with_recovery_phrase(path, phrase)
    }

    /// Change the password after recovery; the data key, salt, and signer stay stable.
    /// Read-only backup copies must recover a fresh device before they can write.
    pub fn reset_password_with_phrase(
        mut self,
        phrase: &crate::access::mnemonic::RecoveryPhrase,
        password: &SecretString,
    ) -> Result<Self> {
        self.ensure_profile_writable()?;
        self.ensure_sync_projection()?;
        let slots = self
            .recovery
            .as_ref()
            .ok_or(VaultError::RecoveryUnavailable)?;
        let key = slots.phrase_key(phrase, &self.salt)?;
        if !bool::from(key.as_ref().ct_eq(self.key.as_ref())) {
            return Err(VaultError::WrongRecoveryPhrase);
        }
        let (password_key, check) = derive(password, &self.salt, self.kdf)?;
        let mut slots = slots.clone();
        slots.reset_password(&self.key, &password_key, &self.salt)?;
        if let Some(profile) = self.profile.as_mut() {
            profile.reset_root_password(phrase, password, self.kdf)?;
        }
        self.recovery = Some(slots);
        self.check = check;
        self.save()?;
        Ok(self)
    }

    /// Stable identifier of the vault file: its random salt, which never changes.
    pub fn id(&self) -> String {
        hex(&self.salt)
    }

    /// Reads the identifier without the password, to find a saved Touch ID key.
    pub fn peek_id(path: impl AsRef<Path>) -> Result<String> {
        let data = file::read_header(path.as_ref())?;
        Ok(hex(&Header::parse(&data)?.salt))
    }

    /// The derived encryption key, for storing behind Touch ID.
    pub fn export_key(&self) -> Zeroizing<Key> {
        self.key.clone()
    }

    /// Encrypts with a fresh nonce and replaces the file atomically,
    /// keeping the previous version next to it as `<name>.bak`.
    pub fn save(&self) -> Result<()> {
        self.save_checked()?
    }

    /// Like `save`, with errors after the rename kept apart; see `write_file`.
    pub(super) fn save_checked(&self) -> Result<Result<()>> {
        self.ensure_profile_writable()?;
        self.ensure_sync_projection()?;
        self.write_file(false)
    }

    fn save_inner(&self, create_new: bool) -> Result<()> {
        self.write_file(create_new)?
    }

    /// The outer error means the file was not replaced, so callers may roll
    /// back. The inner one comes after the rename: memory already matches the
    /// disk and must be kept, or the next save would silently revert it.
    pub(super) fn write_file(&self, create_new: bool) -> Result<Result<()>> {
        self.ensure_not_display_snapshot()?;
        for entry in self.entries.iter() {
            entry
                .validate_attachments()
                .map_err(|_| VaultError::Corrupted)?;
        }

        if self
            .profile
            .as_ref()
            .is_some_and(|profile| !profile.validate())
        {
            return Err(VaultError::Corrupted);
        }

        if self.profile.as_ref().is_none_or(|p| p.sync.is_none()) {
            folder::validate(&self.folders, &self.entries).map_err(VaultError::InvalidFolders)?;
        }

        let requires_witness = self.profile.as_ref().is_some_and(|p| p.requires_witness());

        if !requires_witness && self.protection.is_some() {
            return Err(VaultError::Corrupted);
        }

        let mut protection = self.protection.as_ref().map(RefCell::borrow_mut);
        let generation = if requires_witness {
            Some(
                protection
                    .as_mut()
                    .ok_or(anchor::Error::Legacy)?
                    .prepare_save(&self.path, self._profile_lock.as_ref())?,
            )
        } else if self.profile.as_ref().is_some_and(|p| p.sync.is_some()) {
            return Err(anchor::Error::Legacy.into());
        } else {
            None
        };

        let mut nonce = [0u8; NONCE_LEN];
        random(&mut nonce);
        let mut header = Header::encode(
            self.kdf,
            &self.salt,
            &self.check,
            self.profile.as_ref().is_some(),
            &nonce,
        )
        .to_vec();
        if let Some(slots) = &self.recovery {
            header[4..6].copy_from_slice(&RECOVERY_VERSION.to_le_bytes());
            header.extend_from_slice(&slots.password);
            header.extend_from_slice(&slots.phrase);
        }
        let (replaced, pending_history) =
            self.coalesce_session_history(self.local_history_changes());
        let ciphertext = {
            let history = self.history.borrow();
            let (kept, rest) = match replaced {
                Some(index) => (&history[..index], &history[index + 1..]),
                None => (history.as_slice(), &[][..]),
            };
            format::encrypt(
                ContentsRef {
                    entries: &self.entries,
                    history: [kept, rest, &pending_history],
                    folders: &self.folders,
                    local_icon: self.local_icon.as_ref(),
                    profile: self.profile.as_ref(),
                    generation,
                },
                &self.key,
                &header,
                &nonce,
            )
        };

        file::persist(
            &self.path,
            &header,
            &ciphertext,
            create_new,
            self._profile_lock.as_ref(),
        )?;

        if let (Some(protection), Some(generation)) = (protection.as_mut(), generation) {
            protection.committed(generation, protection::digest_parts(&header, &ciphertext));
        }
        {
            let mut history = self.history.borrow_mut();
            if let Some(index) = replaced {
                history.remove(index);
            }
            history.extend(pending_history);
        }
        *self.saved_entries.borrow_mut() = self.entries.clone();
        let confirmed = file::sync_vault_dir(&self.path, self._profile_lock.as_ref())
            .map_err(VaultError::from)
            .and_then(|()| match protection.as_mut() {
                Some(protection) => {
                    Ok(protection.ensure_ready(&self.path, self._profile_lock.as_ref())?)
                }
                None => Ok(()),
            });

        crate::browser::index::refresh(self);
        Ok(confirmed)
    }

    /// Cached reason this shared profile cannot sign or exchange. Readable data
    /// remains available. Missing bindings are never recreated implicitly.
    pub fn signing_error(&self) -> Option<anchor::Error> {
        if let Some(snapshot) = &self.editor_view {
            return snapshot.signing_error();
        }
        if self.profile.as_ref().is_none_or(|p| p.sync.is_none()) {
            return None;
        }

        match &self.protection {
            Some(protection) => {
                let protection = protection.borrow();
                protection
                    .error
                    .or_else(|| (!protection.has_file()).then_some(anchor::Error::Unavailable))
            }
            None => Some(anchor::Error::Legacy),
        }
    }

    /// Retry an unavailable credential store or reconcile exactly one linked
    /// file generation. Never enroll an imported or rolled-back signer.
    pub fn reconcile_profile(&self) -> Result<()> {
        self.ensure_profile_writable()
    }

    pub(crate) fn ensure_profile_writable(&self) -> Result<()> {
        self.ensure_not_display_snapshot()?;
        if self.profile.as_ref().is_none_or(|p| p.sync.is_none()) {
            return Ok(());
        }

        self.protection
            .as_ref()
            .ok_or(anchor::Error::Legacy)?
            .borrow_mut()
            .ensure_ready(&self.path, self._profile_lock.as_ref())?;
        Ok(())
    }

    fn ensure_sync_commit_allowed(&self) -> Result<()> {
        self.ensure_not_display_snapshot()?;
        self.protection
            .as_ref()
            .ok_or(anchor::Error::Legacy)?
            .borrow_mut()
            .prepare_save(&self.path, self._profile_lock.as_ref())?;
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Remove encrypted files while the open vault still holds its writer lease.
    pub(crate) fn delete_local_files(&self) -> Result<Option<io::Error>> {
        self.ensure_not_display_snapshot()?;
        if self.profile.as_ref().is_some() {
            return Err(VaultError::DeleteRequiresLocalVault);
        }
        let lease = self
            ._profile_lock
            .as_ref()
            .ok_or(VaultError::DeleteRequiresLocalVault)?;
        if !std::fs::symlink_metadata(&self.path)?.is_file()
            || Self::peek_id(&self.path)? != self.id()
        {
            return Err(VaultError::NotAVault);
        }

        file::delete_vault(&self.path, lease)?;
        crate::browser::index::forget(&self.id());
        Ok(file::sync_vault_dir(&self.path, Some(lease)).err())
    }

    /// Rename an open local vault without rewriting its ciphertext or keys.
    /// A directory sync error reports uncertain durability after the path moved.
    pub(crate) fn rename_local(&mut self, name: &str) -> Result<Option<io::Error>> {
        self.ensure_not_display_snapshot()?;
        if self.profile.as_ref().is_some() {
            return Err(VaultError::RenameRequiresLocalVault);
        }

        let name = name.trim();
        let extension = self.path.extension();
        let name = name
            .rsplit_once('.')
            .filter(|(_, suffix)| extension.is_some_and(|ext| ext.eq_ignore_ascii_case(suffix)))
            .map_or(name, |(stem, _)| stem.trim_end());
        if name.is_empty()
            || name.ends_with('.')
            || name
                .chars()
                .any(|c| c.is_control() || "/\\:*?\"<>|".contains(c))
        {
            return Err(VaultError::InvalidVaultFilename);
        }
        let mut filename = std::ffi::OsString::from(name);
        if let Some(extension) = extension {
            filename.push(".");
            filename.push(extension);
        }
        let destination = self.path.with_file_name(filename);
        if destination == self.path {
            return Ok(None);
        }
        let source_lease = self
            ._profile_lock
            .as_ref()
            .ok_or(VaultError::ProfileInUse)?;
        if let Some(lease) = file::rename_vault(&self.path, &destination, source_lease)? {
            self._profile_lock = Some(lease);
        }
        self.path = destination;
        Ok(file::sync_vault_dir(&self.path, self._profile_lock.as_ref()).err())
    }
}

impl Header {
    fn into_vault(
        self,
        path: PathBuf,
        key: Zeroizing<Key>,
        contents: Contents,
        profile_lock: Option<crate::vault::lease::ExclusiveFile>,
        witnesses: Arc<dyn WitnessStore>,
    ) -> Vault {
        let entries = Arc::new(contents.entries);
        Vault {
            records_revision: 0,
            journal_check: Default::default(),
            path,
            kdf: self.kdf,
            salt: self.salt,
            check: self.check,
            key,
            recovery: self.recovery,
            history: RefCell::new(contents.history),
            history_session: None,
            saved_entries: RefCell::new(entries.clone()),
            entries,
            folders: Arc::new(contents.folders),
            local_icon: contents.local_icon,
            profile: contents.profile.into(),
            pending_exchange: None,
            editor_view: None,
            _profile_lock: profile_lock,
            witnesses,
            protection: None,
        }
    }
}

fn random(buffer: &mut [u8]) {
    getrandom::fill(buffer).expect("operating system random generator");
}

#[cfg(test)]
thread_local! {
    static BEFORE_LOCK: RefCell<Option<Box<dyn FnOnce()>>> = RefCell::new(None);
}

/// Lets a test change the file between the unlocked peek and the lock.
#[cfg(test)]
pub(crate) fn set_before_lock(hook: impl FnOnce() + 'static) {
    BEFORE_LOCK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

#[cfg(test)]
fn run_before_lock() {
    if let Some(hook) = BEFORE_LOCK.with(|slot| slot.borrow_mut().take()) {
        hook();
    }
}

#[cfg(test)]
#[path = "tests/vault.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/space_sync.rs"]
mod sync_tests;

#[cfg(test)]
#[path = "tests/protection.rs"]
mod protection_tests;

#[cfg(test)]
#[path = "tests/sharing.rs"]
mod sharing_tests;

#[cfg(test)]
#[path = "tests/authority.rs"]
mod authority_tests;

#[cfg(test)]
#[path = "tests/edits.rs"]
mod edit_tests;

#[cfg(test)]
#[path = "tests/recovery.rs"]
mod recovery_tests;

// Encrypted profile and installation protection belong to vault persistence.
pub mod anchor;
pub(crate) mod lease;
pub(crate) mod paths;
pub(crate) mod profile;
pub mod witness;
