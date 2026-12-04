//! Unlock/create form and its background worker; no UI or system-service ownership.

mod cloud_recovery;
mod identity;
pub(crate) use cloud_recovery::CloudRecoverySetup;

use crate::{
    access::mnemonic::RecoveryPhrase,
    desktop::time::unix_now,
    platform::{
        jobs::Worker,
        touchid::{self, Biometrics},
    },
    settings::config::Config,
    vault::{KdfParams, SharedProfile, Vault, identity::Identity, profile::ProviderConfiguration},
};
use secrecy::{ExposeSecret, SecretString};
use std::{path::PathBuf, sync::Arc};
use zeroize::{Zeroize, Zeroizing};

pub(crate) const MIN_PASSWORD_CHARS: usize = 12;
const SECRET_CAPACITY: usize = 256;
fn secret_buffer() -> Zeroizing<String> {
    Zeroizing::new(String::with_capacity(SECRET_CAPACITY))
}

fn identity_file_present(path: &std::path::Path) -> bool {
    !matches!(std::fs::symlink_metadata(path), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
}

/// A vault unlocked on a worker thread.
pub(crate) struct Opened {
    pub(crate) vault: Vault,
    pub(crate) with_password: bool,
    pub(crate) recovery_notice: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    Open,
    Create,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum StorageKind {
    Local,
    Cloud,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum CreationStep {
    EncryptionKey,
    Identity,
    Sync,
    Password,
}

pub(crate) use crate::access::cloud_setup::CloudSetup;

struct LockFlush {
    worker: Worker<LockOutcome>,
    reason: String,
}

pub(crate) struct LockOutcome {
    pub(crate) error: Option<String>,
    pub(crate) path: Option<PathBuf>,
    pub(crate) file_change: Option<LockedFileChange>,
}

pub(crate) enum LockedFileChange {
    Rename { from: PathBuf, to: PathBuf },
    Delete { path: PathBuf, id: String },
}

pub(crate) struct Locked {
    pub(crate) path: Option<PathBuf>,
    pub(crate) vault_id: Option<String>,
    pub(crate) space_name: Option<String>,
    pub(crate) mode: Mode,
    pub(crate) storage_kind: Option<StorageKind>,
    pub(crate) cloud: CloudSetup,
    pub(crate) creation_step: CreationStep,
    pub(crate) joining: bool,
    pub(crate) invitation_link: Option<String>,
    pub(crate) cloud_recovery: CloudRecoverySetup,
    pub(crate) password: Zeroizing<String>,
    pub(crate) repeat: Zeroizing<String>,
    pub(crate) recovery_words: Zeroizing<String>,
    pub(crate) words_saved: bool,
    pub(crate) word_challenge: Option<[usize; 3]>,
    pub(crate) word_answers: [Zeroizing<String>; 3],
    pub(crate) show_recovery_words: bool,
    pub(crate) importing_words: bool,
    pub(crate) recovering: bool,
    pub(crate) identity_path: Option<PathBuf>,
    pub(crate) identity_source: Option<PathBuf>,
    pub(crate) identity: Option<Identity>,
    pending_identity: Option<Worker<Result<Identity, String>>>,
    pub(crate) error: Option<String>,
    /// Argon2id and Touch ID run on a worker thread so the window keeps repainting.
    pub(crate) pending: Option<Worker<Result<Opened, String>>>,
    lock_flush: Option<LockFlush>,
    pub(crate) lock_file_change: Option<LockedFileChange>,
    /// Vault identifier when Touch ID can open this file.
    pub(crate) touch_id: Option<String>,
    /// Ask for the finger right away: only when the app starts.
    pub(crate) auto_touch_id: bool,
    pub(crate) waiting_touch_id: bool,
    /// Why the vault was locked without the user asking.
    pub(crate) notice: Option<String>,
}

impl Locked {
    pub(crate) fn new(path: Option<PathBuf>) -> Self {
        let vault_id = path.as_deref().and_then(|path| Vault::peek_id(path).ok());
        let error = path
            .as_ref()
            .filter(|path| !path.exists())
            .map(|path| format!("File not found: {}", path.display()));
        Self {
            path,
            vault_id,
            space_name: None,
            mode: Mode::Open,
            storage_kind: None,
            cloud: CloudSetup::default(),
            creation_step: CreationStep::EncryptionKey,
            joining: false,
            invitation_link: None,
            cloud_recovery: CloudRecoverySetup::default(),
            password: secret_buffer(),
            repeat: secret_buffer(),
            recovery_words: secret_buffer(),
            words_saved: false,
            word_challenge: None,
            word_answers: std::array::from_fn(|_| secret_buffer()),
            show_recovery_words: false,
            importing_words: false,
            recovering: false,
            identity_path: None,
            identity_source: None,
            identity: None,
            pending_identity: None,
            error,
            pending: None,
            lock_flush: None,
            lock_file_change: None,
            touch_id: None,
            auto_touch_id: false,
            waiting_touch_id: false,
            notice: None,
        }
    }

    pub(crate) fn begin_create() -> Self {
        let mut form = Self::new(None);
        form.mode = Mode::Create;
        form.generate_recovery_words();
        form
    }

    pub(crate) fn begin_join() -> Self {
        let mut form = Self::begin_create();
        form.storage_kind = Some(StorageKind::Cloud);
        form.joining = true;
        // A local staging profile supplies independent keys until admission.
        form.cloud.space_name = "Shared space".into();
        form
    }

    pub(crate) fn busy(&self) -> bool {
        self.lock_flushing()
            || self.pending.is_some()
            || self.pending_identity.is_some()
            || self.cloud_recovery.pending.is_some()
    }

    pub(crate) fn lock_flushing(&self) -> bool {
        self.lock_flush.is_some()
    }

    pub(crate) fn finish_lock_in_background(
        &mut self,
        reason: Option<&str>,
        flush: impl FnOnce() -> LockOutcome + Send + 'static,
    ) {
        self.lock_flush = Some(LockFlush {
            worker: Worker::spawn(move |_| flush()),
            reason: reason.unwrap_or("Lockbox").to_owned(),
        });
    }

    pub(crate) fn poll_lock_flush(&mut self) {
        let Some(flush) = &mut self.lock_flush else {
            return;
        };
        let Some(result) = flush.worker.take() else {
            return;
        };
        let error = match result {
            Ok(outcome) => {
                self.path = outcome.path;
                if self.path.is_none() {
                    self.vault_id = None;
                    self.touch_id = None;
                }
                self.lock_file_change = outcome.file_change;
                outcome.error
            }
            Err(_) => Some("Saving while locking was interrupted".into()),
        };
        if let Some(error) = error {
            self.notice = Some(format!(
                "Unsaved edits were discarded when locking ({}): {error}",
                flush.reason
            ));
        }
        self.lock_flush = None;
    }

    /// A missing identity may be set up once; unreadable files still require unlock.
    pub(crate) fn with_identity_path(
        mut self,
        path: Option<PathBuf>,
        source: Option<PathBuf>,
    ) -> Self {
        self.identity_path = path;
        if self.mode == Mode::Create && self.identity_path.is_some() {
            let saved = self
                .identity_path
                .as_deref()
                .is_some_and(identity_file_present);
            self.identity_source = (!saved).then_some(source).flatten();
            if saved || self.identity_source.is_some() {
                self.recovery_words.zeroize();
                self.creation_step = CreationStep::Identity;
            }
        }
        self
    }

    pub(crate) fn unlocking_identity(&self) -> bool {
        self.creation_step == CreationStep::Identity
            && (self.identity_source.is_some()
                || self
                    .identity_path
                    .as_deref()
                    .is_some_and(identity_file_present)
                    && (self.recovery_words.is_empty() || self.recovering))
    }

    /// Switching between create and join must not replace the selected identity.
    pub(crate) fn switch_creation(&mut self, joining: bool) {
        if self.busy() {
            return;
        }
        self.edit_sync_setup();
        self.joining = joining;
        self.invitation_link = None;
        self.cloud_recovery = CloudRecoverySetup::default();
        self.recovering = false;
        self.storage_kind = joining.then_some(StorageKind::Cloud);
        self.cloud = CloudSetup::default();
        if joining {
            self.cloud.space_name = "Shared space".into();
        }
        if self.identity.is_none() {
            self.creation_step = if self.identity_source.is_some()
                || self
                    .identity_path
                    .as_deref()
                    .is_some_and(identity_file_present)
            {
                CreationStep::Identity
            } else {
                CreationStep::EncryptionKey
            };
        }
    }

    /// Offers Touch ID when it was turned on for this file and the sensor is available.
    pub(crate) fn offer_touch_id(
        mut self,
        config: &Config,
        biometrics: &dyn Biometrics,
        auto: bool,
    ) -> Self {
        if self.space_name.is_none() {
            self.space_name = self
                .path
                .as_ref()
                .and_then(|path| config.space_names.get(path))
                .cloned();
        }
        self.touch_id = self
            .vault_id
            .as_ref()
            .filter(|id| config.touch_id.contains(id))
            .filter(|_| touchid::available(biometrics))
            .cloned();
        // An expired key goes before any prompt; the passphrase saves a new one.
        if let Some(id) = &self.touch_id {
            let saved_at = config.touch_id_saved_at.get(id).copied();
            if touchid::retire_expired(biometrics, id, saved_at, unix_now()) {
                self.touch_id = None;
                self.notice = Some(touchid::TouchIdError::Expired.to_string());
            }
        }
        self.auto_touch_id = auto && self.touch_id.is_some();
        self
    }

    pub(crate) fn start_touch_id(&mut self, biometrics: Arc<dyn Biometrics>) {
        if self.lock_flushing() {
            return;
        }
        let (Some(path), Some(id)) = (self.path.clone(), self.touch_id.clone()) else {
            return;
        };

        self.error = None;
        self.waiting_touch_id = true;
        self.pending = Some(Worker::spawn(move |_| {
            touchid::unlock(&*biometrics, &id, unix_now())
                .map_err(|error| error.to_string())
                .and_then(|key| Vault::open_with_key(&path, &key).map_err(|e| e.to_string()))
                .map(|vault| Opened {
                    vault,
                    with_password: false,
                    recovery_notice: None,
                })
        }));
    }

    pub(crate) fn managed_join(&self) -> bool {
        self.joining
            && self
                .invitation_link
                .as_deref()
                .is_some_and(|link| link.trim().starts_with("lockbox://pair/"))
    }

    fn validate_cloud_setup(&self) -> Result<(), &'static str> {
        if self.managed_join() {
            crate::sync::protocol::pairing::ManagedLink::parse(
                self.invitation_link.as_deref().unwrap_or_default(),
            )
            .map_err(|_| "Invalid invitation link")?;
            self.cloud.validate_names()
        } else {
            self.cloud.validate()
        }
    }

    pub(crate) fn continue_cloud(&mut self) {
        if self.mode != Mode::Create
            || self.creation_step != CreationStep::Sync
            || self.storage_kind != Some(StorageKind::Cloud)
            || !self.validate_recovery_key()
        {
            return;
        }

        match self.validate_cloud_setup() {
            Ok(()) => {
                self.error = None;
                if self.cloud_recovery.restoring {
                    self.discover_cloud();
                } else {
                    self.creation_step = CreationStep::Password;
                }
            }
            Err(error) => self.error = Some(error.into()),
        }
    }

    pub(crate) fn edit_sync_setup(&mut self) {
        self.path = None;
        self.creation_step = CreationStep::Sync;
        self.password.zeroize();
        self.repeat.zeroize();
        self.show_recovery_words = false;
        self.error = None;
    }

    pub(crate) fn edit_recovery_key(&mut self) {
        if self.identity.is_some() {
            return;
        }
        self.edit_sync_setup();
        self.creation_step = CreationStep::EncryptionKey;
    }

    fn validate_recovery_key(&mut self) -> bool {
        if self.identity.is_some() {
            self.error = None;
            return true;
        }
        self.error = if let Err(error) = RecoveryPhrase::parse(&self.recovery_words) {
            Some(error.to_string())
        } else if !self.words_saved {
            Some("Save your mnemonic before continuing".into())
        } else {
            None
        };
        self.error.is_none()
    }

    pub(crate) fn reset_word_challenge(&mut self) {
        self.word_challenge = None;
        for answer in &mut self.word_answers {
            answer.zeroize();
        }
    }

    pub(crate) fn continue_key_setup(&mut self) {
        if self.mode == Mode::Create
            && self.creation_step == CreationStep::EncryptionKey
            && !self.importing_words
            && !self.words_saved
            && self.identity.is_none()
        {
            self.show_recovery_words = false;
            if let Err(error) = RecoveryPhrase::parse(&self.recovery_words) {
                self.error = Some(error.to_string());
                return;
            }
            if let Some(indices) = self.word_challenge {
                let words: Vec<_> = self.recovery_words.split_whitespace().collect();
                if !indices.iter().enumerate().all(|(slot, index)| {
                    self.word_answers[slot]
                        .trim()
                        .eq_ignore_ascii_case(words[*index])
                }) {
                    self.error = Some("Recovery words do not match. Try again".into());
                    return;
                }
                self.words_saved = true;
                self.reset_word_challenge();
            } else {
                let mut indices = [0; 3];
                for slot in 0..3 {
                    loop {
                        let mut byte = [0u8];
                        if getrandom::fill(&mut byte).is_err() {
                            self.error = Some(
                                "could not obtain random data from the operating system".into(),
                            );
                            return;
                        }
                        if byte[0] >= 252 {
                            continue;
                        }
                        let index = usize::from(byte[0] % 12);
                        if !indices[..slot].contains(&index) {
                            indices[slot] = index;
                            break;
                        }
                    }
                }
                indices.sort_unstable();
                self.word_challenge = Some(indices);
                self.error = None;
                return;
            }
        }
        if self.mode == Mode::Create
            && self.creation_step == CreationStep::EncryptionKey
            && self.validate_recovery_key()
        {
            self.show_recovery_words = false;
            self.creation_step = if self.identity_path.is_some() {
                CreationStep::Identity
            } else {
                CreationStep::Sync
            };
        }
    }

    /// Keep the confirmed key when the native save dialog returns.
    pub(crate) fn choose_local_path(&mut self, path: PathBuf) {
        if self.mode == Mode::Create
            && self.creation_step == CreationStep::Sync
            && !self.joining
            && self.validate_recovery_key()
        {
            self.path = Some(with_vault_extension(path));
            self.storage_kind = Some(StorageKind::Local);
            self.creation_step = CreationStep::Password;
        }
    }

    pub(crate) fn generate_recovery_words(&mut self) -> bool {
        if self.identity.is_some()
            || self.identity_source.is_some()
            || self
                .identity_path
                .as_deref()
                .is_some_and(identity_file_present)
        {
            return false;
        }
        match RecoveryPhrase::generate() {
            Ok(phrase) => {
                self.recovery_words = Zeroizing::new(phrase.words().expose_secret().to_owned());
                self.words_saved = false;
                self.show_recovery_words = false;
                self.reset_word_challenge();
                self.importing_words = false;
                self.error = None;
                true
            }
            Err(error) => {
                self.error = Some(error.to_string());
                false
            }
        }
    }

    pub(crate) fn toggle_recovery(&mut self) {
        self.recovering = !self.recovering;
        self.auto_touch_id = false;
        self.password.zeroize();
        self.repeat.zeroize();
        self.recovery_words.zeroize();
        self.error = None;
    }

    pub(crate) fn validate_creation(&mut self) -> bool {
        if self.mode != Mode::Create
            || self.storage_kind.is_none()
            || self.creation_step != CreationStep::Password
            || (self.identity_path.is_some() && self.identity.is_none())
        {
            return false;
        }

        let error = self
            .storage_kind
            .filter(|kind| *kind == StorageKind::Cloud)
            .and_then(|_| self.validate_cloud_setup().err().map(str::to_owned))
            .or_else(|| self.new_password_error());
        self.error = error;
        self.error.is_none() && self.validate_recovery_key()
    }

    fn new_password_error(&self) -> Option<String> {
        if self.password.chars().count() < MIN_PASSWORD_CHARS {
            Some(format!(
                "Passphrase: at least {MIN_PASSWORD_CHARS} characters"
            ))
        } else if *self.password != *self.repeat {
            Some("Passphrases do not match".into())
        } else {
            None
        }
    }

    pub(crate) fn submit(&mut self) {
        if self.busy() {
            return;
        }

        if self.mode == Mode::Create && self.creation_step == CreationStep::Identity {
            self.submit_identity();
            return;
        }
        if self.cloud_recovery.restoring {
            self.submit_cloud_restore();
            return;
        }

        let cloud = self.mode == Mode::Create && self.storage_kind == Some(StorageKind::Cloud);

        if self.mode == Mode::Create && self.storage_kind.is_none() {
            self.error = Some("Choose a vault type".into());
            return;
        }

        if self.mode == Mode::Create && !self.validate_creation() {
            return;
        }

        let Some(path) = self.path.clone() else {
            return;
        };

        if self.password.is_empty() {
            self.error = Some("Enter passphrase".into());
            return;
        }

        if self.recovering
            && let Some(error) = self.new_password_error()
        {
            self.error = Some(error);
            return;
        }
        let phrase = if self.mode == Mode::Create
            && let Some(identity) = self.identity.as_ref()
        {
            match identity.phrase() {
                Ok(phrase) => phrase,
                Err(error) => {
                    self.error = Some(error.to_string());
                    return;
                }
            }
        } else if self.mode == Mode::Create || self.recovering {
            match RecoveryPhrase::parse(&self.recovery_words) {
                Ok(phrase) => Some(phrase),
                Err(error) => {
                    self.error = Some(error.to_string());
                    return;
                }
            }
        } else {
            None
        };
        // Move the Rust-side password buffer to the worker, which wipes it on drop.
        let password = SecretString::from(std::mem::replace(
            &mut *self.password,
            String::with_capacity(SECRET_CAPACITY),
        ));
        self.repeat.zeroize();
        self.error = None;
        self.waiting_touch_id = false;
        let mode = self.mode;
        let recovering = self.recovering;
        let cloud_creation = cloud.then(|| {
            (
                SharedProfile {
                    username: self.cloud.username.trim().to_owned(),
                    space_name: self.cloud.space_name.trim().to_owned(),
                    provider: if self.managed_join() {
                        ProviderConfiguration::default()
                    } else {
                        ProviderConfiguration {
                            base_url: self.cloud.base_url.clone(),
                            bucket: self.cloud.bucket.clone(),
                            access_key: self.cloud.access_key.to_string(),
                            secret_key: self.cloud.secret_key.to_string(),
                        }
                    },
                },
                self.identity.clone(),
            )
        });
        self.pending = Some(Worker::spawn(move |_| {
            let mut recovery_notice = None;
            let mut with_password = true;
            if recovering {
                let phrase = phrase.as_ref().expect("validated recovery phrase");
                Vault::open_with_recovery_phrase(&path, phrase).and_then(|vault| {
                    if vault.signing_error().is_some() {
                        with_password = false;
                        recovery_notice = Some("Recovered read-only access. This backup must be admitted as a new device before its passphrase can be reset.".into());
                        Ok(vault)
                    } else {
                        vault.reset_password_with_phrase(phrase, &password)
                    }
                })
            } else {
                match mode {
                    Mode::Open => Vault::open(&path, &password),
                    Mode::Create => {
                        if let Some((profile, identity)) = cloud_creation {
                            crate::vault::ProfileStore::default().create_shared_with_identity(
                                &path,
                                &password,
                                KdfParams::default(),
                                profile,
                                &identity.unwrap_or_else(|| Identity::from_phrase(phrase.as_ref().expect("validated recovery phrase"))),
                            )
                        } else if let Some(phrase) = phrase.as_ref() {
                            Vault::create_with_recovery_phrase(
                                &path,
                                &password,
                                KdfParams::default(),
                                phrase,
                            )
                        } else {
                            Vault::create(&path, &password, KdfParams::default())
                        }
                    }
                }
            }
            .map(|mut vault| {
                if with_password && vault.signing_error().is_none()
                    && let Err(error) = vault.enable_cloud_recovery(&password) {
                        recovery_notice = Some(format!("Cloud recovery setup: {error}"));
                }
                Opened { vault, with_password, recovery_notice }
            })
            .map_err(|error| error.to_string())
        }));
    }
}

impl Locked {
    pub(crate) fn poll(&mut self, biometrics: Arc<dyn Biometrics>) -> Option<Opened> {
        self.poll_lock_flush();
        if self.lock_flushing() {
            return None;
        }
        self.poll_identity();
        self.poll_cloud_recovery();
        if let Some(result) = self.pending.as_mut().and_then(Worker::take) {
            match result.unwrap_or_else(|_| Err("Unlock was interrupted".into())) {
                Ok(opened) => return Some(opened),
                Err(error) => {
                    self.error = Some(error);
                    self.pending = None;
                    self.waiting_touch_id = false;
                }
            }
        }

        if self.auto_touch_id && self.pending.is_none() {
            self.auto_touch_id = false;
            self.start_touch_id(biometrics);
        }
        None
    }
}

/// Picked files get the `.lbx` extension, so `.gitignore` always covers them.
pub(crate) fn with_vault_extension(mut path: PathBuf) -> PathBuf {
    if path.extension().is_none() {
        path.set_extension("lbx");
    }
    path
}

#[cfg(test)]
#[path = "tests/auth.rs"]
mod tests;
