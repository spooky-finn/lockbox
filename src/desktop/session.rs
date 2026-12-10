//! Vault lifecycle. Collaborators are borrowed for transitions, never owned here.

use crate::{
    access::{
        auth::{LockOutcome, Locked, LockedFileChange, Opened},
        biometrics::TouchId,
    },
    desktop::{security::Security, workspace::Unlocked},
    platform::touchid::Biometrics,
    settings::{config::Config, state::Settings},
};

pub(crate) enum Screen {
    Locked(Box<Locked>),
    Unlocked(Box<Unlocked>),
}

impl Screen {
    pub(crate) fn vault_id(&self) -> Option<String> {
        match self {
            Self::Unlocked(workspace) => Some(workspace.vault.id()),
            Self::Locked(form) => form.vault_id.clone(),
        }
    }

    pub(crate) fn vault_name(&self, config: &Config) -> Option<String> {
        match self {
            Self::Unlocked(workspace) => {
                let path = workspace.vault.path();
                let filename = path.file_stem().unwrap_or_default().to_string_lossy();
                let name = workspace
                    .vault
                    .profile_summary()
                    .map_or(filename.as_ref(), |profile| profile.space_name);
                Some(config.vault_name(path, Some(name)))
            }
            Self::Locked(form) => form
                .path
                .as_deref()
                .map(|path| config.vault_name(path, form.space_name.as_deref()))
                .or_else(|| form.space_name.clone()),
        }
    }

    pub(crate) fn can_switch_profile(&self) -> bool {
        match self {
            Self::Unlocked(workspace) => {
                !workspace.is_editing() && !workspace.import.busy() && !workspace.saving_draft()
            }
            Self::Locked(form) => !form.busy(),
        }
    }

    /// Drop the previous vault and clear its guarded clipboard before selecting
    /// another profile. Selection never unlocks a profile or changes its data.
    pub(crate) fn select_profile(
        &mut self,
        path: std::path::PathBuf,
        settings: &Settings,
        biometrics: &dyn Biometrics,
        security: &mut Security,
    ) {
        if !self.can_switch_profile() {
            return;
        }
        if matches!(self, Self::Unlocked(workspace) if workspace.vault.path() == path) {
            return;
        }
        security.clipboard.clear_now();
        *self = Self::Locked(Box::new(
            Locked::new(Some(path))
                .with_identity_path(settings.identity_path(), None)
                .offer_touch_id(&settings.config, biometrics, false),
        ));
    }

    pub fn locked(settings: &Settings, biometrics: &dyn Biometrics) -> Self {
        Self::Locked(Box::new(
            Locked::new(settings.config.last_vault.clone())
                .with_identity_path(settings.identity_path(), None)
                .offer_touch_id(&settings.config, biometrics, true),
        ))
    }

    pub(super) fn request_lock(
        &mut self,
        settings: &Settings,
        biometrics: &dyn Biometrics,
        security: &mut Security,
        reason: Option<&str>,
    ) {
        security.clipboard.clear_now();

        // A lock event also cancels an unlock already in flight. Otherwise its
        // eventual worker result could reopen a space after the screen locked.
        if let Self::Locked(form) = self {
            if !form.lock_flushing() && (form.busy() || form.auto_touch_id) {
                *self = Self::Locked(Box::new(
                    Locked::new(form.path.clone())
                        .with_identity_path(settings.identity_path(), None)
                        .offer_touch_id(&settings.config, biometrics, false),
                ));
            }
            return;
        }

        let Self::Unlocked(unlocked) = self else {
            unreachable!();
        };
        // The current file may still be getting replaced. Use the open session's
        // ID and path instead of reading them back from the disk.
        let mut locked = Locked::new(None).with_identity_path(settings.identity_path(), None);
        locked.path = Some(unlocked.vault.path().to_path_buf());
        locked.vault_id = Some(unlocked.vault.id());
        let mut locked = locked.offer_touch_id(&settings.config, biometrics, false);
        locked.joining = unlocked.sharing.joining;
        locked.space_name = unlocked
            .vault
            .profile_summary()
            .map(|profile| profile.space_name.to_owned());
        if let Some(reason) = reason {
            locked.notice = Some(format!("Vault locked: {reason}"));
        }

        let previous = std::mem::replace(self, Self::Locked(Box::new(locked)));
        let (Self::Locked(locked), Self::Unlocked(mut unlocked)) = (self, previous) else {
            unreachable!();
        };
        locked.finish_lock_in_background(reason, move || {
            // Detach auxiliary work as soon as the view closes. Only the vault
            // writer and the last draft have work to finish.
            unlocked.touch_id.pending = None;
            unlocked.import = Default::default();
            unlocked.sharing = Default::default();
            unlocked.sync.suspend();
            let from = unlocked.vault.path().to_owned();
            let error = unlocked.flush_draft_for_lock().err();
            let to = unlocked.vault.path().to_owned();
            let file_change = unlocked.take_lock_file_change().or_else(|| {
                (to != from).then(|| LockedFileChange::Rename {
                    from,
                    to: to.clone(),
                })
            });
            let deleted = matches!(file_change, Some(LockedFileChange::Delete { .. }));
            LockOutcome {
                error,
                path: (!deleted).then_some(to),
                file_change,
            }
        });
    }

    #[cfg(test)]
    pub fn lock(
        &mut self,
        settings: &Settings,
        biometrics: &dyn Biometrics,
        security: &mut Security,
        reason: Option<&str>,
    ) {
        self.request_lock(settings, biometrics, security, reason);
        if let Self::Locked(form) = self {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while form.lock_flushing() {
                assert!(std::time::Instant::now() < deadline, "lock flush stalled");
                form.poll_lock_flush();
                std::thread::yield_now();
            }
        }
    }

    pub fn open(
        &mut self,
        opened: Opened,
        settings: &mut Settings,
        biometrics: &dyn Biometrics,
        security: &mut Security,
    ) {
        let joining = matches!(self, Self::Locked(form) if form.joining)
            || opened.vault.awaiting_member_storage()
            || opened.vault.pairing_waits_to_join()
            || opened.vault.joining_link().is_some_and(|link| !link.joined)
            || opened
                .vault
                .iter_accepted_invitations()
                .any(|invitation| !invitation.joined);
        let (touch_id, biometric_error) =
            TouchId::open(&opened.vault, settings, biometrics, opened.with_password);
        let config_error = settings
            .remember_profile(
                opened.vault.path().to_path_buf(),
                opened
                    .vault
                    .profile_summary()
                    .map(|profile| profile.space_name.to_owned()),
            )
            .err();
        let last_used_error = settings
            .update(|config| {
                config.vault_last_used.insert(
                    opened.vault.path().to_path_buf(),
                    crate::desktop::time::unix_now(),
                );
            })
            .err();
        let icon_error = settings
            .cache_vault_icon(&opened.vault)
            .err()
            .or(last_used_error);
        let mut unlocked = Unlocked::new(opened.vault);
        unlocked.touch_id = touch_id;
        if joining {
            if let Self::Locked(form) = self
                && let Some(link) = form.invitation_link.take()
            {
                unlocked.sharing.links.link = link;
            }
            unlocked.sharing.joining = true;
            unlocked.open_sharing();
        }
        let errors: Vec<_> = biometric_error
            .into_iter()
            .chain(config_error)
            .chain(icon_error)
            .chain(opened.recovery_notice)
            .collect();
        unlocked.error = (!errors.is_empty()).then(|| errors.join("; "));
        *self = Self::Unlocked(Box::new(unlocked));
        security.activity();
    }
}

#[cfg(test)]
#[path = "tests/session.rs"]
mod tests;
