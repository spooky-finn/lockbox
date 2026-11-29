//! Vault lifecycle. Collaborators are borrowed for transitions, never owned here.

use crate::{
    access::{
        auth::{Locked, Opened},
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

    pub fn lock(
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
            if form.busy() || form.auto_touch_id {
                *self = Self::Locked(Box::new(
                    Locked::new(form.path.clone())
                        .with_identity_path(settings.identity_path(), None)
                        .offer_touch_id(&settings.config, biometrics, false),
                ));
            }
            return;
        }

        if let Self::Unlocked(unlocked) = self {
            let save_error = unlocked.flush_draft_for_lock().err();
            let mut locked = Locked::new(Some(unlocked.vault.path().to_path_buf()))
                .with_identity_path(settings.identity_path(), None)
                .offer_touch_id(&settings.config, biometrics, false);
            locked.joining = unlocked.sharing.joining;
            locked.space_name = unlocked
                .vault
                .profile_summary()
                .map(|profile| profile.space_name.to_owned());
            if let Some(reason) = reason {
                locked.notice = Some(format!("Vault locked: {reason}"));
            }
            if let Some(error) = save_error {
                locked.notice = Some(format!(
                    "Unsaved edits were discarded when locking ({reason}): {error}",
                    reason = reason.unwrap_or("Lockbox")
                ));
            }
            *self = Self::Locked(Box::new(locked));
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
        let icon_error = settings.cache_vault_icon(&opened.vault).err();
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
