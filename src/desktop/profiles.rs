//! Desktop profile selection, creation and rename. Owns tab coordination and native pickers.
//! Authentication and persistence remain in access workflows and the vault.

use crate::{
    access::auth::{CreationStep, Locked, Mode, StorageKind},
    desktop::{
        context::{BiometricProvider, SecurityHandle, Session},
        i18n::Text,
        runtime::publish_status,
        session::Screen,
    },
    settings::state::Settings,
};
use dioxus::prelude::*;
use std::path::{Path, PathBuf};

pub(crate) fn begin_create() {
    begin_creation(false);
}

pub(crate) fn select_profile(path: std::path::PathBuf) {
    if crate::desktop::tabs::focus_path(&path) {
        return;
    }
    if try_consume_context::<Signal<crate::desktop::tabs::Tabs>>().is_some()
        && matches!(&*consume_context::<Session>().peek(), Screen::Unlocked(_))
    {
        crate::desktop::tabs::new_tab();
    }
    let mut state = consume_context::<Session>();
    let settings = consume_context::<Signal<Settings>>();
    let hardware = consume_context::<BiometricProvider>();
    let native = consume_context::<SecurityHandle>();
    state.write().select_profile(
        path,
        &settings.peek(),
        &*hardware.0,
        &mut native.borrow_mut(),
    );
    publish_status();
}

/// Cycle through vault files available in this tab.
pub(crate) fn adjacent_profiles(
    settings: &Settings,
    current: Option<&Path>,
    open_elsewhere: &[PathBuf],
) -> (Option<PathBuf>, Option<PathBuf>) {
    let mut paths = settings.known_profiles();
    if let Some(path) = current
        && !paths.iter().any(|known| known == path)
    {
        paths.insert(0, path.to_owned());
    }
    paths.retain(|path| {
        path.is_file()
            && (Some(path.as_path()) == current
                || !open_elsewhere
                    .iter()
                    .any(|open| crate::desktop::tabs::same_path(open, path)))
    });
    let (previous, next) = match paths
        .iter()
        .position(|path| Some(path.as_path()) == current)
    {
        Some(index) if paths.len() > 1 => (
            paths.get((index + paths.len() - 1) % paths.len()),
            paths.get((index + 1) % paths.len()),
        ),
        Some(_) => (None, None),
        None => (paths.last(), paths.first()),
    };
    (previous.cloned(), next.cloned())
}

/// Paths held by the other tabs of this window.
pub(crate) fn paths_in_other_tabs() -> Vec<PathBuf> {
    let Some(tabs) = try_consume_context::<Signal<crate::desktop::tabs::Tabs>>() else {
        return Vec::new();
    };
    let tabs = tabs.read();
    tabs.sessions
        .iter()
        .enumerate()
        .filter(|(index, _)| *index != tabs.active)
        .filter_map(|(_, session)| match &*session.read() {
            Screen::Unlocked(workspace) => Some(workspace.vault.path().to_path_buf()),
            Screen::Locked(form) => form.path.clone(),
        })
        .collect()
}

#[cfg(test)]
#[path = "tests/profiles.rs"]
mod tests;

pub(crate) fn delete_local_vault(path: &Path) -> Result<(), String> {
    let mut state = consume_context::<Session>();
    let hardware = consume_context::<BiometricProvider>();
    let language = consume_context::<Signal<Settings>>().peek().config.language;
    let mut screen = state.write();
    if !screen.can_switch_profile() {
        return Err(language.text(Text::SpaceSwitchEditing).to_owned());
    }
    let Screen::Unlocked(workspace) = &mut *screen else {
        return Err(language.text(Text::SpaceSwitchEditing).to_owned());
    };
    if workspace.touch_id.pending.is_some() || workspace.vault.path() != path {
        return Err(language.text(Text::SpaceSwitchEditing).to_owned());
    }

    workspace.request_reported_vault_command(
        move |vault| {
            let sync_error = vault.delete_local_files()?;
            crate::platform::touchid::disable(&*hardware.0, &vault.id());
            Ok(sync_error)
        },
        |vault, result: &crate::vault::Result<_>| {
            let mut report = crate::desktop::draft_save::CommandReport::default();
            match result {
                Ok(sync_error) => {
                    report.file_change = Some(crate::access::auth::LockedFileChange::Delete {
                        path: vault.path().to_owned(),
                        id: vault.id(),
                    });
                    report.error = sync_error.as_ref().map(ToString::to_string);
                }
                Err(error) => report.error = Some(error.to_string()),
            }
            report
        },
        move |workspace, result: crate::vault::Result<_>| {
            let sync_error = match result {
                Ok(sync_error) => sync_error,
                Err(error) => {
                    workspace.error =
                        Some(language.format(Text::CouldNotDeleteLocalVault, &[error.to_string()]));
                    return;
                }
            };
            let mut settings = consume_context::<Signal<Settings>>();
            let settings_error = settings
                .write()
                .forget_local_vault(workspace.vault.path(), &workspace.vault.id())
                .err();
            consume_context::<SecurityHandle>()
                .borrow_mut()
                .clipboard
                .clear_now();
            let mut form =
                Locked::new(None).with_identity_path(settings.peek().identity_path(), None);
            form.error = sync_error
                .map(|error| language.format(Text::VaultDeleteSyncFailed, &[error.to_string()]))
                .or(settings_error);
            workspace.deleted_vault = Some(Box::new(form));
        },
    )
}

pub(crate) fn rename_local_vault(
    name: String,
    on_success: impl FnOnce() + Send + 'static,
) -> Result<(), String> {
    let mut state = consume_context::<Session>();
    let language = consume_context::<Signal<Settings>>().peek().config.language;
    let mut screen = state.write();
    if !screen.can_switch_profile() {
        return Err(language.text(Text::SpaceSwitchEditing).to_owned());
    }
    let Screen::Unlocked(workspace) = &mut *screen else {
        return Err(language.text(Text::UnlockToRenameVault).to_owned());
    };

    let source = workspace.vault.path().to_path_buf();
    workspace.request_reported_vault_command(
        move |vault| vault.rename_local(&name),
        |_, result| crate::desktop::draft_save::CommandReport {
            error: match result {
                Ok(error) => error.as_ref().map(ToString::to_string),
                Err(error) => Some(error.to_string()),
            },
            file_change: None,
        },
        move |workspace, result| {
            workspace.error = match result {
                Ok(sync_error) => {
                    let destination = workspace.vault.path();
                    let settings_error = (destination != source)
                        .then(|| {
                            consume_context::<Signal<Settings>>()
                                .write()
                                .rename_local_vault(&source, destination)
                                .err()
                        })
                        .flatten();
                    on_success();
                    let sync_error = sync_error.map(|error| {
                        language.format(Text::VaultRenameSyncFailed, &[error.to_string()])
                    });
                    match (sync_error, settings_error) {
                        (Some(sync), Some(settings)) => Some(format!("{sync}\n{settings}")),
                        (sync, settings) => sync.or(settings),
                    }
                }
                Err(error) => Some(rename_error(language, error)),
            };
        },
    )
}

pub(crate) fn rename_shared_vault(
    name: String,
    on_success: impl FnOnce() + Send + 'static,
) -> Result<(), String> {
    let mut state = consume_context::<Session>();
    let language = consume_context::<Signal<Settings>>().peek().config.language;
    let mut screen = state.write();
    if !screen.can_switch_profile() {
        return Err(language.text(Text::SpaceSwitchEditing).to_owned());
    }
    let Screen::Unlocked(workspace) = &mut *screen else {
        return Err(language.text(Text::UnlockToRenameVault).to_owned());
    };
    workspace.request_vault_result(
        move |vault| vault.rename_shared(&name),
        move |workspace, result| {
            workspace.error = match result {
                Ok(()) => {
                    on_success();
                    workspace.sync.saved();
                    workspace.vault.profile_summary().and_then(|profile| {
                        consume_context::<Signal<Settings>>()
                            .write()
                            .cache_space_name(workspace.vault.path(), profile.space_name)
                            .err()
                    })
                }
                Err(error) => Some(rename_error(language, error)),
            };
        },
    )
}

fn rename_error(
    language: crate::settings::language::Language,
    error: crate::vault::VaultError,
) -> String {
    language.format(
        Text::CouldNotRenameVault,
        &[language.message(&error.to_string())],
    )
}

pub(crate) fn rename_vault_for_me(name: &str) -> Result<(), String> {
    let state = consume_context::<Session>();
    let mut settings = consume_context::<Signal<Settings>>();
    let language = settings.peek().config.language;
    let screen = state.peek();
    if !screen.can_switch_profile() {
        return Err(language.text(Text::SpaceSwitchEditing).to_owned());
    }
    let Screen::Unlocked(workspace) = &*screen else {
        return Err(language.text(Text::UnlockToRenameVault).to_owned());
    };
    let name = name.trim();
    if !name.is_empty() && !crate::sync::protocol::pairing::valid_name(name) {
        return Err(language.text(Text::InvalidDisplayName).to_owned());
    }
    settings
        .write()
        .set_vault_alias(workspace.vault.path(), name)
}

pub(crate) fn begin_join() {
    begin_creation(true);
}

pub(crate) fn begin_cloud_restore() {
    let mut state = consume_context::<Session>();
    let settings = consume_context::<Signal<Settings>>();
    *state.write() = Screen::Locked(Box::new(
        Locked::begin_cloud_restore().with_identity_path(settings.peek().identity_path(), None),
    ));
}

fn begin_creation(joining: bool) {
    let mut state = consume_context::<Session>();
    let settings = consume_context::<Signal<Settings>>();
    let mut screen = state.write();
    if let Screen::Locked(form) = &mut *screen
        && form.mode == Mode::Create
    {
        form.switch_creation(joining);
        return;
    }
    let form = if joining {
        Locked::begin_join()
    } else {
        Locked::begin_create()
    };
    let source = match &*screen {
        Screen::Locked(form) => form
            .path
            .as_ref()
            .filter(|path| settings.peek().config.space_names.contains_key(*path))
            .cloned(),
        Screen::Unlocked(workspace) => workspace
            .vault
            .profile_summary()
            .map(|_| workspace.vault.path().to_path_buf()),
    };
    *screen = Screen::Locked(Box::new(
        form.with_identity_path(settings.peek().identity_path(), source),
    ));
}

pub(crate) fn create_cloud_profile() {
    let mut state = consume_context::<Session>();
    {
        let mut screen = state.write();
        let Screen::Locked(form) = &mut *screen else {
            return;
        };

        if form.busy() || !form.validate_creation() {
            return;
        }
        // A failed recovery may already have durably reserved root authority
        // for this exact target. Resume it rather than allocating a competitor.
        if form.cloud_recovery.restoring && form.path.as_ref().is_some_and(|path| path.exists()) {
            form.submit();
            return;
        }
    }

    let path = dirs::home_dir()
        .ok_or_else(|| std::io::Error::other("Cannot locate home directory"))
        .and_then(|home| crate::vault::paths::new_profile_path(&home));
    if let Screen::Locked(form) = &mut *state.write() {
        match path {
            Ok(path) => {
                form.path = Some(path);
                form.submit();
            }
            Err(error) => form.error = Some(format!("Cannot create profile directory: {error}")),
        }
    }
}

pub(crate) fn pick_vault(create: bool) {
    let mut state = consume_context::<Session>();
    if !state.peek().can_switch_profile() {
        return;
    }
    if create {
        let mut screen = state.write();
        let Screen::Locked(form) = &mut *screen else {
            return;
        };
        if form.mode != Mode::Create
            || form.creation_step != CreationStep::Sync
            || form.joining
            || form.busy()
        {
            return;
        }
        form.storage_kind = Some(StorageKind::Local);
    }
    spawn(async move {
        let dialog = rfd::AsyncFileDialog::new().add_filter("lockbox", &["lbx"]);
        let path = if create {
            dialog.set_file_name("vault.lbx").save_file().await
        } else {
            dialog.pick_file().await
        };

        if let Some(path) = path {
            let path = path.path().to_path_buf();
            if create {
                if let Screen::Locked(form) = &mut *state.write()
                    && form.storage_kind == Some(StorageKind::Local)
                {
                    form.choose_local_path(path);
                }
            } else {
                select_profile(path);
            }
        }
    });
}
