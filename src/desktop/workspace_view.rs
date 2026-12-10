use crate::desktop::i18n::Text;

use crate::{
    desktop::{
        context::{Session, edit_unlocked, edit_workspace_ui, navigate, use_unlocked_selector},
        session::Screen,
        sync_review::SyncReview,
        unlock_spell::{DURATION as UNLOCK_SPELL_DURATION, UnlockSpell},
        widgets::{
            button::IconButton,
            symbol::{Icon, Symbol},
        },
        workspace::Page,
    },
    records::views::{
        directories::DirectoryView, directory_editor::DirectoryEditor, editor::DraftView,
        entry::EntryView, sidebar::Sidebar,
    },
};
use dioxus::prelude::*;

#[derive(PartialEq)]
struct WorkspaceLayout {
    page: Page,
    selected: Option<String>,
    has_directory: bool,
    editing: bool,
    record_created: u64,
    error: Option<String>,
    protection_error: Option<crate::vault::anchor::Error>,
}

#[component]
pub(crate) fn UnlockedView() -> Element {
    let language = crate::desktop::i18n::use_language();
    let state = use_context::<Session>();
    let play_unlock_spell = use_hook(|| match &*state.peek() {
        Screen::Unlocked(workspace) => workspace
            .unlock_spell
            .take()
            .is_some_and(|started| started.elapsed() < UNLOCK_SPELL_DURATION),
        Screen::Locked(_) => false,
    });
    // Escape outside the record sidebar: settings, trash, history, participants.
    let escape = use_hook(|| std::rc::Rc::new(std::cell::Cell::new(None::<document::Eval>)));
    let escape_cleanup = escape.clone();
    use_drop(move || {
        if let Some(eval) = escape_cleanup.take() {
            let _ = eval.send(());
        }
    });
    let layout = use_unlocked_selector(|u| WorkspaceLayout {
        page: u.page,
        selected: u.selected.clone(),
        has_directory: u.directories.selected.is_some(),
        editing: u.is_editing(),
        record_created: u.record_created,
        error: u.error.clone(),
        protection_error: u.vault.signing_error(),
    });
    let layout = layout.read();
    let Some(layout) = &*layout else {
        return rsx! {};
    };

    let settings_section = use_signal(|| 0u8);
    let records_open = matches!(layout.page, Page::History | Page::Trash);
    let settings_open = layout.page == Page::Settings;
    let sharing_open = layout.page == Page::Sharing;
    let editing = layout.editing;
    let has_detail = records_open
        || settings_open
        || sharing_open
        || layout.selected.is_some()
        || layout.has_directory
        || editing;
    rsx! {
        if play_unlock_spell {
            UnlockSpell {}
        }
        if layout.record_created > 0 {
            CreationCelebration { key: "{layout.record_created}" }
        }
        div { class: if has_detail { "workspace has-detail" } else { "workspace" },
            onkeydown: move |event| handle_record_shortcut(state, event),
            onmounted: move |_| {
                let mut eval = document::eval(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/escape-navigation.js")));
                // A remount must not leave a second listener behind.
                if let Some(previous) = escape.replace(Some(eval)) {
                    let _ = previous.send(());
                }
                spawn(async move {
                    while eval.recv::<String>().await.is_ok() {
                        crate::desktop::runtime::record_activity();
                        edit_workspace_ui(state, |u| u.escape());
                    }
                });
            },
            if settings_open { crate::settings::view::SettingsSidebar { section: settings_section } } else { Sidebar {} }
            section { class: "detail",
                if !settings_open && !sharing_open && !records_open { RecordTabs {} }
                if !records_open && (settings_open || sharing_open || (!editing && has_detail)) {
                    IconButton { class: "mobile-back quiet", icon: Icon::ArrowLeft,
                        label: if settings_open || sharing_open { language.text(Text::BackToVault) } else { language.text(Text::BackToList) },
                        onclick: move |_| {
                            if !matches!(&*state.peek(), Screen::Unlocked(u) if u.page == Page::Vault) {
                                edit_unlocked(state, |u| u.page = Page::Vault);
                            } else {
                                navigate(state, crate::desktop::workspace::Destination::Directory(None));
                            }
                        },
                    }
                }

                if let Some(error) = &layout.error { p { class: "error", role: "alert", {language.message(error)} } }
                if let Some(error) = layout.protection_error { ProtectionNotice { error } }
                if settings_open { crate::settings::view::SettingsView { section: settings_section } }
                else if sharing_open { crate::sharing::views::SharingView {} }
                else if records_open { crate::records::views::history::RecordsView { key: "{layout.selected:?}:{layout.page == Page::Trash}" } }
                else { VaultContent {} }
            }
        }
    }
}

#[component]
fn RecordTabs() -> Element {
    let state = use_context::<Session>();
    let language = crate::desktop::i18n::use_language();
    let screen = state.read();
    let Screen::Unlocked(unlocked) = &*screen else {
        return rsx! {};
    };
    if unlocked.record_tabs.is_empty() {
        return rsx! {};
    }
    let editing = unlocked.is_editing();
    rsx! {
        nav { class: "record-tabs", aria_label: language.text(Text::YourSpaces),
            for id in unlocked.record_tabs.iter() {
                if let Some(entry) = unlocked.vault.entries().iter().find(|entry| &entry.id == id) {
                    { let select_id = id.clone(); let close_id = id.clone(); let active = unlocked.selected.as_ref() == Some(id);
                    rsx! { div { class: if active { "record-tab active" } else { "record-tab" },
                        button { class: "record-tab-select quiet", r#type: "button", disabled: editing,
                            aria_current: active.then_some("page"), onclick: move |_| navigate(state, crate::desktop::workspace::Destination::Entry(select_id.clone())),
                            "{entry.title}"
                        }
                        IconButton { class: "quiet", icon: Icon::Close, label: language.text(Text::MenuCloseTab), disabled: editing,
                            onclick: move |_| edit_workspace_ui(state, |u| {
                                let active = u.selected.as_ref() == Some(&close_id);
                                u.record_tabs.retain(|id| id != &close_id);
                                if active {
                                    if let Some(next) = u.record_tabs.last().cloned() { u.request_navigation(crate::desktop::workspace::Destination::Entry(next)); }
                                    else { u.request_navigation(crate::desktop::workspace::Destination::Close); }
                                }
                            }),
                        }
                    } } }
                }
            }
        }
    }
}

/// Keep composition and held keys from closing or saving a record accidentally.
pub(crate) fn handle_record_shortcut(state: Session, event: KeyboardEvent) {
    if event.is_composing() || event.is_auto_repeating() {
        return;
    }
    let modifiers = event.modifiers();
    let save = event.code() == Code::KeyS
        && modifiers.intersects(Modifiers::CONTROL | Modifiers::META)
        && !modifiers.intersects(Modifiers::ALT | Modifiers::SHIFT);
    let close = event.key() == Key::Escape && modifiers.is_empty();
    let active = matches!(&*state.peek(), Screen::Unlocked(u) if
        (save && u.draft.is_some()) ||
        (close && (u.draft.is_some() || u.selected.is_some())));
    if !active {
        return;
    }
    event.prevent_default();
    event.stop_propagation();
    crate::desktop::runtime::record_activity();
    edit_workspace_ui(state, |u| {
        if save {
            u.request_save();
        } else {
            u.escape();
        }
    });
}

/// A bounded, non-interactive burst, removed on animation completion or lock.
#[component]
fn CreationCelebration() -> Element {
    let language = crate::desktop::i18n::use_language();
    let mut visible = use_signal(|| true);
    rsx! {
        if visible() {
            style { {include_str!("../../assets/celebration.css")} }
            div { class: "creation-celebration", role: "status", aria_live: "polite",
                onanimationend: move |_| visible.set(false),
                div { class: "creation-sparks", aria_hidden: "true",
                    onanimationend: move |event| event.stop_propagation(),
                    for index in 0..16 {
                        span { class: "creation-spark", style: "--angle:{index * 360 / 16}deg;" }
                    }
                }
                span { class: "creation-message", {language.text(Text::RecordCreated)} }
            }
        }
    }
}

#[component]
fn VaultContent() -> Element {
    let language = crate::desktop::i18n::use_language();
    let state = use_context::<Session>();
    let settings = use_context::<Signal<crate::settings::state::Settings>>();
    let screen = state.read();
    let Screen::Unlocked(unlocked) = &*screen else {
        return rsx! {};
    };
    rsx! {
        if let Some(profile) = unlocked.vault.profile_summary() {
            if !profile.sync_enabled {
                p { class: "notice", {language.text(Text::ThisProfilePredatesSyncConfirmYourRecoveryPasswordToConnectExistingEntries)} }
                form {
                    onsubmit: move |event: FormEvent| { event.prevent_default(); edit_unlocked(state, |u| u.activate_sync()); },
                    input { r#type: "password", autocomplete: "off", aria_label: language.text(Text::RecoveryPasswordToEnableSync), placeholder: language.text(Text::RecoveryPassword), value: unlocked.sync_recovery.as_str(),
                        oninput: move |event| edit_unlocked(state, |u| u.sync_recovery = zeroize::Zeroizing::new(event.value())),
                    }
                    button { r#type: "submit", {language.text(Text::EnableSync)} }
                }
            }
        }

        SyncReview {}

        if unlocked.directories.draft.is_some() { DirectoryEditor {} }
        else if let Some(draft) = &unlocked.draft { DraftView { key: "{draft.entry.id}" } }
        else if unlocked.selected_entry().is_some() { EntryView {} }
        else if unlocked.directories.selected.is_some() { DirectoryView {} }
        else { div { class: "empty-state vault-welcome",
            div { class: "empty-icon", Symbol { icon: Icon::Key } }
            if let Some(profile) = unlocked.vault.profile_summary() {
                div { class: "profile-summary",
                    h2 { {screen.vault_name(&settings.read().config).unwrap_or_default()} }
                    p { {language.format(Text::User, &[profile.username])} }
                    if profile.sync_enabled {
                        p { class: "notice", {language.text(Text::ChangesAreSavedOnThisDeviceAndSyncedThroughStorjWithEncryption)} }
                    }
                    details {
                        summary { {language.text(Text::IdentityAndKeys)} }
                        p { {language.text(Text::UserFingerprint)} }
                        code { "{crate::sync::identity::hex(&profile.user_id)}" }
                        p { {language.text(Text::DeviceFingerprint)} }
                        code { "{crate::sync::identity::hex(&profile.device_id)}" }
                        p { {language.text(Text::VaultID)} }
                        code { "{crate::sync::identity::hex(&profile.space_id)}" }
                    }
                }
            } else { h2 { {language.text(Text::EverythingImportantLockedAway)} } }
        } }
    }
}

#[component]
fn ProtectionNotice(error: crate::vault::anchor::Error) -> Element {
    use crate::vault::anchor::Error;
    let language = crate::desktop::i18n::use_language();
    let text = match error {
        Error::MissingBinding => Text::ProfileImportedReadOnly,
        Error::Rollback => Text::ProfileRollbackReadOnly,
        Error::Legacy => Text::LegacyProfileReadOnly,
        Error::Unavailable => Text::LocalSecurityStorageUnavailable,
        Error::StorageAccessDenied => Text::LocalSecurityStorageAccessDenied,
        Error::InUse => Text::SigningDeviceAlreadyOpen,
        Error::Exhausted => Text::ProfileRequiresReplacement,
    };
    let state = use_context::<Session>();
    rsx! {
        p { class: "notice", role: "status", {language.text(text)} }
        if matches!(error, Error::Unavailable | Error::StorageAccessDenied) {
            button { class: "quiet", onclick: move |_| edit_unlocked(state, |u| {
                u.retry_profile_protection();
            }), {language.text(Text::RetrySync)} }
        }
    }
}

#[cfg(test)]
#[path = "tests/workspace_view.rs"]
mod tests;
