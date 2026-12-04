//! Shared-history review and the visibility of its decrypted contents.

use crate::desktop::{
    context::{Session, edit_unlocked, use_unlocked_selector},
    i18n::Text,
    session::Screen,
    workspace::Unlocked,
};
use crate::records::views::note::render_note;
use crate::{
    sync::protocol::{ExcludedEdit, Record},
    vault::Vault,
};
use dioxus::prelude::*;

#[derive(Clone, Copy, PartialEq, Eq)]
struct ReviewKey {
    profile: u64,
    records: u64,
}

impl ReviewKey {
    fn for_vault(vault: &Vault) -> Option<Self> {
        Some(Self {
            profile: vault.review_revision()?,
            records: vault.records_revision(),
        })
    }
}

#[derive(Default)]
struct ReviewData {
    conflicts: Vec<Record>,
    structural_conflict: bool,
    has_excluded: bool,
    excluded: Vec<ExcludedEdit>,
}

impl ReviewData {
    fn read(vault: &Vault) -> Self {
        #[cfg(test)]
        REVIEW_REPLAYS.set(REVIEW_REPLAYS.get() + 1);

        let Ok(Some(replay)) = vault.sync_replay_state() else {
            return Self::default();
        };
        let structural_conflict = !replay.projection.structural_conflicts().is_empty();
        let has_excluded = !replay.excluded.is_empty();
        let excluded = if has_excluded {
            vault.excluded_edits().unwrap_or_default()
        } else {
            Vec::new()
        };
        let conflicts = replay
            .projection
            .records
            .into_iter()
            .filter(|record| record.versions.len() > 1)
            .collect();
        Self {
            conflicts,
            structural_conflict,
            has_excluded,
            excluded,
        }
    }
}

/// One verified review per committed vault revision. Other vault operations may
/// retain this read view while the writer owns the actual profile.
#[derive(Default)]
pub(super) struct ReviewCache {
    key: Option<ReviewKey>,
    data: ReviewData,
}

impl Unlocked {
    fn missing_review(&self) -> Option<ReviewKey> {
        if self.is_editing() || self.saving_draft() {
            return None;
        }
        ReviewKey::for_vault(&self.vault).filter(|key| Some(*key) != self.review_cache.key)
    }

    pub(super) fn request_sync_review(&mut self) {
        let Some(key) = self.missing_review() else {
            return;
        };
        if let Err(error) = self.request_vault_read(ReviewData::read, move |workspace, data| {
            workspace.review_cache = ReviewCache {
                key: Some(key),
                data,
            };
        }) {
            self.error = Some(error);
        }
    }

    #[cfg(test)]
    pub(super) fn current_review_cached(&self) -> bool {
        self.review_cache.key.is_some()
            && self.review_cache.key == ReviewKey::for_vault(&self.vault)
    }
}

#[component]
pub(super) fn SyncReview() -> Element {
    let settings = use_context::<Signal<crate::settings::state::Settings>>();
    let language = use_memo(move || settings.read().config.language);
    let mut revealed =
        use_signal(std::collections::BTreeSet::<crate::sync::protocol::Revision>::new);
    let mut revealed_drafts =
        use_signal(std::collections::BTreeSet::<crate::sync::protocol::Hash>::new);
    let state = use_context::<Session>();
    let request = use_unlocked_selector(Unlocked::missing_review);
    use_effect(move || {
        if request.read().flatten().is_some() {
            edit_unlocked(state, Unlocked::request_sync_review);
        }
    });
    let input = use_unlocked_selector(|u| {
        (
            ReviewKey::for_vault(&u.vault),
            u.review_cache.key,
            u.saving_draft() || u.vault.signing_error().is_some() || u.vault.has_pending_exchange(),
        )
    });
    let view = use_memo(move || {
        let Some((generation, cached, blocked)) = *input.read() else {
            return rsx! {};
        };
        if generation.is_none() || generation != cached {
            return rsx! {};
        }
        let language = language();
        let screen = state.peek();
        let Screen::Unlocked(unlocked) = &*screen else {
            return rsx! {};
        };
        let data = &unlocked.review_cache.data;
        rsx! {
                for record in &data.conflicts {
                    details { class: "notice",
                        summary { {language.format(Text::ConflictVersions, &[record.entity.id.as_str(), &record.versions.len().to_string()])} }
                        for version in &record.versions {
                            div {
                                p { {language.format(Text::Device, &[version.author.to_string()])} }
                                match &version.value {
                                    Some(crate::sync::protocol::Value::Entry(entry)) => rsx! { p { "{entry.title} · {entry.username} · {entry.url}" } },
                                    Some(crate::sync::protocol::Value::Folder(folder)) => rsx! { p { "{folder.name}" } },
                                    None => rsx! { p { {language.text(Text::Deleted)} } },
                                }
                                button {
                                    onclick: { let revision = version.revision; move |_| { let mut selected = revealed.write(); if !selected.remove(&revision) { selected.insert(revision); } } },
                                    {language.text(Text::ShowHideContents)}
                                }

                                if revealed.read().contains(&version.revision) {
                                    match &version.value {
                                        Some(crate::sync::protocol::Value::Entry(entry)) => rsx! {
                                            p { {language.format(Text::Password2, &[entry.password.as_str()])} }
                                            p { class: "notes-value", {language.format(Text::Notes, &[""])} {render_note(&entry.notes, &format!("{}-{}", version.revision.change, version.revision.index))} }
                                            p { {language.format(Text::Folder2, &[entry.folder_id.as_deref().unwrap_or_default()])} }
                                            if let Some(totp) = &entry.totp { p { {language.format(Text::TotpDetails, &[totp.secret.as_str(), &format!("{:?}", totp.algorithm), &totp.digits.to_string(), &totp.period.to_string()])} } }
                                        },
                                        Some(crate::sync::protocol::Value::Folder(folder)) => rsx! { p { {language.format(Text::Parent, &[folder.parent_id.as_deref().unwrap_or_default()])} } },
                                        None => rsx! {},
                                    }
                                }
                                button {
                                    disabled: blocked,
                                    onclick: {
                                        let entity = record.entity.clone();
                                        let revision = version.revision;
                                        move |_| edit_unlocked(state, |u| { u.resolve_conflict(entity.clone(), revision); })
                                    },
                                    {language.text(Text::KeepThisVersion)}
                                }
                            }
                        }
                    }
                }

                if data.structural_conflict {
                    p { class: "notice", {language.text(Text::FolderLocationConflictAllEntriesAreSavedCorrectTheFolderLocations)} }
                }

                if data.has_excluded {
                    p { class: "notice", {language.text(Text::ChangesFromAClosedEpochAreSavedLocallyAndNeedToBeRebasedAfterReview)} }
                        for edit in &data.excluded {
                            details {
                                summary { {language.format(Text::SavedChange, &[edit.hash.to_string()])} }
                                p { {language.format(Text::OriginalAuthor, &[edit.author.to_string()])} }
                                button { onclick: { let hash = edit.hash; move |_| { let mut selected = revealed_drafts.write(); if !selected.remove(&hash) { selected.insert(hash); } } }, {language.text(Text::ShowHideContents)} }
                                if revealed_drafts.read().contains(&edit.hash) {
                                    for mutation in &edit.transaction.mutations {
                                        match &mutation.value {
                                            Some(crate::sync::protocol::Value::Entry(entry)) => rsx! {
                                                p { "{entry.title} · {entry.username} · {entry.url}" }
                                                p { {language.format(Text::Password2, &[entry.password.as_str()])} }
                                                p { class: "notes-value", {render_note(&entry.notes, &format!("{}-{}", edit.hash, entry.id))} }
                                            },
                                            Some(crate::sync::protocol::Value::Folder(folder)) => rsx! { p { {language.format(Text::Folder3, &[folder.name.as_str()])} } },
                                            None => rsx! { p { {language.format(Text::Deletion, &[mutation.entity.id.as_str()])} } },
                                        }
                                    }
                                    p { {language.text(Text::RebasingReplacesTheCurrentVersionsWithTheSelectedContentsYouWillBeTheAuthorOfTheNewChange)} }
                                    button { disabled: blocked, onclick: { let hash = edit.hash; move |_| edit_unlocked(state, |u| { u.rebase_change(hash); }) }, {language.text(Text::RebaseAfterReview)} }
                                }
                            }
                        }
                }
        }
    });
    view()
}

#[cfg(test)]
thread_local! {
    pub(super) static REVIEW_REPLAYS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
