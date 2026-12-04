use crate::{
    desktop::{
        context::{Session, edit_workspace_ui, use_unlocked_selector},
        i18n::{Text, use_language},
        session::Screen,
        widgets::{button::IconButton, symbol::Icon},
        workspace::Unlocked,
    },
    records::{editor::algorithm_name, views::note::render_note},
    settings::language::Language,
};
use dioxus::prelude::*;

#[component]
pub(super) fn ConflictView() -> Element {
    let language = use_language();
    let state = use_context::<Session>();
    let mut reveal_password = use_signal(|| false);
    let mut reveal_totp = use_signal(|| false);
    let current_view = use_unlocked_selector(|workspace| {
        (
            workspace
                .draft
                .as_ref()
                .map(|draft| draft.history_session().to_owned()),
            workspace.vault.records_revision(),
            workspace.saving_draft(),
            workspace.vault.signing_error(),
        )
    });
    let _current_view = current_view.read();
    let screen = state.peek();
    let Screen::Unlocked(workspace) = &*screen else {
        return rsx! {};
    };
    let Some(draft) = &workspace.draft else {
        return rsx! {};
    };
    let reviewed = (
        draft.history_session().to_owned(),
        workspace.vault.records_revision(),
    );
    let accept_reviewed = reviewed.clone();
    let incoming = workspace
        .vault
        .entries()
        .iter()
        .find(|entry| entry.id == draft.entry.id);
    let (notice, current, keep, accept) = match (language, incoming.is_some()) {
        (Language::Russian, true) => (
            "Запись изменилась при синхронизации. Сравните текущую версию со своим черновиком.",
            "Текущая версия",
            "Сохранить черновик",
            "Принять текущую версию",
        ),
        (Language::English, true) => (
            "This record changed during sync. Compare the current version with your draft.",
            "Current version",
            "Save draft",
            "Use current version",
        ),
        (Language::Russian, false) => (
            "Этой записи больше нет в текущем списке хранилища.",
            "",
            "Сохранить как новую запись",
            "Отбросить черновик",
        ),
        (Language::English, false) => (
            "This record is no longer in the current vault view.",
            "",
            "Save as new record",
            "Discard draft",
        ),
    };
    let saving = workspace.saving_draft();
    rsx! {
        section { class: "stack", aria_labelledby: "draft-conflict-notice",
            p { id: "draft-conflict-notice", class: "notice", role: "status", "{notice}" }
            if let Some(entry) = incoming {
                details { open: true,
                    summary { "{current}" }
                    dl {
                        dt { {language.text(Text::Name)} }
                        dd { class: "notes-value", "{entry.title}" }
                        dt { {language.text(Text::Username2)} }
                        dd { class: "notes-value", {value_or_dash(&entry.username)} }
                        dt { {language.text(Text::Password)} }
                        dd { class: "input-actions",
                            if entry.password.is_empty() { "—" }
                            else {
                                code { class: "notes-value", {secret(&entry.password, reveal_password())} }
                                IconButton { class: "quiet", icon: if reveal_password() { Icon::EyeOff } else { Icon::Eye },
                                    label: language.text(if reveal_password() { Text::HidePassword } else { Text::ShowPassword }),
                                    pressed: Some(reveal_password()), onclick: move |_| reveal_password.toggle(),
                                }
                            }
                        }
                        dt { {language.text(Text::Url)} }
                        dd { class: "notes-value", {value_or_dash(&entry.url)} }
                        dt { {language.text(Text::Note)} }
                        dd { class: "notes-value",
                            if entry.notes.is_empty() { "—" }
                            else { {render_note(&entry.notes, &format!("incoming-{}", entry.id))} }
                        }
                        dt { {language.text(Text::Folder)} }
                        dd { class: "notes-value",
                            {entry.folder_id.as_ref().and_then(|id| workspace.vault.folders().iter().find(|folder| &folder.id == id)).map_or("—", |folder| folder.name.as_str())}
                        }
                        dt { {language.text(Text::ChooseIcon2)} }
                        dd { class: "notes-value", {entry.icon.as_deref().unwrap_or(language.text(Text::Auto))} }
                        dt { {language.text(Text::TwoFactorTOTP)} }
                        dd { class: "input-actions",
                            if let Some(totp) = &entry.totp {
                                code { class: "notes-value", {secret(&totp.secret, reveal_totp())} }
                                span { {algorithm_name(totp.algorithm)} " · {totp.digits} · {totp.period}s" }
                                IconButton { class: "quiet", icon: if reveal_totp() { Icon::EyeOff } else { Icon::Eye },
                                    label: language.text(if reveal_totp() { Text::HideTOTPSecret } else { Text::ShowTOTPSecret }),
                                    pressed: Some(reveal_totp()), onclick: move |_| reveal_totp.toggle(),
                                }
                            } else { "—" }
                        }
                        dt { {language.text(Text::Attachments)} }
                        dd {
                            if entry.attachments.is_empty() { "—" }
                            else {
                                ul {
                                    for file in &entry.attachments {
                                        li { key: "{file.id}", class: "notes-value", "{file.name} ({file.data.len()} B)" }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            div { class: "actions",
                button { r#type: "button", class: "primary", disabled: saving || workspace.vault.signing_error().is_some(),
                    onclick: move |_| choose_conflict(state, &reviewed, Unlocked::keep_conflicting_draft), "{keep}"
                }
                button { r#type: "button", disabled: saving,
                    onclick: move |_| choose_conflict(state, &accept_reviewed, Unlocked::accept_incoming_record), "{accept}"
                }
            }
        }
    }
}

fn choose_conflict(state: Session, reviewed: &(String, u64), choose: fn(&mut Unlocked)) {
    edit_workspace_ui(state, |workspace| {
        if workspace.vault.records_revision() == reviewed.1
            && workspace
                .draft
                .as_ref()
                .is_some_and(|draft| draft.history_session() == reviewed.0)
        {
            choose(workspace);
        }
    });
}

fn value_or_dash(value: &str) -> &str {
    if value.is_empty() { "—" } else { value }
}

fn secret(value: &str, revealed: bool) -> &str {
    if revealed {
        value
    } else {
        "••••••••"
    }
}
