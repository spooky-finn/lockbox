use crate::desktop::i18n::Text;

use crate::{
    desktop::{
        context::{Session, draft_control, edit_workspace_ui},
        session::Screen,
        widgets::{button::IconButton, symbol::Icon},
    },
    records::generator::{self, Mode},
};
use dioxus::prelude::*;

#[component]
pub(crate) fn GeneratorView() -> Element {
    let language = crate::desktop::i18n::use_language();
    let state = use_context::<Session>();
    let screen = state.read();
    let Screen::Unlocked(unlocked) = &*screen else {
        return rsx! {};
    };

    let Some(draft) = &unlocked.draft else {
        return rsx! {};
    };

    let settings = &unlocked.generator;
    let options = &settings.password;
    let is_passphrase = settings.mode == Mode::Passphrase;
    let bits = settings.entropy_bits();
    let verdict = if bits < 64.0 {
        language.text(Text::Weak)
    } else if bits < 100.0 {
        language.text(Text::Fair)
    } else {
        language.text(Text::Strong)
    };
    rsx! {
        section { class: "subpanel stack", aria_label: language.text(Text::PasswordGenerator),
            div { class: "actions",
                label { r#for: "generator-mode", {language.text(Text::GeneratorType)} }
                select { id: "generator-mode", value: if is_passphrase { "passphrase" } else { "password" },
                    onchange: move |event| {
                        let mode = match event.value().as_str() {
                            "password" => Mode::Password,
                            "passphrase" => Mode::Passphrase,
                            _ => return,
                        };
                        edit_workspace_ui(state, |u| {
                            u.generator.mode = mode;
                            if let Some(draft) = &mut u.draft {
                                draft.generator_error = None;
                            }
                        });
                    },
                    option { value: "password", selected: !is_passphrase, {language.text(Text::Password)} }
                    option { value: "passphrase", selected: is_passphrase, {language.text(Text::Passphrase)} }
                }
            }
            if is_passphrase {
                label { r#for: "passphrase-word-count", {language.format(Text::WordCount, &[settings.word_count.to_string()])} }
                input { id: "passphrase-word-count", r#type: "range", min: "{generator::WORD_COUNT.start()}", max: "{generator::WORD_COUNT.end()}", value: "{settings.word_count}",
                    oninput: move |e| { if let Ok(count) = e.value().parse() { edit_workspace_ui(state, |u| u.generator.word_count = count); } } }
            } else {
                label { r#for: "password-length", {language.format(Text::LengthCharacters, &[options.length.to_string()])} }
                input { id: "password-length", r#type: "range", min: "{generator::LENGTH.start()}", max: "{generator::LENGTH.end()}", value: "{options.length}",
                    oninput: move |e| { if let Ok(length) = e.value().parse() { edit_workspace_ui(state, |u| u.generator.password.length = length); } } }
                div { class: "actions",
                    label { class: "inline", input { r#type: "checkbox", checked: options.lower, onchange: move |e| edit_workspace_ui(state, |u| u.generator.password.lower = e.checked()) } "a–z" }
                    label { class: "inline", input { r#type: "checkbox", checked: options.upper, onchange: move |e| edit_workspace_ui(state, |u| u.generator.password.upper = e.checked()) } "A–Z" }
                    label { class: "inline", input { r#type: "checkbox", checked: options.digits, onchange: move |e| edit_workspace_ui(state, |u| u.generator.password.digits = e.checked()) } "0–9" }
                    label { class: "inline", input { r#type: "checkbox", checked: options.symbols, onchange: move |e| edit_workspace_ui(state, |u| u.generator.password.symbols = e.checked()) } "!#$%…" }
                }
                label { class: "inline", input { r#type: "checkbox", checked: options.avoid_ambiguous, onchange: move |e| edit_workspace_ui(state, |u| u.generator.password.avoid_ambiguous = e.checked()) } {language.format(Text::ExcludeSimilarCharacters, &[generator::AMBIGUOUS.to_string()])} }
            }
            p { class: "muted", {language.format(Text::StrengthBits, &[format!("{:.0}", bits), verdict.to_string()])} }
            div { class: "actions",
                IconButton { class: "primary", icon: Icon::Check, label: language.text(if is_passphrase { Text::UsePassphrase } else { Text::UsePassword }), onclick: move |_| edit_workspace_ui(state, |u| {
                    if let Some(draft) = &mut u.draft { draft.generate(&u.generator); }
                }) }
                IconButton { icon: Icon::Close, label: language.text(Text::CloseGenerator), onclick: move |_| draft_control(state, crate::records::editor::Control::CloseGenerator) }
            }

            if let Some(error) = &draft.generator_error { p { class: "error", role: "alert", {language.message(error)} } }
        }
    }
}
