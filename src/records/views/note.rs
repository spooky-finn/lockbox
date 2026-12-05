use crate::desktop::{
    i18n::{Text, use_language},
    runtime,
    widgets::symbol::{Icon, Symbol},
};
use dioxus::prelude::*;
use zeroize::Zeroizing;

/// Each part has ordinary text followed by an optional, nonempty spoiler.
fn parts(mut rest: &str) -> impl Iterator<Item = (&str, Option<&str>)> {
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        if let Some((plain, delimited)) = rest.split_once("||")
            && let Some((secret, tail)) = delimited.split_once("||")
        {
            let part = if secret.is_empty() {
                (&rest[..plain.len() + 4], None)
            } else {
                (plain, Some(secret))
            };
            rest = tail;
            return Some(part);
        }
        Some((std::mem::take(&mut rest), None))
    })
}

pub(super) fn has_spoiler(note: &str) -> bool {
    parts(note).any(|(_, secret)| secret.is_some())
}

pub(super) fn mask_spoilers(note: &str) -> String {
    let mut text = String::new();
    for (plain, secret) in parts(note) {
        text.push_str(plain);
        if let Some(secret) = secret {
            text.push_str("••••••••");
            // Keep the original line numbers in history diffs.
            text.extend(secret.chars().filter(|&ch| ch == '\n'));
        }
    }
    text
}

pub(crate) fn render_note(note: &str, scope: &str) -> Element {
    rsx! {
        for (index, (plain, secret)) in parts(note).enumerate() {
            span { key: "{scope}-{index}",
                "{plain}"
                if let Some(secret) = secret {
                    NoteSpoiler { text: Zeroizing::new(secret.to_owned()) }
                }
            }
        }
    }
}

#[component]
fn NoteSpoiler(text: ReadSignal<Zeroizing<String>>) -> Element {
    let language = use_language();
    let mut revealed = use_signal(|| false);
    let mut copied = use_signal(|| None::<std::time::Instant>);
    let mut content = use_signal(|| None::<MountedEvent>);
    let activate = use_callback(move |(): ()| {
        if *revealed.peek() {
            if runtime::copy_text(text.peek().as_str()) {
                let marker = std::time::Instant::now();
                copied.set(Some(marker));
                spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    if *copied.peek() == Some(marker) {
                        copied.set(None);
                    }
                });
            }
        } else {
            revealed.set(true);
        }
    });
    let show_label = language.text(Text::ShowSpoiler);
    let copy_label = language.text(Text::CopySpoiler);
    let hide_label = language.text(Text::HideSpoiler);
    rsx! {
        span { class: "note-spoiler-content", role: "button", tabindex: 0, aria_expanded: revealed().to_string(),
            title: if revealed() { copy_label } else { show_label },
            aria_label: (!revealed()).then_some(show_label),
            "aria-description": revealed().then_some(copy_label),
            onmounted: move |event| content.set(Some(event)),
            onclick: move |_| activate.call(()),
            onkeydown: move |event: KeyboardEvent| {
                let key = event.key();
                if key == Key::Enter || matches!(key, Key::Character(ch) if ch == " ") {
                    event.prevent_default();
                    event.stop_propagation();
                    if !event.is_composing() && !event.is_auto_repeating() {
                        activate.call(());
                    }
                }
            },
            if revealed() {
                "{text.read().as_str()}"
            } else {
                // Keep the private text out of the WebView until explicitly revealed.
                span { class: "note-spoiler-blur", aria_hidden: "true", "•••••• ••••• •••••••" }
            }
        }
        if revealed() && copied().is_some() {
            span { class: "copy-indicator note-spoiler-copied", role: "status", {language.text(Text::Copied)} }
        }
        if revealed() {
            button { class: "quiet note-spoiler-hide", r#type: "button", title: hide_label, aria_label: hide_label,
                onclick: move |_| {
                    revealed.set(false);
                    copied.set(None);
                    if let Some(target) = content.peek().clone() {
                        spawn(async move { let _ = target.data.set_focus(true).await; });
                    }
                },
                Symbol { icon: Icon::EyeOff }
            }
        }
    }
}
