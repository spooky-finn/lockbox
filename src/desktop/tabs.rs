//! Open spaces retain independent sessions; the active session feeds existing views.
use crate::{
    access::auth::Locked,
    desktop::{
        context::{BiometricProvider, SecurityHandle, Session},
        i18n::Text,
        session::Screen,
        widgets::{
            button::IconButton,
            status::HeaderStatus,
            symbol::{Icon, Symbol},
            vault_icon::VaultIcon,
        },
    },
    settings::state::Settings,
};
use dioxus::prelude::*;
use std::path::Path;

pub(crate) struct Tabs {
    pub(crate) sessions: Vec<Session>,
    pub(crate) active: usize,
}

impl Tabs {
    pub(crate) fn new(state: Session) -> Self {
        Self {
            sessions: vec![state],
            active: 0,
        }
    }

    fn activate(&mut self, index: usize) {
        if index == self.active || index >= self.sessions.len() {
            return;
        }
        let mut current = self.sessions[self.active];
        let mut target = self.sessions[index];
        std::mem::swap(&mut *current.write(), &mut *target.write());
        self.sessions.swap(self.active, index);
        self.active = index;
    }
}

pub(crate) fn activate(index: usize) {
    let state = consume_context::<Session>();
    // Unlock and native import operations must finish before moving their session.
    if matches!(&*state.peek(), Screen::Locked(f) if f.busy() && !f.lock_flushing())
        || matches!(&*state.peek(), Screen::Unlocked(u) if u.import.reading())
    {
        return;
    }
    let mut tabs = consume_context::<Signal<Tabs>>();
    consume_context::<SecurityHandle>()
        .borrow_mut()
        .clipboard
        .clear_now();
    tabs.write().activate(index);
    let _ = document::eval(
        "requestAnimationFrame(() => document.querySelector('.space-tab.active')?.scrollIntoView({block: 'nearest', inline: 'nearest'}))",
    );
    crate::desktop::runtime::publish_status();
}

pub(crate) fn new_tab() {
    let state = consume_context::<Session>();
    if matches!(&*state.peek(), Screen::Locked(f) if f.busy() && !f.lock_flushing())
        || matches!(&*state.peek(), Screen::Unlocked(u) if u.import.reading())
    {
        return;
    }
    let settings = consume_context::<Signal<Settings>>();
    let hardware = consume_context::<BiometricProvider>();
    let form = Locked::new(None)
        .with_identity_path(settings.peek().identity_path(), None)
        .offer_touch_id(&settings.peek().config, &*hardware.0, false);
    let session = Signal::new_in_scope(Screen::Locked(Box::new(form)), ScopeId::APP);
    let mut tabs = consume_context::<Signal<Tabs>>();
    let index = {
        let mut tabs = tabs.write();
        tabs.sessions.push(session);
        tabs.sessions.len() - 1
    };
    activate(index);
}

pub(crate) fn focus_path(path: &Path) -> bool {
    let Some(tabs) = try_consume_context::<Signal<Tabs>>() else {
        return false;
    };
    let index = tabs
        .peek()
        .sessions
        .iter()
        .position(|state| match &*state.peek() {
            Screen::Unlocked(u) => same_path(u.vault.path(), path),
            Screen::Locked(f) => f.path.as_deref().is_some_and(|p| same_path(p, path)),
        });
    if let Some(index) = index {
        activate(index);
        true
    } else {
        false
    }
}

pub(crate) fn same_path(left: &Path, right: &Path) -> bool {
    left == right
        || left
            .canonicalize()
            .ok()
            .zip(right.canonicalize().ok())
            .is_some_and(|(a, b)| a == b)
}

pub(crate) fn close(index: usize) {
    close_tab(index, || dioxus::desktop::window().close());
}

pub(super) fn finish_pending_closes(mut close_window: impl FnMut()) {
    let Some(tabs) = try_consume_context::<Signal<Tabs>>() else {
        return;
    };
    let count = tabs.peek().sessions.len();
    for index in (0..count).rev() {
        let session = tabs.peek().sessions[index];
        let ready = matches!(&*session.peek(), Screen::Unlocked(u)
            if u.close_after_sync && !sync_pending(&u.vault));
        if ready {
            close_tab(index, &mut close_window);
        }
    }
}

fn sync_pending(vault: &crate::vault::Vault) -> bool {
    vault.has_pending_exchange()
        || vault
            .sync_state()
            .is_some_and(|state| state.intent.is_some() || !state.outbox.is_empty())
}

fn close_tab(index: usize, close_window: impl FnOnce()) {
    let mut tabs = consume_context::<Signal<Tabs>>();
    let mut session = tabs.peek().sessions[index];
    if !session.peek().can_switch_profile() {
        return;
    }
    let waiting = matches!(&*session.peek(), Screen::Unlocked(u) if sync_pending(&u.vault));
    if waiting {
        if let Screen::Unlocked(workspace) = &mut *session.write()
            && !workspace.close_after_sync
        {
            workspace.close_after_sync = true;
            workspace.sync.retry();
        }
        return;
    }
    if tabs.peek().sessions.len() == 1 {
        consume_context::<SecurityHandle>()
            .borrow_mut()
            .clipboard
            .clear_now();
        session.set(Screen::Locked(Box::new(Locked::new(None))));
        crate::desktop::runtime::publish_status();
        close_window();
        return;
    }
    if index == tabs.peek().active {
        activate(if index == 0 { 1 } else { index - 1 });
        if tabs.peek().active == index {
            return;
        }
    }
    let mut tabs = tabs.write();
    let mut removed = tabs.sessions.remove(index);
    // Dropping a Signal handle alone retains its value until its owner unmounts.
    removed.set(Screen::Locked(Box::new(Locked::new(None))));
    if index < tabs.active {
        tabs.active -= 1;
    }
}

#[component]
pub(crate) fn TabBar() -> Element {
    let language = crate::desktop::i18n::use_language();
    let tabs = use_context::<Signal<Tabs>>();
    let settings = use_context::<Signal<Settings>>();
    let preferences = settings.read();
    let tabs = tabs.read();
    let active = tabs.sessions[tabs.active].read();
    let busy = matches!(&*active, Screen::Locked(f) if f.busy() && !f.lock_flushing())
        || matches!(&*active, Screen::Unlocked(u) if u.import.reading());
    rsx! {
        nav { class: if cfg!(target_os = "macos") { "space-tabs macos" } else { "space-tabs" }, aria_label: language.text(Text::YourSpaces),
            if cfg!(target_os = "macos") {
                div { class: "space-tabs-window-controls", aria_hidden: "true",
                    onmousedown: move |_| dioxus::desktop::window().drag(),
                }
            }
            div { class: "space-tab-list", role: "tablist",
                onkeydown: move |event: KeyboardEvent| {
                    let tabs = consume_context::<Signal<Tabs>>();
                    let count = tabs.peek().sessions.len();
                    let current = tabs.peek().active;
                    let next = match event.key() {
                        Key::ArrowRight => Some((current + 1) % count),
                        Key::ArrowLeft => Some((current + count - 1) % count),
                        Key::Home => Some(0), Key::End => Some(count - 1), _ => None,
                    };
                    if let Some(next) = next {
                        event.prevent_default(); event.stop_propagation(); activate(next);
                        let _ = document::eval("requestAnimationFrame(() => document.querySelector('[role=tab][aria-selected=true]')?.focus())");
                    }
                },
                for (index, session) in tabs.sessions.iter().enumerate() {
                    { let screen = session.read();
                      let label = screen.vault_name(&preferences.config)
                        .unwrap_or_else(|| language.text(Text::ChooseSpace).to_owned());
                      let closing = matches!(&*screen, Screen::Unlocked(u) if u.close_after_sync);
                      let close_label = language.text(if closing { Text::ClosingAfterSync } else { Text::MenuCloseTab });
                      let (mark, icon, tooltip) = match &*screen {
                        Screen::Unlocked(u) => (u.vault.icon().cloned(), if u.vault.profile_summary().is_some() { Icon::Cloud } else { Icon::Folder },
                            format!("{}\n{}", crate::desktop::window::title(&screen, &preferences.config), u.vault.path().display())),
                        Screen::Locked(f) => (None, Icon::Lock, f.path.as_ref().map(|p| format!("{label}\n{}", p.display())).unwrap_or_else(|| label.clone())),
                      };
                      rsx! { div { key: "{index}", class: if index == tabs.active { "space-tab active" } else { "space-tab" },
                        button { id: "space-tab-{index}", class: "space-tab-select", r#type: "button", role: "tab", aria_label: "{label}", aria_controls: "space-tab-content", tabindex: if index == tabs.active { "0" } else { "-1" }, disabled: busy, aria_selected: (index == tabs.active).to_string(), title: "{tooltip}", onclick: move |_| activate(index),
                            span { class: "space-tab-icon", aria_hidden: "true", VaultIcon { icon: mark, fallback: icon } }
                            span { class: "space-tab-label", "{label}" }
                        }
                        button { class: "space-tab-close quiet", r#type: "button", aria_label: format!("{close_label}: {label}"), title: format!("{close_label}: {label}"), disabled: closing || !screen.can_switch_profile(), onclick: move |_| close(index), Symbol { icon: if closing { Icon::Clock } else { Icon::Close } } }
                      } }
                    }
                }
            }
            button { class: "space-tab-add quiet icon-button", r#type: "button", disabled: busy, aria_label: language.text(Text::MenuNewTab), title: language.text(Text::MenuNewTab), onclick: move |_| new_tab(), Symbol { icon: Icon::Plus } }
            div { class: "space-tabs-drag", aria_hidden: "true",
                onmousedown: move |_| { if cfg!(target_os = "macos") { dioxus::desktop::window().drag(); } },
            }
            if matches!(&*active, Screen::Unlocked(_)) {
                div { class: "space-tab-actions",
                    HeaderStatus {}
                    IconButton { class: "quiet", icon: Icon::Lock, label: language.text(Text::LockVault),
                        onclick: move |_| crate::desktop::runtime::lock(None),
                    }
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "tests/tabs.rs"]
mod tests;
