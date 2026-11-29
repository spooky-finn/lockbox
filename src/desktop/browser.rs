//! Browser consent lives alongside the normal desktop unlock flow.
#[cfg(unix)]
use crate::desktop::{context::Session, session::Screen};
use dioxus::prelude::*;

#[cfg(unix)]
use crate::browser::bridge::{Credential, DesktopRequest};
#[cfg(unix)]
static REQUESTS: std::sync::Mutex<std::collections::VecDeque<DesktopRequest>> =
    std::sync::Mutex::new(std::collections::VecDeque::new());
#[cfg(unix)]
static CONNECTING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Set when a request came from a program that is not a verified browser.
#[cfg(unix)]
static REFUSED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
#[cfg(unix)]
const OVERLAY_STYLE: &str = "position:fixed;top:36px;right:20px;width:min(420px,90vw);max-height:45vh;overflow:auto;z-index:10000;padding:18px;border:1px solid #718368;border-radius:12px;background:var(--panel, #242824);color:var(--text, #f4f4ed);box-shadow:0 8px 32px #0006";
/// The prompt appears and takes focus on its own, so a click already aimed at the
/// controls beneath it must not count as consent.
#[cfg(unix)]
const ARMING_DELAY: std::time::Duration = std::time::Duration::from_secs(1);
#[cfg(unix)]
fn armed(shown: std::time::Instant, now: std::time::Instant) -> bool {
    now.saturating_duration_since(shown) >= ARMING_DELAY
}

pub fn receive(link: &str) {
    #[cfg(unix)]
    {
        use std::sync::atomic::Ordering;
        if !link.starts_with("lockbox://browser/") || CONNECTING.swap(true, Ordering::SeqCst) {
            return;
        }
        let link = link.to_owned();
        std::thread::spawn(move || {
            match DesktopRequest::connect(&link) {
                Ok(request) => {
                    let mut requests = REQUESTS.lock().unwrap();
                    requests.retain(DesktopRequest::active);
                    if requests.is_empty() {
                        requests.push_back(request);
                    } else {
                        let _ = request.respond(None);
                    }
                }
                // The website is never read from an unverified requester.
                Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                    REFUSED.store(true, Ordering::SeqCst);
                }
                Err(_) => {}
            }
            CONNECTING.store(false, Ordering::SeqCst);
        });
    }
    #[cfg(not(unix))]
    let _ = link;
}

#[component]
pub(crate) fn BrowserConsent() -> Element {
    #[cfg(not(unix))]
    {
        rsx! {}
    }
    #[cfg(unix)]
    {
        use crate::desktop::i18n::{Text, use_language};
        let state = use_context::<Session>();
        let language = use_language();
        let mut pending = use_signal(|| None::<DesktopRequest>);
        let mut refused = use_signal(|| false);
        let mut shown = use_signal(std::time::Instant::now);
        let mut ready = use_signal(|| false);
        // One window claims each request. The selected window is brought forward.
        use_future(move || async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                if REFUSED.swap(false, std::sync::atomic::Ordering::SeqCst) {
                    refused.set(true);
                }
                if pending
                    .peek()
                    .as_ref()
                    .is_some_and(|request| !request.active())
                {
                    pending.set(None);
                }
                if pending.peek().is_some()
                    && !*ready.peek()
                    && armed(*shown.peek(), std::time::Instant::now())
                {
                    ready.set(true);
                }
                if pending.peek().is_none() {
                    let request = REQUESTS.lock().unwrap().pop_front();
                    if let Some(request) = request.filter(DesktopRequest::active) {
                        shown.set(std::time::Instant::now());
                        ready.set(false);
                        refused.set(false);
                        pending.set(Some(request));
                        let window = dioxus::desktop::window();
                        window.set_visible(true);
                        window.set_minimized(false);
                        window.set_focus();
                    }
                }
            }
        });
        let read = pending.read();
        let Some(request) = read.as_ref() else {
            if !refused() {
                return rsx! {};
            }
            return rsx! {
                section { class: "browser-consent", style: OVERLAY_STYLE, role: "status",
                    p { {language.text(Text::BrowserRequestRefused)} }
                    button { onclick: move |_| refused.set(false), {language.text(Text::DismissBrowserNotice)} }
                }
            };
        };
        let origin = request.origin.clone();
        let requester = request
            .requester
            .as_ref()
            .map(|name| language.format(Text::BrowserRequestedBy, &[name]));
        let deadline = request.deadline;
        let session = state.read();
        let entries: Vec<_> = match &*session {
            Screen::Unlocked(unlocked) => unlocked
                .vault
                .entries()
                .iter()
                .filter(|entry| {
                    crate::browser::origin(&entry.url)
                        .is_ok_and(|actual| actual.ascii_serialization() == origin)
                })
                .map(|entry| {
                    (
                        entry.id.clone(),
                        entry.title.clone(),
                        entry.username.clone(),
                    )
                })
                .collect(),
            _ => Vec::new(),
        };
        let locked = matches!(&*session, Screen::Locked(_));
        let saving = matches!(&*session, Screen::Unlocked(u) if u.saving_draft());
        let disarmed = !ready();
        rsx! {
            section { class: "browser-consent", style: OVERLAY_STYLE, role: "region", aria_label: "Browser autofill request",
                strong { "Browser autofill" }
                if let Some(requester) = requester {
                    p { "{requester}" }
                }
                p { "Requested website: " code { "{origin}" } }
                if locked {
                    p { "Unlock Lockbox below to choose an account. Your passphrase stays in this app." }
                } else if entries.is_empty() {
                    p { "No accounts match this exact website in the current vault." }
                } else {
                    p { "Choose an account to send its login and password to this website." }
                    for (id, title, username) in entries {
                        { let origin = origin.clone(); rsx! {
                        button {
                            disabled: saving || disarmed,
                            onclick: move |_| {
                                // Reject a click left over from a previous consent render.
                                if !pending.peek().as_ref().is_some_and(|request|
                                    request.deadline == deadline && request.origin == origin && request.active())
                                    || !armed(*shown.peek(), std::time::Instant::now()) { return; }
                                // Recheck the current vault and origin at the moment of consent.
                                let credential = {
                                    let current = state.read();
                                    match &*current {
                                        Screen::Unlocked(unlocked) if !unlocked.saving_draft() => unlocked.vault.entries().iter()
                                            .find(|entry| entry.id == id && crate::browser::origin(&entry.url).is_ok_and(|actual| actual.ascii_serialization() == origin)
                                                && entry.username.len() <= 4096 && entry.password.len() <= 4096)
                                            .map(|entry| Credential { username: zeroize::Zeroizing::new(entry.username.clone()), password: zeroize::Zeroizing::new(entry.password.clone()) }),
                                        _ => None,
                                    }
                                };
                                if let Some(credential) = credential
                                    && let Some(request) = pending.write().take() {
                                    std::thread::spawn(move || { let _ = request.respond(Some(credential)); });
                                }
                            },
                            "Fill {title} — {username}"
                        } } }
                    }
                }
                button { onclick: move |_| {
                    if let Some(request) = pending.write().take() {
                        std::thread::spawn(move || { let _ = request.respond(None); });
                    }
                }, "Cancel browser request" }
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};
    #[test]
    fn consent_ignores_clicks_right_after_it_appears() {
        let shown = Instant::now();
        for early in [
            Duration::ZERO,
            Duration::from_millis(300),
            Duration::from_millis(999),
        ] {
            assert!(
                !armed(shown, shown + early),
                "click {early:?} after showing"
            );
        }
        assert!(armed(shown, shown + Duration::from_secs(1)));
        // A clock that reads earlier than the prompt never arms it.
        assert!(!armed(shown + Duration::from_secs(5), shown));
    }
}
