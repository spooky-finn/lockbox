//! Dioxus lifecycle and the few actions that coordinate independent domains.

use crate::{
    access::auth::Mode,
    desktop::{
        context::{BiometricProvider, Clock, SecurityHandle, Session},
        draft_save::SaveWake,
        security::{CopyField, Security, Status},
        session::Screen,
        time::unix_now,
    },
    platform::touchid,
    settings::state::Settings,
};
use dioxus::prelude::*;
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    time::{Duration, Instant},
};

pub(crate) fn use_runtime() -> Session {
    let settings = use_signal(Settings::load);
    let hardware = use_hook(|| {
        let config = &settings.peek().config;
        let biometrics = touchid::system(&config.touch_id);
        crate::access::biometrics::retire_expired(config, &*biometrics, unix_now());
        BiometricProvider(biometrics)
    });
    let native = use_hook(|| {
        Rc::new(RefCell::new(Security::new(
            settings.peek().config.auto_lock_minutes,
        )))
    });
    let state = use_signal(|| Screen::locked(&settings.peek(), &*hardware.0));
    let clock = use_signal(unix_now);
    let status = use_signal(Status::default);
    let save_wake = use_hook(SaveWake::default);
    use_context_provider(|| save_wake.clone());
    use_context_provider(|| settings);
    use_context_provider(|| hardware.clone());
    use_context_provider(|| native.clone());
    use_context_provider(|| state);
    let tabs = use_signal(|| crate::desktop::tabs::Tabs::new(state));
    use_context_provider(|| tabs);
    use_context_provider(|| Clock(clock));
    use_context_provider(|| status);

    // Wry delivers events for all windows: act only on our own.
    let own_window = dioxus::desktop::window().id();
    let closing = use_hook(|| Rc::new(Cell::new(false)));
    #[cfg(target_os = "macos")]
    let native_quit = use_hook(|| Rc::new(crate::desktop::native_quit::Window::register()));
    let native_close = closing.clone();
    dioxus::desktop::use_wry_event_handler(move |event, _| {
        use dioxus::desktop::tao::event::{Event, WindowEvent};

        match event {
            Event::WindowEvent {
                window_id,
                event: WindowEvent::CloseRequested,
                ..
            } if *window_id == own_window => {
                native_close.set(true);
                lock(None);
                if lock_flush_pending() {
                    dioxus::desktop::window()
                        .set_close_behavior(dioxus::desktop::WindowCloseBehaviour::WindowHides);
                }
            }
            _ => {}
        }
    });
    // Quit applies to all windows. Other menu commands follow keyboard focus.
    let menu_close = closing.clone();
    dioxus::desktop::use_muda_event_handler(move |event| {
        if event.id().as_ref() == crate::desktop::window::QUIT {
            menu_close.set(true);
            lock(None);
            return;
        }
        if !dioxus::desktop::window().is_focused() {
            return;
        }

        match event.id().as_ref() {
            crate::desktop::window::NEW_TAB => crate::desktop::tabs::new_tab(),
            crate::desktop::window::CLOSE_TAB => {
                let tabs = consume_context::<Signal<crate::desktop::tabs::Tabs>>();
                let active = tabs.peek().active;
                crate::desktop::tabs::close(active);
            }
            crate::desktop::window::NEW_WINDOW => crate::desktop::window::open(),
            _ => {}
        }
    });
    use_future(move || {
        let save_wake = save_wake.clone();
        let closing = closing.clone();
        #[cfg(target_os = "macos")]
        let native_quit = native_quit.clone();
        async move {
            loop {
                // Saves can wake the runtime early. The timeout still drives
                // inactivity checks and polls for other workers.
                let _ =
                    tokio::time::timeout(Duration::from_millis(100), save_wake.notified()).await;
                #[cfg(target_os = "macos")]
                let native_pending = crate::desktop::native_quit::Window::pending();
                #[cfg(not(target_os = "macos"))]
                let native_pending = false;
                if native_pending && !closing.replace(true) {
                    lock(None);
                }
                tick();
                if closing.get() {
                    if !lock_flush_pending() {
                        #[cfg(target_os = "macos")]
                        if native_pending {
                            native_quit.finish();
                            return;
                        }
                        let window = dioxus::desktop::window();
                        window.set_close_behavior(
                            dioxus::desktop::WindowCloseBehaviour::WindowCloses,
                        );
                        window.close();
                        return;
                    }
                } else {
                    crate::desktop::links::present_invitation();
                }
            }
        }
    });
    state
}

fn lock_flush_pending() -> bool {
    let pending =
        |state: Session| matches!(&*state.peek(), Screen::Locked(form) if form.lock_flushing());
    pending(consume_context::<Session>())
        || try_consume_context::<Signal<crate::desktop::tabs::Tabs>>()
            .is_some_and(|tabs| tabs.peek().sessions.iter().copied().any(pending))
}

pub(crate) fn tick() {
    let mut clock = consume_context::<Clock>().0;
    crate::settings::actions::adopt_shared();
    check_lock();
    consume_context::<SecurityHandle>()
        .borrow_mut()
        .clipboard
        .tick(Instant::now());
    tick_session(consume_context::<Session>());
    if let Some(tabs) = try_consume_context::<Signal<crate::desktop::tabs::Tabs>>() {
        let sessions: Vec<_> = tabs
            .peek()
            .sessions
            .iter()
            .enumerate()
            .filter_map(|(i, s)| (i != tabs.peek().active).then_some(*s))
            .collect();
        for session in sessions {
            tick_session(session);
        }
    }
    crate::desktop::tabs::finish_pending_closes(|| dioxus::desktop::window().close());
    publish_status();
    let now = unix_now();
    if *clock.peek() != now {
        clock.set(now);
    }
}

/// Returns true when vault commands must wait for the live vault.
pub(crate) fn tick_vault_writer(mut state: Session) -> bool {
    let reply = match &*state.peek() {
        Screen::Unlocked(u) => u.try_save_reply(),
        Screen::Locked(_) => None,
    };
    if let Some(reply) = reply {
        let interrupted = reply.is_err();
        let mut screen = state.write();
        if let Screen::Unlocked(u) = &mut *screen {
            let syncing = u.committing_sync();
            let previous_icon = syncing.then(|| u.vault.icon().cloned()).flatten();
            u.accept_save_reply(reply);
            if syncing && !interrupted {
                cache_synced_profile(u, previous_icon.as_ref() != u.vault.icon());
            }
            if !interrupted && u.sharing.take_profile_refresh() {
                let mut settings = consume_context::<Signal<Settings>>();
                u.error = settings
                    .write()
                    .remember_profile(
                        u.vault.path().to_path_buf(),
                        u.vault
                            .profile_summary()
                            .map(|profile| profile.space_name.to_owned()),
                    )
                    .err()
                    .or_else(|| u.error.take());
                cache_synced_profile(u, true);
            }
            if let Some(form) = u.deleted_vault.take() {
                *screen = Screen::Locked(form);
            }
        }
        drop(screen);
        if interrupted {
            lock(None);
            return true;
        }
    }
    let autosave_due = matches!(&*state.peek(), Screen::Unlocked(u) if u.autosave_due());
    if autosave_due && let Screen::Unlocked(workspace) = &mut *state.write() {
        workspace.request_autosave();
        return workspace.saving_draft();
    }
    matches!(&*state.peek(), Screen::Unlocked(u) if u.saving_draft())
}

fn tick_session(mut state: Session) {
    if tick_vault_writer(state) {
        return;
    }

    let pending = match &*state.peek() {
        Screen::Locked(form) => form.busy() || form.auto_touch_id,
        Screen::Unlocked(workspace) => {
            workspace.touch_id.pending.is_some()
                || workspace.sharing.needs_poll()
                || (workspace.import.needs_poll() && !workspace.is_editing())
        }
    };

    if pending {
        poll_session(state);
        if matches!(&*state.peek(), Screen::Unlocked(workspace) if workspace.saving_draft()) {
            return;
        }
    }
    {
        let pairing_tick = matches!(&*state.peek(), Screen::Unlocked(u) if u.sharing.links.needs_tick(&u.vault, u.is_editing()));
        if pairing_tick {
            if let Screen::Unlocked(workspace) = &mut *state.write()
                && let Err(error) = workspace.request_pairing_tick(unix_now())
            {
                workspace.error = Some(error);
            }
            return;
        }
        // Avoid notifying the whole UI at 10 Hz while the network worker waits.
        let should_tick = matches!(&*state.peek(), Screen::Unlocked(u)
            if !u.sharing.joining && !u.vault.pairing_waits_to_join()
                && u.sync.needs_tick_for(&u.vault, u.is_editing()));

        if should_tick {
            if let Screen::Unlocked(workspace) = &mut *state.write()
                && let Err(error) = workspace.request_sync()
            {
                workspace.error = Some(error);
            }
        }
    }
}

fn cache_synced_profile(workspace: &mut crate::desktop::workspace::Unlocked, icon_changed: bool) {
    let mut settings = consume_context::<Signal<Settings>>();
    if icon_changed && let Err(error) = settings.write().cache_vault_icon(&workspace.vault) {
        workspace.error = Some(error);
    }
    if let Some(profile) = workspace.vault.profile_summary() {
        let path = workspace.vault.path();
        let changed = settings
            .peek()
            .config
            .space_names
            .get(path)
            .is_none_or(|name| name != profile.space_name);
        if changed && let Err(error) = settings.write().cache_space_name(path, profile.space_name) {
            workspace.error = Some(error);
        }
    }
}

pub(crate) fn lock(reason: Option<&str>) {
    let mut state = consume_context::<Session>();
    let settings = consume_context::<Signal<Settings>>();
    let hardware = consume_context::<BiometricProvider>();
    let native = consume_context::<SecurityHandle>();
    state.write().request_lock(
        &settings.peek(),
        &*hardware.0,
        &mut native.borrow_mut(),
        reason,
    );
    if let Some(tabs) = try_consume_context::<Signal<crate::desktop::tabs::Tabs>>() {
        for (index, session) in tabs.peek().sessions.iter().enumerate() {
            if index != tabs.peek().active {
                let mut session = *session;
                session.write().request_lock(
                    &settings.peek(),
                    &*hardware.0,
                    &mut native.borrow_mut(),
                    reason,
                );
            }
        }
    }
    publish_status();
}

fn check_lock() {
    let native = consume_context::<SecurityHandle>();
    let Some(reason) = native.borrow().lock_reason() else {
        return;
    };

    let state = consume_context::<Session>();
    let any_unlocked = matches!(&*state.peek(), Screen::Unlocked(_))
        || try_consume_context::<Signal<crate::desktop::tabs::Tabs>>().is_some_and(|tabs| {
            tabs.peek()
                .sessions
                .iter()
                .any(|s| matches!(&*s.peek(), Screen::Unlocked(_)))
        });
    if any_unlocked {
        lock(Some(reason));
    }
}

pub(crate) fn record_activity() {
    // Expired sessions must lock before the first input after sleep resets activity.
    check_lock();
    consume_context::<SecurityHandle>().borrow_mut().activity();
}

pub(crate) fn publish_status() {
    let native = consume_context::<SecurityHandle>();
    let mut status = consume_context::<Signal<Status>>();
    let next = native.borrow().status();

    if *status.peek() != next {
        status.set(next);
    }
}

#[cfg(test)]
pub(crate) fn poll_workers() {
    poll_session(consume_context::<Session>());
}

fn poll_session(mut state: Session) {
    let mut settings = consume_context::<Signal<Settings>>();
    let hardware = consume_context::<BiometricProvider>();
    let native = consume_context::<SecurityHandle>();
    let active = state == consume_context::<Session>();
    let mut screen = state.write();

    match &mut *screen {
        Screen::Locked(form) => {
            let language = settings.peek().config.language;
            let ordinary_unlock = form.mode == Mode::Open && !form.recovering;
            let new_vault = form.mode == Mode::Create;

            let opened = form.poll(hardware.for_language(language));
            if let Some(change) = form.lock_file_change.take() {
                use crate::access::auth::LockedFileChange;
                let result = match change {
                    LockedFileChange::Rename { from, to } => {
                        settings.write().rename_local_vault(&from, &to)
                    }
                    LockedFileChange::Delete { path, id } => {
                        settings.write().forget_local_vault(&path, &id)
                    }
                };
                if let Err(error) = result {
                    form.error = Some(error);
                }
            }
            if let Some(opened) = opened {
                screen.open(
                    opened,
                    &mut settings.write(),
                    &*hardware.0,
                    &mut native.borrow_mut(),
                );
                if let Screen::Unlocked(u) = &mut *screen {
                    u.set_save_wake(try_consume_context::<SaveWake>());
                    if new_vault {
                        u.touch_id.enable_by_default(
                            &u.vault,
                            &mut settings.write(),
                            hardware.for_language(language),
                        );
                    }
                    if ordinary_unlock
                        && active
                        && getrandom::u32().is_ok_and(|roll| roll.is_multiple_of(32))
                    {
                        u.unlock_spell.set(Some(Instant::now()));
                    }
                }
            }
        }
        Screen::Unlocked(workspace) => {
            workspace.poll_sharing(unix_now());
            workspace.poll_import();
            if workspace.touch_id.pending.is_some()
                && let Some(result) = workspace
                    .touch_id
                    .poll(&workspace.vault, &mut settings.write())
            {
                workspace.error = result.err();
            }
        }
    }
}

pub(crate) fn copy(field: CopyField) -> bool {
    let mut state = consume_context::<Session>();
    let native = consume_context::<SecurityHandle>();
    let error = {
        let screen = state.peek();
        let Screen::Unlocked(workspace) = &*screen else {
            return false;
        };
        if workspace.saving_draft() && !workspace.committing_sync() {
            return false;
        }
        let Some(entry) = workspace.selected_entry() else {
            return false;
        };
        native.borrow_mut().copy(entry, field).err()
    };
    let copied = error.is_none();
    // Successful copies normally change only clipboard status, not the session.
    let changed = matches!(&*state.peek(), Screen::Unlocked(u) if u.error != error);
    if changed && let Screen::Unlocked(u) = &mut *state.write() {
        u.error = error;
    }
    publish_status();
    copied
}

/// A selection copied with the native Copy item, routed through the guard.
pub(crate) fn copy_text(text: &str) -> bool {
    let mut state = consume_context::<Session>();
    let error = consume_context::<SecurityHandle>()
        .borrow_mut()
        .copy_text(text)
        .err();
    let copied = error.is_none();
    if error.is_some()
        && let Screen::Unlocked(u) = &mut *state.write()
    {
        u.error = error;
    }
    publish_status();
    copied
}

#[cfg(test)]
#[path = "tests/runtime.rs"]
mod tests;
