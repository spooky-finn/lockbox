use super::*;
use crate::desktop::profiles;
use crate::desktop::{context::Clock, runtime, security::Status, view_test_support::update};
use crate::platform::touchid::tests::FakeBiometrics;
use crate::settings::{
    actions,
    appearance::{ThemeMode, ThemePreset},
};
use std::{
    cell::RefCell,
    rc::Rc,
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

fn fixture() -> Element {
    let dir = use_hook(|| Rc::new(tempfile::tempdir().unwrap()));
    let state =
        use_signal(|| Screen::Unlocked(Box::new(crate::desktop::test_support::unlocked(&dir))));
    let tabs = use_signal(|| Tabs::new(state));
    let settings = use_signal(|| Settings {
        config: Default::default(),
        path: None,
    });
    let status = use_signal(Status::default);
    let clock = use_signal(crate::desktop::time::unix_now);
    use_context_provider(|| state);
    use_context_provider(|| tabs);
    use_context_provider(|| settings);
    use_context_provider(|| status);
    use_context_provider(|| Clock(clock));
    use_context_provider(|| BiometricProvider(Arc::new(FakeBiometrics::default())));
    use_context_provider(|| Rc::new(RefCell::new(crate::desktop::test_support::security())));
    let appearance = crate::desktop::widgets::theme::use_active_appearance()();
    rsx! { div { "data-mode": appearance.theme.code(), "data-preset": appearance.preset.code(), TabBar {} } }
}

fn mounted() -> VirtualDom {
    let mut dom = VirtualDom::new(fixture);
    dom.rebuild_in_place();
    dom
}

#[test]
fn each_tab_uses_its_vault_appearance_when_unlocked_and_locked() {
    let mut dom = mounted();
    let second_dir = tempfile::tempdir().unwrap();
    let assert_appearance = |dom: &VirtualDom, mode: ThemeMode, preset: ThemePreset| {
        let html = dioxus_ssr::render(dom);
        assert!(html.contains(&format!("data-mode=\"{}\"", mode.code())));
        assert!(html.contains(&format!("data-preset=\"{}\"", preset.code())));
    };

    update(&mut dom, |_| {
        consume_context::<Signal<Settings>>()
            .write()
            .config
            .appearance
            .preset = ThemePreset::Paper;
        actions::set_theme(ThemeMode::Dark);
        actions::set_theme_preset(ThemePreset::Forest);
        new_tab();
    });
    assert_appearance(&dom, ThemeMode::System, ThemePreset::Paper);

    update(&mut dom, |mut state| {
        let second = crate::desktop::test_support::unlocked(&second_dir);
        *state.write() = Screen::Unlocked(Box::new(second));
        actions::set_theme(ThemeMode::Light);
    });
    assert_appearance(&dom, ThemeMode::Light, ThemePreset::Paper);
    update(&mut dom, |_| actions::set_theme_preset(ThemePreset::Ocean));
    assert_appearance(&dom, ThemeMode::Light, ThemePreset::Ocean);

    update(&mut dom, |_| activate(0));
    assert_appearance(&dom, ThemeMode::Dark, ThemePreset::Forest);

    update(&mut dom, |state| {
        profiles::rename_local_vault("Renamed".into(), || {}).unwrap();
        super::super::view_test_support::finish_save(state);
        runtime::lock(None);
    });
    assert_appearance(&dom, ThemeMode::Dark, ThemePreset::Forest);

    update(&mut dom, |_| activate(1));
    assert_appearance(&dom, ThemeMode::Light, ThemePreset::Ocean);
}

#[test]
fn header_keeps_tab_controls_and_lock_without_space_menu() {
    use dioxus::{
        dioxus_core::{AttributeValue, Mutation},
        html::{EventData, SerializedHtmlEventConverter, SerializedMouseData},
    };

    dioxus::html::set_event_converter(Box::new(SerializedHtmlEventConverter));
    let mut dom = VirtualDom::new(fixture);
    let lock = dom
        .rebuild_to_vec()
        .edits
        .into_iter()
        .find_map(|edit| match edit {
            Mutation::SetAttribute {
                name: "aria-label",
                value: AttributeValue::Text(label),
                id,
                ..
            } if label == "Lock vault" => Some(id),
            _ => None,
        })
        .expect("lock button in the tab bar");
    let html = dioxus_ssr::render(&dom);
    assert!(html.contains("aria-label=\"New Tab\""));
    assert!(!html.contains("id=\"space-switch-trigger\""));

    let click = Event::new(
        EventData::Mouse(SerializedMouseData::default()).into_any(),
        true,
    );
    dom.runtime().handle_event("click", click, lock);
    dom.render_immediate_to_vec();
    dom.in_scope(ScopeId::APP, || {
        assert!(matches!(
            &*consume_context::<Session>().peek(),
            Screen::Locked(_)
        ));
    });
    let html = dioxus_ssr::render(&dom);
    assert!(!html.contains("aria-label=\"Lock vault\""));
}

#[test]
fn switching_preserves_each_spaces_draft_search_and_selection() {
    let mut dom = mounted();
    dom.in_scope(ScopeId::APP, || {
        let mut state = consume_context::<Session>();
        if let Screen::Unlocked(u) = &mut *state.write() {
            u.search = "personal search".into();
            u.start_new();
            u.draft.as_mut().unwrap().entry.title = "Unsaved personal record".into();
        }
        new_tab();
        let dir = tempfile::tempdir().unwrap();
        let mut second = crate::desktop::test_support::unlocked(&dir);
        second.search = "team search".into();
        *state.write() = Screen::Unlocked(Box::new(second));
        activate(0);
        {
            let screen = state.peek();
            let Screen::Unlocked(u) = &*screen else {
                panic!("personal tab locked");
            };
            assert_eq!(u.search, "personal search");
            assert_eq!(
                u.draft.as_ref().unwrap().entry.title,
                "Unsaved personal record"
            );
        }
        activate(1);
        let Screen::Unlocked(u) = &*state.peek() else {
            panic!("team tab locked");
        };
        assert_eq!(u.search, "team search");
    });
    dom.render_immediate_to_vec();
    let html = dioxus_ssr::render(&dom);
    assert_eq!(html.matches("role=\"tab\"").count(), 2);
    assert_eq!(html.matches("aria-selected=\"true\"").count(), 1);
    assert!(html.contains("New Tab"));
}

#[test]
fn selecting_an_open_profile_focuses_its_tab_and_aliases_do_not_duplicate() {
    let dom = mounted();
    dom.in_scope(ScopeId::APP, || {
        let state = consume_context::<Session>();
        let path = match &*state.peek() {
            Screen::Unlocked(u) => u.vault.path().to_path_buf(),
            _ => unreachable!(),
        };
        new_tab();
        profiles::select_profile(path.parent().unwrap().join(".").join("test.lbx"));
        let tabs = consume_context::<Signal<Tabs>>();
        assert_eq!(tabs.peek().active, 0);
        assert_eq!(tabs.peek().sessions.len(), 2);
        assert!(matches!(&*state.peek(), Screen::Unlocked(_)));
    });
}

#[test]
fn closing_tabs_drops_vaults_and_keeps_the_active_session_bound() {
    let dom = mounted();
    dom.in_scope(ScopeId::APP, || {
        let state = consume_context::<Session>();
        let path = match &*state.peek() {
            Screen::Unlocked(u) => u.vault.path().to_path_buf(),
            _ => unreachable!(),
        };
        new_tab();
        close_tab(0, || panic!("another tab should keep the window open"));
        let tabs = consume_context::<Signal<Tabs>>();
        assert_eq!(tabs.peek().sessions.len(), 1);
        assert_eq!(tabs.peek().active, 0);
        assert!(tabs.peek().sessions[0] == state);
        let reopened =
            crate::vault::Vault::open(path, &secrecy::SecretString::from("master".to_owned()));
        assert!(reopened.is_ok(), "closed tab must release vault lock");
    });
}

#[test]
fn closing_the_last_tab_releases_the_vault_and_closes_the_window() {
    let dom = mounted();
    dom.in_scope(ScopeId::APP, || {
        let state = consume_context::<Session>();
        let path = match &*state.peek() {
            Screen::Unlocked(u) => u.vault.path().to_path_buf(),
            _ => unreachable!(),
        };
        let mut window_closed = false;
        close_tab(0, || {
            let reopened =
                crate::vault::Vault::open(path, &secrecy::SecretString::from("master".to_owned()));
            assert!(reopened.is_ok(), "vault must close before the window");
            window_closed = true;
        });
        assert!(window_closed, "the window should close with its last tab");
    });
}

#[test]
fn closing_a_shared_tab_waits_for_remote_acknowledgement() {
    use crate::vault::{
        KdfParams, ProfileStore, ProviderConfiguration, SharedProfile, witness::MemoryWitness,
    };
    use secrecy::SecretString;

    let dir = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(Arc::new(MemoryWitness::default()));
    let mut vault = store
        .create_shared(
            dir.path().join("shared.lbx"),
            &SecretString::from("master".to_owned()),
            &SecretString::from("recovery".to_owned()),
            KdfParams {
                memory_kib: 8192,
                passes: 1,
                lanes: 1,
            },
            SharedProfile {
                username: "Alice".into(),
                space_name: "Team".into(),
                provider: ProviderConfiguration {
                    base_url: "https://example.invalid".into(),
                    bucket: "fixture".into(),
                    access_key: "fictional".into(),
                    secret_key: "fictional".into(),
                },
            },
        )
        .unwrap();
    let mut entry = crate::records::entry::Entry::new();
    entry.title = "Saved locally".into();
    vault.upsert_entry(entry).unwrap();

    let dom = mounted();
    dom.in_scope(ScopeId::APP, || {
        let mut state = consume_context::<Session>();
        state.set(Screen::Unlocked(Box::new(
            crate::desktop::workspace::Unlocked::new(vault),
        )));
        close_tab(0, || {
            panic!("unacknowledged changes must keep the window open")
        });
        assert!(matches!(&*state.peek(), Screen::Unlocked(_)));

        let remaining_receipts = {
            let Screen::Unlocked(workspace) = &mut *state.write() else {
                panic!("vault closed before acknowledgement");
            };
            let receipts: Vec<_> = workspace
                .vault
                .sync_state()
                .unwrap()
                .outbox
                .iter()
                .copied()
                .collect();
            let (first, remaining) = receipts.split_first().unwrap();
            assert!(!remaining.is_empty());
            workspace.vault.acknowledge_sync(&[*first], true).unwrap();
            remaining.to_vec()
        };
        finish_pending_closes(|| panic!("partial acknowledgement cannot close the window"));

        if let Screen::Unlocked(workspace) = &mut *state.write() {
            workspace
                .vault
                .acknowledge_sync(&remaining_receipts, true)
                .unwrap();
        }
        let mut closed = false;
        finish_pending_closes(|| closed = true);
        assert!(closed);
        assert!(matches!(&*state.peek(), Screen::Locked(_)));
    });
}

#[test]
fn closing_active_tab_selects_neighbor_and_editing_tab_stays_open() {
    let dom = mounted();
    dom.in_scope(ScopeId::APP, || {
        let mut state = consume_context::<Session>();
        if let Screen::Unlocked(u) = &mut *state.write() {
            u.start_new();
        }
        new_tab();
        close_tab(0, || panic!("the editing tab should stay open"));
        let tabs = consume_context::<Signal<Tabs>>();
        assert_eq!(tabs.peek().sessions.len(), 2);
        close_tab(1, || panic!("another tab should keep the window open"));
        assert_eq!(tabs.peek().sessions.len(), 1);
        assert!(matches!(&*state.peek(), Screen::Unlocked(u) if u.draft.is_some()));
    });
}

#[test]
fn idle_lock_covers_background_spaces_even_when_active_tab_is_locked() {
    let dom = mounted();
    dom.in_scope(ScopeId::APP, || {
        new_tab();
        let native = consume_context::<SecurityHandle>();
        native.borrow_mut().auto_lock = crate::platform::autolock::AutoLock::new(
            1,
            Instant::now() - std::time::Duration::from_secs(120),
            SystemTime::now() - std::time::Duration::from_secs(120),
        );
        runtime::tick();
        let tabs = consume_context::<Signal<Tabs>>();
        assert!(
            tabs.peek()
                .sessions
                .iter()
                .all(|s| matches!(&*s.peek(), Screen::Locked(_)))
        );
    });
}

#[test]
fn lock_cancels_an_unlock_result_and_locks_other_tabs() {
    let dom = mounted();
    dom.in_scope(ScopeId::APP, || {
        new_tab();
        let mut state = consume_context::<Session>();
        if let Screen::Locked(f) = &mut *state.write() {
            f.password = zeroize::Zeroizing::new("secret".into());
            f.pending = Some(crate::platform::jobs::Worker::ready(Err("unused".into())));
        }
        runtime::lock(Some("screen locked"));
        let tabs = consume_context::<Signal<Tabs>>();
        assert!(tabs.peek().sessions.iter().all(
            |s| matches!(&*s.peek(), Screen::Locked(f) if f.password.is_empty() && f.pending.is_none())
        ));

        let deadline = Instant::now() + Duration::from_secs(5);
        while tabs.peek().sessions.iter().any(
            |s| matches!(&*s.peek(), Screen::Locked(f) if f.lock_flushing())
        ) {
            assert!(Instant::now() < deadline, "tab lock flush did not complete");
            runtime::tick();
            std::thread::yield_now();
        }
        assert!(tabs.peek().sessions.iter().all(
            |s| matches!(&*s.peek(), Screen::Locked(f) if !f.busy() && f.password.is_empty())
        ));
    });
}

#[test]
fn opening_another_profile_keeps_the_previous_space_unlocked() {
    let dom = mounted();
    dom.in_scope(ScopeId::APP, || {
        let state = consume_context::<Session>();
        profiles::select_profile(std::path::PathBuf::from("another-space.lbx"));
        let tabs = consume_context::<Signal<Tabs>>();
        assert_eq!(tabs.peek().sessions.len(), 2);
        assert!(matches!(&*tabs.peek().sessions[0].peek(), Screen::Unlocked(_)));
        assert!(matches!(&*state.peek(), Screen::Locked(f) if f.path.as_deref() == Some(Path::new("another-space.lbx"))));
    });
}

#[test]
fn background_tabs_poll_their_own_workers() {
    let dom = mounted();
    dom.in_scope(ScopeId::APP, || {
        new_tab();
        activate(0);
        // After activation, the stable view signal holds tab 0. Tab 1's worker
        // must open tab 1 without replacing the visible space.
        let tabs = consume_context::<Signal<Tabs>>();
        let mut background = tabs.peek().sessions[1];
        let dir = tempfile::tempdir().unwrap();
        let opened = crate::access::auth::Opened {
            vault: crate::desktop::test_support::unlocked(&dir).vault,
            with_password: false,
            recovery_notice: None,
        };
        if let Screen::Locked(f) = &mut *background.write() {
            f.pending = Some(crate::platform::jobs::Worker::ready(Ok(opened)));
        }
        runtime::tick();
        assert!(
            tabs.peek()
                .sessions
                .iter()
                .all(|s| matches!(&*s.peek(), Screen::Unlocked(_)))
        );
        assert_eq!(tabs.peek().active, 0);
    });
}
