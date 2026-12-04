use super::*;
use crate::{
    desktop::test_support::{add, reopen, unlocked},
    records::{folder::Folder, views::sidebar::Sidebar},
    settings::{language::Language, state::Settings},
};
use dioxus::{
    dioxus_core::{AttributeValue, ElementId, Mutation},
    html::{EventData, SerializedFormData, SerializedHtmlEventConverter, SerializedMouseData},
};

fn fixture() -> Element {
    let dirs =
        use_hook(|| std::rc::Rc::new([tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()]));
    let source = use_signal(|| {
        let mut workspace = unlocked(&dirs[0]);
        add(&mut workspace, "Selected login", "fictional user", "");
        let folder = Folder::new("Accounts".into(), None);
        workspace.vault.save_folder(folder.clone()).unwrap();
        let child_id = add(&mut workspace, "Inside folder", "fictional user", "");
        let mut child = workspace
            .vault
            .entries()
            .iter()
            .find(|entry| entry.id == child_id)
            .unwrap()
            .clone();
        child.folder_id = Some(folder.id.clone());
        workspace.vault.upsert_entry(child).unwrap();
        let id = add(&mut workspace, "Leave this login", "fictional user", "");
        workspace.select(id);
        Screen::Unlocked(Box::new(workspace))
    });
    let destination = use_signal(|| Screen::Unlocked(Box::new(unlocked(&dirs[1]))));
    let tabs = use_signal(|| Tabs {
        sessions: vec![source, destination],
        active: 0,
    });
    let settings = use_signal(|| {
        let mut settings = Settings {
            config: Default::default(),
            path: None,
        };
        settings.config.language = Language::English;
        settings
    });
    use_context_provider(|| source);
    use_context_provider(|| tabs);
    use_context_provider(|| settings);
    rsx! { Sidebar {} }
}

fn element(edits: &[Mutation], attribute: &str, name: &str) -> ElementId {
    edits
        .iter()
        .find_map(|edit| match edit {
            Mutation::SetAttribute {
                name: key,
                value: AttributeValue::Text(value),
                id,
                ..
            } if *key == attribute && value == name => Some(*id),
            _ => None,
        })
        .unwrap_or_else(|| panic!("Missing element {name}"))
}

#[test]
fn context_menu_starts_sidebar_selection_and_moves_only_checked_items() {
    dioxus::html::set_event_converter(Box::new(SerializedHtmlEventConverter));
    let mut dom = VirtualDom::new(fixture);
    let initial = dom.rebuild_to_vec().edits;
    let html = dioxus_ssr::render(&dom);
    assert!(!html.contains("Move to another vault"));
    assert!(!html.contains("move-tree-checkbox"));

    let id = dom.in_scope(ScopeId::APP, || {
        let source = consume_context::<Session>();
        let screen = source.peek();
        let Screen::Unlocked(source) = &*screen else {
            panic!("locked source")
        };
        source
            .vault
            .entries()
            .iter()
            .find(|entry| entry.title == "Selected login")
            .unwrap()
            .id
            .clone()
    });
    let row = element(&initial, "data-id", &id);
    let click = || {
        Event::new(
            EventData::Mouse(SerializedMouseData::default()).into_any(),
            true,
        )
    };
    dom.runtime().handle_event("contextmenu", click(), row);
    let menu = element(&dom.render_immediate_to_vec().edits, "id", MENU_ACTION_ID);
    let html = dioxus_ssr::render(&dom);
    assert!(html.contains("Move to another vault"));
    assert!(!html.contains("move-tree-checkbox"));
    dom.runtime().handle_event("click", click(), menu);
    let selection = dom.render_immediate_to_vec().edits;
    assert!(dioxus_ssr::render(&dom).contains("move-tree-checkbox"));
    assert!(!dioxus_ssr::render(&dom).contains("move-records-dialog"));

    let folder = element(&selection, "aria-label", "Select Accounts to move");
    dom.runtime().handle_event(
        "change",
        Event::new(
            EventData::Form(SerializedFormData::new("true".into(), vec![])).into_any(),
            true,
        ),
        folder,
    );
    dom.render_immediate_to_vec();
    {
        use kuchikiki::traits::TendrilSink;
        let document = kuchikiki::parse_html()
            .one(dioxus_ssr::render(&dom))
            .document_node;
        assert!(
            document
                .select_first("input[aria-label='Select Selected login to move'][checked]")
                .is_ok()
        );
        assert!(
            document
                .select_first("input[aria-label='Select Inside folder to move'][checked][disabled]")
                .is_ok()
        );
        assert!(
            document
                .select_first("input[aria-label='Select Leave this login to move'][checked]")
                .is_err()
        );
    }

    let choose_destination = element(&selection, "id", CONTINUE_ID);
    dom.runtime()
        .handle_event("click", click(), choose_destination);
    let dialog = dom.render_immediate_to_vec().edits;
    let picker = element(&dialog, "id", DESTINATION_ID);
    let submit = element(&dialog, "id", SUBMIT_ID);
    {
        use kuchikiki::traits::TendrilSink;
        let document = kuchikiki::parse_html()
            .one(dioxus_ssr::render(&dom))
            .document_node;
        assert!(
            document
                .select_first("dialog input[type=checkbox]")
                .is_err()
        );
    }
    let key = dom.in_scope(ScopeId::APP, || {
        let tabs = consume_context::<Signal<Tabs>>();
        let session = tabs.peek().sessions[1];
        let screen = session.peek();
        let Screen::Unlocked(target) = &*screen else {
            panic!("locked target")
        };
        format!("{}:{:?}", target.vault.id(), target.vault.path())
    });
    dom.runtime().handle_event(
        "change",
        Event::new(
            EventData::Form(SerializedFormData::new(key, vec![])).into_any(),
            true,
        ),
        picker,
    );
    dom.render_immediate_to_vec();
    dom.runtime().handle_event("click", click(), submit);
    dom.render_immediate_to_vec();

    assert!(dioxus_ssr::render(&dom).contains("move-records-dialog"));
    dom.in_scope(ScopeId::APP, || {
        let tabs = consume_context::<Signal<Tabs>>();
        let [mut source, mut destination]: [Session; 2] =
            tabs.peek().sessions.as_slice().try_into().unwrap();
        let mut source = source.write();
        let mut destination = destination.write();
        let (Screen::Unlocked(source), Screen::Unlocked(destination)) =
            (&mut *source, &mut *destination)
        else {
            panic!("move unexpectedly locked a vault");
        };
        assert!(source.saving_draft() && destination.saving_draft());
        assert_eq!(source.vault.entries().len(), 3);
        assert!(destination.vault.entries().is_empty());
        source.complete_background_save();
        destination.complete_background_save();
    });
    dom.render_immediate_to_vec();

    let html = dioxus_ssr::render(&dom);
    assert!(html.contains("Selection moved to test"));
    assert!(!html.contains("move-records-dialog"));
    dom.in_scope(ScopeId::APP, || {
        let tabs = consume_context::<Signal<Tabs>>();
        let tabs = tabs.peek();
        let source = tabs.sessions[0].peek();
        let Screen::Unlocked(source) = &*source else {
            panic!("locked source")
        };
        assert_eq!(
            reopen(source)
                .entries
                .iter()
                .map(|entry| entry.title.as_str())
                .collect::<Vec<_>>(),
            ["Leave this login"]
        );
        let target = tabs.sessions[1].peek();
        let Screen::Unlocked(target) = &*target else {
            panic!("locked target")
        };
        let moved = reopen(target);
        assert_eq!(moved.folders[0].name, "Accounts");
        assert_eq!(
            moved
                .entries
                .iter()
                .find(|entry| entry.title == "Inside folder")
                .unwrap()
                .folder_id
                .as_ref(),
            Some(&moved.folders[0].id)
        );
        assert!(
            moved
                .entries
                .iter()
                .any(|entry| entry.title == "Selected login")
        );
        assert_eq!(moved.entries.len(), 2);
    });
}

#[test]
fn retrying_a_move_after_source_cleanup_failed_keeps_the_first_destination_copy() {
    let mut dom = VirtualDom::new(fixture);
    dom.rebuild_in_place();
    dom.in_scope(ScopeId::APP, || {
        let mut state = consume_context::<Session>();
        let mut target_session = consume_context::<Signal<Tabs>>().peek().sessions[1];
        let (version, id, temporary) = match &*state.peek() {
            Screen::Unlocked(source) => (
                (source.vault.id(), source.vault.records_revision()),
                source.vault.entries()[0].id.clone(),
                source.vault.path().with_extension("lbx.tmp"),
            ),
            _ => panic!("locked source"),
        };
        let target = match &*target_session.peek() {
            Screen::Unlocked(workspace) => Destination {
                key: String::new(),
                tab: 2,
                title: String::new(),
                vault_id: workspace.vault.id(),
                path: workspace.vault.path().to_owned(),
                session: target_session,
                ready: true,
                shared: false,
            },
            _ => panic!("locked destination"),
        };
        let selection = Selection {
            entries: [id].into(),
            ..Selection::default()
        };
        let drain = |session: &mut Session| {
            let Screen::Unlocked(workspace) = &mut *session.write() else {
                panic!("locked vault");
            };
            workspace.complete_background_save();
        };
        let destination_ids = |session: Session| match &*session.peek() {
            Screen::Unlocked(workspace) => workspace
                .vault
                .entries()
                .iter()
                .map(|entry| entry.id.clone())
                .collect::<Vec<_>>(),
            _ => panic!("locked destination"),
        };

        std::fs::create_dir(&temporary).unwrap();
        let mut pending = None;
        let mut first = move_between(state, &target, &version, &selection, &mut pending).unwrap();
        drain(&mut state);
        drain(&mut target_session);
        let failed = first.try_recv().unwrap();
        assert!(failed.result.is_err());
        pending = failed.retry;
        assert!(pending.is_some());
        let copied = destination_ids(target_session);
        assert_eq!(copied.len(), 1);

        std::fs::remove_dir(&temporary).unwrap();
        let mut retry = move_between(state, &target, &version, &selection, &mut pending).unwrap();
        drain(&mut state);
        drain(&mut target_session);
        assert!(retry.try_recv().unwrap().result.is_ok());
        assert_eq!(destination_ids(target_session), copied);
    });
}
