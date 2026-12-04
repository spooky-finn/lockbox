use crate::{
    desktop::test_support::{reopen, unlocked},
    records::{
        directories::*,
        tree::{self, Node},
    },
};

fn complete_directory_command(workspace: &mut Unlocked) -> Result<(), String> {
    workspace.complete_background_save();
    workspace.error.clone().map_or(Ok(()), Err)
}

fn save_directory(workspace: &mut Unlocked) -> Result<(), String> {
    workspace.save_directory()?;
    complete_directory_command(workspace)
}

fn delete_directory(workspace: &mut Unlocked) -> Result<(), String> {
    workspace.delete_directory()?;
    complete_directory_command(workspace)
}

fn add_folder(workspace: &mut Unlocked, name: &str, parent: Option<String>) -> String {
    workspace.select_directory(parent);
    workspace.start_directory();
    workspace.directories.draft.as_mut().unwrap().name = name.into();
    save_directory(workspace).unwrap();
    workspace.directories.selected.clone().unwrap()
}

fn add_record(workspace: &mut Unlocked, title: &str) -> String {
    let folder_id = workspace.directories.selected.clone();
    workspace.start_new();
    let draft = &mut workspace.draft.as_mut().unwrap().entry;
    draft.folder_id = folder_id;
    draft.title = title.into();
    draft.password = "kept-secret".into();
    let id = draft.id.clone();
    workspace.save_draft().unwrap();
    id
}

#[test]
fn folder_save_keeps_the_committed_hierarchy_until_the_writer_replies() {
    let dir = tempfile::tempdir().unwrap();
    let mut workspace = unlocked(&dir);
    let folder_id = add_folder(&mut workspace, "Committed", None);
    workspace.edit_directory();
    workspace.directories.draft.as_mut().unwrap().name = "Renamed".into();

    workspace.save_directory().unwrap();
    assert!(workspace.saving_draft());
    assert_eq!(workspace.vault.folders()[0].name, "Committed");
    assert_eq!(
        workspace.directories.draft.as_ref().unwrap().name,
        "Renamed"
    );

    workspace.complete_background_save();
    assert!(workspace.directories.draft.is_none());
    assert_eq!(
        workspace.directories.selected.as_deref(),
        Some(folder_id.as_str())
    );
    assert_eq!(reopen(&workspace).folders[0].name, "Renamed");
}

#[test]
fn nested_folders_and_record_locations_survive_password_and_key_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let mut workspace = unlocked(&dir);
    let parent = add_folder(&mut workspace, "Работа", None);
    let child = add_folder(&mut workspace, "Инфраструктура", Some(parent.clone()));
    add_record(&mut workspace, "GitLab");
    let saved = reopen(&workspace);
    assert_eq!(saved.folders.len(), 2);
    assert_eq!(saved.folders[1].parent_id.as_deref(), Some(parent.as_str()));
    assert_eq!(saved.entries[0].folder_id.as_deref(), Some(child.as_str()));
    let key = workspace.vault.export_key();
    let path = workspace.vault.path().to_path_buf();
    // The session holds the file lock; a second open succeeds once it closes.
    drop(workspace);
    let biometric = Vault::open_with_key(path, &key).unwrap();
    assert_eq!(biometric.folders(), saved.folders);
    assert_eq!(biometric.entries(), saved.entries);
    let mut workspace = Unlocked::new(biometric);
    let collapsed = BTreeSet::from([parent.clone(), child]);
    assert_eq!(workspace.directories.collapsed, collapsed);
    workspace.directories.toggle(parent.clone());
    assert!(!workspace.directories.collapsed.contains(&parent));

    let path = workspace.vault.path().to_path_buf();
    drop(workspace);
    let password = secrecy::SecretString::from("master".to_owned());
    let workspace = Unlocked::new(Vault::open(path, &password).unwrap());
    assert_eq!(workspace.directories.collapsed, collapsed);
    assert!(workspace.directories.selected.is_none());
}

#[test]
fn renaming_reparenting_and_moving_records_keep_stable_ids() {
    let dir = tempfile::tempdir().unwrap();
    let mut workspace = unlocked(&dir);
    let parent = add_folder(&mut workspace, "Работа", None);
    let child = add_folder(&mut workspace, "Сервисы", Some(parent));
    let record = add_record(&mut workspace, "GitLab");
    workspace.select_directory(Some(child.clone()));
    workspace.edit_directory();
    let draft = workspace.directories.draft.as_mut().unwrap();
    draft.name = "Личное".into();
    draft.parent_id = None;
    save_directory(&mut workspace).unwrap();
    assert_eq!(
        workspace.directories.selected.as_deref(),
        Some(child.as_str())
    );
    workspace.select(record.clone());
    workspace.start_edit();
    workspace.draft.as_mut().unwrap().entry.folder_id = None;
    workspace.save_draft().unwrap();
    let saved = reopen(&workspace);
    assert_eq!(saved.entries[0].id, record);
    assert!(saved.entries[0].folder_id.is_none());
    assert_eq!(saved.folders[1].id, child);
    assert_eq!(saved.folders[1].name, "Личное");
    assert!(saved.folders[1].parent_id.is_none());
}

#[test]
fn deleting_a_subtree_moves_every_record_to_the_parent_without_losing_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let mut workspace = unlocked(&dir);
    let parent = add_folder(&mut workspace, "Работа", None);
    let child = add_folder(&mut workspace, "Проекты", Some(parent.clone()));
    add_record(&mut workspace, "GitLab");
    workspace.select_directory(Some(child.clone()));
    add_folder(&mut workspace, "Архив", Some(child.clone()));
    add_record(&mut workspace, "Mail");
    workspace.select_directory(Some(child));
    delete_directory(&mut workspace).unwrap();
    let saved = reopen(&workspace);
    assert_eq!(saved.folders.len(), 1);
    assert_eq!(saved.entries.len(), 2);
    for entry in &saved.entries {
        assert_eq!(entry.folder_id.as_deref(), Some(parent.as_str()));
        assert_eq!(entry.password, "kept-secret");
    }
    delete_directory(&mut workspace).unwrap();
    let root = reopen(&workspace);
    assert!(root.folders.is_empty());
    assert!(root.entries.iter().all(|entry| entry.folder_id.is_none()));
}

#[test]
fn deletion_prunes_collapsed_ids_only_after_save_and_reveals_surviving_ancestors() {
    let dir = tempfile::tempdir().unwrap();
    let mut workspace = unlocked(&dir);
    let parent = add_folder(&mut workspace, "Parent", None);
    let child = add_folder(&mut workspace, "Child", Some(parent.clone()));
    let grandchild = add_folder(&mut workspace, "Grandchild", Some(child.clone()));
    let other = add_folder(&mut workspace, "Other", None);
    let other_child = add_folder(&mut workspace, "Other child", Some(other.clone()));
    workspace.select_directory(Some(child.clone()));
    let collapsed = BTreeSet::from([
        parent.clone(),
        child.clone(),
        grandchild,
        other.clone(),
        other_child.clone(),
        "stale-folder-id".into(),
    ]);
    workspace.directories.collapsed = collapsed.clone();
    workspace.directories.confirm_delete = true;
    let folders = workspace.vault.folders().to_vec();
    let tmp = workspace.vault.path().with_extension("lbx.tmp");
    std::fs::create_dir(&tmp).unwrap();

    assert!(delete_directory(&mut workspace).is_err());
    assert_eq!(
        workspace.directories.selected.as_deref(),
        Some(child.as_str())
    );
    assert!(workspace.directories.confirm_delete);
    assert_eq!(workspace.directories.collapsed, collapsed);
    assert_eq!(workspace.vault.folders(), folders);

    std::fs::remove_dir(tmp).unwrap();
    delete_directory(&mut workspace).unwrap();
    assert_eq!(
        workspace.directories.selected.as_deref(),
        Some(parent.as_str())
    );
    assert!(!workspace.directories.confirm_delete);
    assert_eq!(
        workspace.directories.collapsed,
        BTreeSet::from([other, other_child])
    );
}

#[test]
fn failed_folder_save_keeps_the_draft_and_original_hierarchy() {
    let dir = tempfile::tempdir().unwrap();
    let mut workspace = unlocked(&dir);
    let parent = add_folder(&mut workspace, "Работа", None);
    let previous = workspace.vault.folders().to_vec();
    workspace.edit_directory();
    workspace.directories.draft.as_mut().unwrap().name = "Unsaved".into();
    std::fs::remove_dir_all(dir.path()).unwrap();
    assert!(save_directory(&mut workspace).is_err());
    assert_eq!(workspace.vault.folders(), previous);
    assert_eq!(
        workspace.directories.draft.as_ref().unwrap().name,
        "Unsaved"
    );
    assert_eq!(
        workspace.directories.selected.as_deref(),
        Some(parent.as_str())
    );
}

#[test]
fn failed_folder_deletion_restores_hierarchy_and_record_assignments() {
    let dir = tempfile::tempdir().unwrap();
    let mut workspace = unlocked(&dir);
    let parent = add_folder(&mut workspace, "Работа", None);
    let child = add_folder(&mut workspace, "Сервисы", Some(parent.clone()));
    add_record(&mut workspace, "GitLab");
    workspace.select_directory(Some(parent.clone()));
    let previous = workspace.vault.folders().to_vec();
    std::fs::remove_dir_all(dir.path()).unwrap();
    assert!(delete_directory(&mut workspace).is_err());
    assert_eq!(workspace.vault.folders(), previous);
    assert_eq!(
        workspace.vault.entries()[0].folder_id.as_deref(),
        Some(child.as_str())
    );
    assert_eq!(
        workspace.directories.selected.as_deref(),
        Some(parent.as_str())
    );
}

#[test]
fn cycles_and_duplicate_siblings_are_rejected_before_changing_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let mut workspace = unlocked(&dir);
    let parent = add_folder(&mut workspace, "Работа", None);
    let child = add_folder(&mut workspace, "Сервисы", Some(parent.clone()));
    workspace.select_directory(Some(parent));
    workspace.edit_directory();
    workspace.directories.draft.as_mut().unwrap().parent_id = Some(child);
    assert!(save_directory(&mut workspace).is_err());
    assert!(reopen(&workspace).folders[0].parent_id.is_none());
    workspace.directories.draft = None;
    workspace.select_directory(None);
    workspace.start_directory();
    workspace.directories.draft.as_mut().unwrap().name = " работа ".into();
    assert!(save_directory(&mut workspace).is_err());
    assert_eq!(reopen(&workspace).folders.len(), 2);
}

#[test]
fn search_keeps_ancestors_and_matches_folder_names_and_hidden_record_fields() {
    let dir = tempfile::tempdir().unwrap();
    let mut workspace = unlocked(&dir);
    let parent = add_folder(&mut workspace, "Работа", None);
    add_folder(&mut workspace, "Сервисы", Some(parent));
    add_record(&mut workspace, "GitLab");
    workspace.start_edit();
    workspace.draft.as_mut().unwrap().entry.username = "hidden-alice".into();
    workspace.save_draft().unwrap();
    for query in ["hidden-ALICE", "РАБОТА", "сервисы"] {
        let nodes = tree::project(&workspace.vault, query);
        let Node::Folder(parent, children) = &nodes[0] else {
            panic!("ancestor missing")
        };
        assert_eq!(parent.name, "Работа");
        let Node::Folder(child, children) = &children[0] else {
            panic!("child missing")
        };
        assert_eq!(child.name, "Сервисы");
        assert!(matches!(&children[0], Node::Record(entry) if entry.title == "GitLab"));
    }
    assert!(tree::project(&workspace.vault, "missing").is_empty());
}

#[test]
fn folder_label_navigation_toggles_and_saves_pending_edits() {
    use crate::desktop::workspace::Destination;
    let dir = tempfile::tempdir().unwrap();
    let mut workspace = unlocked(&dir);
    let folder = add_folder(&mut workspace, "Providers", None);
    add_record(&mut workspace, "ManyPay Akira");
    workspace.directories.collapsed.insert(folder.clone());

    workspace.navigate(Destination::ToggleDirectory(folder.clone()));
    assert_eq!(
        workspace.directories.selected.as_deref(),
        Some(folder.as_str())
    );
    assert!(!workspace.directories.collapsed.contains(&folder));
    workspace.navigate(Destination::ToggleDirectory(folder.clone()));
    assert!(workspace.directories.collapsed.contains(&folder));
    workspace.navigate(Destination::ToggleDirectory(folder.clone()));
    assert!(!workspace.directories.collapsed.contains(&folder));

    workspace.start_new();
    workspace.draft.as_mut().unwrap().entry.title = "Unsaved draft".into();
    workspace.navigate(Destination::ToggleDirectory(folder.clone()));
    assert!(workspace.draft.is_none());
    assert!(workspace.directories.collapsed.contains(&folder));

    workspace.search = "ManyPay".into();
    workspace.navigate(Destination::ToggleDirectory(folder.clone()));
    assert!(!workspace.directories.collapsed.contains(&folder));
    workspace.navigate(Destination::ToggleDirectory(folder.clone()));
    assert!(
        !workspace.directories.collapsed.contains(&folder),
        "search keeps matching branches visible"
    );
}

#[test]
fn collapse_and_expand_all_fold_every_depth_and_report_what_is_left_to_do() {
    let dir = tempfile::tempdir().unwrap();
    let mut workspace = unlocked(&dir);
    assert_eq!(
        workspace.directories.fold_actions(&workspace.vault),
        (false, false)
    );

    let parent = add_folder(&mut workspace, "Работа", None);
    let child = add_folder(&mut workspace, "Инфраструктура", Some(parent.clone()));
    let selected = workspace.directories.selected.clone();
    assert_eq!(
        workspace.directories.fold_actions(&workspace.vault),
        (true, false)
    );

    workspace.directories.collapse_all(&workspace.vault);
    assert!(workspace.directories.collapsed.contains(&parent));
    assert!(workspace.directories.collapsed.contains(&child));
    assert_eq!(workspace.directories.selected, selected);
    assert_eq!(
        workspace.directories.fold_actions(&workspace.vault),
        (false, true)
    );

    workspace.directories.toggle(parent);
    assert_eq!(
        workspace.directories.fold_actions(&workspace.vault),
        (true, true)
    );

    workspace.directories.expand_all();
    assert!(workspace.directories.collapsed.is_empty());
    assert_eq!(
        workspace.directories.fold_actions(&workspace.vault),
        (true, false)
    );
}
