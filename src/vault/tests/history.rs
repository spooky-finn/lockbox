use crate::{
    records::{entry::Entry, folder::Folder, history::RecordChange},
    sync::{
        protocol::{Role, canonical},
        transport::Download,
    },
    vault::{KdfParams, ProfileStore, Vault, sharing_tests, witness::MemoryWitness},
};
use secrecy::SecretString;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

fn entry(id: &str, title: &str) -> Entry {
    let mut entry = Entry::new();
    entry.id = id.repeat(32);
    entry.title = title.into();
    entry.password = "fictional password".into();
    entry
}

fn deliver(from: &Vault, to: &mut Vault) {
    to.receive_sync(Download {
        resume: None,
        bad_copies: Vec::new(),
        rejected: Vec::new(),
        objects: from
            .sync_state()
            .unwrap()
            .objects
            .iter()
            .map(|(hash, bytes)| (*hash, bytes.0.clone()))
            .collect(),
        incomplete: false,
    })
    .unwrap();
}

#[test]
fn shared_autosave_history_keeps_each_verified_author_and_signed_time_across_devices() {
    use crate::desktop::workspace::Unlocked;

    let directory = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(Arc::new(MemoryWitness::default()));
    let mut owner = sharing_tests::create(&store, &directory.path().join("owner.lbx"));
    let mut writer = sharing_tests::create(&store, &directory.path().join("writer.lbx"));
    sharing_tests::share(&mut owner, &mut writer, Role::Editor);
    let owner_certificate = owner.device_certificate().unwrap();
    let writer_certificate = writer.device_certificate().unwrap();
    let mut owner = Unlocked::new(owner);
    owner.start_new();
    let draft = owner.draft.as_mut().unwrap();
    draft.entry.title = "Shared autosave".into();
    draft.entry.password = "owner-fictional-password".into();
    let id = draft.entry.id.clone();
    owner.autosave_draft().unwrap();
    deliver(&owner.vault, &mut writer);

    let mut writer = Unlocked::new(writer);
    writer.select(id.clone());
    writer.start_edit();
    writer.draft.as_mut().unwrap().entry.password = "writer-fictional-password".into();
    writer.autosave_draft().unwrap();
    deliver(&writer.vault, &mut owner.vault);

    let history = owner.vault.record_history_for(Some(&id)).unwrap();
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].actor, owner_certificate.body.user.to_string());
    assert_eq!(history[1].actor, writer_certificate.body.user.to_string());
    assert_eq!(
        history[1].device,
        writer_certificate.body.device.to_string()
    );
    assert!(history.iter().all(|revision| revision.at.is_some()));
    assert_eq!(history[1].before[0].password, "owner-fictional-password");
    assert_eq!(
        history[1].after.as_ref().unwrap().password,
        "writer-fictional-password"
    );
    assert_eq!(
        canonical(&history).unwrap(),
        canonical(&writer.vault.record_history_for(Some(&id)).unwrap()).unwrap()
    );
}

#[test]
fn local_trash_keeps_latest_deleted_values_sorted_by_id_without_live_records() {
    let directory = tempfile::tempdir().unwrap();
    let mut vault = Vault::create(
        directory.path().join("history.lbx"),
        &SecretString::from("test master".to_owned()),
        KdfParams {
            memory_kib: 8192,
            passes: 1,
            lanes: 1,
        },
    )
    .unwrap();
    assert!(vault.sync_replay_state().unwrap().is_none());
    assert!(vault.sync_replay().unwrap().is_none());
    let mut first = entry("2", "First deleted");
    let second = entry("1", "Second deleted");
    let live = entry("3", "Live record");
    vault
        .append_records(&[], &[first.clone(), second.clone(), live.clone()])
        .unwrap();
    vault.delete_entry(&first.id).unwrap();
    vault.restore_record(&first.id).unwrap();
    first.password = "latest fictional password".into();
    first
        .add_attachment("latest.bin".into(), vec![3, 2, 1])
        .unwrap();
    vault.upsert_entry(first.clone()).unwrap();
    vault.delete_entry(&first.id).unwrap();
    vault.delete_entry(&second.id).unwrap();
    let revisions = vault.record_history().unwrap().len();
    let full = vault.record_history().unwrap();
    for record in [
        Some(first.id.as_str()),
        Some(second.id.as_str()),
        Some(live.id.as_str()),
        None,
        Some("missing"),
    ] {
        let expected: Vec<_> = full
            .iter()
            .filter(|change| Some(change.id.as_str()) == record)
            .collect();
        assert_eq!(
            canonical(&vault.record_history_for(record).unwrap()).unwrap(),
            canonical(&expected).unwrap()
        );
    }

    assert_eq!(vault.trash().unwrap(), [second, first.clone()]);
    assert_eq!(vault.record_history().unwrap().len(), revisions);
    assert_eq!(vault.entries(), std::slice::from_ref(&live));
    vault.restore_record(&first.id).unwrap();
    assert_eq!(vault.trash().unwrap().len(), 1);
    assert_eq!(vault.entries(), [live, first]);
}

#[test]
fn shared_trash_excludes_delete_edit_conflicts_and_folder_tombstones_with_same_id() {
    let directory = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(Arc::new(MemoryWitness::default()));
    let mut owner = sharing_tests::create(&store, &directory.path().join("owner.lbx"));
    let mut writer = sharing_tests::create(&store, &directory.path().join("writer.lbx"));
    sharing_tests::share(&mut owner, &mut writer, Role::Editor);
    let mut conflicted = entry("1", "Concurrent edit");
    let mut deleted = entry("2", "Deleted record");
    deleted
        .add_attachment("trash.bin".into(), vec![0, 255, 42])
        .unwrap();
    let folder = Folder {
        id: conflicted.id.clone(),
        name: "Same ID as record".into(),
        parent_id: None,
    };
    owner
        .append_records(
            std::slice::from_ref(&folder),
            &[conflicted.clone(), deleted.clone()],
        )
        .unwrap();
    deliver(&owner, &mut writer);
    owner.delete_entry(&conflicted.id).unwrap();
    conflicted.password = "concurrent fictional password".into();
    writer.upsert_entry(conflicted.clone()).unwrap();
    owner.delete_entry(&deleted.id).unwrap();
    owner.delete_folder(&folder.id).unwrap();
    deliver(&writer, &mut owner);

    let history = canonical(&owner.record_history().unwrap()).unwrap();
    let current = owner.sync_replay_state().unwrap().unwrap();
    assert!(current.history.is_empty());
    let replay = owner.sync_replay().unwrap().unwrap();
    assert_eq!(
        canonical(&current.projection).unwrap(),
        canonical(&replay.projection).unwrap()
    );
    assert_eq!(
        (
            current.membership,
            current.ready,
            current.role,
            current.history_verified
        ),
        (
            replay.membership,
            replay.ready,
            replay.role,
            replay.history_verified
        ),
    );
    assert!(!replay.history.is_empty());
    assert_eq!(canonical(&replay.history).unwrap(), history);
    for record in [
        Some(conflicted.id.as_str()),
        Some(deleted.id.as_str()),
        None,
        Some("missing"),
    ] {
        let expected: Vec<_> = replay
            .history
            .iter()
            .filter(|change| Some(change.id.as_str()) == record)
            .collect();
        assert_eq!(
            canonical(&owner.record_history_for(record).unwrap()).unwrap(),
            canonical(&expected).unwrap()
        );
    }
    assert_eq!(
        canonical(&owner.record_history().unwrap()).unwrap(),
        history
    );
    assert_eq!(replay.projection.conflicts().count(), 1);
    assert!(owner.entries().is_empty());
    assert_eq!(owner.trash().unwrap(), std::slice::from_ref(&deleted));
    assert!(owner.restore_record(&conflicted.id).is_err());
    owner.restore_record(&deleted.id).unwrap();
    assert!(owner.trash().unwrap().is_empty());
    assert_eq!(owner.entries(), [deleted]);
    assert_eq!(
        owner
            .sync_replay()
            .unwrap()
            .unwrap()
            .projection
            .conflicts()
            .count(),
        1
    );
}

#[test]
fn batch_history_orders_changed_ids_and_distinguishes_put_delete_and_restore_on_retry() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("batch.lbx");
    let password = SecretString::from("test master".to_owned());
    let mut vault = Vault::create(
        &path,
        &password,
        KdfParams {
            memory_kib: 8192,
            passes: 1,
            lanes: 1,
        },
    )
    .unwrap();
    let restored = entry("1", "Restore");
    let mut original = entry("2", "Update");
    original
        .add_attachment("keep.bin".into(), vec![0, 255, 42])
        .unwrap();
    let deleted = entry("3", "Delete");
    let unchanged = entry("4", "Unchanged");
    vault
        .append_records(
            &[],
            &[
                unchanged.clone(),
                deleted.clone(),
                original.clone(),
                restored.clone(),
            ],
        )
        .unwrap();
    vault.delete_entry(&restored.id).unwrap();
    let count = vault.record_history().unwrap().len();
    let previous = serde_json::to_vec(&vault.record_history().unwrap()).unwrap();
    let mut updated = original.clone();
    updated.password = "updated fictional password".into();
    let created = entry("5", "Create");
    let desired = vec![
        unchanged,
        created.clone(),
        updated.clone(),
        restored.clone(),
    ];
    *vault.test_entries_mut() = desired.clone();
    let before = std::fs::read(&path).unwrap();
    let temporary = path.with_extension("lbx.tmp");
    std::fs::create_dir(&temporary).unwrap();

    assert!(vault.save_changes().is_err());
    assert_eq!(vault.record_history().unwrap().len(), count);
    assert_eq!(
        serde_json::to_vec(&vault.record_history().unwrap()).unwrap(),
        previous
    );
    assert_eq!(std::fs::read(&path).unwrap(), before);
    std::fs::remove_dir(temporary).unwrap();
    vault.save_changes().unwrap();
    let history = vault.record_history().unwrap();
    assert_eq!(serde_json::to_vec(&history[..count]).unwrap(), previous);
    let changes = &history[count..];
    assert_eq!(changes.len(), 4);
    assert_eq!(
        changes
            .iter()
            .map(|change| (change.id.as_str(), change.action.as_str()))
            .collect::<Vec<_>>(),
        [
            (restored.id.as_str(), "Restore"),
            (updated.id.as_str(), "Put"),
            (deleted.id.as_str(), "Delete"),
            (created.id.as_str(), "Put"),
        ]
    );
    assert!(changes[0].before.is_empty());
    assert_eq!(changes[0].after.as_ref(), Some(&restored));
    assert_eq!(changes[1].before, [original]);
    assert_eq!(changes[1].after.as_ref(), Some(&updated));
    assert_eq!(changes[2].before, [deleted]);
    assert!(changes[2].after.is_none());
    assert!(changes[3].before.is_empty());
    assert_eq!(changes[3].after.as_ref(), Some(&created));

    drop(vault);
    let reopened = Vault::open(&path, &password).unwrap();
    assert_eq!(reopened.entries(), desired);
    assert_eq!(
        serde_json::to_vec(&reopened.record_history().unwrap()).unwrap(),
        serde_json::to_vec(&history).unwrap()
    );
    reopened.save().unwrap();
    assert_eq!(reopened.record_history().unwrap().len(), count + 4);
}

#[test]
fn history_chunks_serialize_as_the_same_flat_json_array() {
    use crate::{records::history::RecordChange, vault::format::ContentsRef};
    let changes: Vec<_> = (0..3)
        .map(|index| {
            let mut value = entry(&index.to_string(), "Предыдущая запись");
            value
                .add_attachment("payload.bin".into(), vec![0, 255, index])
                .unwrap();
            let mut change = RecordChange::default();
            change.id = value.id.clone();
            change.revision = format!("revision-{index}");
            change.before = vec![value.clone()];
            change.after = Some(value);
            change
        })
        .collect();
    for history in [&changes[..0], changes.as_slice()] {
        let mut expected = b"{\"entries\":[],\"history\":".to_vec();
        expected.extend(serde_json::to_vec(history).unwrap());
        expected.push(b'}');
        for split in 0..=history.len() {
            for end in split..=history.len() {
                let contents = ContentsRef {
                    entries: &[],
                    history: [&history[..split], &history[split..end], &history[end..]],
                    folders: &[],
                    local_icon: None,
                    profile: None,
                    generation: None,
                };
                assert_eq!(serde_json::to_vec(&contents).unwrap(), expected);
            }
        }
    }
}

#[test]
fn legacy_duplicate_ids_keep_first_occurrence_history_semantics() {
    let directory = tempfile::tempdir().unwrap();
    let mut vault = Vault::create(
        directory.path().join("legacy.lbx"),
        &SecretString::from("test master".to_owned()),
        KdfParams {
            memory_kib: 8192,
            passes: 1,
            lanes: 1,
        },
    )
    .unwrap();
    let first = entry("1", "First occurrence");
    let mut second = entry("1", "Second occurrence");
    vault
        .append_records(&[], &[first.clone(), second.clone()])
        .unwrap();
    let history = vault.record_history().unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].after.as_ref(), Some(&first));

    second.title = "Changed second occurrence".into();
    vault.test_entries_mut()[1] = second.clone();
    vault.save_changes().unwrap();
    assert_eq!(vault.record_history().unwrap().len(), 1);

    vault.test_entries_mut().remove(0);
    vault.save_changes().unwrap();
    let history = vault.record_history().unwrap();
    assert_eq!(history.len(), 2);
    assert_eq!(history[1].before, [first]);
    assert_eq!(history[1].after.as_ref(), Some(&second));
}

#[test]
fn local_history_classification_matches_legacy_with_duplicates_and_payload_id_mismatches() {
    let directory = tempfile::tempdir().unwrap();
    let mut vault = Vault::create(
        directory.path().join("oracle.lbx"),
        &SecretString::from("test master".to_owned()),
        KdfParams {
            memory_kib: 8192,
            passes: 1,
            lanes: 1,
        },
    )
    .unwrap();
    let mut saved: Vec<_> = (0..6)
        .map(|i| entry(&i.to_string(), &format!("Saved {i}")))
        .collect();
    saved.push(entry("2", "Later saved duplicate"));
    let mut updated = saved[1].clone();
    updated.password = "new fictional password".into();
    updated
        .add_attachment("file.bin".into(), vec![0, 255, 42])
        .unwrap();
    let current = vec![
        saved[3].clone(),
        updated,
        entry("1", "Later current duplicate"),
        entry("8", "Restored"),
        entry("9", "New record"),
        entry("8", "Later restore duplicate"),
        entry("", "Empty legacy ID"),
    ];
    let mut history = Vec::new();
    for (id, payload_id) in [("8", "f"), ("0", "0"), ("8", "8"), ("", "e"), ("a", "9")] {
        let mut change = RecordChange::default();
        change.id = id.repeat(32);
        change.revision = format!("old-{id}");
        change.at = Some(1);
        change.action = "Delete".into();
        change.before = vec![entry(payload_id, "Earlier value")];
        change.after = Some(entry(payload_id, "Mismatched payload is advisory here"));
        history.push(change);
    }
    for rotation in [0, 1, 3] {
        let mut saved = saved.clone();
        saved.rotate_left(rotation);
        let mut current = current.clone();
        current.rotate_left(rotation);
        for saved_present in [false, true] {
            for history_present in [false, true] {
                for current_present in [false, true] {
                    *vault.saved_entries.borrow_mut() = if saved_present {
                        saved.clone().into()
                    } else {
                        Default::default()
                    };
                    *vault.history.borrow_mut() = if history_present {
                        history.clone()
                    } else {
                        Vec::new()
                    };
                    *vault.test_entries_mut() = if current_present {
                        current.clone()
                    } else {
                        Vec::new()
                    };
                    let saved_before = canonical(&**vault.saved_entries.borrow()).unwrap();
                    let history_before = canonical(&*vault.history.borrow()).unwrap();
                    let entries_before = canonical(&vault.entries()).unwrap();
                    let mut expected = vault.legacy_local_history_changes();
                    let mut actual = vault.local_history_changes();
                    for events in [&mut expected, &mut actual] {
                        for event in events {
                            event.revision.clear();
                            event.at = None;
                        }
                    }
                    assert_eq!(canonical(&actual).unwrap(), canonical(&expected).unwrap());
                    assert_eq!(
                        canonical(&**vault.saved_entries.borrow()).unwrap(),
                        saved_before
                    );
                    assert_eq!(canonical(&*vault.history.borrow()).unwrap(), history_before);
                    assert_eq!(canonical(&vault.entries()).unwrap(), entries_before);
                }
            }
        }
    }
}

impl Vault {
    fn legacy_local_history_changes(&self) -> Vec<RecordChange> {
        if self.sync_state().is_some() {
            return Vec::new();
        }
        let history = self.history.borrow();
        let saved = self.saved_entries.borrow();
        let mut changes = BTreeMap::new();
        // Legacy local files may repeat IDs; history uses the first value.
        for entry in saved.iter() {
            changes
                .entry(entry.id.as_str())
                .or_insert((Some(entry), None));
        }
        for entry in self.entries.iter() {
            let (_, after) = changes.entry(entry.id.as_str()).or_insert((None, None));
            after.get_or_insert(entry);
        }
        let mut revisions = Vec::new();
        for (id, (before, after)) in changes {
            if before == after {
                continue;
            }
            let restored = before.is_none() && history.iter().any(|h| h.id == id);
            revisions.push(RecordChange {
                id: id.to_owned(),
                revision: crate::records::id::new(),
                actor: "Local user".into(),
                device: "Local vault".into(),
                at: Some(
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs(),
                ),
                action: if after.is_none() {
                    "Delete"
                } else if restored {
                    "Restore"
                } else {
                    "Put"
                }
                .into(),
                before: before.cloned().into_iter().collect(),
                after: after.cloned(),
            });
        }
        revisions
    }
}

#[test]
fn draft_session_replaces_only_its_own_latest_local_revision() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("session.lbx");
    let password = SecretString::from("test master".to_owned());
    let mut vault = Vault::create(
        &path,
        &password,
        KdfParams {
            memory_kib: 8192,
            passes: 1,
            lanes: 1,
        },
    )
    .unwrap();
    let mut value = entry("4", "Session record");
    vault.append_records(&[], &[value.clone()]).unwrap();
    let history = |vault: &Vault| vault.record_history().unwrap();

    value.password = "first fictional draft".into();
    vault
        .upsert_draft_entry(value.clone(), "session-a")
        .unwrap();
    value.password = "second fictional draft".into();
    vault
        .upsert_draft_entry(value.clone(), "session-a")
        .unwrap();
    let saved = history(&vault);
    assert_eq!(saved.len(), 2);
    assert_eq!(saved[1].revision, "session-a");
    assert_eq!(saved[1].action, "Put");
    assert_eq!(saved[1].before[0].password, "fictional password");
    assert_eq!(
        saved[1].after.as_ref().unwrap().password,
        "second fictional draft"
    );

    // A write from outside the session is never folded into it.
    value.title = "Changed elsewhere".into();
    vault.upsert_entry(value.clone()).unwrap();
    value.password = "third fictional draft".into();
    vault
        .upsert_draft_entry(value.clone(), "session-a")
        .unwrap();
    let saved = history(&vault);
    assert_eq!(saved.len(), 4);
    assert_eq!(
        saved[1].after.as_ref().unwrap().password,
        "second fictional draft"
    );
    assert_eq!(saved[2].after.as_ref().unwrap().title, "Changed elsewhere");
    assert_ne!(saved[3].revision, "session-a");
    let revisions: BTreeSet<_> = saved
        .iter()
        .map(|change| change.revision.as_str())
        .collect();
    assert_eq!(revisions.len(), saved.len());

    // A new session that returns to the saved value leaves no revision.
    value.password = "pasted fictional secret".into();
    vault
        .upsert_draft_entry(value.clone(), "session-b")
        .unwrap();
    assert_eq!(history(&vault).len(), 5);
    value.password = "third fictional draft".into();
    vault
        .upsert_draft_entry(value.clone(), "session-b")
        .unwrap();
    let saved = history(&vault);
    assert_eq!(saved.len(), 4);
    assert!(saved.iter().all(|change| {
        change
            .before
            .iter()
            .chain(&change.after)
            .all(|entry| entry.password != "pasted fictional secret")
    }));
    assert_eq!(vault.entries()[0].password, "third fictional draft");

    let persisted = canonical(&saved).unwrap();
    drop(vault);
    let reopened = Vault::open(&path, &password).unwrap();
    assert_eq!(
        canonical(&reopened.record_history().unwrap()).unwrap(),
        persisted
    );
}

/// Every value a file still holds in records or revisions, for secret checks.
fn file_values(path: &std::path::Path, password: &SecretString) -> Vec<String> {
    let copy = path.with_file_name("inspected-copy.lbx");
    std::fs::copy(path, &copy).unwrap();
    let vault = Vault::open(&copy, password).unwrap();
    let mut values: Vec<_> = vault
        .entries()
        .iter()
        .map(|entry| entry.password.clone())
        .collect();
    for change in vault.record_history().unwrap() {
        for entry in change.before.iter().chain(&change.after) {
            values.push(entry.password.clone());
            values.extend(entry.totp.iter().map(|totp| totp.secret.clone()));
            values.extend(entry.attachments.iter().map(|file| file.name.clone()));
        }
    }
    drop(vault);
    std::fs::remove_file(&copy).unwrap();
    values
}

#[test]
fn clearing_history_and_emptying_trash_erase_old_secrets_from_the_file_and_its_backup() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("purge.lbx");
    let backup = directory.path().join("purge.lbx.bak");
    let password = SecretString::from("test master".to_owned());
    let mut vault = Vault::create(
        &path,
        &password,
        KdfParams {
            memory_kib: 8192,
            passes: 1,
            lanes: 1,
        },
    )
    .unwrap();
    let mut rotated = entry("1", "Rotated");
    rotated.password = "rotated-away-secret".into();
    rotated.totp = Some(crate::records::entry::Totp {
        secret: "OLDTOTPSECRETVALUE".into(),
        algorithm: crate::records::entry::TotpAlgorithm::Sha1,
        digits: 6,
        period: 30,
    });
    let mut deleted = entry("2", "Deleted");
    deleted.password = "deleted-trash-secret".into();
    deleted
        .add_attachment("deleted-attachment.bin".into(), vec![1, 2, 3])
        .unwrap();
    let mut kept = entry("3", "Kept history");
    kept.password = "kept-old-password".into();
    vault
        .append_records(&[], &[rotated.clone(), deleted.clone(), kept.clone()])
        .unwrap();
    rotated.password = "current-password".into();
    rotated.totp = None;
    vault.upsert_entry(rotated.clone()).unwrap();
    kept.password = "kept-new-password".into();
    vault.upsert_entry(kept.clone()).unwrap();
    vault.delete_entry(&deleted.id).unwrap();
    let secrets = [
        "rotated-away-secret",
        "OLDTOTPSECRETVALUE",
        "deleted-trash-secret",
        "deleted-attachment.bin",
    ];
    for file in [&path, &backup] {
        let values = file_values(file, &password);
        assert!(values.iter().any(|value| value == "rotated-away-secret"));
    }

    vault.clear_record_history(&rotated.id).unwrap();
    assert!(
        vault
            .record_history_for(Some(&rotated.id))
            .unwrap()
            .is_empty()
    );
    assert_eq!(vault.trash().unwrap(), std::slice::from_ref(&deleted));
    vault.empty_trash().unwrap();
    assert!(vault.trash().unwrap().is_empty());
    assert_eq!(vault.entries(), [rotated.clone(), kept.clone()]);
    // Other records keep their revisions.
    assert_eq!(vault.record_history_for(Some(&kept.id)).unwrap().len(), 2);

    for file in [&path, &backup] {
        let values = file_values(file, &password);
        for secret in secrets {
            assert!(
                !values.iter().any(|value| value == secret),
                "{secret} is still in {}",
                file.display()
            );
        }
        assert!(values.iter().any(|value| value == "kept-old-password"));
        assert!(values.iter().any(|value| value == "current-password"));
    }
    let directory_names: Vec<_> = std::fs::read_dir(directory.path())
        .unwrap()
        .map(|item| item.unwrap().file_name().into_string().unwrap())
        .filter(|name| !name.ends_with(".lock"))
        .collect();
    assert_eq!(directory_names.len(), 2, "{directory_names:?}");

    // After a purge, history continues normally from the current value.
    rotated.password = "next-password".into();
    vault.upsert_entry(rotated.clone()).unwrap();
    let history = vault.record_history_for(Some(&rotated.id)).unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].action, "Put");
    assert_eq!(history[0].before[0].password, "current-password");
    drop(vault);
    let reopened = Vault::open(&path, &password).unwrap();
    assert_eq!(reopened.record_history().unwrap().len(), 3);
}

#[test]
fn shared_history_and_trash_are_not_erased_by_one_member() {
    let directory = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(Arc::new(MemoryWitness::default()));
    let mut owner = sharing_tests::create(&store, &directory.path().join("owner.lbx"));
    let mut writer = sharing_tests::create(&store, &directory.path().join("writer.lbx"));
    sharing_tests::share(&mut owner, &mut writer, Role::Editor);
    let mut record = entry("1", "Shared");
    let deleted = entry("2", "Shared deleted");
    owner
        .append_records(&[], &[record.clone(), deleted.clone()])
        .unwrap();
    record.password = "changed shared password".into();
    owner.upsert_entry(record.clone()).unwrap();
    owner.delete_entry(&deleted.id).unwrap();
    let history = canonical(&owner.record_history().unwrap()).unwrap();
    let file = std::fs::read(directory.path().join("owner.lbx")).unwrap();

    assert!(matches!(
        owner.clear_record_history(&record.id),
        Err(crate::vault::VaultError::SharedHistoryKept)
    ));
    assert!(matches!(
        owner.empty_trash(),
        Err(crate::vault::VaultError::SharedHistoryKept)
    ));
    assert_eq!(
        canonical(&owner.record_history().unwrap()).unwrap(),
        history
    );
    assert_eq!(owner.trash().unwrap(), [deleted]);
    assert_eq!(
        std::fs::read(directory.path().join("owner.lbx")).unwrap(),
        file
    );
}
