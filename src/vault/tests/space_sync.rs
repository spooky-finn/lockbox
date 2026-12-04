use crate::{
    sync::{
        protocol::{Machine, Role, Transaction},
        transport::Download,
    },
    vault::{
        file::sibling,
        profile::ProviderConfiguration,
        sharing_tests::{admit, share},
        *,
    },
};

const FAST: KdfParams = KdfParams {
    memory_kib: 8192,
    passes: 1,
    lanes: 1,
};

#[test]
fn reopening_an_old_poisoned_journal_quarantines_junk_before_signing() {
    use crate::sync::protocol::{Blob, MAX_CANDIDATES, MAX_OBJECTS, Object, decode};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("old-profile.lbx");
    let mut vault = profile_vault(&path, "Owner");
    vault.upsert_entry(entry("Existing account")).unwrap();
    let state = vault.profile.as_mut().unwrap().sync.as_mut().unwrap();
    let template: Object = decode(&state.objects[&state.genesis].0).unwrap();
    for index in 0..MAX_OBJECTS - state.objects.len() {
        let mut object = template.clone();
        let Object::Control(control) = &mut object else {
            unreachable!()
        };
        control.signature = Blob(vec![0; 64]);
        control.signature.0[..8].copy_from_slice(&(index as u64).to_le_bytes());
        state
            .objects
            .insert(object.hash().unwrap(), Blob(object.bytes().unwrap()));
    }
    assert_eq!(state.objects.len(), MAX_OBJECTS);
    vault.save_inner(false).unwrap();
    drop(vault);
    let mut reopened = Vault::open(&path, &SecretString::from("master".to_owned())).unwrap();
    assert_eq!(reopened.entries()[0].title, "Existing account");
    assert_eq!(reopened.sync_state().unwrap().objects.len(), 2);
    assert!(reopened.sync_state().unwrap().candidates.len() <= MAX_CANDIDATES);
    reopened.upsert_entry(entry("New account")).unwrap();
    drop(reopened);
    let reopened = Vault::open(&path, &SecretString::from("master".to_owned())).unwrap();
    assert_eq!(reopened.entries().len(), 2);
}

#[test]
fn failed_journal_cleanup_remains_pending_before_any_new_signing_intent() {
    use crate::sync::protocol::{Blob, Object, decode};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cleanup-retry.lbx");
    let mut vault = profile_vault(&path, "Owner");
    let state = vault.profile.as_mut().unwrap().sync.as_mut().unwrap();
    let mut junk: Object = decode(&state.objects[&state.genesis].0).unwrap();
    let Object::Control(control) = &mut junk else {
        unreachable!()
    };
    control.signature = Blob(vec![0; 64]);
    state
        .objects
        .insert(junk.hash().unwrap(), Blob(junk.bytes().unwrap()));
    vault.save_inner(false).unwrap();
    let previous = fs::read(&path).unwrap();
    vault.journal_check = JournalCheck::Unchecked;
    fs::create_dir(sibling(&path, "tmp")).unwrap();
    assert!(vault.recover_sync().is_err());
    assert!(matches!(vault.journal_check, JournalCheck::PendingCommit));
    assert!(vault.upsert_entry(entry("Blocked edit")).is_err());
    assert!(vault.sync_state().unwrap().intent.is_none());
    assert_eq!(fs::read(&path).unwrap(), previous);
    fs::remove_dir(sibling(&path, "tmp")).unwrap();
    vault.upsert_entry(entry("Saved after cleanup")).unwrap();
    assert!(matches!(vault.journal_check, JournalCheck::Ready));
    assert_eq!(vault.sync_state().unwrap().objects.len(), 2);
    drop(vault);
    let reopened = Vault::open(&path, &SecretString::from("master".to_owned())).unwrap();
    assert_eq!(reopened.entries()[0].title, "Saved after cleanup");
}

fn profile_vault(path: &Path, name: &str) -> Vault {
    let profile = BootstrapProfile::generate(
        name.into(),
        "Team".into(),
        ProviderConfiguration {
            base_url: "https://gateway.storjshare.io".into(),
            bucket: "test-bucket".into(),
            access_key: "access".into(),
            secret_key: "secret".into(),
        },
        &SecretString::from("recovery password".to_owned()),
        FAST,
    )
    .unwrap();
    Vault::create_profile(
        path,
        &SecretString::from("master".to_owned()),
        FAST,
        profile,
    )
    .unwrap()
}

fn bootstrap_vault(path: &Path) -> Vault {
    let mut profile = BootstrapProfile::generate(
        "Alice".into(),
        "Team".into(),
        ProviderConfiguration {
            base_url: "https://gateway.storjshare.io".into(),
            bucket: "test-bucket".into(),
            access_key: "access".into(),
            secret_key: "secret".into(),
        },
        &SecretString::from("recovery password".to_owned()),
        FAST,
    )
    .unwrap();
    profile.cancel_activation();
    Vault::create_profile(
        path,
        &SecretString::from("master".to_owned()),
        FAST,
        profile,
    )
    .unwrap()
}

fn entry(title: &str) -> Entry {
    let mut entry = Entry::new();
    entry.title = title.into();
    entry.password = "private password".into();
    entry
}

fn delivery(from: &Vault) -> Download {
    Download {
        resume: None,
        bad_copies: Vec::new(),
        rejected: Vec::new(),
        objects: from
            .profile
            .as_ref()
            .unwrap()
            .sync
            .as_ref()
            .unwrap()
            .objects
            .iter()
            .rev()
            .map(|(h, b)| (*h, b.0.clone()))
            .collect(),
        incomplete: false,
    }
}

#[test]
fn shared_rename_syncs_without_changing_routes_or_closing_the_epoch() {
    let dir = tempfile::tempdir().unwrap();
    let mut owner = profile_vault(&dir.path().join("owner.lbx"), "Alice");
    let editor_path = dir.path().join("editor.lbx");
    let mut editor = profile_vault(&editor_path, "Bob");
    share(&mut owner, &mut editor, Role::Editor);
    assert!(owner.can_edit_shared_metadata());
    assert!(!editor.can_edit_shared_metadata());
    let descriptor = owner.space_descriptor().unwrap();
    let membership = owner.space_anchor().unwrap();

    owner.rename_shared("  New cloud name  ").unwrap();
    assert!(owner.space_descriptor().unwrap() == descriptor);
    assert_eq!(owner.space_anchor().unwrap(), membership);
    assert_eq!(
        owner.profile_summary().unwrap().space_name,
        "New cloud name"
    );
    assert_eq!(owner.profile.as_ref().unwrap().space_name, "Team");
    assert!(matches!(
        editor.rename_shared("Editor name"),
        Err(VaultError::Sync(
            crate::sync::protocol::Error::InsufficientRole
        ))
    ));
    editor
        .upsert_entry(entry("Concurrent editor record"))
        .unwrap();
    owner.receive_sync(delivery(&editor)).unwrap();
    assert_eq!(owner.entries()[0].title, "Concurrent editor record");

    fs::create_dir(sibling(&editor_path, "tmp")).unwrap();
    assert!(editor.receive_sync(delivery(&owner)).is_err());
    assert_eq!(editor.profile_summary().unwrap().space_name, "Team");
    fs::remove_dir(sibling(&editor_path, "tmp")).unwrap();
    editor.recover_exchange().unwrap();
    assert_eq!(
        editor.profile_summary().unwrap().space_name,
        "New cloud name"
    );
    editor.set_username("  Robert  ").unwrap();
    drop(editor);
    let password = SecretString::from("master".to_owned());
    let editor = Vault::open(&editor_path, &password).unwrap();
    let summary = editor.profile_summary().unwrap();
    assert_eq!(summary.space_name, "New cloud name");
    assert_eq!(summary.username, "Robert");
    assert_eq!(editor.profile.as_ref().unwrap().space_name, "Team");
    assert_eq!(owner.profile_summary().unwrap().username, "Alice");

    let mut reader = profile_vault(&dir.path().join("reader.lbx"), "Charlie");
    share(&mut owner, &mut reader, Role::Reader);
    assert!(!reader.can_edit_shared_metadata());
    assert_eq!(
        reader.profile_summary().unwrap().space_name,
        "New cloud name"
    );
    assert_eq!(reader.profile.as_ref().unwrap().space_name, "Team");
    assert!(matches!(
        reader.rename_shared("Reader name"),
        Err(VaultError::Sync(
            crate::sync::protocol::Error::InsufficientRole
        ))
    ));
    reader.set_username("Charles").unwrap();

    owner.rename_shared("Final name").unwrap();
    reader.receive_sync(delivery(&owner)).unwrap();
    assert_eq!(reader.profile_summary().unwrap().space_name, "Final name");
    assert_eq!(reader.profile_summary().unwrap().username, "Charles");
}

#[test]
fn shared_vault_image_syncs_to_existing_and_new_participants() {
    use crate::sync::protocol::{Blob, Error, SPACE_ICON_SIZE, SpaceGlyph, SpaceIcon};

    let dir = tempfile::tempdir().unwrap();
    let mut owner = profile_vault(&dir.path().join("owner.lbx"), "Owner");
    let editor_path = dir.path().join("editor.lbx");
    let mut editor = profile_vault(&editor_path, "Editor");
    share(&mut owner, &mut editor, Role::Editor);
    let icon = SpaceIcon::Image(Blob(vec![
        123;
        (SPACE_ICON_SIZE * SPACE_ICON_SIZE * 4) as usize
    ]));
    owner.set_icon(Some(icon.clone())).unwrap();
    assert!(matches!(
        editor.set_icon(Some(SpaceIcon::Glyph(SpaceGlyph::Key))),
        Err(VaultError::Sync(Error::InsufficientRole))
    ));
    fs::create_dir(sibling(&editor_path, "tmp")).unwrap();
    assert!(editor.receive_sync(delivery(&owner)).is_err());
    assert!(editor.icon().is_none());
    fs::remove_dir(sibling(&editor_path, "tmp")).unwrap();
    editor.recover_exchange().unwrap();
    assert_eq!(editor.icon(), Some(&icon));

    owner.rename_shared("Renamed team").unwrap();
    let reader_path = dir.path().join("reader.lbx");
    let mut reader = profile_vault(&reader_path, "Reader");
    share(&mut owner, &mut reader, Role::Reader);
    assert_eq!(reader.icon(), Some(&icon));
    assert_eq!(reader.profile_summary().unwrap().space_name, "Renamed team");
    assert!(matches!(
        reader.set_icon(None),
        Err(VaultError::Sync(Error::InsufficientRole))
    ));
    drop(reader);

    let mut reader = Vault::open(&reader_path, &SecretString::from("master".to_owned())).unwrap();
    assert_eq!(reader.icon(), Some(&icon));
    owner.set_icon(None).unwrap();
    reader.receive_sync(delivery(&owner)).unwrap();
    assert!(reader.icon().is_none());
    assert_eq!(reader.profile_summary().unwrap().space_name, "Renamed team");
}

#[test]
fn local_event_and_outbox_survive_restart_without_network() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("alice.lbx");
    let mut vault = profile_vault(&path, "Alice");
    vault.entries_mut().push(entry("Durable"));
    vault.save_changes().unwrap();
    let sync = vault.profile.as_ref().unwrap().sync.as_ref().unwrap();
    assert_eq!(sync.objects.len(), 2);
    assert_eq!(sync.outbox.len(), 2);
    assert!(sync.intent.is_none());
    let expected = sync.objects.clone();
    let bytes = std::fs::read(&path).unwrap();
    assert!(!bytes.windows(16).any(|s| s == b"private password"));
    drop(vault);
    let vault = Vault::open(path, &SecretString::from("master".to_owned())).unwrap();
    assert_eq!(vault.entries[0].title, "Durable");
    assert_eq!(
        vault
            .profile
            .as_ref()
            .unwrap()
            .sync
            .as_ref()
            .unwrap()
            .objects,
        expected
    );
}

#[test]
fn crash_after_durable_intent_recovers_exact_event_on_open() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("alice.lbx");
    let mut vault = profile_vault(&path, "Alice");
    let profile = vault.profile.as_ref().unwrap();
    let device = profile.sync_secret();
    let sync = profile.sync.as_ref().unwrap();
    let transaction = Transaction::diff(
        &Machine::replay(sync, &device).unwrap().projection,
        &[entry("Recovered")],
        &[],
    )
    .unwrap();
    let intent = Machine::prepare(sync, &device, transaction).unwrap();
    vault
        .profile
        .as_mut()
        .unwrap()
        .sync
        .as_mut()
        .unwrap()
        .intent = Some(intent);
    vault.save_inner(false).unwrap();
    let mut expected = vault
        .profile
        .as_ref()
        .unwrap()
        .sync
        .as_ref()
        .unwrap()
        .clone();
    let event = Machine::complete_intent(&mut expected, &device).unwrap();
    drop(vault);
    let vault = Vault::open(path, &SecretString::from("master".to_owned())).unwrap();
    let sync = vault.profile.as_ref().unwrap().sync.as_ref().unwrap();
    assert_eq!(sync.objects[&event], expected.objects[&event]);
    assert!(sync.outbox.contains(&event));
    assert!(sync.intent.is_none());
    assert_eq!(vault.entries[0].title, "Recovered");
}

#[test]
fn failed_intent_write_never_allocates_a_different_signing_slot() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("alice.lbx");
    let mut vault = profile_vault(&path, "Alice");
    std::fs::create_dir(sibling(&path, "tmp")).unwrap();
    let original = std::fs::read(&path).unwrap();
    vault.entries_mut().push(entry("Retry"));
    assert!(vault.save_changes().is_err());
    let profile = vault.profile.as_ref().unwrap();
    let device = profile.sync_secret();
    let mut expected = profile.sync.as_ref().unwrap().clone();
    assert!(expected.intent.is_some());
    let hash = Machine::complete_intent(&mut expected, &device).unwrap();
    assert!(vault.recover_sync().is_err());
    let unsaved = vault.sync_state().unwrap();
    assert_eq!(unsaved.objects.len(), 1);
    assert!(unsaved.intent.is_some());
    assert!(!unsaved.outbox.contains(&hash));
    assert_eq!(std::fs::read(&path).unwrap(), original);
    std::fs::remove_dir(sibling(&path, "tmp")).unwrap();
    // A restart has no emitted signature if intent never reached disk.
    // This still-open installation must resume its reserved exact body.
    vault.recover_sync().unwrap();
    assert_eq!(
        vault
            .profile
            .as_ref()
            .unwrap()
            .sync
            .as_ref()
            .unwrap()
            .objects[&hash],
        expected.objects[&hash]
    );
    assert_eq!(vault.entries[0].title, "Retry");
}

#[test]
fn automatic_frontier_folding_uses_durable_intents_before_the_requested_edit() {
    use crate::sync::protocol::DeviceSecret;
    use crate::sync::protocol::PreparedChange;
    use ed25519_dalek::SigningKey;

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("wide.lbx");
    let mut vault = profile_vault(&path, "Owner");
    let mut admissions = Vec::new();
    let owner_key = vault.profile.as_ref().unwrap().sync_secret();
    let mut devices = Vec::new();
    for seed in 1..=65 {
        let (device, certificate) =
            DeviceSecret::generate(&SigningKey::from_bytes(&[seed; 32])).unwrap();
        let invitation = Machine::offer_invitation(
            vault.sync_state().unwrap(),
            &owner_key,
            certificate.clone(),
            Role::Editor,
            None,
        )
        .unwrap();
        admissions.push(
            Machine::accept_invitation(
                &invitation,
                &vault.space_descriptor().unwrap(),
                &device,
                &certificate,
            )
            .unwrap(),
        );
        devices.push(device);
    }
    let prepared =
        Machine::prepare_admissions(vault.sync_state().unwrap(), &owner_key, admissions).unwrap();
    vault.commit_prepared(prepared).unwrap();
    let template = vault.sync_state().unwrap().clone();
    let mut objects = Vec::new();
    for device in &devices {
        let mut branch = template.clone();
        branch.intent = Some(
            Machine::prepare(
                &branch,
                device,
                Transaction {
                    mutations: vec![],
                    rebased_from: None,
                    authored_at: None,
                    space_name: None,
                    space_icon: None,
                },
            )
            .unwrap(),
        );
        let hash = Machine::complete_intent(&mut branch, device).unwrap();
        objects.push((hash, branch.objects[&hash].0.clone()));
    }
    vault
        .receive_sync(Download {
            resume: None,
            bad_copies: Vec::new(),
            rejected: Vec::new(),
            objects,
            incomplete: false,
        })
        .unwrap();
    let before = vault.sync_replay().unwrap().unwrap();
    assert_eq!(before.frontier.len(), 65);
    let object_count = vault.sync_state().unwrap().objects.len();
    let desired = entry("Saved after folding");
    vault.entries_mut().push(desired.clone());
    std::fs::create_dir(sibling(&path, "tmp")).unwrap();
    assert!(vault.save_changes().is_err());
    let pending = vault.sync_state().unwrap();
    assert_eq!(pending.objects.len(), object_count);
    assert!(matches!(pending.intent, Some(PreparedChange::Change(_))));
    // The blocked intent is the empty merge, never a premature user mutation.
    let mut recovered = pending.clone();
    let device = vault.profile.as_ref().unwrap().sync_secret();
    let expected_merge = Machine::complete_intent(&mut recovered, &device).unwrap();
    std::fs::remove_dir(sibling(&path, "tmp")).unwrap();
    vault.recover_sync().unwrap();
    assert_eq!(
        vault.sync_state().unwrap().objects[&expected_merge],
        recovered.objects[&expected_merge]
    );
    assert!(vault.entries.is_empty());
    assert_eq!(vault.sync_replay().unwrap().unwrap().frontier.len(), 2);
    vault.entries_mut().push(desired);
    vault.save_changes().unwrap();
    assert_eq!(vault.sync_state().unwrap().objects.len(), object_count + 2);
    assert_eq!(vault.sync_replay().unwrap().unwrap().frontier.len(), 1);
    drop(vault);
    let reopened = Vault::open(&path, &SecretString::from("master".to_owned())).unwrap();
    assert_eq!(reopened.entries[0].title, "Saved after folding");
}

#[test]
fn two_independent_profiles_exchange_and_reopen_without_cloned_signers() {
    let dir = tempfile::tempdir().unwrap();
    let alice_path = dir.path().join("alice.lbx");
    let bob_path = dir.path().join("bob.lbx");
    let mut alice = profile_vault(&alice_path, "Alice");
    let mut bob = profile_vault(&bob_path, "Bob");
    let bob_certificate = bob.device_certificate().unwrap();
    assert_ne!(
        alice.device_certificate().unwrap().body.device,
        bob_certificate.body.device
    );
    alice.entries_mut().push(entry("Before admission"));
    let file_bytes = b"private cloud attachment contents \x00\xff";
    alice.entries_mut()[0]
        .add_attachment("cloud-private.bin".into(), file_bytes.to_vec())
        .unwrap();
    alice.save_changes().unwrap();
    share(&mut alice, &mut bob, Role::Editor);
    // Admission and its checkpoint remain reopenable before first download.
    drop(bob);
    let mut bob = Vault::open(&bob_path, &SecretString::from("master".to_owned())).unwrap();
    bob.receive_sync(delivery(&alice)).unwrap();
    assert_eq!(bob.entries[0].title, "Before admission");
    assert_eq!(bob.entries[0].attachments[0].data, file_bytes);
    for bytes in alice
        .profile
        .as_ref()
        .unwrap()
        .sync
        .as_ref()
        .unwrap()
        .objects
        .values()
    {
        for marker in [
            b"cloud-private.bin".as_slice(),
            file_bytes.as_slice(),
            b"cHJpdmF0ZSBjbG91ZCBhdHRhY2htZW50".as_slice(),
        ] {
            assert!(!bytes.0.windows(marker.len()).any(|w| w == marker));
        }
    }
    bob.entries_mut()[0].title = "Bob changed it".into();
    bob.save_changes().unwrap();
    alice.receive_sync(delivery(&bob)).unwrap();
    assert_eq!(alice.entries[0].title, "Bob changed it");
    let (alice_event, bob_event) = (
        alice
            .profile
            .as_ref()
            .unwrap()
            .sync
            .as_ref()
            .unwrap()
            .objects
            .clone(),
        bob.profile
            .as_ref()
            .unwrap()
            .sync
            .as_ref()
            .unwrap()
            .objects
            .clone(),
    );
    assert_eq!(alice_event, bob_event);
    drop(alice);
    drop(bob);
    let alice = Vault::open(alice_path, &SecretString::from("master".to_owned())).unwrap();
    let bob = Vault::open(bob_path, &SecretString::from("master".to_owned())).unwrap();
    assert_eq!(alice.entries, bob.entries);
    assert_eq!(alice.entries[0].attachments[0].data, file_bytes);
    let mut bob = bob;
    bob.entries_mut()[0].attachments.clear();
    bob.save_changes().unwrap();
    let mut alice = alice;
    alice.receive_sync(delivery(&bob)).unwrap();
    assert!(alice.entries[0].attachments.is_empty());
    assert!(alice.sync_replay().unwrap().unwrap().history_verified);
    assert!(!bob.sync_replay().unwrap().unwrap().history_verified);
}

#[test]
fn verified_fork_is_persistently_frozen_but_last_readable_data_survives() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("alice.lbx");
    let mut vault = profile_vault(&path, "Alice");
    vault.entries_mut().push(entry("Known safe"));
    vault.save_changes().unwrap();
    let profile = vault.profile.as_ref().unwrap();
    let device = profile.sync_secret();
    let mut fork = profile.sync.as_ref().unwrap().clone();
    let baseline = Machine::replay(&fork, &device).unwrap().projection;
    let mut left = baseline.entries();
    left[0].title = "Branch A".into();
    let mut right = baseline.entries();
    right[0].title = "Branch B".into();
    fork.intent = Some(
        Machine::prepare(
            &fork,
            &device,
            Transaction::diff(&baseline, &left, &[]).unwrap(),
        )
        .unwrap(),
    );
    Machine::complete_intent(&mut fork, &device).unwrap();
    vault.entries = right.into();
    vault.save_changes().unwrap();
    assert!(
        vault
            .receive_sync(Download {
                resume: None,
                bad_copies: Vec::new(),
                rejected: Vec::new(),
                objects: fork.objects.into_iter().map(|(h, b)| (h, b.0)).collect(),
                incomplete: false
            })
            .is_err()
    );
    assert_eq!(vault.entries[0].title, "Branch B");
    drop(vault);
    let mut vault = Vault::open(path, &SecretString::from("master".to_owned())).unwrap();
    assert_eq!(vault.entries[0].title, "Branch B");
    assert_eq!(
        vault.profile.as_ref().unwrap().sync.as_ref().unwrap().fault,
        Some(crate::sync::protocol::Error::DeviceFork)
    );
    vault.entries_mut()[0].title = "Blocked".into();
    assert!(vault.save_changes().is_err());
}

#[test]
fn bootstrap_activation_preserves_records_and_user_but_creates_a_fresh_signer() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("old.lbx");
    let mut vault = bootstrap_vault(&path);
    vault.entries_mut().push(entry("Existing local secret"));
    vault.save().unwrap();
    let identity = vault.profile.as_ref().unwrap().identity.device_id;
    let user = vault.profile.as_ref().unwrap().identity.user_id;
    assert!(matches!(
        vault.activate_sync(&SecretString::from("wrong".to_owned())),
        Err(VaultError::RecoveryFailed)
    ));
    assert!(vault.space_descriptor().is_none());
    assert_eq!(vault.entries[0].title, "Existing local secret");
    vault
        .activate_sync(&SecretString::from("recovery password".to_owned()))
        .unwrap();
    assert_ne!(vault.device_certificate().unwrap().body.device.0, identity);
    assert_eq!(vault.device_certificate().unwrap().body.user.0, user);
    assert_eq!(
        vault.sync_replay().unwrap().unwrap().projection.entries(),
        vault.entries()
    );
    drop(vault);
    let vault = Vault::open(path, &SecretString::from("master".to_owned())).unwrap();
    assert_eq!(vault.entries[0].title, "Existing local secret");
    assert_eq!(
        vault
            .profile
            .as_ref()
            .unwrap()
            .sync
            .as_ref()
            .unwrap()
            .outbox
            .len(),
        2
    );
}

#[test]
fn failed_activation_keeps_existing_records_readable_and_recoverable() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("old.lbx");
    let mut vault = bootstrap_vault(&path);
    vault.entries_mut().push(entry("Keep this"));
    vault.save().unwrap();
    std::fs::create_dir(sibling(&path, "tmp")).unwrap();
    assert!(
        vault
            .activate_sync(&SecretString::from("recovery password".to_owned()))
            .is_err()
    );
    assert_eq!(vault.entries[0].title, "Keep this");
    std::fs::remove_dir(sibling(&path, "tmp")).unwrap();
    vault.recover_sync().unwrap();
    drop(vault);
    let vault = Vault::open(path, &SecretString::from("master".to_owned())).unwrap();
    assert_eq!(vault.entries[0].title, "Keep this");
    assert!(vault.space_descriptor().is_some());
}

#[test]
fn incomplete_change_commit_failure_rolls_back_the_candidate_journal() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.lbx");
    let mut vault = profile_vault(&path, "Alice");
    vault.entries_mut().push(entry("Readable baseline"));
    vault.save_changes().unwrap();
    let profile = vault.profile.as_ref().unwrap();
    let device = profile.sync_secret();
    let mut remote = profile.sync.as_ref().unwrap().clone();
    let mut latest = vault.entries().to_vec();
    latest[0].title = "Missing parent".into();
    let before = Machine::replay(&remote, &device).unwrap().projection;
    remote.intent = Some(
        Machine::prepare(
            &remote,
            &device,
            Transaction::diff(&before, &latest, &[]).unwrap(),
        )
        .unwrap(),
    );
    Machine::complete_intent(&mut remote, &device).unwrap();
    latest[0].title = "Delayed child".into();
    let before = Machine::replay(&remote, &device).unwrap().projection;
    remote.intent = Some(
        Machine::prepare(
            &remote,
            &device,
            Transaction::diff(&before, &latest, &[]).unwrap(),
        )
        .unwrap(),
    );
    let child = Machine::complete_intent(&mut remote, &device).unwrap();
    let previous = crate::sync::protocol::canonical(vault.sync_state().unwrap()).unwrap();
    let file = std::fs::read(&path).unwrap();
    std::fs::create_dir(sibling(&path, "tmp")).unwrap();
    let partial = || Download {
        resume: None,
        bad_copies: Vec::new(),
        rejected: Vec::new(),
        objects: vec![(child, remote.objects[&child].0.clone())],
        incomplete: true,
    };
    assert!(vault.receive_sync(partial()).is_err());
    assert_eq!(
        crate::sync::protocol::canonical(vault.sync_state().unwrap()).unwrap(),
        previous
    );
    assert_eq!(std::fs::read(&path).unwrap(), file);
    assert_eq!(vault.entries[0].title, "Readable baseline");
    std::fs::remove_dir(sibling(&path, "tmp")).unwrap();
    vault.receive_sync(partial()).unwrap();
    assert!(vault.sync_state().unwrap().objects.contains_key(&child));
    assert_eq!(vault.entries[0].title, "Readable baseline");
    vault
        .receive_sync(Download {
            resume: None,
            bad_copies: Vec::new(),
            rejected: Vec::new(),
            objects: remote
                .objects
                .into_iter()
                .map(|(hash, bytes)| (hash, bytes.0))
                .collect(),
            incomplete: false,
        })
        .unwrap();
    assert_eq!(vault.entries[0].title, "Delayed child");
}

#[test]
fn missing_genesis_commit_failure_restores_the_empty_join_journal() {
    let directory = tempfile::tempdir().unwrap();
    let mut owner = profile_vault(&directory.path().join("owner.lbx"), "Alice");
    let path = directory.path().join("member.lbx");
    let mut member = profile_vault(&path, "Bob");
    admit(&mut owner, &mut member, Role::Editor);
    let state = owner.sync_state().unwrap();
    let successor = state
        .objects
        .iter()
        .find(|(hash, _)| **hash != state.genesis)
        .map(|(hash, bytes)| (*hash, bytes.0.clone()))
        .unwrap();
    member
        .join_space(owner.space_descriptor().unwrap())
        .unwrap();
    let previous = crate::sync::protocol::canonical(member.sync_state().unwrap()).unwrap();
    std::fs::create_dir(sibling(&path, "tmp")).unwrap();
    assert!(
        member
            .receive_sync(Download {
                resume: None,
                bad_copies: Vec::new(),
                rejected: Vec::new(),
                objects: vec![successor],
                incomplete: true
            })
            .is_err()
    );
    assert_eq!(
        crate::sync::protocol::canonical(member.sync_state().unwrap()).unwrap(),
        previous
    );
    assert!(member.entries.is_empty());
    std::fs::remove_dir(sibling(&path, "tmp")).unwrap();
    member.receive_sync(delivery(&owner)).unwrap();
    assert!(member.sync_replay().unwrap().unwrap().ready);
}

#[derive(Default)]
struct ExchangeProbe {
    reads: usize,
    writes: usize,
}

impl crate::sync::transport::Storage for ExchangeProbe {
    fn list(
        &mut self,
        _: crate::sync::protocol::Hash,
        _: Option<&str>,
    ) -> crate::sync::transport::Result<crate::sync::transport::Page> {
        self.reads += 1;
        Ok(crate::sync::transport::Page {
            objects: vec![],
            next: None,
        })
    }
    fn get(
        &mut self,
        _: crate::sync::protocol::Hash,
        _: crate::sync::protocol::Hash,
    ) -> crate::sync::transport::Result<Vec<u8>> {
        Err(crate::sync::transport::TransportError::NotFound)
    }
    fn put(
        &mut self,
        _: crate::sync::protocol::Hash,
        _: crate::sync::protocol::Hash,
        _: &[u8],
    ) -> crate::sync::transport::Result<()> {
        self.writes += 1;
        Ok(())
    }
}

#[test]
fn failed_revocation_commit_blocks_old_epoch_publication_until_retry() {
    let directory = tempfile::tempdir().unwrap();
    let mut owner = profile_vault(&directory.path().join("owner.lbx"), "Alice");
    let path = directory.path().join("member.lbx");
    let mut member = profile_vault(&path, "Bob");
    share(&mut owner, &mut member, Role::Editor);
    member.receive_sync(delivery(&owner)).unwrap();
    member.entries_mut().push(entry("Late offline edit"));
    member.save_changes().unwrap();
    let old_outbox = member.sync_state().unwrap().outbox.clone();
    owner
        .set_space_members(vec![(owner.device_certificate().unwrap(), Role::Owner)])
        .unwrap();
    std::fs::create_dir(sibling(&path, "tmp")).unwrap();
    assert!(member.receive_sync(delivery(&owner)).is_err());
    assert!(member.has_pending_exchange());
    assert_eq!(member.sync_state().unwrap().outbox, old_outbox);
    assert_eq!(member.entries[0].title, "Late offline edit");
    assert!(matches!(
        member.sync_replay_state(),
        Err(VaultError::PendingSyncCommit)
    ));
    assert!(matches!(
        member.sync_replay(),
        Err(VaultError::PendingSyncCommit)
    ));
    for record in [None, Some(member.entries[0].id.as_str())] {
        let selected = member.record_history_for(record);
        assert!(matches!(selected, Err(VaultError::PendingSyncCommit)));
    }
    assert!(matches!(
        member.save_changes(),
        Err(VaultError::PendingSyncCommit)
    ));
    assert!(matches!(member.save(), Err(VaultError::PendingSyncCommit)));
    let mut provider = ExchangeProbe::default();
    assert!(member.synchronize(&mut provider).is_err());
    assert_eq!((provider.reads, provider.writes), (0, 0));
    std::fs::remove_dir(sibling(&path, "tmp")).unwrap();
    member.recover_exchange().unwrap();
    assert!(!member.has_pending_exchange());
    assert!(member.sync_replay().unwrap().unwrap().role.is_none());
    assert!(member.synchronize(&mut provider).is_err());
    assert_eq!(provider.writes, 0);
    assert_eq!(member.entries[0].title, "Late offline edit");
}

#[test]
fn failed_acknowledgement_restores_receipts_and_exchange_time() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.lbx");
    let mut vault = profile_vault(&path, "Alice");
    vault
        .upsert_entry(entry("Still pending after a partial receipt"))
        .unwrap();
    let outbox = vault.sync_state().unwrap().outbox.clone();
    let acknowledged = *outbox.first().unwrap();
    let unknown = crate::sync::protocol::Hash([99; 32]);
    assert!(!outbox.contains(&unknown));
    let hashes = [acknowledged, acknowledged, unknown];
    std::fs::create_dir(sibling(&path, "tmp")).unwrap();
    assert!(vault.acknowledge_sync(&hashes, true).is_err());
    assert_eq!(vault.sync_state().unwrap().outbox, outbox);
    assert!(vault.sync_state().unwrap().last_exchange.is_none());
    std::fs::remove_dir(sibling(&path, "tmp")).unwrap();
    let mut retained = outbox;
    retained.remove(&acknowledged);
    assert!(!retained.is_empty());
    vault.acknowledge_sync(&hashes, false).unwrap();
    assert_eq!(vault.sync_state().unwrap().outbox, retained);
    assert!(vault.sync_state().unwrap().last_exchange.is_none());

    // Repeated and unknown receipts remove nothing, including on a failed save.
    std::fs::create_dir(sibling(&path, "tmp")).unwrap();
    assert!(vault.acknowledge_sync(&hashes, true).is_err());
    assert_eq!(vault.sync_state().unwrap().outbox, retained);
    assert!(vault.sync_state().unwrap().last_exchange.is_none());
    std::fs::remove_dir(sibling(&path, "tmp")).unwrap();
    let remaining: Vec<_> = retained.into_iter().collect();
    vault.acknowledge_sync(&remaining, true).unwrap();
    assert!(vault.sync_state().unwrap().outbox.is_empty());
    assert!(vault.sync_state().unwrap().last_exchange.is_some());
}

#[test]
fn plain_shared_saves_reject_payload_order_and_length_changes() {
    use crate::records::entry::{Totp, TotpAlgorithm};
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("projection-guard.lbx");
    let mut vault = profile_vault(&path, "Alice");
    let folders = [
        Folder::new("First".into(), None),
        Folder::new("Second".into(), None),
    ];
    let mut entries = [entry("First"), entry("Second")];
    for entry in &mut entries {
        entry.totp = Some(Totp {
            secret: "JBSWY3DPEHPK3PXP".into(),
            algorithm: TotpAlgorithm::Sha1,
            digits: 6,
            period: 30,
        });
        entry
            .add_attachment("payload.bin".into(), vec![0, 255, 42])
            .unwrap();
    }
    vault.append_records(&folders, &entries).unwrap();
    let saved_entries = vault.entries().to_vec();
    let saved_folders = vault.folders().to_vec();
    let objects = vault.sync_state().unwrap().objects.clone();
    let before = fs::read(&path).unwrap();
    type Change = (&'static str, fn(&mut Vault));
    let cases: [Change; 11] = [
        ("password", |v| v.entries_mut()[0].password.push('!')),
        ("attachment", |v| {
            v.entries_mut()[0].attachments[0].data[0] = 9
        }),
        ("TOTP", |v| {
            v.entries_mut()[0].totp.as_mut().unwrap().secret = "KRSXG5DSNFXGOIDB".into()
        }),
        ("entry order", |v| v.entries_mut().reverse()),
        ("missing entry", |v| {
            v.entries_mut().pop();
        }),
        ("extra entry", |v| v.entries_mut().push(entry("Extra"))),
        ("folder name", |v| v.folders_mut()[0].name.push('!')),
        ("folder parent", |v| {
            let parent = v.folders[1].id.clone();
            v.folders_mut()[0].parent_id = Some(parent);
        }),
        ("folder order", |v| v.folders_mut().reverse()),
        ("missing folder", |v| {
            v.folders_mut().pop();
        }),
        ("extra folder", |v| {
            v.folders_mut().push(Folder::new("Extra".into(), None))
        }),
    ];
    for (name, change) in cases {
        vault.entries = saved_entries.clone().into();
        vault.folders = saved_folders.clone().into();
        change(&mut vault);
        assert!(
            matches!(
                vault.save(),
                Err(VaultError::Sync(
                    crate::sync::protocol::Error::InvalidTransaction
                ))
            ),
            "{name}"
        );
        assert_eq!(fs::read(&path).unwrap(), before, "{name}");
        assert_eq!(vault.sync_state().unwrap().objects, objects, "{name}");
    }
    vault.entries = saved_entries.clone().into();
    vault.folders = saved_folders.clone().into();
    vault.save().unwrap();
    assert_eq!(vault.sync_state().unwrap().objects, objects);
    drop(vault);
    let reopened = Vault::open(&path, &SecretString::from("master".to_owned())).unwrap();
    assert_eq!(reopened.entries(), saved_entries);
    assert_eq!(reopened.folders(), saved_folders);
}

#[test]
fn shared_history_attributes_signer_and_restores_deleted_record() {
    let dir = tempfile::tempdir().unwrap();
    let mut vault = profile_vault(&dir.path().join("history.lbx"), "Alice");
    let original = entry("History");
    vault.entries_mut().push(original.clone());
    vault.save_changes().unwrap();
    vault.entries_mut()[0].password = "updated fictional password".into();
    vault.save_changes().unwrap();
    let updated = vault.entries_mut().remove(0);
    vault.save_changes().unwrap();
    let history = vault.record_history().unwrap();
    assert_eq!(history.len(), 3);
    assert_eq!(history[1].before, vec![original]);
    assert_eq!(history[1].after.as_ref(), Some(&updated));
    let certificate = vault.device_certificate().unwrap();
    assert_eq!(history[1].actor, certificate.body.user.to_string());
    assert_eq!(history[1].device, certificate.body.device.to_string());
    assert!(history.iter().all(|change| change.at.is_some()));
    assert_eq!(vault.trash().unwrap(), vec![updated.clone()]);
    vault.restore_record(&updated.id).unwrap();
    assert_eq!(vault.entries(), &[updated]);
    assert_eq!(vault.record_history().unwrap()[3].action, "Restore");
    assert!(vault.trash().unwrap().is_empty());
}

#[cfg(unix)]
#[test]
fn an_error_after_the_rename_keeps_the_written_join() {
    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::tempdir().unwrap();
    let mut owner = profile_vault(&directory.path().join("owner.lbx"), "Alice");
    let path = directory.path().join("member.lbx");
    let mut member = profile_vault(&path, "Bob");
    admit(&mut owner, &mut member, Role::Editor);
    let descriptor = owner.space_descriptor().unwrap();
    // Without read access the rename succeeds but the directory sync fails.
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o300)).unwrap();
    let result = member.join_space(descriptor.clone());
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(matches!(result, Err(VaultError::Io(_))));
    assert!(member.space_descriptor() == Some(descriptor.clone()));
    member.receive_sync(delivery(&owner)).unwrap();
    drop(member);
    let reopened = Vault::open(&path, &SecretString::from("master".to_owned())).unwrap();
    assert!(reopened.space_descriptor() == Some(descriptor));
    assert!(reopened.sync_replay().unwrap().unwrap().ready);
}
