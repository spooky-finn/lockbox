use crate::vault::{
    file::sibling,
    format::{VERSION, cipher},
    *,
};
use chacha20poly1305::{
    XNonce,
    aead::{Aead, Payload},
};

/// Cheap Argon2id settings: the tests check the format, not the cost.
const FAST: KdfParams = KdfParams {
    memory_kib: 8 * 1024,
    passes: 1,
    lanes: 1,
};

fn password(value: &str) -> SecretString {
    SecretString::from(value.to_owned())
}

#[test]
fn password_keys_match_argon2_0_5_3_before_dependency_upgrade() {
    // Captured with argon2 0.5.3 + HKDF-SHA256 before upgrading. A same-version
    // save/open round trip alone cannot catch an incompatible KDF change.
    for (lanes, expected_key, expected_check) in [
        (
            1,
            "333be2141ae47c1844ec9c9cffcf8f10fd0874b0a30660ba0b3e85a946606926",
            "078971b25401890d289ff77e3ebcac23b93f2a56fc3feae1d15c1b236ea22195",
        ),
        (
            2,
            "46adf9df318404d83f10e27c592914c93c30ea92fb75191087334e0b661a77cf",
            "1daddb1dec5820ca916153c35cf70d06f81d72d118e121e25e627090349d5199",
        ),
    ] {
        let (key, check) = format::derive(
            &password("legacy password"),
            &[0x42; 16],
            KdfParams { lanes, ..FAST },
        )
        .unwrap();
        assert_eq!(crate::sync::identity::hex(key.as_ref()), expected_key);
        assert_eq!(crate::sync::identity::hex(&check), expected_check);
    }
}

fn sample_entry() -> Entry {
    let mut entry = Entry::new();
    entry.title = "GitLab".into();
    entry.username = "a8ee".into();
    entry.password = "correct horse battery staple".into();
    entry.url = "https://gitlab.example".into();
    entry.notes = "work".into();
    entry.totp = Some(crate::records::entry::Totp {
        secret: "JBSWY3DPEHPK3PXP".into(),
        algorithm: crate::records::entry::TotpAlgorithm::Sha1,
        digits: 6,
        period: 30,
    });
    entry
}

fn new_vault(dir: &tempfile::TempDir) -> (PathBuf, Vault) {
    let path = dir.path().join("test.lbx");
    let mut vault = Vault::create(&path, &password("master"), FAST).unwrap();
    vault.entries_mut().push(sample_entry());
    vault.save().unwrap();
    (path, vault)
}

fn flip_byte(path: &Path, offset: usize) {
    let mut data = fs::read(path).unwrap();
    data[offset] ^= 0x01;
    fs::write(path, data).unwrap();
}

#[test]
fn saved_entries_open_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let (path, vault) = new_vault(&dir);
    let expected = vault.entries.clone();
    // The writer holds the file lock until it closes.
    drop(vault);
    let opened = Vault::open(&path, &password("master")).unwrap();
    assert_eq!(opened.entries, expected);
    assert_eq!(opened.kdf, FAST);
}

#[test]
fn sync_snapshot_preserves_the_displayed_entry_without_copying_attachment_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = new_vault(&dir);
    let folder = Folder::new("Shared display folder".into(), None);
    vault.save_folder(folder.clone()).unwrap();
    let mut entry = vault.entries()[0].clone();
    entry.folder_id = Some(folder.id.clone());
    entry
        .add_attachment("fixture".into(), vec![1; 1024])
        .unwrap();
    vault.upsert_entry(entry.clone()).unwrap();

    let snapshot = vault.sync_snapshot();
    assert_eq!(snapshot.entries()[0], entry);
    assert!(std::ptr::eq(&snapshot.entries()[0], &vault.entries()[0]));
    assert!(std::ptr::eq(&snapshot.folders()[0], &vault.folders()[0]));
    assert!(matches!(snapshot.save(), Err(VaultError::ProfileInUse)));

    entry.title = "Changed on the writer".into();
    vault.upsert_entry(entry).unwrap();
    assert_eq!(snapshot.entries()[0].title, "GitLab");
    assert_eq!(vault.entries()[0].title, "Changed on the writer");

    drop(vault);
    assert!(Vault::open(path, &password("master")).is_ok());
}

#[test]
fn local_icon_persists_inside_the_vault_and_can_be_cleared() {
    use crate::sync::protocol::{Blob, SpaceGlyph, SpaceIcon};
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = new_vault(&dir);
    assert!(
        vault
            .set_icon(Some(SpaceIcon::Image(Blob(vec![0]))))
            .is_err()
    );
    let icon = SpaceIcon::Glyph(SpaceGlyph::Key);
    vault.set_icon(Some(icon.clone())).unwrap();
    assert_eq!(vault.editor_snapshot().icon(), Some(&icon));
    drop(vault);

    let mut vault = Vault::open(&path, &password("master")).unwrap();
    assert_eq!(vault.icon(), Some(&icon));
    vault.set_icon(None).unwrap();
    drop(vault);
    assert!(
        Vault::open(path, &password("master"))
            .unwrap()
            .icon()
            .is_none()
    );
}

#[test]
fn vaults_written_before_folders_open_without_migration() {
    let dir = tempfile::tempdir().unwrap();
    let (path, vault) = new_vault(&dir);
    let legacy = serde_json::json!({"entries": [{
        "id": "legacy-id", "title": "Legacy", "username": "alice",
        "password": "preserved", "url": "", "notes": "", "totp": null
    }]});
    let nonce = [3u8; NONCE_LEN];
    let mut header = Header::encode(
        vault.kdf,
        &vault.salt,
        &vault.check,
        vault.profile.as_ref().is_some(),
        &nonce,
    );
    header[4..6].copy_from_slice(&1u16.to_le_bytes());
    let plaintext = Zeroizing::new(serde_json::to_vec(&legacy).unwrap());
    let encrypted = cipher(&vault.key)
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &plaintext,
                aad: &header,
            },
        )
        .unwrap();
    let mut data = header.to_vec();
    data.extend(encrypted);
    fs::write(&path, data).unwrap();
    drop(vault);
    let opened = Vault::open(&path, &password("master")).unwrap();
    assert!(opened.folders.is_empty());
    assert!(opened.entries[0].folder_id.is_none());
    assert_eq!(opened.entries[0].password, "preserved");
    opened.save().unwrap();
    let upgraded = fs::read(&path).unwrap();
    assert_eq!(u16::from_le_bytes([upgraded[4], upgraded[5]]), VERSION);
    let (key, entries) = (opened.export_key(), opened.entries.clone());
    drop(opened);
    assert_eq!(Vault::open_with_key(&path, &key).unwrap().entries, entries);
}

#[test]
fn saved_bytes_match_the_plain_serde_json_encoding() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = new_vault(&dir);
    vault.entries_mut()[0].notes = "fictional note 雪🗝\n\"\\ ".repeat(512);
    vault.save().unwrap();
    let data = fs::read(&path).unwrap();
    let (header, ciphertext) = data.split_at(Header::parse(&data).unwrap().len());
    let contents = decrypt(&data, &vault.key).unwrap();
    let plaintext = Zeroizing::new(
        serde_json::to_vec(&ContentsRef {
            entries: &contents.entries,
            history: [&contents.history, &[], &[]],
            folders: &contents.folders,
            local_icon: contents.local_icon.as_ref(),
            profile: contents.profile.as_ref(),
            generation: contents.generation,
        })
        .unwrap(),
    );
    let expected = cipher(&vault.key)
        .encrypt(
            XNonce::from_slice(&header[66..HEADER_LEN]),
            Payload {
                msg: &plaintext,
                aad: header,
            },
        )
        .unwrap();
    assert_eq!(ciphertext, expected);
}

#[test]
fn wrong_password_is_reported_as_such() {
    let dir = tempfile::tempdir().unwrap();
    let (path, _) = new_vault(&dir);
    assert!(matches!(
        Vault::open(&path, &password("Master")),
        Err(VaultError::WrongPassword)
    ));
}

#[test]
fn damaged_ciphertext_or_nonce_is_reported_as_corruption() {
    for offset in [HEADER_LEN + 3, 70] {
        let dir = tempfile::tempdir().unwrap();
        let (path, _) = new_vault(&dir);
        flip_byte(&path, offset);
        assert!(matches!(
            Vault::open(&path, &password("master")),
            Err(VaultError::Corrupted)
        ));
    }
}

#[test]
fn changed_salt_or_check_value_never_opens() {
    for offset in [20, 40] {
        let dir = tempfile::tempdir().unwrap();
        let (path, _) = new_vault(&dir);
        flip_byte(&path, offset);
        assert!(Vault::open(&path, &password("master")).is_err());
    }
}

#[test]
fn foreign_or_truncated_files_are_not_vaults() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("other.lbx");
    fs::write(&path, b"not a vault").unwrap();
    assert!(matches!(
        Vault::open(&path, &password("master")),
        Err(VaultError::NotAVault)
    ));
    let (path, _) = new_vault(&dir);
    flip_byte(&path, 0);
    assert!(matches!(
        Vault::open(&path, &password("master")),
        Err(VaultError::NotAVault)
    ));
}

#[test]
fn oversized_kdf_params_are_rejected_before_hashing() {
    let dir = tempfile::tempdir().unwrap();
    let (path, _) = new_vault(&dir);
    let mut data = fs::read(&path).unwrap();
    data[6..10].copy_from_slice(&u32::MAX.to_le_bytes());
    fs::write(&path, data).unwrap();
    assert!(matches!(
        Vault::open(&path, &password("master")),
        Err(VaultError::InvalidKdfParams)
    ));
}

#[test]
fn kdf_limits_bound_both_memory_and_total_work() {
    assert!(KdfParams::default().validate().is_ok());
    for (memory_kib, passes) in [
        (4 * 1024 * 1024, 20),
        (512 * 1024, 3),
        (256 * 1024, 6),
        (8192, 20),
    ] {
        assert!(
            KdfParams {
                memory_kib,
                passes,
                lanes: 1
            }
            .validate()
            .is_err()
        );
    }
    assert!(
        KdfParams {
            memory_kib: 512 * 1024,
            passes: 1,
            lanes: 1
        }
        .validate()
        .is_ok()
    );
}

#[test]
fn truncated_ciphertext_is_rejected_before_password_derivation() {
    let dir = tempfile::tempdir().unwrap();
    let (path, vault) = new_vault(&dir);
    drop(vault);
    let data = fs::read(&path).unwrap();
    fs::write(&path, &data[..HEADER_LEN + 15]).unwrap();
    assert!(matches!(
        Vault::open(&path, &password("wrong")),
        Err(VaultError::NotAVault)
    ));
    assert!(matches!(
        Vault::read_records(&path, &password("wrong")),
        Err(VaultError::NotAVault)
    ));
}

#[test]
fn oversized_sparse_files_and_nonregular_inputs_are_rejected_before_reading() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("oversized.lbx");
    fs::File::create(&path)
        .unwrap()
        .set_len(super::file::MAX_VAULT_BYTES as u64 + 1)
        .unwrap();
    assert!(matches!(
        Vault::peek_id(&path),
        Err(VaultError::ResourceLimit)
    ));
    assert!(matches!(
        Vault::read_records(&path, &password("master")),
        Err(VaultError::ResourceLimit)
    ));
    assert!(matches!(
        Vault::open(&path, &password("master")),
        Err(VaultError::ResourceLimit)
    ));
    assert!(matches!(
        Vault::open(dir.path(), &password("master")),
        Err(VaultError::NotAVault)
    ));
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let fifo = dir.path().join("fifo.lbx");
        let name = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert!(matches!(
            Vault::open(&fifo, &password("master")),
            Err(VaultError::NotAVault)
        ));
    }
}

#[test]
fn every_save_uses_a_new_nonce() {
    let dir = tempfile::tempdir().unwrap();
    let (path, vault) = new_vault(&dir);
    let first = fs::read(&path).unwrap();
    vault.save().unwrap();
    let second = fs::read(&path).unwrap();
    assert_ne!(first[66..HEADER_LEN], second[66..HEADER_LEN]);
    assert_ne!(first[HEADER_LEN..], second[HEADER_LEN..]);
}

#[test]
fn previous_version_is_kept_as_backup() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = new_vault(&dir);
    vault.entries_mut().clear();
    vault.save().unwrap();
    let backup = Vault::open(sibling(&path, "bak"), &password("master")).unwrap();
    assert_eq!(backup.entries.len(), 1);
    drop(vault);
    assert!(
        Vault::open(&path, &password("master"))
            .unwrap()
            .entries
            .is_empty()
    );
    assert!(!sibling(&path, "tmp").exists());
}

#[test]
fn local_vault_deletion_removes_payloads_under_writer_lease() {
    let dir = tempfile::tempdir().unwrap();
    let (path, vault) = new_vault(&dir);
    let backup = sibling(&path, "bak");
    let temporary = sibling(&path, "tmp");
    let backup_temporary = sibling(&path, "bak.tmp");

    // A failed sidecar removal leaves the primary vault available for retry.
    fs::create_dir(&temporary).unwrap();
    assert!(vault.delete_local_files().is_err());
    assert!(path.is_file());
    assert!(backup.is_file());
    fs::remove_dir(&temporary).unwrap();

    fs::write(&temporary, b"staged vault").unwrap();
    fs::write(&backup_temporary, b"staged backup").unwrap();
    assert!(vault.delete_local_files().unwrap().is_none());
    for deleted in [&path, &backup, &temporary, &backup_temporary] {
        assert!(!deleted.exists());
    }
    assert!(matches!(
        crate::vault::file::lock_profile(&path),
        Err(VaultError::ProfileInUse)
    ));
    drop(vault);
    assert!(crate::vault::file::lock_profile(&path).is_ok());
}

#[test]
fn local_vault_rename_moves_ciphertext_backup_and_lease() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = new_vault(&dir);
    let backup = sibling(&path, "bak");
    let expected = fs::read(&path).unwrap();
    let expected_backup = fs::read(&backup).unwrap();
    let id = vault.id();
    let destination = dir.path().join("Personal vault.lbx");
    let destination_backup = sibling(&destination, "bak");

    assert!(matches!(
        vault.rename_local("../escape"),
        Err(VaultError::InvalidVaultFilename)
    ));
    for collision in [&destination, &destination_backup] {
        fs::write(collision, b"existing").unwrap();
        assert!(matches!(
            vault.rename_local("Personal vault"),
            Err(VaultError::AlreadyExists(_))
        ));
        assert_eq!(fs::read(collision).unwrap(), b"existing");
        assert_eq!(vault.path(), path);
        assert_eq!(fs::read(&backup).unwrap(), expected_backup);
        fs::remove_file(collision).unwrap();
    }

    assert!(vault.rename_local("Personal vault.lbx").unwrap().is_none());
    assert_eq!(vault.path(), destination);
    assert!(!path.exists());
    assert!(!backup.exists());
    assert_eq!(fs::read(&destination).unwrap(), expected);
    assert_eq!(fs::read(&destination_backup).unwrap(), expected_backup);
    assert_eq!(Vault::peek_id(&destination).unwrap(), id);
    assert!(matches!(
        Vault::open(&destination, &password("master")),
        Err(VaultError::ProfileInUse)
    ));

    vault.save().unwrap();
    drop(vault);
    assert!(!path.exists());
    let reopened = Vault::open(&destination, &password("master")).unwrap();
    assert_eq!(reopened.id(), id);
    assert_eq!(reopened.entries[0].title, sample_entry().title);
}

#[test]
fn create_never_overwrites_an_existing_file() {
    let dir = tempfile::tempdir().unwrap();
    let (path, _) = new_vault(&dir);
    assert!(matches!(
        Vault::create(&path, &password("other"), FAST),
        Err(VaultError::AlreadyExists(_))
    ));
    assert_eq!(
        Vault::open(&path, &password("master"))
            .unwrap()
            .entries
            .len(),
        1
    );
}

#[test]
fn exported_key_opens_the_vault_without_the_password() {
    let dir = tempfile::tempdir().unwrap();
    let (path, vault) = new_vault(&dir);
    let key = vault.export_key();
    let expected = vault.entries.clone();
    drop(vault);
    let opened = Vault::open_with_key(&path, &key).unwrap();
    assert_eq!(opened.entries, expected);
    // A vault opened by key saves a file the password still opens.
    opened.save().unwrap();
    drop(opened);
    assert_eq!(
        Vault::open(&path, &password("master"))
            .unwrap()
            .entries
            .len(),
        1
    );
}

#[test]
fn foreign_key_is_reported_as_a_mismatch() {
    let dir = tempfile::tempdir().unwrap();
    let (path, _) = new_vault(&dir);
    assert!(matches!(
        Vault::open_with_key(&path, &[7u8; 32]),
        Err(VaultError::KeyMismatch)
    ));
}

#[test]
fn id_is_readable_without_the_password_and_survives_saves() {
    let dir = tempfile::tempdir().unwrap();
    let (path, vault) = new_vault(&dir);
    assert_eq!(Vault::peek_id(&path).unwrap(), vault.id());
    vault.save().unwrap();
    assert_eq!(Vault::peek_id(&path).unwrap(), vault.id());
    let other = Vault::create(dir.path().join("other.lbx"), &password("master"), FAST).unwrap();
    assert_ne!(other.id(), vault.id());
}

#[cfg(unix)]
#[test]
fn vault_file_is_private_to_the_owner() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let (path, _) = new_vault(&dir);
    let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

#[test]
fn attachments_are_encrypted_locally_and_survive_reopen_and_removal() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = new_vault(&dir);
    let contents = b"private attachment contents \x00\xff";
    vault.entries_mut()[0]
        .add_attachment("private-document.bin".into(), contents.to_vec())
        .unwrap();
    vault.save().unwrap();
    let bytes = fs::read(&path).unwrap();
    for marker in [
        b"private-document.bin".as_slice(),
        contents.as_slice(),
        b"cHJpdmF0ZSBhdHRhY2htZW50".as_slice(),
    ] {
        assert!(!bytes.windows(marker.len()).any(|w| w == marker));
    }
    drop(vault);
    let mut vault = Vault::open(&path, &password("master")).unwrap();
    assert_eq!(vault.entries[0].attachments[0].data, contents);
    vault.entries_mut()[0].attachments.clear();
    vault.save().unwrap();
    drop(vault);
    assert!(
        Vault::open(&path, &password("master")).unwrap().entries[0]
            .attachments
            .is_empty()
    );
}

#[test]
fn history_and_trash_survive_reopen_and_restore_full_record() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = new_vault(&dir);
    let original = vault.entries[0].clone();
    vault.entries_mut()[0].password = "changed fictional password".into();
    vault.entries_mut()[0]
        .add_attachment("example.txt".into(), b"fictional file".to_vec())
        .unwrap();
    vault.save_changes().unwrap();
    let updated = vault.entries[0].clone();
    vault.entries_mut().clear();
    vault.save_changes().unwrap();
    drop(vault);
    let mut vault = Vault::open(&path, &password("master")).unwrap();
    let history = vault.record_history().unwrap();
    assert_eq!(history.len(), 3);
    assert_eq!(history[1].before[0], original);
    assert_eq!(history[1].after.as_ref(), Some(&updated));
    assert_eq!(vault.trash().unwrap(), vec![updated.clone()]);
    vault.restore_record(&updated.id).unwrap();
    assert!(vault.trash().unwrap().is_empty());
    assert_eq!(vault.entries(), std::slice::from_ref(&updated));
    drop(vault);
    let vault = Vault::open(&path, &password("master")).unwrap();
    assert_eq!(vault.entries(), &[updated]);
    assert_eq!(vault.record_history().unwrap()[3].action, "Restore");
    let encrypted = fs::read(path).unwrap();
    assert!(
        !encrypted
            .windows(original.password.len())
            .any(|w| w == original.password.as_bytes())
    );
}

#[test]
fn failed_save_does_not_append_history_or_lose_trash() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = new_vault(&dir);
    let folder = Folder::new("Removed folder".into(), None);
    vault.save_folder(folder.clone()).unwrap();
    vault.entries_mut()[0].folder_id = Some(folder.id.clone());
    vault.entries_mut()[0]
        .add_attachment("restore.bin".into(), vec![0, 255, 42])
        .unwrap();
    let mut other = sample_entry();
    other.title = "Keep in trash".into();
    other
        .add_attachment("keep.bin".into(), vec![3, 2, 1])
        .unwrap();
    vault.upsert_entry(other.clone()).unwrap();
    let mut entry = vault.entries[0].clone();
    vault.entries_mut().clear();
    vault.save_changes().unwrap();
    vault.delete_folder(&folder.id).unwrap();
    let count = vault.record_history().unwrap().len();
    let trash = vault.trash().unwrap();
    let before = fs::read(&path).unwrap();
    vault.path = dir.path().join("missing").join("vault.lbx");
    assert!(vault.restore_record(&entry.id).is_err());
    assert!(matches!(
        vault.restore_record("absent"),
        Err(VaultError::Corrupted)
    ));
    assert!(vault.entries.is_empty());
    assert_eq!(vault.record_history().unwrap().len(), count);
    assert_eq!(vault.trash().unwrap(), trash);
    assert_eq!(fs::read(&path).unwrap(), before);
    vault.path = path.clone();
    vault.restore_record(&entry.id).unwrap();
    entry.folder_id = None;
    assert_eq!(vault.entries(), std::slice::from_ref(&entry));
    assert_eq!(
        vault.trash().unwrap().as_slice(),
        std::slice::from_ref(&other)
    );
    assert_eq!(vault.record_history().unwrap().len(), count + 1);
    drop(vault);
    let reopened = Vault::open(&path, &password("master")).unwrap();
    assert_eq!(reopened.entries(), &[entry]);
    assert_eq!(reopened.trash().unwrap(), [other]);
}

#[test]
fn unchanged_save_does_not_add_revision() {
    let dir = tempfile::tempdir().unwrap();
    let (_, vault) = new_vault(&dir);
    vault.save().unwrap();
    assert_eq!(vault.record_history().unwrap().len(), 1);
}

#[test]
fn a_local_vault_cannot_be_open_twice() {
    let dir = tempfile::tempdir().unwrap();
    let (path, vault) = new_vault(&dir);
    // Another window would otherwise overwrite this session's saves.
    assert!(matches!(
        Vault::open(&path, &password("master")),
        Err(VaultError::ProfileInUse)
    ));
    assert!(matches!(
        Vault::open_with_key(&path, &vault.export_key()),
        Err(VaultError::ProfileInUse)
    ));
    // Importing only reads the file and needs no lock.
    assert_eq!(
        Vault::read_records(&path, &password("master"))
            .unwrap()
            .entries,
        vault.entries()
    );
    drop(vault);
    assert!(Vault::open(&path, &password("master")).is_ok());
}

/// Saving through a symlink must update its target and keep the link, or the
/// lock detaches from the file and a second window can open it too.
#[cfg(unix)]
#[test]
fn saving_a_symlinked_vault_keeps_the_link_and_the_lock() {
    let dir = tempfile::tempdir().unwrap();
    let (target, vault) = new_vault(&dir);
    drop(vault);
    let link = dir.path().join("link.lbx");
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let mut vault = Vault::open(&link, &password("master")).unwrap();
    let mut entry = sample_entry();
    entry.title = "Saved through the link".into();
    vault.entries_mut().push(entry.clone());
    vault.save().unwrap();

    assert_eq!(fs::read_link(&link).unwrap(), target);
    assert!(matches!(
        Vault::open(&link, &password("master")),
        Err(VaultError::ProfileInUse)
    ));
    drop(vault);
    let reopened = Vault::open(&target, &password("master")).unwrap();
    assert!(reopened.entries().iter().any(|e| e.title == entry.title));
}

/// Creation never replaces whatever occupies the path by the time it writes.
/// A dangling symlink passes the early existence check, like a file that
/// appears during key derivation, and must still be left untouched.
#[cfg(unix)]
#[test]
fn creating_a_vault_never_replaces_what_appeared_at_its_path() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.lbx");
    let target = dir.path().join("elsewhere.lbx");
    std::os::unix::fs::symlink(&target, &path).unwrap();

    assert!(matches!(
        Vault::create(&path, &password("master"), FAST),
        Err(VaultError::AlreadyExists(_))
    ));
    assert_eq!(fs::read_link(&path).unwrap(), target);
    assert!(!target.exists());
}

#[cfg(unix)]
#[test]
fn an_error_after_the_rename_keeps_the_written_edit_for_later_saves() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let (path, mut vault) = new_vault(&dir);
    let mut first = sample_entry();
    first.title = "Written before directory sync".into();
    // Without read access the rename succeeds but the directory sync fails.
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o300)).unwrap();
    let result = vault.upsert_entry(first.clone());
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    assert!(matches!(result, Err(VaultError::Io(_))));
    assert!(vault.entries().contains(&first));
    let mut second = sample_entry();
    second.title = "Saved afterwards".into();
    vault.upsert_entry(second.clone()).unwrap();
    drop(vault);
    let opened = Vault::open(&path, &password("master")).unwrap();
    assert_eq!(opened.entries.len(), 3);
    assert!(opened.entries.contains(&first));
    assert!(opened.entries.contains(&second));
}
