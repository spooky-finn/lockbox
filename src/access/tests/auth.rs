use crate::{
    access::auth::{CreationStep, Locked, Mode, StorageKind, with_vault_extension},
    desktop::test_support::unlocked,
    platform::touchid::tests::FakeBiometrics,
    settings::config::Config,
};
use std::path::PathBuf;

#[test]
fn touch_id_is_offered_only_where_it_was_turned_on() {
    let dir = tempfile::tempdir().unwrap();
    let unlocked = unlocked(&dir);
    let path = unlocked.vault.path().to_path_buf();
    let mut config = Config::default();
    let fake = FakeBiometrics::default();

    let locked = Locked::new(Some(path.clone())).offer_touch_id(&config, &fake, true);
    assert!(locked.touch_id.is_none());
    assert!(!locked.auto_touch_id);

    config.touch_id.push(unlocked.vault.id());
    let locked = Locked::new(Some(path.clone())).offer_touch_id(&config, &fake, true);
    assert_eq!(locked.touch_id, Some(unlocked.vault.id()));
    assert!(locked.auto_touch_id);

    *fake.fingers.lock().unwrap() = None;
    let locked = Locked::new(Some(path)).offer_touch_id(&config, &fake, true);
    assert!(locked.touch_id.is_none(), "no sensor, no Touch ID button");
}

#[test]
fn expired_touch_id_key_is_deleted_before_any_prompt() {
    use crate::{desktop::time::unix_now, platform::touchid::Biometrics};
    let dir = tempfile::tempdir().unwrap();
    let unlocked = unlocked(&dir);
    let path = unlocked.vault.path().to_path_buf();
    let id = unlocked.vault.id();
    let fake = FakeBiometrics::default();
    fake.store(&id, b"envelope").unwrap();
    let mut config = Config {
        touch_id: vec![id.clone()],
        ..Config::default()
    };

    config.touch_id_saved_at.insert(id.clone(), unix_now());
    let locked = Locked::new(Some(path.clone())).offer_touch_id(&config, &fake, true);
    assert_eq!(locked.touch_id, Some(id.clone()));
    assert!(fake.items.lock().unwrap().contains_key(&id));

    config.touch_id_saved_at.insert(id.clone(), 0);
    let locked = Locked::new(Some(path)).offer_touch_id(&config, &fake, true);
    assert!(locked.touch_id.is_none());
    assert!(!locked.auto_touch_id);
    assert!(fake.items.lock().unwrap().is_empty());
    assert_eq!(fake.prompts.load(std::sync::atomic::Ordering::SeqCst), 0);
    let notice = locked.notice.unwrap();
    assert!(notice.starts_with("7 days have passed"));
    assert!(
        crate::settings::language::Language::Russian
            .message(&notice)
            .starts_with("прошло 7 дней")
    );
}

#[test]
fn remembered_file_that_disappeared_is_reported() {
    let locked = Locked::new(Some("/nonexistent/vault.lbx".into()));
    assert!(locked.error.unwrap().contains("File not found"));
}

#[test]
fn picked_files_get_the_vault_extension() {
    assert_eq!(
        with_vault_extension("/tmp/secrets".into()),
        PathBuf::from("/tmp/secrets.lbx")
    );
    assert_eq!(
        with_vault_extension("/tmp/vault.lbx".into()),
        PathBuf::from("/tmp/vault.lbx")
    );
}

#[test]
fn new_password_flows_preserve_error_order_and_count_unicode_characters() {
    let directory = tempfile::tempdir().unwrap();
    let minimum = "Passphrase: at least 12 characters";
    let phrase_error = crate::access::mnemonic::RecoveryPhrase::parse("")
        .err()
        .unwrap()
        .to_string();
    let short = "界".repeat(11);
    let enough = "界".repeat(12);
    for flow in ["create", "recover", "identity"] {
        for (password, repeat, expected) in [
            (
                "",
                "",
                if flow == "create" {
                    minimum
                } else {
                    "Enter passphrase"
                },
            ),
            (short.as_str(), "different", minimum),
            (enough.as_str(), "different", "Passphrases do not match"),
            (enough.as_str(), enough.as_str(), phrase_error.as_str()),
        ] {
            let path = directory.path().join("vault.lbx");
            let mut form = Locked::new(Some(path.clone()));
            if flow == "recover" {
                form.recovering = true;
            } else {
                form.mode = Mode::Create;
                form.storage_kind = Some(StorageKind::Local);
                form.creation_step = CreationStep::Password;
                if flow == "identity" {
                    form.creation_step = CreationStep::Identity;
                    form.identity_path = Some(directory.path().join("identity.key"));
                }
            }
            form.password.push_str(password);
            form.repeat.push_str(repeat);
            form.submit();
            assert_eq!(form.error.as_deref(), Some(expected), "{flow}");
            assert!(!form.busy());
            assert!(!path.exists());
            assert_eq!(form.password.as_str(), password);
            if flow == "create" {
                form.storage_kind = Some(StorageKind::Cloud);
                form.submit();
                assert_eq!(form.error.as_deref(), form.cloud.validate().err());
                assert!(!form.busy());
            }
        }
    }
}

#[test]
fn existing_vault_and_identity_unlock_accept_short_unconfirmed_passwords() {
    use crate::{
        access::mnemonic::RecoveryPhrase,
        vault::{KdfParams, identity::Identity},
    };
    use secrecy::SecretString;
    let directory = tempfile::tempdir().unwrap();
    let fixture = unlocked(&directory);
    let path = fixture.vault.path().to_path_buf();
    drop(fixture);
    let mut form = Locked::new(Some(path.clone()));
    form.password.push_str("master");
    form.submit();
    let opened = wait_for_opened(&mut form);
    assert!(opened.with_password);
    assert_eq!(opened.vault.path(), path);

    let path = directory.path().join("identity.key");
    let identity = Identity::from_phrase(&RecoveryPhrase::generate().unwrap());
    identity
        .save_new(
            &path,
            &SecretString::from("master".to_owned()),
            KdfParams {
                memory_kib: 8192,
                passes: 1,
                lanes: 1,
            },
        )
        .unwrap();
    let bytes = std::fs::read(&path).unwrap();
    let mut form = Locked::begin_join().with_identity_path(Some(path.clone()), None);
    form.password.push_str("master");
    form.submit();
    wait_for_identity(&mut form);
    assert!(form.error.is_none(), "{:?}", form.error);
    assert_eq!(
        form.identity.as_ref().unwrap().signing_key().to_bytes(),
        identity.signing_key().to_bytes()
    );
    assert_eq!(std::fs::read(path).unwrap(), bytes);
}

#[test]
fn creation_cannot_skip_key_setup_or_sync_selection() {
    let dir = tempfile::tempdir().unwrap();
    for kind in [None, Some(StorageKind::Cloud), Some(StorageKind::Local)] {
        let path = dir.path().join("cloud.lbx");
        let mut form = Locked::new(Some(path.clone()));
        form.mode = Mode::Create;
        form.storage_kind = kind;
        form.password.push_str("a long master password");
        form.repeat.push_str("a long master password");
        form.submit();
        assert!(form.pending.is_none());
        assert!(!path.exists());
    }
}

#[test]
fn key_setup_requires_valid_saved_words_and_preserves_them_across_sync_choices() {
    let dir = tempfile::tempdir().unwrap();
    let mut form = Locked::begin_create();
    let generated = zeroize::Zeroizing::new(form.recovery_words.to_string());
    assert!(crate::access::mnemonic::RecoveryPhrase::parse(&generated).is_ok());
    form.choose_local_path(dir.path().join("skipped"));
    assert!(form.path.is_none());
    form.continue_key_setup();
    assert!(form.creation_step == CreationStep::EncryptionKey);
    assert!(form.word_challenge.is_some());
    assert!(form.error.is_none());

    form.recovery_words.clear();
    form.recovery_words.push_str("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon");
    form.words_saved = true;
    form.continue_key_setup();
    assert!(form.creation_step == CreationStep::EncryptionKey);
    assert!(form.error.as_ref().unwrap().contains("valid mnemonic"));

    form.recovery_words.clear();
    form.recovery_words.push_str(&generated);
    form.show_recovery_words = true;
    form.continue_key_setup();
    assert!(form.creation_step == CreationStep::Sync);
    assert!(!form.show_recovery_words);
    form.choose_local_path(dir.path().join("chosen"));
    assert!(form.creation_step == CreationStep::Password);
    assert_eq!(form.path, Some(dir.path().join("chosen.lbx")));
    assert_eq!(form.recovery_words.as_str(), generated.as_str());
    form.password.push_str("local master password");
    form.repeat.push_str("local master password");
    assert!(form.validate_creation());
    form.edit_sync_setup();
    assert!(form.path.is_none());
    assert!(form.password.is_empty());
    assert!(form.repeat.is_empty());
    form.storage_kind = Some(StorageKind::Cloud);
    form.cloud.username = "Alice".into();
    form.cloud.space_name = "Team".into();
    form.cloud.base_url = "https://gateway.storjshare.io".into();
    form.cloud.bucket = "team-vault".into();
    form.cloud.access_key.push_str("test-access");
    form.cloud.secret_key.push_str("test-secret");
    form.continue_cloud();
    assert!(form.creation_step == CreationStep::Password);
    assert_eq!(form.recovery_words.as_str(), generated.as_str());
    assert!(form.words_saved);
    form.edit_recovery_key();
    assert!(form.creation_step == CreationStep::EncryptionKey);
    assert!(form.generate_recovery_words());
    assert!(!form.words_saved);
    form.continue_key_setup();
    assert!(form.creation_step == CreationStep::EncryptionKey);
}

#[test]
fn application_worker_creates_local_vault_with_the_confirmed_key() {
    use crate::{access::mnemonic::RecoveryPhrase, vault::Vault};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("local.lbx");
    let mut form = Locked::begin_create();
    let phrase = RecoveryPhrase::parse(&form.recovery_words).unwrap();
    form.words_saved = true;
    form.continue_key_setup();
    form.choose_local_path(path.clone());
    form.password.push_str("local master password");
    form.repeat.push_str("local master password");
    form.words_saved = false;
    form.submit();
    assert!(form.pending.is_none());
    assert!(!path.exists());
    form.words_saved = true;
    form.submit();
    assert!(form.error.is_none());
    let opened = wait_for_opened(&mut form);
    assert!(opened.vault.test_profile().is_none());
    drop(opened);
    let recovered = Vault::open_with_recovery_phrase(&path, &phrase).unwrap();
    assert!(recovered.test_profile().is_none());
    drop(recovered);

    let path = dir.path().join("local-from-identity.lbx");
    form.path = Some(path.clone());
    form.identity = Some(crate::vault::identity::Identity::from_phrase(&phrase));
    form.recovery_words.clear();
    form.password.push_str("local master password");
    form.repeat.push_str("local master password");
    form.submit();
    let opened = wait_for_opened(&mut form);
    assert!(opened.vault.test_profile().is_none());
    drop(opened);
    assert!(Vault::open_with_recovery_phrase(&path, &phrase).is_ok());
    assert_eq!(
        form.identity.as_ref().unwrap().signing_key().to_bytes(),
        phrase.signing_key().to_bytes()
    );
}

#[test]
fn identity_creation_requires_confirmed_password_and_saved_valid_recovery_words() {
    let mut form = Locked::begin_create();
    form.words_saved = true;
    form.continue_key_setup();
    form.storage_kind = Some(StorageKind::Cloud);
    form.cloud.username = "Alice".into();
    form.cloud.space_name = "Team".into();
    form.cloud.base_url = "https://gateway.storjshare.io".into();
    form.cloud.bucket = "team-vault".into();
    form.cloud.access_key.push_str("test-access");
    form.cloud.secret_key.push_str("test-secret");
    form.continue_cloud();
    assert!(form.creation_step == CreationStep::Password);
    form.words_saved = false;
    form.password.push_str("too short");
    form.repeat.push_str("too short");
    assert!(!form.validate_creation());
    form.password.clear();
    form.password.push_str("local master password");
    assert!(!form.validate_creation());
    form.repeat.clear();
    form.repeat.push_str("local master password");
    assert!(!form.validate_creation());
    form.words_saved = true;
    assert!(form.validate_creation());
    let valid_words = form.recovery_words.to_string();
    form.recovery_words.clear();
    form.recovery_words.push_str("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon");
    assert!(!form.validate_creation());
    form.recovery_words.clear();
    form.recovery_words.push_str(&valid_words);
    assert!(form.validate_creation());
    form.path = Some("/tmp/failed-profile.lbx".into());
    form.edit_sync_setup();
    assert!(form.path.is_none());
    assert!(form.password.is_empty());
    assert!(form.repeat.is_empty());
    assert_eq!(form.recovery_words.as_str(), valid_words);
    assert!(form.words_saved);
    assert!(form.creation_step == CreationStep::Sync);
}

#[test]
fn application_worker_creates_and_reopens_identity_profile() {
    use crate::vault::Vault;
    use secrecy::SecretString;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("profile.lbx");
    let mut form = Locked::begin_create();
    form.words_saved = true;
    form.continue_key_setup();
    form.storage_kind = Some(StorageKind::Cloud);
    form.cloud.username = "Alice".into();
    form.cloud.space_name = "Team".into();
    form.cloud.base_url = "https://gateway.storjshare.io".into();
    form.cloud.bucket = "team-vault".into();
    form.cloud.access_key.push_str("test-access");
    form.cloud.secret_key.push_str("test-secret");
    form.continue_cloud();
    form.path = Some(path.clone());
    form.password.push_str("local master password");
    form.repeat.push_str("local master password");
    form.words_saved = true;
    let words = zeroize::Zeroizing::new(form.recovery_words.to_string());
    let expected_root = crate::access::mnemonic::RecoveryPhrase::parse(&form.recovery_words)
        .unwrap()
        .signing_key()
        .verifying_key()
        .to_bytes();
    form.submit();
    assert!(form.error.is_none());
    assert!(form.password.is_empty());
    assert!(form.repeat.is_empty());
    let opened = wait_for_opened(&mut form);
    let profile = opened.vault.test_profile().unwrap();
    assert_eq!(profile.identity.root_key, expected_root);
    assert_eq!(profile.username, "Alice");
    assert_eq!(profile.space_name, "Team");
    let id = profile.identity.user_id;
    let device = profile.identity.device_id;
    drop(opened);
    let reopened = Vault::open(
        &path,
        &SecretString::from("local master password".to_owned()),
    )
    .unwrap();
    assert_eq!(reopened.test_profile().unwrap().identity.user_id, id);
    assert_eq!(reopened.test_profile().unwrap().identity.device_id, device);
    let profile = reopened.test_profile().unwrap();
    let recovered = profile
        .recover_identity(
            &SecretString::from("local master password".to_owned()),
            crate::vault::KdfParams {
                memory_kib: 8192,
                passes: 1,
                lanes: 1,
            },
            profile.username.clone(),
            profile.space_name.clone(),
            crate::vault::profile::ProviderConfiguration {
                base_url: profile.provider.base_url.clone(),
                bucket: profile.provider.bucket.clone(),
                access_key: profile.provider.access_key.clone(),
                secret_key: profile.provider.secret_key.clone(),
            },
        )
        .unwrap();
    assert_eq!(recovered.identity.user_id, id);
    assert_ne!(recovered.identity.device_id, device);
    drop(reopened);
    let mut recovery = Locked::new(Some(path.clone()));
    recovery.toggle_recovery();
    recovery.password.push_str("replacement master password");
    recovery.repeat.push_str("replacement master password");
    recovery.recovery_words.push_str(&words);
    recovery.submit();
    assert!(recovery.error.is_none());
    let recovered = wait_for_opened(&mut recovery);
    assert!(recovered.with_password);
    assert!(recovered.recovery_notice.is_none());
    assert_eq!(recovered.vault.test_profile().unwrap().identity.user_id, id);
    drop(recovered);
    assert!(
        Vault::open(
            &path,
            &SecretString::from("local master password".to_owned())
        )
        .is_err()
    );
    assert!(
        Vault::open(
            &path,
            &SecretString::from("replacement master password".to_owned())
        )
        .is_ok()
    );
}

#[test]
fn recovery_mode_clears_secrets_and_validates_before_starting_worker() {
    let mut form = Locked::new(Some("/tmp/missing-recovery-test.lbx".into()));
    form.password.push_str("old typed secret");
    form.toggle_recovery();
    assert!(form.recovering);
    assert!(form.password.is_empty());
    form.password.push_str("new master password");
    form.repeat.push_str("new master password");
    form.recovery_words.push_str("invalid recovery words");
    form.submit();
    assert!(form.pending.is_none());
    assert!(form.error.as_ref().unwrap().contains("valid mnemonic"));
    form.toggle_recovery();
    assert!(!form.recovering);
    assert!(form.password.is_empty());
    assert!(form.repeat.is_empty());
    assert!(form.recovery_words.is_empty());
}

#[test]
fn identity_submit_keeps_a_presized_password_buffer_for_the_next_attempt() {
    let directory = tempfile::tempdir().unwrap();
    let mut form = Locked::begin_join().with_identity_path(
        Some(directory.path().join("identity.key")),
        Some(directory.path().join("missing.lbx")),
    );
    assert!(form.creation_step == CreationStep::Identity);
    form.password.push_str("fictional passphrase");
    form.submit();
    assert!(form.password.is_empty());
    // A retyped passphrase must not grow by reallocation, which would free unwiped prefixes.
    assert!(form.password.capacity() >= super::SECRET_CAPACITY);
    wait_for_identity(&mut form);
    assert!(form.error.is_some());
}

fn wait_for_identity(form: &mut Locked) {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    while form.busy() && Instant::now() < deadline {
        assert!(form.poll(Arc::new(FakeBiometrics::default())).is_none());
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!form.busy(), "identity worker timed out");
}

#[test]
fn identity_is_saved_without_a_space_and_reused_after_restart_for_joining() {
    use crate::{access::mnemonic::RecoveryPhrase, vault::identity::Identity};
    use secrecy::SecretString;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("identity.key");
    let mut form = Locked::begin_create().with_identity_path(Some(path.clone()), None);
    let phrase = RecoveryPhrase::parse(&form.recovery_words).unwrap();
    let root = phrase.signing_key().to_bytes();
    form.words_saved = true;
    form.continue_key_setup();
    assert!(form.creation_step == CreationStep::Identity);
    form.password.push_str("identity master password");
    form.repeat.push_str("identity master password");
    form.submit();
    assert!(form.password.is_empty());
    assert!(form.repeat.is_empty());
    wait_for_identity(&mut form);
    assert!(form.error.is_none());
    assert!(form.creation_step == CreationStep::Sync);
    assert!(form.path.is_none());
    assert!(form.storage_kind.is_none());
    assert!(path.exists());
    assert!(!form.generate_recovery_words());
    form.edit_recovery_key();
    assert!(form.creation_step == CreationStep::Sync);
    form.switch_creation(true);
    assert!(form.joining);
    assert_eq!(
        form.identity.as_ref().unwrap().signing_key().to_bytes(),
        root
    );
    drop(form);

    let bytes = std::fs::read(&path).unwrap();
    let mut join = Locked::begin_join().with_identity_path(Some(path.clone()), None);
    assert!(join.creation_step == CreationStep::Identity);
    assert!(join.recovery_words.is_empty());
    assert!(!join.generate_recovery_words());
    join.password.push_str("wrong password");
    join.submit();
    wait_for_identity(&mut join);
    assert!(join.identity.is_none());
    assert!(join.creation_step == CreationStep::Identity);
    assert!(join.error.is_some());
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    join.password.push_str("identity master password");
    join.submit();
    wait_for_identity(&mut join);
    assert!(join.error.is_none());
    assert!(join.creation_step == CreationStep::Sync);
    assert_eq!(
        join.identity.as_ref().unwrap().signing_key().to_bytes(),
        root
    );
    assert_eq!(
        Identity::open(
            &path,
            &SecretString::from("identity master password".to_owned())
        )
        .unwrap()
        .signing_key()
        .to_bytes(),
        root
    );
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
}

#[test]
fn joining_adopts_the_existing_profile_root_without_creating_another() {
    use crate::vault::{KdfParams, ProfileStore, ProviderConfiguration, SharedProfile};
    use secrecy::SecretString;
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("existing.lbx");
    let password = SecretString::from("existing master password".to_owned());
    let vault = ProfileStore::default()
        .create_shared(
            &source,
            &password,
            &password,
            KdfParams {
                memory_kib: 8192,
                passes: 1,
                lanes: 1,
            },
            SharedProfile {
                username: "Alice".into(),
                space_name: "Existing".into(),
                provider: ProviderConfiguration {
                    base_url: "https://gateway.storjshare.io".into(),
                    bucket: "fictional-bucket".into(),
                    access_key: "fictional-access".into(),
                    secret_key: "fictional-secret".into(),
                },
            },
        )
        .unwrap();
    let root = vault.test_profile().unwrap().identity.root_key;
    let before = std::fs::read(&source).unwrap();
    drop(vault);
    let mut form = Locked::begin_join().with_identity_path(
        Some(directory.path().join("identity.key")),
        Some(source.clone()),
    );
    assert!(form.unlocking_identity());
    assert!(form.recovery_words.is_empty());
    form.password.push_str("existing master password");
    form.submit();
    wait_for_identity(&mut form);
    assert!(form.error.is_none(), "{:?}", form.error);
    assert_eq!(
        form.identity
            .as_ref()
            .unwrap()
            .signing_key()
            .verifying_key()
            .to_bytes(),
        root
    );
    assert_eq!(std::fs::read(&source).unwrap(), before);
}

#[test]
fn identity_recovery_worker_keeps_the_saved_root() {
    use crate::{
        access::mnemonic::RecoveryPhrase,
        vault::{KdfParams, identity::Identity},
    };
    use secrecy::{ExposeSecret, SecretString};
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("identity.key");
    let phrase = RecoveryPhrase::generate().unwrap();
    let identity = Identity::from_phrase(&phrase);
    identity
        .save_new(
            &path,
            &SecretString::from("old password".to_owned()),
            KdfParams {
                memory_kib: 8192,
                passes: 1,
                lanes: 1,
            },
        )
        .unwrap();
    let mut form = Locked::begin_join().with_identity_path(Some(path.clone()), None);
    form.toggle_recovery();
    form.recovery_words.push_str(phrase.words().expose_secret());
    form.password.push_str("replacement identity password");
    form.repeat.push_str("replacement identity password");
    form.submit();
    wait_for_identity(&mut form);
    assert!(form.error.is_none(), "{:?}", form.error);
    assert!(form.creation_step == CreationStep::Sync);
    assert!(!form.recovering);
    assert_eq!(
        form.identity.as_ref().unwrap().signing_key().to_bytes(),
        identity.signing_key().to_bytes()
    );
    assert_eq!(
        Identity::open(
            &path,
            &SecretString::from("replacement identity password".to_owned())
        )
        .unwrap()
        .signing_key()
        .to_bytes(),
        identity.signing_key().to_bytes()
    );
}

#[cfg(unix)]
#[test]
fn unavailable_saved_identity_never_falls_back_to_generating_a_key() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("identity.key");
    std::os::unix::fs::symlink(directory.path().join("unavailable.key"), &path).unwrap();
    let mut form = Locked::begin_create().with_identity_path(Some(path), None);
    assert!(form.unlocking_identity());
    assert!(form.recovery_words.is_empty());
    assert!(!form.generate_recovery_words());
}

#[test]
fn concurrent_identity_setup_cannot_silently_switch_the_confirmed_key() {
    use crate::{
        access::mnemonic::RecoveryPhrase,
        vault::{KdfParams, identity::Identity},
    };
    use secrecy::SecretString;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("identity.key");
    let mut form = Locked::begin_create().with_identity_path(Some(path.clone()), None);
    form.words_saved = true;
    form.continue_key_setup();
    let saved = Identity::from_phrase(&RecoveryPhrase::generate().unwrap());
    saved
        .save_new(
            &path,
            &SecretString::from("identity master password".to_owned()),
            KdfParams {
                memory_kib: 8192,
                passes: 1,
                lanes: 1,
            },
        )
        .unwrap();
    assert!(!form.unlocking_identity());
    form.password.push_str("identity master password");
    form.repeat.push_str("identity master password");
    form.submit();
    wait_for_identity(&mut form);
    assert!(form.identity.is_none());
    assert!(form.creation_step == CreationStep::Identity);
    assert!(form.error.as_ref().unwrap().contains("different mnemonic"));
    assert_eq!(
        Identity::open(
            &path,
            &SecretString::from("identity master password".to_owned())
        )
        .unwrap()
        .signing_key()
        .to_bytes(),
        saved.signing_key().to_bytes()
    );
}

fn wait_for_opened(form: &mut Locked) -> crate::access::auth::Opened {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(opened) = form.poll(Arc::new(FakeBiometrics::default())) {
            form.pending = None;
            return opened;
        }
        assert!(form.error.is_none(), "{:?}", form.error);
        assert!(Instant::now() < deadline, "unlock worker timed out");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn generated_words_require_three_correct_answers_and_reset_on_regeneration() {
    let mut form = Locked::begin_create();
    assert!(!form.show_recovery_words);
    form.continue_key_setup();
    let indices = form.word_challenge.unwrap();
    assert!(indices[0] < indices[1] && indices[1] < indices[2] && indices[2] < 12);
    assert!(!form.show_recovery_words);
    assert!(!form.words_saved);
    form.continue_key_setup();
    assert!(form.creation_step == CreationStep::EncryptionKey);
    assert_eq!(form.word_challenge, Some(indices));
    assert!(form.error.is_some());
    let words = zeroize::Zeroizing::new(form.recovery_words.to_string());
    for (slot, index) in indices.iter().enumerate() {
        form.word_answers[slot].push_str(words.split_whitespace().nth(*index).unwrap());
    }
    form.word_answers[1].push_str("wrong");
    form.continue_key_setup();
    assert!(!form.words_saved);
    form.word_answers[1].clear();
    form.word_answers[1].push_str(words.split_whitespace().nth(indices[1]).unwrap());
    form.continue_key_setup();
    assert!(form.creation_step == CreationStep::Sync);
    assert!(form.words_saved);
    assert!(form.word_challenge.is_none());
    assert!(form.word_answers.iter().all(|answer| answer.is_empty()));

    let mut form = Locked::begin_create();
    form.continue_key_setup();
    form.word_answers[0].push_str("old");
    assert!(form.generate_recovery_words());
    assert!(form.word_challenge.is_none());
    assert!(form.word_answers.iter().all(|answer| answer.is_empty()));
    assert!(!form.words_saved);
}
