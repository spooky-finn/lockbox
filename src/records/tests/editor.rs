use crate::{
    desktop::test_support::{reopen, unlocked},
    records::{
        editor::Draft,
        entry::{Entry, Totp, TotpAlgorithm},
        generator::{Mode, Settings},
    },
};

fn totp_with(secret: &str) -> Totp {
    Totp {
        secret: secret.into(),
        algorithm: TotpAlgorithm::Sha1,
        digits: 6,
        period: 30,
    }
}

#[test]
fn pasted_link_fills_totp_and_empty_fields_only() {
    let mut draft = Draft::new(Entry::new(), true);
    draft.entry.username = "kept".into();
    draft.entry.totp = Some(totp_with(
        "otpauth://totp/GitLab:a8ee?secret=jbsw%20y3dpehpk3pxp&digits=8",
    ));
    draft.apply_link();
    assert_eq!(draft.totp_error, None);
    assert_eq!(draft.entry.title, "GitLab");
    assert_eq!(draft.entry.username, "kept");
    let totp = draft.entry.totp.as_ref().unwrap();
    assert_eq!((totp.secret.as_str(), totp.digits), ("JBSWY3DPEHPK3PXP", 8));
}

#[test]
fn broken_link_is_reported_and_left_for_correction() {
    let mut draft = Draft::new(Entry::new(), true);
    draft.entry.totp = Some(totp_with("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP"));
    draft.apply_link();
    assert!(draft.totp_error.as_deref().unwrap().contains("hotp"));
    assert!(
        draft
            .entry
            .totp
            .as_ref()
            .unwrap()
            .secret
            .starts_with("otpauth://")
    );
}

#[test]
fn invalid_totp_secret_is_not_saved() {
    let dir = tempfile::tempdir().unwrap();
    let mut unlocked = unlocked(&dir);
    unlocked.start_new();
    let draft = unlocked.draft.as_mut().unwrap();
    draft.entry.title = "GitLab".into();
    draft.entry.totp = Some(totp_with("not base32!"));
    assert!(unlocked.save_draft().unwrap_err().starts_with("TOTP:"));
    assert!(reopen(&unlocked).entries.is_empty());
}

#[test]
fn totp_secret_is_saved_normalized() {
    let dir = tempfile::tempdir().unwrap();
    let mut unlocked = unlocked(&dir);
    unlocked.start_new();
    let draft = unlocked.draft.as_mut().unwrap();
    draft.entry.title = "GitLab".into();
    draft.entry.totp = Some(totp_with("jbsw y3dp ehpk 3pxp"));
    unlocked.save_draft().unwrap();
    let saved = reopen(&unlocked);
    assert_eq!(
        saved.entries[0].totp.as_ref().unwrap().secret,
        "JBSWY3DPEHPK3PXP"
    );
}
#[test]
fn unchanged_fields_report_no_change() {
    let mut draft = super::Draft::new(super::Entry::new(), true);
    assert!(draft.set_field(super::Field::Title, "Example".into()));
    assert!(!draft.set_field(super::Field::Title, "Example".into()));
    assert!(draft.set_field(super::Field::Password, "fictional".into()));
    assert_eq!(draft.entry.title, "Example");
}
#[test]
fn transient_controls_never_schedule_persistence_or_modify_record_data() {
    use super::Control;
    let mut draft = super::Draft::new(super::Entry::new(), true);
    let original = draft.entry.clone();
    for control in [
        Control::TogglePassword,
        Control::ToggleTotp,
        Control::ToggleGenerator,
        Control::CloseGenerator,
        Control::ToggleIconPicker,
        Control::IconQuery("example".into()),
        Control::CloseIconPicker,
    ] {
        draft.control(control);
        assert_eq!(draft.entry, original);
    }
}

#[test]
fn only_record_edits_mark_the_draft_as_edited() {
    use super::Control;
    let mut draft = super::Draft::new(super::Entry::new(), false);
    assert!(!draft.edited);
    for control in [
        Control::TogglePassword,
        Control::ToggleIconPicker,
        Control::IconQuery("example".into()),
    ] {
        draft.control(control);
    }
    assert!(!draft.edited);
    assert!(draft.set_field(super::Field::Title, "Example".into()));
    draft.schedule_autosave();
    assert!(draft.edited);
}

#[test]
fn applying_a_passphrase_replaces_the_record_password_and_schedules_a_save() {
    let mut entry = Entry::new();
    entry.password = "previous password".into();
    let mut draft = Draft::new(entry, false);
    draft.generator_open = true;
    let settings = Settings {
        mode: Mode::Passphrase,
        ..Settings::default()
    };

    draft.generate(&settings);

    assert_eq!(draft.entry.password.split('-').count(), 6);
    assert!(!draft.generator_open);
    assert!(draft.edited);
    assert!(draft.autosave_at.is_some());
}
