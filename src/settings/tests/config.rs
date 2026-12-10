use crate::settings::config::*;

#[test]
fn remembered_path_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("lockbox").join("config.json");
    let config = Config {
        language: crate::settings::language::Language::English,
        last_vault: Some("/tmp/vault.lbx".into()),
        recent_vaults: vec!["/tmp/vault.lbx".into()],
        vault_last_used: [("/tmp/vault.lbx".into(), 1_700_000_000)].into(),
        touch_id: vec!["00ff".into()],
        touch_id_fingers: [("00ff".into(), "ab12".into())].into(),
        touch_id_saved_at: [("00ff".into(), 1_700_000_000)].into(),
        auto_lock_minutes: 15,
        website_icons: true,
        space_names: [("/tmp/vault.lbx".into(), "Family".into())].into(),
        vault_aliases: [("/tmp/vault.lbx".into(), "Home".into())].into(),
        vault_icons: [(
            "00ff".into(),
            SpaceIcon::Glyph(crate::sync::protocol::SpaceGlyph::Key),
        )]
        .into(),
        appearance: crate::settings::appearance::Appearance::default(),
        vault_appearances: [(
            "00ff".into(),
            Appearance {
                theme: crate::settings::appearance::ThemeMode::Dark,
                preset: crate::settings::appearance::ThemePreset::Forest,
                border_radius: Some(8),
            },
        )]
        .into(),
    };
    config.save(&path).unwrap();
    assert_eq!(Config::load(&path), config);
}

#[test]
fn config_from_before_touch_id_still_loads() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.json");
    fs::write(&path, br#"{"last_vault":"/tmp/vault.lbx"}"#).unwrap();
    let config = Config::load(&path);
    assert_eq!(
        config.last_vault.as_deref(),
        Some(Path::new("/tmp/vault.lbx"))
    );
    assert_eq!(
        config.language,
        crate::settings::language::Language::English
    );
    assert!(config.touch_id.is_empty());
    assert!(config.space_names.is_empty());
    assert!(!config.website_icons);
    assert_eq!(
        config.auto_lock_minutes,
        crate::platform::autolock::DEFAULT_MINUTES
    );
}

#[test]
fn touch_id_without_a_recorded_finger_set_keeps_the_older_layout() {
    let config: Config = serde_json::from_slice(br#"{"touch_id":["00ff"]}"#).unwrap();
    assert_eq!(config.touch_id, ["00ff"]);
    assert!(config.touch_id_fingers.is_empty());
    let saved = serde_json::to_value(&config).unwrap();
    assert!(saved.get("touch_id_fingers").is_none());
    assert!(config.touch_id_saved_at.is_empty());
    assert!(saved.get("touch_id_saved_at").is_none());
}

#[test]
fn missing_or_broken_config_remembers_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.json");
    assert_eq!(Config::load(&path), Config::default());
    fs::write(&path, b"{not json").unwrap();
    assert_eq!(Config::load(&path), Config::default());
}

#[cfg(unix)]
#[test]
fn config_file_is_private_to_the_owner() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.json");
    Config::default().save(&path).unwrap();
    let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

#[test]
fn saving_replaces_the_config_whole_and_leaves_no_temporary_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.json");
    let config = Config {
        recent_vaults: (0..20)
            .map(|index| dir.path().join(format!("vault-{index}.lbx")))
            .collect(),
        ..Config::default()
    };
    config.save(&path).unwrap();
    Config::default().save(&path).unwrap();
    config.save(&path).unwrap();

    assert_eq!(Config::load(&path), config);
    let names: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(names, vec![std::ffi::OsString::from("config.json")]);
}

#[test]
fn language_defaults_to_english_and_preserves_explicit_russian() {
    use crate::settings::language::Language;

    assert_eq!(Config::default().language, Language::English);
    for (code, expected) in [
        ("en", Language::English),
        ("ru", Language::Russian),
        ("unknown", Language::English),
    ] {
        let config: Config = serde_json::from_value(serde_json::json!({"language": code})).unwrap();
        assert_eq!(config.language, expected);
    }
}

#[test]
fn legacy_appearance_keeps_the_preset_and_mode() {
    use crate::settings::appearance::{Appearance, ThemeMode, ThemePreset};

    let config: Config =
        serde_json::from_str(r#"{"language":"ru","auto_lock_minutes":15}"#).unwrap();
    assert_eq!(config.appearance, Appearance::default());

    let legacy: Config = serde_json::from_value(serde_json::json!({
        "language": "ru",
        "auto_lock_minutes": 15,
        "appearance": {
            "theme": "dark",
            "preset": "paper",
            "accent": "#af52de",
            "background": "#f3e8d2",
            "gradient": true,
            "corners": "rounded"
        }
    }))
    .unwrap();
    assert_eq!(legacy.language, config.language);
    assert_eq!(legacy.auto_lock_minutes, config.auto_lock_minutes);
    assert_eq!(
        legacy.appearance,
        Appearance {
            theme: ThemeMode::Dark,
            preset: ThemePreset::Paper,
            border_radius: None,
        }
    );
    assert_eq!(
        legacy.appearance_for(Some("existing-vault")),
        legacy.appearance
    );
    assert_eq!(
        serde_json::to_value(legacy.appearance).unwrap(),
        serde_json::json!({"theme": "dark", "preset": "paper"})
    );
}

#[test]
fn every_preset_and_mode_survives_a_restart() {
    use crate::settings::appearance::{Appearance, ThemeMode, ThemePreset};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.json");
    for preset in ThemePreset::ALL {
        for theme in [ThemeMode::System, ThemeMode::Light, ThemeMode::Dark] {
            let config = Config {
                appearance: Appearance {
                    theme,
                    preset,
                    ..Default::default()
                },
                ..Config::default()
            };
            config.save(&path).unwrap();
            assert_eq!(Config::load(&path), config);
            let json: serde_json::Value =
                serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            assert_eq!(json["appearance"]["theme"], theme.code());
            assert_eq!(json["appearance"]["preset"], preset.code());
        }
    }

    let unknown: Appearance =
        serde_json::from_str(r#"{"theme":"future","preset":"future"}"#).unwrap();
    assert_eq!(unknown, Appearance::default());
}
