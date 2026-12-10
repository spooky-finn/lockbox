//! Remembers appearance, language, the last vault and where Touch ID is turned on.
//! Holds only local preferences and vault metadata, never secrets.

use crate::settings::appearance::Appearance;
use crate::sync::protocol::SpaceIcon;
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub language: crate::settings::language::Language,
    #[serde(default)]
    pub appearance: Appearance,
    /// Local overrides keyed by the vault file's stable ID.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vault_appearances: BTreeMap<String, Appearance>,
    /// Last known icons keyed by the vault file's stable ID.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vault_icons: BTreeMap<String, SpaceIcon>,
    pub last_vault: Option<PathBuf>,
    /// Successfully opened profiles, most recent first. Paths only, no secrets.
    #[serde(default)]
    pub recent_vaults: Vec<PathBuf>,
    /// Most recent successful unlock on this installation, in Unix seconds.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vault_last_used: BTreeMap<PathBuf, u64>,
    /// Display names for cloud profiles, available before password unlock.
    #[serde(default)]
    pub space_names: std::collections::BTreeMap<PathBuf, String>,
    /// Personal vault names, available only on this installation.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub vault_aliases: std::collections::BTreeMap<PathBuf, String>,
    /// Vaults (by `Vault::id`) whose owner turned Touch ID on.
    #[serde(default)]
    pub touch_id: Vec<String>,
    /// The finger set each Touch ID vault was confirmed with (see
    /// `touchid::finger_set`). Missing for vaults enabled by older builds.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub touch_id_fingers: BTreeMap<String, String>,
    /// When the passphrase last saved each vault's Touch ID key (Unix
    /// seconds), so an expired key can be deleted without a finger prompt.
    /// Missing for keys saved by older builds.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub touch_id_saved_at: BTreeMap<String, u64>,
    /// Lock after this many minutes without input; 0 means never.
    #[serde(default = "default_auto_lock")]
    pub auto_lock_minutes: u32,
    /// Opt-in network lookups disclose the selected website to that website.
    #[serde(default)]
    pub website_icons: bool,
}

fn default_auto_lock() -> u32 {
    crate::platform::autolock::DEFAULT_MINUTES
}

impl Default for Config {
    fn default() -> Self {
        Self {
            language: crate::settings::language::Language::default(),
            appearance: Appearance::default(),
            vault_appearances: BTreeMap::new(),
            vault_icons: BTreeMap::new(),
            last_vault: None,
            recent_vaults: Vec::new(),
            vault_last_used: BTreeMap::new(),
            space_names: Default::default(),
            vault_aliases: Default::default(),
            touch_id: Vec::new(),
            touch_id_fingers: BTreeMap::new(),
            touch_id_saved_at: BTreeMap::new(),
            auto_lock_minutes: default_auto_lock(),
            website_icons: false,
        }
    }
}

impl Config {
    pub(crate) fn appearance_for(&self, vault_id: Option<&str>) -> Appearance {
        vault_id
            .and_then(|id| self.vault_appearances.get(id).copied())
            .unwrap_or(self.appearance)
    }

    pub(crate) fn vault_name(&self, path: &Path, current_name: Option<&str>) -> String {
        self.vault_aliases
            .get(path)
            .map(String::as_str)
            .or(current_name)
            .or_else(|| self.space_names.get(path).map(String::as_str))
            .map_or_else(
                || {
                    path.file_stem()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into_owned()
                },
                str::to_owned,
            )
    }

    /// `~/Library/Application Support/lockbox/config.json` on macOS,
    /// `~/.config/lockbox/config.json` on Linux.
    pub fn default_path() -> Option<PathBuf> {
        dirs::config_dir().map(|dir| dir.join("lockbox").join("config.json"))
    }

    /// A missing or unreadable config just means no vault is remembered.
    pub fn load(path: &Path) -> Self {
        fs::read(path)
            .ok()
            .and_then(|data| serde_json::from_slice(&data).ok())
            .unwrap_or_default()
    }

    /// Writes a private sibling and renames it over the config. A crash or full
    /// disk mid-write never leaves a truncated file, which would load as empty
    /// and forget every remembered vault.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(dir) = path.parent() {
            create_private_dir(dir)?;
        }
        let dir = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let name = path
            .file_name()
            .ok_or_else(|| io::Error::other("config path has no file name"))?;
        let mut suffix = [0u8; 8];
        getrandom::fill(&mut suffix).map_err(io::Error::other)?;
        let temporary = dir.join(format!(
            ".{}.{:016x}.tmp",
            name.to_string_lossy(),
            u64::from_be_bytes(suffix)
        ));

        let written = (|| {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }

            let mut file = options.open(&temporary)?;
            file.write_all(&serde_json::to_vec_pretty(self).expect("config always serializes"))?;
            file.sync_all()?;
            fs::rename(&temporary, path)?;
            #[cfg(unix)]
            fs::File::open(dir)?.sync_all()?;
            Ok(())
        })();
        if written.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        written
    }
}

fn create_private_dir(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

#[cfg(test)]
#[path = "tests/config.rs"]
mod tests;
