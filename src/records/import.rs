//! Importing another vault file into the unlocked vault.
//!
//! Decryption runs in a session worker. The merge uses the same background
//! vault writer as other edits, including signing for shared profiles. The
//! source file is only read.

use crate::{
    desktop::workspace::Unlocked,
    platform::jobs::Worker,
    records::{
        batches::{BATCH_MUTATIONS, entry_batches},
        import_plan as import,
    },
    vault::{Records, Vault},
};
use secrecy::SecretString;
use std::path::PathBuf;
use zeroize::Zeroizing;

#[derive(Default)]
pub(crate) struct VaultImport {
    pub path: Option<PathBuf>,
    pub password: Zeroizing<String>,
    pub notice: Option<String>,
    job: Option<Worker<Result<Records, String>>>,
    merging: bool,
}

impl VaultImport {
    pub fn busy(&self) -> bool {
        self.reading() || self.merging
    }

    pub fn reading(&self) -> bool {
        self.job.is_some()
    }

    pub fn needs_poll(&self) -> bool {
        self.job.as_ref().is_some_and(|job| job.is_finished())
    }

    pub fn file_name(&self) -> Option<String> {
        self.path
            .as_ref()
            .and_then(|path| path.file_name())
            .map(|name| name.to_string_lossy().into_owned())
    }
}

/// Counts shown after a completed import.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Summary {
    pub entries: usize,
    pub folders: usize,
    pub skipped: usize,
    pub invalid: usize,
}

impl Summary {
    fn notice(&self) -> String {
        let notice = if self.entries == 0 && self.folders == 0 {
            format!("Nothing new to import; {} duplicates skipped", self.skipped)
        } else {
            format!(
                "Imported {} entries and {} folders; {} duplicates skipped",
                self.entries, self.folders, self.skipped
            )
        };
        if self.invalid == 0 {
            notice
        } else {
            format!("{notice}. Invalid entries skipped: {}", self.invalid)
        }
    }
}

impl Unlocked {
    pub(crate) fn choose_import(&mut self, path: PathBuf) {
        if self.import.busy() {
            return;
        }

        self.import.path = Some(path);
        self.import.notice = None;
        self.error = None;
    }

    /// Starts decrypting the chosen file. The password field is cleared immediately.
    pub(crate) fn start_import(&mut self) {
        if self.import.busy() {
            return;
        }

        self.import.notice = None;
        self.error = None;
        let Some(path) = self.import.path.clone() else {
            return;
        };

        if self.import.password.is_empty() {
            self.error = Some("Enter the password of the vault to import".into());
            return;
        }

        if same_file(&path, self.vault.path()) {
            self.error = Some("This vault is already open".into());
            return;
        }

        let password = SecretString::from(std::mem::take(&mut *self.import.password));
        self.import.job = Some(Worker::spawn(move |_| {
            Vault::read_records(&path, &password).map_err(|error| error.to_string())
        }));
    }

    /// Applies a finished job once no entry or folder draft is open.
    pub(crate) fn poll_import(&mut self) {
        if !self.import.needs_poll() || self.is_editing() || self.saving_draft() {
            return;
        }

        let Some(mut job) = self.import.job.take() else {
            return;
        };
        let records = match job.take() {
            Some(Ok(Ok(records))) => records,
            Some(Ok(Err(error))) => {
                self.error = Some(format!("Could not import: {error}"));
                return;
            }
            _ => {
                self.error = Some("Could not read the vault to import".to_owned());
                return;
            }
        };
        match self.request_vault_result(
            move |vault| import_records(vault, &records),
            |workspace, result| {
                workspace.import.merging = false;
                match result {
                    Ok(summary) => {
                        if summary.entries > 0 || summary.folders > 0 {
                            workspace.sync.saved();
                            workspace.search.clear();
                        }
                        workspace.import.notice = Some(summary.notice());
                        workspace.import.path = None;
                    }
                    Err(error) => workspace.error = Some(error),
                }
            },
        ) {
            Ok(()) => self.import.merging = true,
            Err(error) => self.error = Some(error),
        }
    }
}

/// A failed batch rolls back. Repeating the import skips earlier saved batches.
fn import_records(vault: &mut Vault, records: &Records) -> Result<Summary, String> {
    let plan = import::plan(
        vault.folders(),
        vault.entries(),
        &records.folders,
        &records.entries,
        vault.sync_state().is_some(),
    );
    let total = plan.entries.len();
    let mut saved = 0;

    for batch in plan.folders.chunks(BATCH_MUTATIONS) {
        vault
            .append_records(batch, &[])
            .map_err(|error| partial(saved, total, &error.to_string()))?;
    }

    for batch in entry_batches(&plan.entries) {
        vault
            .append_records(&[], batch)
            .map_err(|error| partial(saved, total, &error.to_string()))?;
        saved += batch.len();
    }

    Ok(Summary {
        entries: total,
        folders: plan.folders.len(),
        skipped: plan.skipped,
        invalid: plan.invalid,
    })
}

fn partial(saved: usize, total: usize, error: &str) -> String {
    format!("Imported {saved} of {total} entries; repeat the import to continue: {error}")
}

fn same_file(a: &std::path::Path, b: &std::path::Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

#[cfg(test)]
#[path = "tests/import.rs"]
mod tests;
