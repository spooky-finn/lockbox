//! Record commands own staging and rollback; shared writes retain durable intents.

use crate::{
    records::{
        entry::Entry,
        folder::{self, Folder},
    },
    vault::{Result, Vault, VaultError},
};
use std::{collections::BTreeSet, sync::Arc};

pub(super) struct RecordSnapshot {
    pub(super) entries: Arc<Vec<Entry>>,
    pub(super) folders: Arc<Vec<Folder>>,
}

impl Vault {
    /// Cheap invalidation token for derived UI metadata. Not a durable revision.
    pub(crate) fn records_revision(&self) -> u64 {
        self.records_revision
    }

    pub(super) fn records_changed(&mut self) {
        self.records_revision = self.records_revision.wrapping_add(1);
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    pub fn folders(&self) -> &[Folder] {
        &self.folders
    }

    pub(super) fn entries_mut(&mut self) -> &mut Vec<Entry> {
        Arc::make_mut(&mut self.entries)
    }

    pub(super) fn folders_mut(&mut self) -> &mut Vec<Folder> {
        Arc::make_mut(&mut self.folders)
    }

    pub(super) fn record_snapshot(&self) -> RecordSnapshot {
        RecordSnapshot {
            entries: self.entries.clone(),
            folders: self.folders.clone(),
        }
    }

    // Recovery may replace either collection. Retain the complete readable view
    // for shared operations, without rolling back reserved intents or witnesses.
    fn shared_snapshot(&self) -> Option<RecordSnapshot> {
        self.sync_state().is_some().then(|| self.record_snapshot())
    }

    pub(super) fn commit_edit(
        &mut self,
        shared: Option<RecordSnapshot>,
        undo_local: impl FnOnce(&mut Self),
    ) -> Result<()> {
        self.records_changed();
        // A local file that was already replaced keeps the edit in memory;
        // shared views are rebuilt from the retained journal instead.
        let result = match &shared {
            Some(_) => self.save_changes().map(Ok),
            None => self
                .ensure_exchange_committed()
                .and_then(|()| self.save_checked()),
        };
        match result {
            Ok(confirmed) => confirmed,
            Err(error) => {
                if let Some(previous) = shared {
                    self.entries = previous.entries;
                    self.folders = previous.folders;
                } else {
                    undo_local(self);
                }
                Err(error)
            }
        }
    }

    /// Inserts or replaces a record, preserving its position on update.
    /// Failure restores the readable view, while retaining any signing intent.
    pub fn upsert_entry(&mut self, entry: Entry) -> Result<()> {
        let shared = self.shared_snapshot();
        let index = self
            .entries
            .iter()
            .position(|item| item.id == entry.id)
            .unwrap_or(self.entries.len());
        let previous = if index == self.entries.len() {
            self.entries_mut().push(entry);
            None
        } else {
            Some(std::mem::replace(&mut self.entries_mut()[index], entry))
        };
        self.commit_edit(shared, move |vault| {
            if let Some(entry) = previous {
                vault.entries_mut()[index] = entry;
            } else {
                vault.entries_mut().remove(index);
            }
        })
    }

    /// Deletes a record through the history-aware persistence boundary.
    pub fn delete_entry(&mut self, id: &str) -> Result<()> {
        let shared = self.shared_snapshot();
        let mut removed = Vec::new();
        let mut index = 0;
        self.entries_mut().retain_mut(|entry| {
            let keep = entry.id != id;
            if !keep {
                removed.push((index, std::mem::take(entry)));
            }
            index += 1;
            keep
        });
        self.commit_edit(shared, move |vault| {
            for (index, entry) in removed {
                vault.entries_mut().insert(index, entry);
            }
        })
    }

    pub fn save_folder(&mut self, folder: Folder) -> Result<()> {
        let shared = self.shared_snapshot();
        let index = self
            .folders
            .iter()
            .position(|item| item.id == folder.id)
            .unwrap_or(self.folders.len());
        let previous = if index == self.folders.len() {
            self.folders_mut().push(folder);
            None
        } else {
            Some(std::mem::replace(&mut self.folders_mut()[index], folder))
        };
        let undo = move |vault: &mut Self| {
            if let Some(folder) = previous {
                vault.folders_mut()[index] = folder;
            } else {
                vault.folders_mut().remove(index);
            }
        };
        if let Err(error) = folder::validate(&self.folders, &self.entries) {
            undo(self);
            return Err(VaultError::InvalidFolders(error));
        }
        self.commit_edit(shared, undo)
    }

    /// Removes a subtree, moving its records into the removed folder's parent.
    pub fn delete_folder(&mut self, id: &str) -> Result<()> {
        let Some(selected) = self.folders.iter().find(|folder| folder.id == id) else {
            return Ok(());
        };
        let parent = selected.parent_id.clone();
        let removed: BTreeSet<_> = {
            let hierarchy = folder::Hierarchy::new(&self.folders);
            self.folders
                .iter()
                .filter(|item| hierarchy.contains(id, &item.id))
                .map(|item| item.id.clone())
                .collect()
        };
        let shared = self.shared_snapshot();
        let previous = self.folders.clone();
        let mut assignments = Vec::new();
        for (index, entry) in self.entries_mut().iter_mut().enumerate() {
            if entry
                .folder_id
                .as_ref()
                .is_some_and(|id| removed.contains(id))
            {
                assignments.push((
                    index,
                    std::mem::replace(&mut entry.folder_id, parent.clone()),
                ));
            }
        }
        self.folders_mut()
            .retain(|folder| !removed.contains(&folder.id));
        self.commit_edit(shared, move |vault| {
            vault.folders = previous;
            for (index, folder) in assignments {
                vault.entries_mut()[index].folder_id = folder;
            }
        })
    }

    /// Appends one import batch atomically. Earlier batches are independent.
    pub fn append_records(&mut self, folders: &[Folder], entries: &[Entry]) -> Result<()> {
        let shared = self.shared_snapshot();
        let entry_count = self.entries.len();
        let folder_count = self.folders.len();
        self.folders_mut().extend_from_slice(folders);
        self.entries_mut().extend_from_slice(entries);
        self.commit_edit(shared, move |vault| {
            vault.entries_mut().truncate(entry_count);
            vault.folders_mut().truncate(folder_count);
        })
    }
}

#[cfg(test)]
impl Vault {
    pub(crate) fn test_entries_mut(&mut self) -> &mut Vec<Entry> {
        self.records_changed();
        self.entries_mut()
    }

    pub(crate) fn test_folders_mut(&mut self) -> &mut Vec<Folder> {
        self.records_changed();
        self.folders_mut()
    }
}
