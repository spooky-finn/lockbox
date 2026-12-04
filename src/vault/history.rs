//! Local revision persistence and shared verified-history projection.
use crate::{
    records::{entry::Entry, history::RecordChange},
    sync::protocol::EntityKind,
    vault::{Result, Vault, VaultError},
};
use std::collections::{BTreeMap, BTreeSet};

/// One editor session over one record. Never serialized: the file keeps the
/// same flat revision list, only with one revision per session.
pub(super) struct HistorySession {
    entry: String,
    revision: String,
}

impl Vault {
    /// Saves an editor draft. In a local vault the first save of `session`
    /// adds a revision and later saves of the same record replace it, so
    /// pauses while typing do not each keep an intermediate value. The file
    /// is still written every time. Shared spaces are unchanged.
    pub(crate) fn upsert_draft_entry(&mut self, entry: Entry, session: &str) -> Result<()> {
        self.history_session = Some(HistorySession {
            entry: entry.id.clone(),
            revision: session.to_owned(),
        });
        let result = self.upsert_entry(entry);
        self.history_session = None;
        result
    }

    /// Returns the index of the session revision that `changes` replace.
    /// The replacement keeps the value from before the session; a session
    /// that ends where it started leaves no revision.
    pub(super) fn coalesce_session_history(
        &self,
        mut changes: Vec<RecordChange>,
    ) -> (Option<usize>, Vec<RecordChange>) {
        let Some(session) = &self.history_session else {
            return (None, changes);
        };
        let Some(position) = changes
            .iter()
            .position(|change| change.id == session.entry && change.action == "Put")
        else {
            return (None, changes);
        };
        let history = self.history.borrow();
        // Only the latest revision of the record is replaced, so a change
        // saved by anything else during the session is never folded in.
        let latest = history
            .iter()
            .rposition(|change| change.id == session.entry)
            .filter(|&index| history[index].revision == session.revision);
        let Some(index) = latest else {
            if !history
                .iter()
                .any(|change| change.revision == session.revision)
            {
                changes[position].revision.clone_from(&session.revision);
            }
            return (None, changes);
        };
        let started = &history[index];
        let change = &mut changes[position];
        change.revision.clone_from(&started.revision);
        change.action.clone_from(&started.action);
        change.before.clone_from(&started.before);
        if change.before.len() <= 1 && change.before.first() == change.after.as_ref() {
            changes.remove(position);
        }
        (Some(index), changes)
    }

    pub(super) fn local_history_changes(&self) -> Vec<RecordChange> {
        if self.sync_state().is_some() {
            return Vec::new();
        }
        let history = self.history.borrow();
        let saved = self.saved_entries.borrow();
        let mut changes = BTreeMap::new();
        let mut new_ids = BTreeSet::new();
        // Legacy local files may repeat IDs; history uses the first value.
        for entry in saved.iter() {
            changes
                .entry(entry.id.as_str())
                .or_insert((Some(entry), None));
        }
        for entry in self.entries.iter() {
            let (before, after) = changes.entry(entry.id.as_str()).or_insert((None, None));
            if before.is_none() && after.is_none() {
                new_ids.insert(entry.id.as_str());
            }
            after.get_or_insert(entry);
        }
        // Remove restorations so the set contains only new records.
        for change in history.iter() {
            if new_ids.is_empty() {
                break;
            }
            new_ids.remove(change.id.as_str());
        }
        let mut revisions = Vec::new();
        for (id, (before, after)) in changes {
            if before == after {
                continue;
            }
            let restored = before.is_none() && !new_ids.contains(id);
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

    /// Shared revisions are included only after signature, membership and causal validation.
    pub fn record_history(&self) -> Result<Vec<RecordChange>> {
        if let Some(replay) = self.sync_replay()? {
            return Ok(replay.history);
        }
        Ok(self.history.borrow().clone())
    }

    /// Verify the complete journal before selecting display revisions, including no selection.
    pub(crate) fn record_history_for(&self, record: Option<&str>) -> Result<Vec<RecordChange>> {
        if let Some(replay) = self.sync_replay_record(record)? {
            return Ok(replay.history);
        }
        Ok(self
            .history
            .borrow()
            .iter()
            .filter(|change| Some(change.id.as_str()) == record)
            .cloned()
            .collect())
    }

    /// Deleted records with an accessible previous value. Never hides history failures.
    pub fn trash(&self) -> Result<Vec<Entry>> {
        self.select_trash(|trash| trash.into_values().cloned().collect())
    }

    fn select_trash<T>(&self, select: impl FnOnce(BTreeMap<&str, &Entry>) -> T) -> Result<T> {
        let replay = self.sync_replay()?;
        let local_history = self.history.borrow();
        let history = replay
            .as_ref()
            .map_or(local_history.as_slice(), |replay| replay.history.as_slice());
        let deleted: Option<BTreeSet<_>> = replay.as_ref().map(|replay| {
            replay
                .projection
                .records
                .iter()
                .filter(|record| {
                    record.entity.kind == EntityKind::Entry
                        && record.versions.len() == 1
                        && record.versions[0].value.is_none()
                })
                .map(|record| record.entity.id.as_str())
                .collect()
        });
        let present: BTreeSet<_> = self.entries.iter().map(|entry| entry.id.as_str()).collect();
        let mut trash = BTreeMap::new();

        for change in history.iter().rev() {
            if present.contains(change.id.as_str())
                || deleted
                    .as_ref()
                    .is_some_and(|ids| !ids.contains(change.id.as_str()))
            {
                continue;
            }
            if let Some(entry) = change.after.as_ref().or_else(|| change.before.first()) {
                trash.entry(change.id.as_str()).or_insert(entry);
            }
        }
        Ok(select(trash))
    }

    /// Local vaults only, as an explicit user action. Erases every saved
    /// revision of `id`; the current record stays, a deleted one leaves Trash.
    pub fn clear_record_history(&mut self, id: &str) -> Result<()> {
        self.purge_local_history(|change| change.id == id)
    }

    /// Local vaults only, as an explicit user action. Erases deleted records
    /// together with all of their revisions.
    pub fn empty_trash(&mut self) -> Result<()> {
        let present: BTreeSet<String> = self.entries.iter().map(|entry| entry.id.clone()).collect();
        self.purge_local_history(move |change| !present.contains(&change.id))
    }

    /// Shared revisions belong to the signed journal every member keeps, so
    /// one device cannot erase them. A local purge writes the file twice: the
    /// first write copies the old file to `.bak`, the second replaces that
    /// backup with the purged file, so neither keeps the erased revisions.
    fn purge_local_history(&mut self, remove: impl Fn(&RecordChange) -> bool) -> Result<()> {
        if self.sync_state().is_some() {
            return Err(VaultError::SharedHistoryKept);
        }
        self.ensure_not_display_snapshot()?;
        let previous = self.history.borrow().clone();
        self.history.borrow_mut().retain(|change| !remove(change));
        self.commit_edit(None, move |vault| *vault.history.borrow_mut() = previous)?;
        self.save()
    }

    pub fn restore_record(&mut self, id: &str) -> Result<()> {
        let mut entry = self
            .select_trash(|trash| trash.into_values().find(|entry| entry.id == id).cloned())?
            .ok_or(VaultError::Corrupted)?;
        if entry
            .folder_id
            .as_ref()
            .is_some_and(|id| !self.folders.iter().any(|f| &f.id == id))
        {
            entry.folder_id = None;
        }
        self.upsert_entry(entry)
    }
}

#[cfg(test)]
#[path = "tests/history.rs"]
mod tests;
