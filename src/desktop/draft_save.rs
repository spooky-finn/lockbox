//! A single background writer serializes draft commits and sync work.

use crate::{
    access::auth::LockedFileChange,
    desktop::workspace::{Destination, Page, Unlocked},
    records::entry::Entry,
    sync::scheduler::{SpaceSync, Status},
    vault::Vault,
};
use std::collections::BTreeSet;
use std::sync::{
    Arc,
    mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError},
};
use tokio::sync::Notify;

#[derive(Clone, Default)]
pub(super) struct SaveWake(Arc<Notify>);

impl SaveWake {
    pub(super) async fn notified(&self) {
        self.0.notified().await;
    }
}

const INTERRUPTED: &str = "Saving the record was interrupted";

pub(super) struct WriteCompleted {
    vault: Vault,
    result: WriteResult,
}

enum WriteResult {
    Draft(crate::vault::Result<()>),
    Sync {
        sync: SpaceSync,
        error: Option<String>,
        changed: BTreeSet<String>,
    },
    Command(Completion, CommandReport),
}

type Completion = Box<dyn FnOnce(&mut Unlocked) + Send>;
type Command = Box<dyn FnOnce(&mut Vault) -> (Completion, CommandReport) + Send>;
type PairedCommand =
    Box<dyn FnOnce(&mut Vault, &mut Vault) -> (Completion, Completion, Option<String>) + Send>;

#[derive(Default)]
pub(crate) struct CommandReport {
    pub(crate) file_change: Option<LockedFileChange>,
    pub(crate) error: Option<String>,
}

pub(super) struct WriterLost;

type Reply = Result<WriteCompleted, WriterLost>;

struct Job {
    vault: Vault,
    work: Work,
    reply: SyncSender<WriteCompleted>,
}

enum Work {
    Draft {
        entry: Entry,
        session: String,
    },
    Sync {
        sync: SpaceSync,
        editing: bool,
    },
    Command(Command),
    Read(Command),
    Pair {
        other: Box<Vault>,
        reply: SyncSender<WriteCompleted>,
        command: PairedCommand,
    },
}

impl Job {
    fn commit(self) {
        let Self {
            mut vault,
            work,
            reply,
        } = self;
        let result = match work {
            Work::Draft { entry, session } => {
                WriteResult::Draft(vault.upsert_draft_entry(entry, &session))
            }
            Work::Sync { mut sync, editing } => {
                let track = !editing
                    && (vault.has_pending_exchange()
                        || vault
                            .sync_state()
                            .is_some_and(|state| state.intent.is_some())
                        || sync.may_apply_download());
                let before = track.then(|| vault.committed_entry_heads()).flatten();
                let error = sync.tick(&mut vault, editing);
                let mut changed = BTreeSet::new();
                if let Some(before) = before {
                    let after = vault.committed_entry_heads().unwrap_or_default();
                    changed.extend(before.into_iter().filter_map(|(id, revisions)| {
                        (after.get(&id) != Some(&revisions)).then_some(id)
                    }));
                }
                WriteResult::Sync {
                    sync,
                    error,
                    changed,
                }
            }
            Work::Command(command) | Work::Read(command) => {
                let (complete, report) = command(&mut vault);
                WriteResult::Command(complete, report)
            }
            Work::Pair {
                mut other,
                reply,
                command,
            } => {
                let (left, right, error) = command(&mut vault, &mut other);
                let _ = reply.send(WriteCompleted {
                    vault: *other,
                    result: WriteResult::Command(right, CommandReport::default()),
                });
                WriteResult::Command(
                    left,
                    CommandReport {
                        error,
                        file_change: None,
                    },
                )
            }
        };
        let _ = reply.send(WriteCompleted { vault, result });
    }
}

enum AfterSave {
    SaveAndClose,
    CloseEditor,
    Navigate(Destination),
}

#[derive(Default)]
enum WriteState {
    #[default]
    Idle,
    Writing(Receiver<WriteCompleted>, bool),
    Lost,
}

#[derive(Default)]
pub(super) struct DraftSaves {
    writer: Option<SyncSender<Job>>,
    state: WriteState,
    after: Option<AfterSave>,
    wake: Option<SaveWake>,
    conflict: bool,
    lock_file_change: Option<LockedFileChange>,
}

impl DraftSaves {
    fn submit(&mut self, vault: &mut Vault, work: Work) -> Result<(), (String, Work)> {
        debug_assert!(matches!(self.state, WriteState::Idle));
        if self.writer.is_none() {
            match writer(self.wake.clone()) {
                Ok(writer) => self.writer = Some(writer),
                Err(error) => return Err((format!("Could not start saving: {error}"), work)),
            }
        }
        let syncing = matches!(work, Work::Sync { .. } | Work::Read(_));
        let snapshot = if matches!(work, Work::Draft { .. }) {
            vault.editor_snapshot()
        } else {
            vault.sync_snapshot()
        };
        let (reply, receive) = mpsc::sync_channel(1);
        let job = Job {
            vault: std::mem::replace(vault, snapshot),
            work,
            reply,
        };
        if let Err(TrySendError::Full(job) | TrySendError::Disconnected(job)) =
            self.writer.as_ref().unwrap().try_send(job)
        {
            *vault = job.vault;
            self.writer = None;
            return Err((INTERRUPTED.into(), job.work));
        }
        self.state = WriteState::Writing(receive, syncing);
        Ok(())
    }
}

fn writer(wake: Option<SaveWake>) -> std::io::Result<SyncSender<Job>> {
    let (send, receive) = mpsc::sync_channel::<Job>(1);
    std::thread::Builder::new()
        .name("lockbox-vault-writer".into())
        .spawn(move || {
            while let Ok(job) = receive.recv() {
                job.commit();
                if let Some(wake) = &wake {
                    wake.0.notify_one();
                }
            }
        })?;
    Ok(send)
}

impl Unlocked {
    pub(super) fn request_vault_read<T: Send + 'static>(
        &mut self,
        read: impl FnOnce(&Vault) -> T + Send + 'static,
        apply: impl FnOnce(&mut Self, T) + Send + 'static,
    ) -> Result<(), String> {
        if self.saving_draft() {
            return Err("A vault operation is already in progress".into());
        }
        self.draft_saves
            .submit(
                &mut self.vault,
                Work::Read(Box::new(move |vault| {
                    let result = read(vault);
                    (
                        Box::new(move |workspace| apply(workspace, result)),
                        CommandReport::default(),
                    )
                })),
            )
            .map_err(|(error, _)| error)
    }

    pub(super) fn request_vault_pair<T: Send + 'static>(
        &mut self,
        other: &mut Self,
        command: impl FnOnce(&mut Vault, &mut Vault) -> T + Send + 'static,
        report_error: impl FnOnce(&T) -> Option<String> + Send + 'static,
        left: impl FnOnce(&mut Self, T) + Send + 'static,
        right: impl FnOnce(&mut Self) + Send + 'static,
    ) -> Result<(), String> {
        if self.saving_draft() || other.saving_draft() {
            return Err("A vault operation is already in progress".into());
        }
        let (reply, receive) = mpsc::sync_channel(1);
        let snapshot = other.vault.sync_snapshot();
        let work = Work::Pair {
            other: Box::new(std::mem::replace(&mut other.vault, snapshot)),
            reply,
            command: Box::new(move |first, second| {
                let result = command(first, second);
                let error = report_error(&result);
                (
                    Box::new(move |workspace| left(workspace, result)),
                    Box::new(right),
                    error,
                )
            }),
        };
        match self.draft_saves.submit(&mut self.vault, work) {
            Ok(()) => {
                other.draft_saves.state = WriteState::Writing(receive, false);
                Ok(())
            }
            Err((error, Work::Pair { other: vault, .. })) => {
                other.vault = *vault;
                Err(error)
            }
            Err(_) => unreachable!(),
        }
    }

    pub(crate) fn request_vault_command<T: Send + 'static>(
        &mut self,
        command: impl FnOnce(&mut Vault) -> T + Send + 'static,
        apply: impl FnOnce(&mut Self, T) + Send + 'static,
    ) -> Result<(), String> {
        self.request_reported_vault_command(command, |_, _| CommandReport::default(), apply)
    }

    pub(crate) fn request_vault_result<T: Send + 'static, E: std::fmt::Display + Send + 'static>(
        &mut self,
        command: impl FnOnce(&mut Vault) -> Result<T, E> + Send + 'static,
        apply: impl FnOnce(&mut Self, Result<T, E>) + Send + 'static,
    ) -> Result<(), String> {
        self.request_reported_vault_command(
            command,
            |_, result| CommandReport {
                error: result.as_ref().err().map(ToString::to_string),
                file_change: None,
            },
            apply,
        )
    }

    pub(crate) fn request_reported_vault_command<T: Send + 'static>(
        &mut self,
        command: impl FnOnce(&mut Vault) -> T + Send + 'static,
        report: impl FnOnce(&Vault, &T) -> CommandReport + Send + 'static,
        apply: impl FnOnce(&mut Self, T) + Send + 'static,
    ) -> Result<(), String> {
        if self.saving_draft() {
            return Err("A vault operation is already in progress".into());
        }
        self.draft_saves
            .submit(
                &mut self.vault,
                Work::Command(Box::new(move |vault| {
                    let result = command(vault);
                    let report = report(vault, &result);
                    (Box::new(move |workspace| apply(workspace, result)), report)
                })),
            )
            .map_err(|(error, _)| error)
    }

    pub(super) fn request_sync(&mut self) -> Result<(), String> {
        if self.saving_draft() {
            return Err("A vault operation is already in progress".into());
        }
        let editing = self.is_editing();
        let sync = std::mem::take(&mut self.sync);
        self.sync.status = Status::Syncing;
        match self
            .draft_saves
            .submit(&mut self.vault, Work::Sync { sync, editing })
        {
            Ok(()) => Ok(()),
            Err((error, Work::Sync { sync, .. })) => {
                self.sync = sync;
                Err(error)
            }
            Err(_) => unreachable!(),
        }
    }

    pub(crate) fn committing_sync(&self) -> bool {
        matches!(self.draft_saves.state, WriteState::Writing(_, true))
    }

    pub(crate) fn draft_conflict(&self) -> bool {
        self.draft_saves.conflict
    }

    pub(super) fn clear_draft_conflict(&mut self) {
        self.draft_saves.conflict = false;
    }

    pub(crate) fn keep_conflicting_draft(&mut self) {
        if !self.draft_conflict() || self.saving_draft() {
            return;
        }
        if let Some(draft) = &mut self.draft
            && !self
                .vault
                .entries()
                .iter()
                .any(|entry| entry.id == draft.entry.id)
        {
            draft.entry.id = crate::records::id::new();
            draft.is_new = true;
        }
        self.clear_draft_conflict();
        self.request_save();
    }

    pub(crate) fn accept_incoming_record(&mut self) {
        if self.draft_conflict() && !self.saving_draft() {
            self.clear_draft_conflict();
            self.draft = None;
            self.error = None;
        }
    }

    pub(crate) fn saving_draft(&self) -> bool {
        !matches!(self.draft_saves.state, WriteState::Idle)
    }

    pub(super) fn set_save_wake(&mut self, wake: Option<SaveWake>) {
        self.draft_saves.wake = wake;
    }

    pub(super) fn autosave_due(&self) -> bool {
        !self.saving_draft()
            && !self.draft_conflict()
            && self
                .draft
                .as_ref()
                .and_then(|draft| draft.autosave_at)
                .is_some_and(|deadline| std::time::Instant::now() >= deadline)
    }

    pub(crate) fn request_autosave(&mut self) {
        if !self.saving_draft() && !self.draft_conflict() {
            self.error = self.start_write(None).err();
        }
    }

    pub(crate) fn request_save(&mut self) {
        self.request_after(AfterSave::SaveAndClose);
    }

    pub(crate) fn request_close_editor(&mut self) {
        self.request_after(AfterSave::CloseEditor);
    }

    /// Escape climbs one level: editing → the saved record → no record. Any
    /// other page (trash, history, participants, settings) returns to the vault.
    pub(crate) fn escape(&mut self) {
        if self.draft.is_some() {
            self.request_close_editor();
        } else if self.page != Page::Vault {
            self.page = Page::Vault;
        } else if self.selected.is_some() {
            self.request_navigation(Destination::Close);
        }
    }

    pub(crate) fn request_navigation(&mut self, destination: Destination) {
        if self.directories.draft.is_none() {
            if self.committing_sync()
                && self.draft.is_none()
                && matches!(
                    destination,
                    Destination::Close
                        | Destination::Entry(_)
                        | Destination::Directory(_)
                        | Destination::ToggleDirectory(_)
                        | Destination::NewEntry
                        | Destination::NewEntryInFolder(_)
                )
            {
                self.finish_navigation(destination);
                return;
            }
            self.request_after(AfterSave::Navigate(destination));
        }
    }

    fn request_after(&mut self, action: AfterSave) {
        if self.draft_saves.after.is_some() || self.draft_conflict() {
            return;
        }
        self.draft_saves.after = Some(action);
        self.continue_after_save();
    }

    fn continue_after_save(&mut self) {
        if self.saving_draft() || self.draft_conflict() {
            return;
        }
        let Some(action) = self.draft_saves.after.take() else {
            return;
        };
        match self.start_write(Some(&action)) {
            Ok(()) if self.saving_draft() => self.draft_saves.after = Some(action),
            Ok(()) => {
                if let Some(draft) = self.draft.take().filter(|draft| !draft.is_empty()) {
                    self.finish_saved_draft(draft.entry.id.clone());
                }
                match action {
                    AfterSave::Navigate(destination) => self.finish_navigation(destination),
                    AfterSave::SaveAndClose | AfterSave::CloseEditor => self.error = None,
                }
            }
            Err(error) => self.error = Some(error),
        }
    }

    fn start_write(&mut self, action: Option<&AfterSave>) -> Result<(), String> {
        let Some(draft) = &mut self.draft else {
            return Ok(());
        };
        // A failed write does not retry every tick. Further edits and explicit
        // requests can retry. Input during a write sets a fresh deadline.
        draft.autosave_at = None;
        if draft.is_empty() && !matches!(action, Some(AfterSave::SaveAndClose)) {
            return Ok(());
        }
        let entry = draft.prepare_save()?;
        if self.vault.entries().contains(&entry) {
            draft.is_new = false;
            return Ok(());
        }
        let session = draft.history_session().to_owned();
        self.draft_saves
            .submit(&mut self.vault, Work::Draft { entry, session })
            .map_err(|(error, _)| error)
    }

    pub(super) fn try_save_reply(&self) -> Option<Reply> {
        let WriteState::Writing(receive, _) = &self.draft_saves.state else {
            return None;
        };
        match receive.try_recv() {
            Ok(reply) => Some(Ok(reply)),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => Some(Err(WriterLost)),
        }
    }

    pub(super) fn accept_save_reply(&mut self, reply: Reply) {
        match self.accept_reply(reply, true) {
            Ok(()) => self.continue_after_save(),
            Err(error) => {
                // A failed commit keeps the draft open for retry.
                self.error = Some(error);
                self.draft_saves.after = None;
            }
        }
    }

    fn accept_reply(&mut self, reply: Reply, present: bool) -> Result<(), String> {
        let Ok(WriteCompleted { vault, result }) = reply else {
            self.draft_saves.state = WriteState::Lost;
            return Err(INTERRUPTED.into());
        };
        self.draft_saves.state = WriteState::Idle;
        match result {
            WriteResult::Draft(result) => {
                self.vault = vault;
                result.map_err(|error| format!("Could not save: {error}"))?;
                self.record_draft_saved();
            }
            WriteResult::Sync {
                sync,
                error,
                changed,
            } => {
                if let Some(draft) = &mut self.draft
                    && !draft.is_new
                {
                    let id = &draft.entry.id;
                    let previous = self.vault.entries().iter().find(|entry| &entry.id == id);
                    let incoming = vault.entries().iter().find(|entry| &entry.id == id);
                    if changed.contains(id) || previous != incoming {
                        self.draft_saves.conflict = true;
                        self.draft_saves.after = None;
                        draft.autosave_at = None;
                    }
                }
                self.vault = vault;
                self.sync = sync;
                if let Some(error) = error {
                    self.error = Some(error);
                }
            }
            WriteResult::Command(complete, report) => {
                self.vault = vault;
                if present {
                    complete(self);
                } else {
                    self.draft_saves.lock_file_change = report.file_change;
                    if let Some(error) = report.error {
                        return Err(error);
                    }
                }
            }
        }
        Ok(())
    }

    fn wait_for_write(&mut self) -> Result<(), String> {
        let reply = match &self.draft_saves.state {
            WriteState::Idle => return Ok(()),
            WriteState::Lost => return Err(INTERRUPTED.into()),
            WriteState::Writing(receive, _) => receive.recv().map_err(|_| WriterLost),
        };
        self.accept_reply(reply, false)
    }

    /// Lock and shutdown drain the same writer before releasing the file lease.
    /// At most one final snapshot is queued after an already submitted write.
    pub(super) fn flush_draft_for_lock(&mut self) -> Result<(), String> {
        self.draft_saves.after = None;
        let previous = self.wait_for_write();
        if self.draft_conflict() {
            return Err("The record changed during synchronization".into());
        }
        if matches!(self.draft_saves.state, WriteState::Lost)
            || (previous.is_err() && self.draft.as_ref().is_none_or(|d| d.autosave_at.is_none()))
        {
            return previous;
        }
        self.start_write(None)?;
        self.wait_for_write()
    }

    pub(super) fn take_lock_file_change(&mut self) -> Option<LockedFileChange> {
        self.draft_saves.lock_file_change.take()
    }
}

#[cfg(test)]
#[path = "tests/draft_save.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/sync_latency.rs"]
mod latency;
