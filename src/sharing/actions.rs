//! Reviewed public artifacts and session-scoped file jobs. No provider or native
//! dialogs. Vault owns every durable admission/membership operation.

use crate::{
    desktop::{
        CommandReport,
        workspace::{Page, Unlocked},
    },
    platform::jobs::Worker,
    sharing::files as sharing_files,
    sync::{
        protocol::{
            Admission, AdmissionReceipt, Certificate, Hash, Invitation, Machine, Role, Signed,
            SpaceDescriptor, canonical, decode,
        },
        scheduler::{SpaceSync, Status},
    },
    vault::Vault,
};
use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Certificate,
    Invitation,
    Response,
    Receipt,
}

#[cfg(test)]
#[path = "tests/actions.rs"]
mod tests;

impl Kind {
    pub fn file_name(self) -> &'static str {
        match self {
            Self::Certificate => "lockbox-device.json",
            Self::Invitation => "lockbox-invitation.json",
            Self::Response => "lockbox-response.json",
            Self::Receipt => "lockbox-confirmation.json",
        }
    }

    fn detect(bytes: &[u8]) -> Result<Self, String> {
        // Filenames never establish artifact type; select only a structural hint.
        if bytes.len() > crate::sync::protocol::MAX_INVITATION_BYTES {
            return Err("Sharing file is too large".into());
        }
        let value: serde_json::Value = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        let object = value.as_object().ok_or("Unrecognized sharing file")?;
        Ok(if object.contains_key("confirmation") {
            Self::Receipt
        } else if object.contains_key("request") {
            Self::Response
        } else if object.contains_key("offer") {
            Self::Invitation
        } else if object.contains_key("body") {
            Self::Certificate
        } else {
            return Err("Unrecognized sharing file".into());
        })
    }
}

pub(crate) enum Artifact {
    Certificate(Signed<Certificate>),
    Invitation(Invitation),
    Response(Admission),
    Receipt(AdmissionReceipt),
}

impl Artifact {
    fn detect(bytes: &[u8]) -> Result<Self, String> {
        // Drop the untyped detection tree before strict decoding and verification.
        Self::decode(Kind::detect(bytes)?, bytes)
    }

    fn decode(kind: Kind, bytes: &[u8]) -> Result<Self, String> {
        let result = (|| -> crate::sync::protocol::Result<Self> {
            Ok(match kind {
                Kind::Certificate => {
                    let certificate: Signed<Certificate> = decode(bytes)?;
                    certificate.verify()?;
                    Self::Certificate(certificate)
                }
                Kind::Invitation => {
                    let invitation = Invitation::decode(bytes)?;
                    Machine::verify_invitation(&invitation, invitation.descriptor())?;
                    Self::Invitation(invitation)
                }
                Kind::Response => {
                    let response = Admission::decode(bytes)?;
                    response.verify_consent()?;
                    Self::Response(response)
                }
                Kind::Receipt => Self::Receipt(AdmissionReceipt::decode(bytes)?),
            })
        })();
        result.map_err(|e| e.to_string())
    }
}

#[derive(Clone)]
pub(crate) struct Output {
    pub kind: Kind,
    pub bytes: Arc<Vec<u8>>,
    pub code: Option<Hash>,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Ticket {
    session: u64,
    space: Option<SpaceDescriptor>,
}

enum FileReply {
    Imported(Box<Artifact>),
    Exported,
}

pub(crate) struct Sharing {
    pub links: crate::sharing::pairing::Pairing,
    session: u64,
    job: Option<(Ticket, Worker<Result<FileReply, String>>)>,
    applying_command: bool,
    profile_refresh: bool,
    output_dialog: bool,
    pub(super) ready_link_copy: Option<(LinkCopy, zeroize::Zeroizing<String>)>,
    pub(super) copied_link: Option<LinkCopy>,
    pub review: Option<Artifact>,
    pub output: Option<Output>,
    pub saved_output: Option<Output>,
    pub joining: bool,
    pub recipient_verified: bool,
    pub invitation_role: Role,
    pub code: String,
    pub expiry_days: u64,
    pub confirm_remove: Option<Hash>,
    pub notice: Option<&'static str>,
}

impl Default for Sharing {
    fn default() -> Self {
        static SESSIONS: AtomicU64 = AtomicU64::new(1);
        Self {
            links: crate::sharing::pairing::Pairing::default(),
            session: SESSIONS.fetch_add(1, Ordering::Relaxed),
            job: None,
            applying_command: false,
            profile_refresh: false,
            output_dialog: false,
            ready_link_copy: None,
            copied_link: None,
            review: None,
            output: None,
            saved_output: None,
            joining: false,
            recipient_verified: false,
            invitation_role: Role::Reader,
            code: String::new(),
            expiry_days: 7,
            confirm_remove: None,
            notice: None,
        }
    }
}

impl Sharing {
    pub fn has_artifact(&self) -> bool {
        self.review.is_some() || self.output.is_some()
    }

    pub fn connected(&self) -> bool {
        self.notice == Some("This device joined the space")
    }

    pub fn cancel_review(&mut self) {
        self.review = None;
        self.recipient_verified = false;
        self.invitation_role = Role::Reader;
        self.code.clear();
    }

    pub fn cancel_output(&mut self) {
        self.output = None;
        self.saved_output = None;
        self.output_dialog = false;
        self.notice = None;
    }

    pub fn ticket(&self, vault: &Vault) -> Ticket {
        Ticket {
            session: self.session,
            space: vault.space_descriptor(),
        }
    }
    pub fn matches(&self, vault: &Vault, ticket: &Ticket) -> bool {
        self.ticket(vault) == *ticket
    }
    pub fn busy(&self) -> bool {
        self.applying_command || self.job.is_some()
    }
    pub fn needs_poll(&self) -> bool {
        self.job.as_ref().is_some_and(|(_, job)| job.is_finished())
    }

    pub(crate) fn take_profile_refresh(&mut self) -> bool {
        std::mem::take(&mut self.profile_refresh)
    }

    pub(super) fn mark_profile_refresh(&mut self) {
        self.profile_refresh = true;
    }

    pub(super) fn has_output_dialog(&self) -> bool {
        self.output_dialog
    }

    pub(super) fn take_output_dialog(&mut self) -> bool {
        std::mem::take(&mut self.output_dialog)
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Action {
    Certificate,
    Issue(Role),
    Accept,
    Admit,
    Join,
    Cancel(Hash),
    Reexport(Hash),
    Response(Hash),
    Refresh(Hash),
    Forget(Hash),
    Remove(Hash),
    Role(Hash, Role),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum LinkCopy {
    Confirmation,
    Link(Hash),
    Code(Hash),
}

impl Unlocked {
    pub fn retry_sync(&mut self) {
        // Reconciliation updates the typed protection notice without installing
        // incoming history or disturbing an active draft.
        if let Err(error) = self.request_vault_command(
            |vault| {
                let _ = vault.reconcile_profile();
            },
            |workspace, ()| workspace.sync.retry(),
        ) {
            self.error = Some(error);
        }
    }

    pub fn set_participant_name(&mut self, user: Hash, name: &str) {
        if self.sharing_blocked() {
            return;
        }
        let name = name.to_owned();
        if let Err(error) = self.request_vault_result(
            move |vault| vault.set_participant_name(user, &name),
            |workspace, result| workspace.error = result.err().map(|error| error.to_string()),
        ) {
            self.error = Some(error);
        }
    }

    pub fn resolve_conflict(
        &mut self,
        entity: crate::sync::protocol::Entity,
        revision: crate::sync::protocol::Revision,
    ) {
        self.request_record_resolution(move |vault| vault.resolve_sync(entity, revision));
    }

    pub fn rebase_change(&mut self, hash: Hash) {
        self.request_record_resolution(move |vault| vault.rebase_edit(hash));
    }

    pub(super) fn request_link_copy(&mut self, target: LinkCopy) {
        self.sharing.ready_link_copy = None;
        self.sharing.copied_link = None;
        if let Err(error) = self.request_vault_result(
            move |vault| {
                match target {
                    LinkCopy::Confirmation => vault.confirmation_link().map(|link| link.link()),
                    LinkCopy::Link(id) => vault.export_link(id, false),
                    LinkCopy::Code(id) => vault.export_link(id, true),
                }
                .map(zeroize::Zeroizing::new)
            },
            move |workspace, result| match result {
                Ok(value) => {
                    workspace.sharing.ready_link_copy = Some((target, value));
                }
                Err(error) => workspace.error = Some(error.to_string()),
            },
        ) {
            self.error = Some(error);
        }
    }

    fn request_record_resolution(
        &mut self,
        resolve: impl FnOnce(&mut Vault) -> crate::vault::Result<()> + Send + 'static,
    ) {
        if let Err(error) = self.request_vault_result(resolve, |workspace, result| {
            workspace.error = result.err().map(|error| error.to_string());
            if workspace.error.is_none() {
                workspace.sync.saved();
            }
        }) {
            self.error = Some(error);
        }
    }

    pub fn retry_profile_protection(&mut self) {
        if let Err(error) = self.request_vault_result(
            |vault| vault.reconcile_profile(),
            |workspace, result| {
                workspace.error = result.err().map(|error| error.to_string());
                if workspace.error.is_none() {
                    workspace.sync.retry();
                }
            },
        ) {
            self.error = Some(error);
        }
    }

    pub fn sharing_blocked(&self) -> bool {
        self.is_editing()
            || self.saving_draft()
            || self.sharing.busy()
            || self.vault.signing_error().is_some()
            || self.vault.has_pending_exchange()
    }

    pub fn open_sharing(&mut self) {
        if !self.editor_is_clear() {
            return;
        }
        self.page = Page::Sharing;
        self.show_password = false;
        self.confirm_delete = false;
    }

    pub fn is_controller(&self) -> bool {
        self.vault.device_certificate().is_some_and(|certificate| {
            self.vault
                .space_controller()
                .is_ok_and(|id| id == certificate.body.device)
        })
    }

    pub fn import_sharing(&mut self, ticket: Ticket, path: PathBuf) {
        if !self.sharing.matches(&self.vault, &ticket) || self.sharing.busy() {
            return;
        }
        self.sharing.job = Some((
            ticket,
            Worker::spawn(move |cancel| {
                let bytes = sharing_files::read(&path, &cancel)?;
                Artifact::detect(&bytes)
                    .map(Box::new)
                    .map(FileReply::Imported)
            }),
        ));
        self.error = None;
    }

    pub fn export_sharing(&mut self, ticket: Ticket, path: PathBuf, output: Output) {
        if !self.sharing.matches(&self.vault, &ticket) || self.sharing.busy() {
            return;
        }
        if self
            .sharing
            .output
            .as_ref()
            .or(self.sharing.saved_output.as_ref())
            .is_none_or(|current| !Arc::ptr_eq(&current.bytes, &output.bytes))
        {
            return;
        }
        self.sharing.cancel_review();
        self.sharing.cancel_output();
        self.sharing.output = Some(output.clone());
        self.sharing.confirm_remove = None;
        self.sharing.job = Some((
            ticket,
            Worker::spawn(move |cancel| {
                sharing_files::write(&path, &output.bytes, &cancel).map(|()| FileReply::Exported)
            }),
        ));
        self.error = None;
    }

    /// Advance link exchange off the UI thread. The desktop adapter persists
    /// recent-profile metadata only after a completed join.
    pub(crate) fn request_pairing_tick(&mut self, now: u64) -> Result<(), String> {
        let editing = self.is_editing();
        self.request_sharing_command(
            move |vault, sharing, sync| {
                let was_joining = vault.pairing_waits_to_join();
                let error = sharing.links.tick(vault, sync, editing, now);
                if was_joining
                    && !vault.pairing_waits_to_join()
                    && vault.joining_link().is_some_and(|link| link.joined)
                {
                    sharing.joining = false;
                    sharing.profile_refresh = true;
                    sync.saved();
                }
                error.map_or(Ok(()), Err)
            },
            |workspace, result| {
                if let Err(error) = result {
                    workspace.error = Some(error);
                }
            },
        )
    }

    /// Move the session-scoped jobs with their vault. During a command a
    /// placeholder presents the busy state; no stale provider reply is applied.
    pub(super) fn request_sharing_command<
        T: Send + 'static,
        E: std::fmt::Display + Send + 'static,
    >(
        &mut self,
        command: impl FnOnce(&mut Vault, &mut Sharing, &mut SpaceSync) -> Result<T, E> + Send + 'static,
        apply: impl FnOnce(&mut Self, Result<T, E>) + Send + 'static,
    ) -> Result<(), String> {
        let sharing = std::mem::take(&mut self.sharing);
        self.sharing.joining = sharing.joining;
        self.sharing.applying_command = true;
        let sync = std::mem::take(&mut self.sync);
        self.sync.status = Status::Syncing;

        let input = Arc::new(Mutex::new(Some((sharing, sync))));
        let work = Arc::clone(&input);
        let requested = self.request_reported_vault_command(
            move |vault| {
                let (mut sharing, mut sync) = work.lock().unwrap().take().unwrap();
                let result = command(vault, &mut sharing, &mut sync);
                (result, sharing, sync)
            },
            |_, (result, _, _)| CommandReport {
                error: result.as_ref().err().map(ToString::to_string),
                file_change: None,
            },
            move |workspace, (result, sharing, sync)| {
                workspace.sharing = sharing;
                workspace.sync = sync;
                apply(workspace, result);
            },
        );
        if requested.is_err() {
            (self.sharing, self.sync) = input.lock().unwrap().take().unwrap();
        }
        requested
    }

    pub fn poll_sharing(&mut self, now: u64) {
        if !self.sharing.needs_poll() {
            return;
        }
        let (ticket, mut job) = self.sharing.job.take().unwrap();
        if !self.sharing.matches(&self.vault, &ticket) {
            return;
        }
        let result = job
            .take()
            .unwrap()
            .map_err(|_| "Sharing file operation failed".to_owned())
            .and_then(|reply| reply);
        self.error = (|| -> Result<(), String> {
            match result? {
                FileReply::Exported => {
                    self.sharing.saved_output = self.sharing.output.take();
                    self.sharing.notice = Some("Sharing file saved");
                }
                FileReply::Imported(artifact) => {
                    match &*artifact {
                        Artifact::Response(response) => self
                            .vault
                            .verify_invitation_response(response, now)
                            .map_err(|e| e.to_string())?,
                        Artifact::Receipt(receipt) => {
                            self.vault
                                .verify_join_receipt(receipt)
                                .map_err(|e| e.to_string())?;
                        }
                        _ => {}
                    }
                    self.sharing.cancel_review();
                    self.sharing.cancel_output();
                    self.sharing.review = Some(*artifact);
                }
            }
            Ok(())
        })()
        .err();
    }

    pub fn request_sharing_action(&mut self, action: Action, now: u64) {
        if self.is_editing() {
            self.error = Some("Save or cancel the current edit before managing sharing".into());
            return;
        }
        if self.sharing.busy() {
            self.error = Some("Wait for the sharing file operation to finish".into());
            return;
        }
        if let Err(error) = self.request_sharing_command(
            move |vault, sharing, sync| sharing.apply_action(vault, sync, action, now),
            move |workspace, result| {
                workspace.error = result.err();
                if workspace.error.is_none() {
                    workspace.sync.saved();
                    if matches!(action, Action::Join) {
                        workspace.selected = None;
                        workspace.directories = Default::default();
                        workspace.sharing.profile_refresh = true;
                    }
                    workspace.sharing.output_dialog = workspace.sharing.output.is_some();
                }
            },
        ) {
            self.error = Some(error);
        }
    }

    #[cfg(test)]
    pub(crate) fn sharing_action(&mut self, action: Action, now: u64) {
        self.request_sharing_action(action, now);
        self.complete_background_save();
        self.sharing.output_dialog = false;
    }
}

impl Sharing {
    fn apply_action(
        &mut self,
        vault: &mut Vault,
        sync: &mut SpaceSync,
        action: Action,
        now: u64,
    ) -> Result<(), String> {
        if !matches!(action, Action::Certificate) {
            vault.reconcile_profile().map_err(|e| e.to_string())?;
        }
        // A revoked/cancelled admission must not remain available through an
        // older open export dialog or the previous output panel.
        self.output = None;
        self.saved_output = None;
        sync.suspend();
        let mut code = None;
        let (kind, bytes) = match action {
            Action::Certificate => (
                Kind::Certificate,
                canonical(
                    &vault
                        .device_certificate()
                        .ok_or("This profile has no device certificate")?,
                )
                .map_err(|e| e.to_string())?,
            ),
            Action::Issue(role) => {
                if !self.recipient_verified {
                    return Err(
                        "Verify the recipient fingerprints through a trusted channel first".into(),
                    );
                }
                let Some(Artifact::Certificate(certificate)) = self.review.as_ref() else {
                    return Err("Import the recipient device file first".into());
                };
                let seconds = self
                    .expiry_days
                    .checked_mul(86400)
                    .ok_or("Invalid invitation deadline")?;
                let expires = now
                    .checked_add(seconds)
                    .ok_or("Invalid invitation deadline")?;
                let invitation = vault
                    .issue_invitation(certificate.clone(), role, Some(expires))
                    .map_err(|e| e.to_string())?;
                code = Some(invitation.verification_code().map_err(|e| e.to_string())?);
                (
                    Kind::Invitation,
                    invitation.bytes().map_err(|e| e.to_string())?,
                )
            }
            Action::Accept => {
                let Some(Artifact::Invitation(invitation)) = self.review.as_ref() else {
                    return Err("Import an invitation first".into());
                };
                let supplied = self
                    .code
                    .trim()
                    .to_ascii_lowercase()
                    .parse::<Hash>()
                    .map_err(|_| "Enter the verification code received from the owner")?;
                if supplied != invitation.verification_code().map_err(|e| e.to_string())? {
                    return Err("The verification code does not match the invitation".into());
                }
                let expected = invitation.descriptor().clone();
                let response = vault
                    .accept_invitation(invitation.clone(), &expected)
                    .map_err(|e| e.to_string())?;
                (Kind::Response, response.bytes().map_err(|e| e.to_string())?)
            }
            Action::Admit => {
                let Some(Artifact::Response(response)) = self.review.as_ref() else {
                    return Err("Import a signed response first".into());
                };
                let receipt = vault
                    .admit_invitation(response.clone(), now)
                    .map_err(|e| e.to_string())?;
                (Kind::Receipt, receipt.bytes().map_err(|e| e.to_string())?)
            }
            Action::Join => {
                let Some(Artifact::Receipt(receipt)) = self.review.as_ref() else {
                    return Err("Import an admission confirmation first".into());
                };
                vault
                    .join_invitation(receipt.clone())
                    .map_err(|e| e.to_string())?;
                *self = Self::default();
                self.notice = Some("This device joined the space");
                return Ok(());
            }
            Action::Reexport(id) => {
                let invitation = vault.export_invitation(id).map_err(|e| e.to_string())?;
                code = Some(invitation.verification_code().map_err(|e| e.to_string())?);
                (
                    Kind::Invitation,
                    invitation.bytes().map_err(|e| e.to_string())?,
                )
            }
            Action::Response(id) => (
                Kind::Response,
                vault
                    .export_invitation_response(id)
                    .map_err(|e| e.to_string())?
                    .bytes()
                    .map_err(|e| e.to_string())?,
            ),
            Action::Refresh(id) => (
                Kind::Receipt,
                vault
                    .refresh_invitation_receipt(id)
                    .map_err(|e| e.to_string())?
                    .bytes()
                    .map_err(|e| e.to_string())?,
            ),
            Action::Cancel(id) => {
                vault.cancel_invitation(id).map_err(|e| e.to_string())?;
                self.notice = Some("Invitation cancelled");
                return Ok(());
            }
            Action::Forget(id) => {
                vault
                    .forget_invitation(id, now)
                    .map_err(|e| e.to_string())?;
                self.notice = Some("Invitation details forgotten");
                return Ok(());
            }
            Action::Remove(device) => {
                if self.confirm_remove != Some(device) {
                    return Err("Confirm which device to remove".into());
                }
                if vault.space_controller().map_err(|e| e.to_string())? == device {
                    return Err("The controlling device cannot be removed".into());
                }
                let withdrawn = vault
                    .remove_space_device(device)
                    .map_err(|e| e.to_string())?;
                self.confirm_remove = None;
                self.notice = Some(if withdrawn {
                    "Device access removed; this participant's pending invitations were cancelled"
                } else {
                    "Device access removed"
                });
                return Ok(());
            }
            Action::Role(user, role) => {
                let members = vault
                    .space_members()
                    .map_err(|e| e.to_string())?
                    .into_iter()
                    .map(|(c, old)| {
                        let new = if c.body.user == user { role } else { old };
                        (c, new)
                    })
                    .collect();
                vault
                    .set_space_members(members)
                    .map_err(|e| e.to_string())?;
                self.notice = Some("Participant role updated");
                return Ok(());
            }
        };
        self.output = Some(Output {
            kind,
            bytes: Arc::new(bytes),
            code,
        });
        self.cancel_review();
        self.notice = Some("Sharing file ready to save");
        Ok(())
    }
}
