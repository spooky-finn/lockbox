//! Session-bound background mailbox delivery. Workers see ciphertext and provider configuration only.

use crate::{
    platform::jobs::Worker,
    sync::{
        protocol::{Hash, pairing::Slot},
        scheduler::SpaceSync,
        transport::{Result as NetworkResult, TransportError, pairing::MailboxFactory},
    },
    vault::Vault,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

struct Scope {
    profile: PathBuf,
    device: Hash,
    session: Hash,
}

#[cfg(test)]
#[path = "tests/pairing.rs"]
mod tests;

struct Reply {
    published: Vec<Slot>,
    incoming: Vec<(Slot, Vec<u8>)>,
    seen: Vec<Hash>,
    next: Option<String>,
}

pub(crate) struct Pairing {
    setup: Option<Worker<crate::vault::Result<crate::vault::pairing::VerifiedIssuer>>>,
    credential_worker: Option<(
        PathBuf,
        Hash,
        Worker<crate::vault::Result<crate::vault::pairing::CredentialResult>>,
    )>,
    credential_due: Instant,
    credential_round: usize,
    worker: Option<(Scope, Worker<NetworkResult<Reply>>)>,
    factory: Option<Arc<dyn MailboxFactory>>,
    due: Instant,
    round: usize,
    cursors: BTreeMap<Hash, Option<String>>,
    seen: BTreeMap<Hash, BTreeSet<Hash>>,
    pub link: String,
    pub confirmation: String,
    pub code: String,
    pub days: u64,
}

impl Default for Pairing {
    fn default() -> Self {
        Self::new(None)
    }
}

impl Pairing {
    pub fn new(factory: Option<Arc<dyn MailboxFactory>>) -> Self {
        Self {
            setup: None,
            worker: None,
            credential_worker: None,
            credential_due: Instant::now(),
            credential_round: 0,
            factory,
            due: Instant::now(),
            round: 0,
            cursors: BTreeMap::new(),
            seen: BTreeMap::new(),
            link: String::new(),
            confirmation: String::new(),
            code: String::new(),
            days: 7,
        }
    }

    pub(crate) fn checking_issuer(&self) -> bool {
        self.setup.is_some()
    }

    pub(crate) fn configure_issuer(
        &mut self,
        vault: &Vault,
        grant: &str,
    ) -> crate::vault::Result<()> {
        if self.setup.is_none() {
            let task = vault.prepare_issuer_setup(grant)?;
            self.setup = Some(Worker::spawn(move |_| task.verify()));
        }
        Ok(())
    }

    pub fn wake(&mut self) {
        self.due = Instant::now();
    }

    pub fn suspend(&mut self) {
        self.worker = None;
        self.credential_worker = None;
        self.setup = None;
        self.wake();
    }

    pub fn needs_tick(&self, vault: &Vault, editing: bool) -> bool {
        if !editing
            && vault.signing_error().is_none()
            && (self.setup.as_ref().is_some_and(Worker::is_finished)
                || self
                    .credential_worker
                    .as_ref()
                    .is_some_and(|(_, _, worker)| worker.is_finished()))
        {
            return true;
        }
        !editing
            && vault.has_pairing()
            && vault.signing_error().is_none()
            && self.worker.as_ref().map_or_else(
                || Instant::now() >= self.due,
                |(_, worker)| worker.is_finished(),
            )
    }

    pub fn tick(
        &mut self,
        vault: &mut Vault,
        sync: &mut SpaceSync,
        editing: bool,
        now: u64,
    ) -> Option<String> {
        if editing || vault.signing_error().is_some() {
            self.worker = None;
            return None;
        }
        self.advance(vault, sync, now).err().map(|error| {
            self.worker = None;
            self.due = Instant::now() + Duration::from_secs(15);
            error.to_string()
        })
    }

    fn advance(
        &mut self,
        vault: &mut Vault,
        sync: &mut SpaceSync,
        now: u64,
    ) -> crate::vault::Result<()> {
        if let Some(result) = self.setup.as_mut().and_then(Worker::take) {
            self.setup = None;
            vault.configure_invite_issuer(result.map_err(|_| TransportError::Unavailable)??)?;
            self.days = self.days.min(7);
        }
        if let Some((path, device, worker)) = &mut self.credential_worker {
            if path != vault.path()
                || vault
                    .device_certificate()
                    .is_none_or(|c| c.body.device != *device)
            {
                self.credential_worker = None;
            } else if let Some(result) = worker.take() {
                self.credential_worker = None;
                self.credential_due = Instant::now() + Duration::from_secs(15);
                vault.finish_credential_task(result.map_err(|_| TransportError::Unavailable)??)?;
            }
        } else if Instant::now() >= self.credential_due && vault.has_invite_issuer() {
            self.credential_due = Instant::now() + Duration::from_secs(3);
            let round = self.credential_round;
            self.credential_round = round.wrapping_add(1);
            if let Some(task) = vault.next_credential_task(round)? {
                self.credential_worker = Some((
                    vault.path().to_owned(),
                    vault.device_certificate().unwrap().body.device,
                    Worker::spawn(move |_| task.execute()),
                ));
            }
        }
        if let Some((scope, worker)) = &mut self.worker {
            if scope.profile != vault.path()
                || vault
                    .device_certificate()
                    .is_none_or(|certificate| certificate.body.device != scope.device)
            {
                self.worker = None;
                self.cursors.clear();
                self.seen.clear();
                self.wake();
                return Ok(());
            }
            let Some(reply) = worker.take() else {
                return Ok(());
            };
            let session = scope.session;
            self.worker = None;
            let reply = reply.map_err(|_| TransportError::Unavailable)??;
            vault.acknowledge_pairing(session, &reply.published)?;
            self.cursors.insert(session, reply.next);
            let seen = self.seen.entry(session).or_default();
            if seen.len() + reply.seen.len() > 512 {
                seen.clear();
            }
            seen.extend(reply.seen);
            let mut failure = None;
            for (slot, bytes) in reply.incoming {
                // Only a reply that opened and verified reaches the membership
                // change, so junk at a probed slot leaves the space sync running.
                let mut suspended = false;
                let received = vault.receive_pairing_with(session, slot, &bytes, now, &mut || {
                    sync.suspend();
                    suspended = true;
                });
                if let Err(error) = received {
                    // One malformed request cannot prevent other valid requests being reviewed.
                    if let Slot::Request(request) = slot {
                        // A valid request refused only because the link is full is
                        // fetched again once the admin rejects some.
                        if matches!(
                            error,
                            crate::vault::VaultError::Sync(
                                crate::sync::protocol::Error::ResourceBudgetExceeded
                            )
                        ) && vault.link_requests_full(session)
                            && let Some(seen) = self.seen.get_mut(&session)
                        {
                            seen.remove(&request);
                        }
                        continue;
                    }
                    failure = Some(error);
                } else if suspended {
                    sync.saved();
                }
            }
            self.due = Instant::now() + Duration::from_secs(3);
            if let Some(error) = failure {
                return Err(error);
            }
            return Ok(());
        }
        if Instant::now() < self.due {
            return Ok(());
        }
        let plans = vault.pairing_plans(now)?;
        if let Some(pending) = vault.resolving_link() {
            let session = pending.reference.ticket;
            let scope = Scope {
                profile: vault.path().to_path_buf(),
                device: vault.device_certificate().unwrap().body.device,
                session,
            };
            let factory = match &self.factory {
                Some(factory) => factory.clone(),
                None => vault.pairing_storage_factory(&pending.reference.space_name)?,
            };
            self.worker = Some((
                scope,
                Worker::spawn(move |cancel| {
                    let slot = Slot::Ticket(session);
                    let incoming = factory
                        .connect()?
                        .get(session, slot, &cancel)?
                        .map(|bytes| (slot, bytes))
                        .into_iter()
                        .collect();
                    Ok(Reply {
                        published: Vec::new(),
                        incoming,
                        seen: Vec::new(),
                        next: None,
                    })
                }),
            ));
            return Ok(());
        }
        if plans.is_empty() {
            self.due = Instant::now() + Duration::from_secs(15);
            return Ok(());
        }
        let plan = plans[self.round % plans.len()].clone();
        self.round = self.round.wrapping_add(1);
        let session = plan.ticket.body.id;
        let scope = Scope {
            profile: vault.path().to_path_buf(),
            device: vault.device_certificate().unwrap().body.device,
            session,
        };
        let factory = match &self.factory {
            Some(factory) => factory.clone(),
            None => vault.pairing_factory(&plan.ticket)?,
        };
        let cursor = self.cursors.get(&session).cloned().flatten();
        let mut seen = self.seen.get(&session).cloned().unwrap_or_default();
        seen.extend(plan.known_requests.iter().copied());
        self.worker = Some((
            scope,
            Worker::spawn(move |cancel| {
                let mut mailbox = factory.connect()?;
                let mut reply = Reply {
                    published: Vec::new(),
                    incoming: Vec::new(),
                    seen: Vec::new(),
                    next: None,
                };
                // Fetch terminal policy first; an old in-flight offer must not bypass cancellation.
                for slot in &plan.probes {
                    cancel.check()?;
                    match mailbox.get(session, *slot, &cancel) {
                        Ok(Some(bytes)) => reply.incoming.push((*slot, bytes)),
                        Ok(None) => {}
                        // Any bucket writer can garble a probed slot. Such an object
                        // reads as absent for this slot only and is probed again next
                        // round; other slots, deliveries and requests still proceed.
                        Err(
                            error @ (TransportError::Budget
                            | TransportError::InvalidResponse
                            | TransportError::Verification(_)),
                        ) => {
                            dioxus::logger::tracing::warn!(
                                "pairing: skipped an unreadable {} object: {error}",
                                slot.key()
                            );
                        }
                        Err(error) => return Err(error),
                    }
                }
                for delivery in &plan.outgoing {
                    cancel.check()?;
                    mailbox.put(
                        delivery.slot.address(session),
                        delivery.slot,
                        &delivery.bytes.0,
                        &cancel,
                    )?;
                    reply.published.push(delivery.slot);
                }
                if plan.list_requests {
                    cancel.check()?;
                    let page = mailbox.requests(session, cursor.as_deref())?;
                    if page.objects.len() > 1000
                        || page
                            .next
                            .as_ref()
                            .is_some_and(|next| Some(next) == cursor.as_ref())
                    {
                        return Err(TransportError::InvalidResponse);
                    }
                    reply.next = page.next;
                    for request in page
                        .objects
                        .into_iter()
                        .filter(|request| !seen.contains(request))
                        .take(16)
                    {
                        cancel.check()?;
                        match mailbox.get(session, Slot::Request(request), &cancel) {
                            Ok(Some(bytes)) => {
                                reply.seen.push(request);
                                reply.incoming.push((Slot::Request(request), bytes));
                            }
                            Ok(None) => {}
                            Err(
                                TransportError::Budget
                                | TransportError::InvalidResponse
                                | TransportError::Verification(_),
                            ) => {
                                reply.seen.push(request);
                            }
                            Err(error) => return Err(error),
                        }
                    }
                }
                Ok(reply)
            }),
        ));
        Ok(())
    }
}
