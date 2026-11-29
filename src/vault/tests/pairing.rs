use super::*;
use crate::{
    records::entry::Entry,
    sync::protocol::Invitation,
    vault::{ProfileStore, witness::MemoryWitness},
};
use secrecy::SecretString;

type Messages = BTreeMap<(String, Hash, Slot), Vec<u8>>;

fn profile(store: &ProfileStore, path: &std::path::Path, username: &str) -> Vault {
    let mut vault = crate::vault::sharing_tests::create(store, path);
    vault.profile.as_mut().unwrap().username = username.into();
    vault.save().unwrap();
    vault
}

fn round(vault: &mut Vault, messages: &mut Messages, now: u64) {
    if let Some(pending) = vault.resolving_link() {
        let hash = pending.reference.ticket;
        let slot = Slot::Ticket(hash);
        if let Some(bytes) = messages.get(&(pending.reference.space_name.clone(), hash, slot)) {
            vault.receive_pairing(hash, slot, bytes, now).unwrap();
        }
    }
    for plan in vault.pairing_plans(now).unwrap() {
        let session = plan.ticket.body.id;
        let space = plan.ticket.body.space_name;
        let mut published = Vec::new();
        for outgoing in plan.outgoing {
            messages.insert(
                (space.clone(), outgoing.slot.address(session), outgoing.slot),
                outgoing.bytes.0,
            );
            published.push(outgoing.slot);
        }
        vault.acknowledge_pairing(session, &published).unwrap();
        let mut probes = plan.probes;
        if plan.list_requests {
            probes.extend(messages.keys().filter_map(|(name, id, slot)| {
                (name == &space && *id == session && matches!(slot, Slot::Request(_)))
                    .then_some(*slot)
            }));
        }
        for slot in probes {
            if let Some(bytes) = messages.get(&(space.clone(), session, slot)) {
                vault.receive_pairing(session, slot, bytes, now).unwrap();
            }
        }
    }
}

fn pump(owner: &mut Vault, guest: &mut Vault, messages: &mut Messages, now: u64) {
    for _ in 0..6 {
        round(owner, messages, now);
        round(guest, messages, now);
    }
}

fn ticket(owner: &Vault, session: Hash) -> Ticket {
    owner
        .issued_links()
        .find(|link| link.ticket.body.id == session)
        .unwrap()
        .ticket
        .clone()
}

#[test]
fn link_connects_exact_named_device_with_consent_survives_restart_and_is_single_use() {
    let directory = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(Arc::new(MemoryWitness::default()));
    let owner_path = directory.path().join("owner.lbx");
    let guest_path = directory.path().join("guest.lbx");
    let mut owner = profile(&store, &owner_path, "Administrator");
    let mut guest = profile(&store, &guest_path, "Alice <Device>");
    let mut record = Entry::new();
    record.title = "Shared fictional record".into();
    record.password = "fictional-record-password".into();
    owner.upsert_entry(record).unwrap();
    let session = owner.create_link(10, 1).unwrap();
    let ticket = ticket(&owner, session);
    let link = ticket.link().unwrap();
    assert!(link.starts_with("lockbox://invite/"));
    assert!(!link.contains("fictional-secret"));
    assert!(guest.request_link(&link, &"00".repeat(32), 10).is_err());
    assert!(guest.joining_link().is_none());
    guest
        .request_link(&link, &ticket.verification_code().unwrap().to_string(), 10)
        .unwrap();
    let mut messages = Messages::new();
    pump(&mut owner, &mut guest, &mut messages, 10);
    let contact = owner
        .issued_links()
        .next()
        .unwrap()
        .requests
        .values()
        .next()
        .unwrap()
        .clone();
    let request = contact.hash().unwrap();
    assert_eq!(contact.body.username, "Alice <Device>");
    assert_eq!(
        contact.body.certificate.hash().unwrap(),
        guest.device_certificate().unwrap().hash().unwrap()
    );
    assert!(
        owner
            .approve_link_request(session, request, Role::Editor, false, 10)
            .is_err()
    );
    assert!(owner.issued_links().next().unwrap().approval.is_none());
    assert!(
        !String::from_utf8_lossy(
            &messages[&(
                ticket.body.space_name.clone(),
                session,
                Slot::Request(request)
            )]
        )
        .contains("Alice")
    );
    owner
        .approve_link_request(session, request, Role::Editor, true, 10)
        .unwrap();
    drop(owner);
    drop(guest);
    let password = SecretString::from("test master".to_owned());
    let mut owner = store.open(&owner_path, &password).unwrap();
    let mut guest = store.open(&guest_path, &password).unwrap();
    pump(&mut owner, &mut guest, &mut messages, 11);
    assert!(guest.joining_link().unwrap().offer.is_some());
    assert!(!guest.joining_link().unwrap().consented);
    assert!(owner.space_descriptor() != guest.space_descriptor());
    guest.consent_link(session, 12).unwrap();
    pump(&mut owner, &mut guest, &mut messages, 12);
    assert!(guest.joining_link().unwrap().joined);
    assert!(owner.space_descriptor() == guest.space_descriptor());
    assert_eq!(guest.entries()[0].password, "fictional-record-password");
    assert_eq!(
        owner.participant_name(contact.body.certificate.body.user),
        Some("Alice <Device>")
    );
    assert_eq!(
        owner
            .issued_links()
            .next()
            .unwrap()
            .closed
            .as_ref()
            .unwrap()
            .body
            .reason,
        ClosedReason::Used
    );
    let objects = owner.sync_state().unwrap().objects.len();
    owner.retry_pairing().unwrap();
    guest.retry_pairing().unwrap();
    pump(&mut owner, &mut guest, &mut messages, 13);
    assert_eq!(owner.sync_state().unwrap().objects.len(), objects);
    let mut other = profile(&store, &directory.path().join("other.lbx"), "Other");
    other
        .request_link(&link, &ticket.verification_code().unwrap().to_string(), 13)
        .unwrap();
    pump(&mut owner, &mut other, &mut messages, 13);
    assert_eq!(
        other.joining_link().unwrap().closed,
        Some(ClosedReason::Used)
    );
    assert_eq!(owner.space_members().unwrap().len(), 2);
    assert!(
        owner
            .approve_link_request(session, request, Role::Reader, true, 13)
            .is_err()
    );
    assert!(!String::from_utf8_lossy(&std::fs::read(&owner_path).unwrap()).contains("Alice"));
}

#[test]
fn concurrent_requests_cannot_inherit_approval_or_decrypt_another_devices_offer() {
    let directory = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(Arc::new(MemoryWitness::default()));
    let mut owner = profile(&store, &directory.path().join("owner.lbx"), "Owner");
    let mut alice = profile(&store, &directory.path().join("alice.lbx"), "Alice");
    let mut bob = profile(&store, &directory.path().join("bob.lbx"), "Bob");
    let session = owner.create_link(0, 1).unwrap();
    let ticket = ticket(&owner, session);
    let link = ticket.link().unwrap();
    let code = ticket.verification_code().unwrap().to_string();
    alice.request_link(&link, &code, 0).unwrap();
    bob.request_link(&link, &code, 0).unwrap();
    let mut messages = Messages::new();
    pump(&mut owner, &mut alice, &mut messages, 0);
    pump(&mut owner, &mut bob, &mut messages, 0);
    let a = alice
        .joining_link()
        .unwrap()
        .request
        .as_ref()
        .unwrap()
        .clone();
    let b = bob
        .joining_link()
        .unwrap()
        .request
        .as_ref()
        .unwrap()
        .clone();
    assert_eq!(owner.issued_links().next().unwrap().requests.len(), 2);
    let mut tampered = a.clone();
    tampered.body.username = "Bob".into();
    let bad_hash = tampered.hash().unwrap();
    let frame = Envelope::seal(
        &ticket,
        bad_hash,
        Kind::Request,
        &ticket.body.controller.body,
        &tampered,
    )
    .unwrap();
    assert!(
        owner
            .receive_pairing(session, Slot::Request(bad_hash), &frame.bytes().unwrap(), 0)
            .is_err()
    );
    owner
        .approve_link_request(session, a.hash().unwrap(), Role::Reader, true, 0)
        .unwrap();
    assert!(
        owner
            .approve_link_request(session, b.hash().unwrap(), Role::Editor, true, 0)
            .is_err()
    );
    pump(&mut owner, &mut alice, &mut messages, 1);
    let encrypted = &messages[&(
        ticket.body.space_name.clone(),
        session,
        Slot::Offer(a.hash().unwrap()),
    )];
    let frame = Envelope::decode(encrypted).unwrap();
    assert!(
        frame
            .open::<Invitation>(
                &ticket,
                a.hash().unwrap(),
                Kind::Offer,
                &bob.profile.as_ref().unwrap().sync_secret()
            )
            .is_err()
    );
    assert!(
        frame
            .open::<Invitation>(
                &ticket,
                b.hash().unwrap(),
                Kind::Offer,
                &alice.profile.as_ref().unwrap().sync_secret()
            )
            .is_err()
    );
    alice.consent_link(session, 2).unwrap();
    pump(&mut owner, &mut alice, &mut messages, 2);
    let members = owner.space_members().unwrap();
    assert!(
        members
            .iter()
            .any(|(certificate, role)| certificate.hash().unwrap()
                == a.body.certificate.hash().unwrap()
                && *role == Role::Reader)
    );
    assert!(
        !members
            .iter()
            .any(|(certificate, _)| certificate.hash().unwrap()
                == b.body.certificate.hash().unwrap())
    );
}

#[test]
fn cancellation_and_expiry_block_admission_but_reserved_admission_finishes() {
    let directory = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(Arc::new(MemoryWitness::default()));
    let mut owner = profile(&store, &directory.path().join("owner.lbx"), "Owner");
    let mut guest = profile(&store, &directory.path().join("guest.lbx"), "Guest");
    let session = owner.create_link(0, 1).unwrap();
    let ticket = ticket(&owner, session);
    guest
        .request_link(
            &ticket.link().unwrap(),
            &ticket.verification_code().unwrap().to_string(),
            0,
        )
        .unwrap();
    let mut messages = Messages::new();
    pump(&mut owner, &mut guest, &mut messages, 0);
    let request = guest
        .joining_link()
        .unwrap()
        .request
        .as_ref()
        .unwrap()
        .hash()
        .unwrap();
    owner
        .approve_link_request(session, request, Role::Reader, true, 0)
        .unwrap();
    pump(&mut owner, &mut guest, &mut messages, 1);
    guest.consent_link(session, 1).unwrap();
    round(&mut guest, &mut messages, 2);
    round(&mut owner, &mut messages, 2);
    assert_eq!(owner.space_members().unwrap().len(), 2);
    assert!(owner.cancel_link(session).is_err());
    pump(&mut owner, &mut guest, &mut messages, 86401);
    assert!(guest.joining_link().unwrap().joined);
    assert_eq!(
        owner
            .issued_links()
            .next()
            .unwrap()
            .closed
            .as_ref()
            .unwrap()
            .body
            .reason,
        ClosedReason::Used
    );

    let unused = owner.create_link(86401, 1).unwrap();
    owner.advance_pairing(172801).unwrap();
    assert_eq!(
        owner
            .issued_links()
            .find(|link| link.ticket.body.id == unused)
            .unwrap()
            .closed
            .as_ref()
            .unwrap()
            .body
            .reason,
        ClosedReason::Expired
    );
    let cancelled = owner.create_link(172802, 1).unwrap();
    owner.cancel_link(cancelled).unwrap();
    assert_eq!(
        owner
            .issued_links()
            .find(|link| link.ticket.body.id == cancelled)
            .unwrap()
            .closed
            .as_ref()
            .unwrap()
            .body
            .reason,
        ClosedReason::Cancelled
    );
}

fn approved_link(
    store: &ProfileStore,
    directory: &std::path::Path,
    messages: &mut Messages,
) -> (Vault, Vault, Hash, Hash) {
    let mut owner = profile(store, &directory.join("owner.lbx"), "Owner");
    let mut guest = profile(store, &directory.join("guest.lbx"), "Guest");
    let session = owner.create_link(0, 1).unwrap();
    let ticket = ticket(&owner, session);
    guest
        .request_link(
            &ticket.link().unwrap(),
            &ticket.verification_code().unwrap().to_string(),
            0,
        )
        .unwrap();
    pump(&mut owner, &mut guest, messages, 0);
    let request = guest
        .joining_link()
        .unwrap()
        .request
        .as_ref()
        .unwrap()
        .hash()
        .unwrap();
    owner
        .approve_link_request(session, request, Role::Reader, true, 0)
        .unwrap();
    let invitation = owner
        .issued_links()
        .next()
        .unwrap()
        .approval
        .as_ref()
        .unwrap()
        .invitation
        .unwrap();
    (owner, guest, session, invitation)
}

fn closed_reason(owner: &Vault, session: Hash) -> Option<ClosedReason> {
    owner
        .issued_links()
        .find(|link| link.ticket.body.id == session)
        .unwrap()
        .closed
        .as_ref()
        .map(|closure| closure.body.reason)
}

#[test]
fn cancelling_a_link_invitation_before_delivery_closes_the_link_and_withholds_the_offer() {
    let directory = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(Arc::new(MemoryWitness::default()));
    let mut messages = Messages::new();
    let (mut owner, mut guest, session, invitation) =
        approved_link(&store, directory.path(), &mut messages);
    // The offer is queued by the approval but not yet published.
    owner.cancel_invitation(invitation).unwrap();
    pump(&mut owner, &mut guest, &mut messages, 1);
    assert!(
        !messages
            .keys()
            .any(|(_, _, slot)| matches!(slot, Slot::Offer(_)))
    );
    assert_eq!(
        closed_reason(&owner, session),
        Some(ClosedReason::Cancelled)
    );
    let joining = guest.joining_link().unwrap();
    assert!(joining.offer.is_none());
    assert_eq!(joining.closed, Some(ClosedReason::Cancelled));
}

#[test]
fn cancelling_a_delivered_link_invitation_closes_the_link_instead_of_failing_every_tick() {
    let directory = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(Arc::new(MemoryWitness::default()));
    let mut messages = Messages::new();
    let (mut owner, mut guest, session, invitation) =
        approved_link(&store, directory.path(), &mut messages);
    pump(&mut owner, &mut guest, &mut messages, 1);
    assert!(guest.joining_link().unwrap().offer.is_some());
    owner.cancel_invitation(invitation).unwrap();
    // A peer that already saw the offer may still consent; it must not be admitted
    // and the owner's rounds (which unwrap every receive) must not keep failing.
    guest.consent_link(session, 1).unwrap();
    pump(&mut owner, &mut guest, &mut messages, 2);
    pump(&mut owner, &mut guest, &mut messages, 3);
    assert_eq!(owner.space_members().unwrap().len(), 1);
    assert_eq!(
        closed_reason(&owner, session),
        Some(ClosedReason::Cancelled)
    );
    assert_eq!(
        guest.joining_link().unwrap().closed,
        Some(ClosedReason::Cancelled)
    );
}

#[test]
fn an_invitation_cannot_be_forgotten_while_its_link_is_open() {
    let directory = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(Arc::new(MemoryWitness::default()));
    let mut messages = Messages::new();
    let (mut owner, mut guest, session, invitation) =
        approved_link(&store, directory.path(), &mut messages);
    pump(&mut owner, &mut guest, &mut messages, 1);
    guest.consent_link(session, 1).unwrap();
    round(&mut guest, &mut messages, 2);
    round(&mut owner, &mut messages, 2);
    assert_eq!(
        owner.invitation_status(invitation, 2).unwrap(),
        InvitationStatus::Admitted
    );
    assert!(owner.invitation_held_by_open_link(invitation));
    assert!(owner.forget_invitation(invitation, 2).is_err());
    assert_eq!(
        owner.invitation_status(invitation, 2).unwrap(),
        InvitationStatus::Admitted
    );
    // Once the joiner acknowledges, the link closes and the record may be released.
    pump(&mut owner, &mut guest, &mut messages, 3);
    assert_eq!(closed_reason(&owner, session), Some(ClosedReason::Used));
    assert!(!owner.invitation_held_by_open_link(invitation));
    owner.forget_invitation(invitation, 3).unwrap();
}

/// Like `round`, but tolerates slots the vault refuses to read, as the
/// scheduler does: a refused slot is reported and the next tick retries.
fn lenient_round(vault: &mut Vault, messages: &mut Messages, now: u64) {
    for plan in vault.pairing_plans(now).unwrap() {
        let session = plan.ticket.body.id;
        let space = plan.ticket.body.space_name;
        let mut published = Vec::new();
        for outgoing in plan.outgoing {
            messages.insert(
                (space.clone(), outgoing.slot.address(session), outgoing.slot),
                outgoing.bytes.0,
            );
            published.push(outgoing.slot);
        }
        vault.acknowledge_pairing(session, &published).unwrap();
        for slot in plan.probes {
            if let Some(bytes) = messages.get(&(space.clone(), session, slot)) {
                let _ = vault.receive_pairing(session, slot, bytes, now);
            }
        }
    }
}

fn joined(guest: &Vault, session: Hash) -> (bool, Option<ClosedReason>) {
    let link = &guest.profile.as_ref().unwrap().pairing.joining[&session];
    (link.joined, link.closed)
}

/// Profiles from older builds may already hold a link whose admitted offer was
/// forgotten. Expiry must neither stop pairing for every other link nor tell
/// the offline joiner the link expired before it reads its receipt.
#[test]
fn a_forgotten_admitted_link_invitation_neither_wedges_pairing_nor_strands_the_joiner() {
    for receipt_published in [true, false] {
        let directory = tempfile::tempdir().unwrap();
        let store = ProfileStore::new(Arc::new(MemoryWitness::default()));
        let mut messages = Messages::new();
        let (mut owner, mut guest, session, invitation) =
            approved_link(&store, directory.path(), &mut messages);
        pump(&mut owner, &mut guest, &mut messages, 1);
        guest.consent_link(session, 1).unwrap();
        round(&mut guest, &mut messages, 2);
        round(&mut owner, &mut messages, 2);
        if receipt_published {
            round(&mut owner, &mut messages, 3);
        }
        assert_eq!(owner.space_members().unwrap().len(), 2);
        owner
            .profile
            .as_mut()
            .unwrap()
            .sharing
            .issued
            .remove(&invitation);
        let other = owner.create_link(3, 7).unwrap();

        owner.advance_pairing(86401).unwrap();
        assert_eq!(closed_reason(&owner, session), None);
        assert_eq!(closed_reason(&owner, other), None);
        lenient_round(&mut owner, &mut messages, 86401);
        round(&mut guest, &mut messages, 86402);
        assert_eq!(
            joined(&guest, session),
            (true, None),
            "receipt published: {receipt_published}"
        );

        // The admin can still end the stuck link by hand, and other links keep working.
        owner.cancel_link(session).unwrap();
        assert_eq!(
            closed_reason(&owner, session),
            Some(ClosedReason::Cancelled)
        );
        owner.cancel_link(other).unwrap();
        assert_eq!(closed_reason(&owner, other), Some(ClosedReason::Cancelled));
    }
}

#[test]
fn malformed_links_storage_substitution_and_unsigned_metadata_never_create_requests() {
    let directory = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(Arc::new(MemoryWitness::default()));
    let mut owner = profile(&store, &directory.path().join("owner.lbx"), "Owner");
    let mut guest = profile(&store, &directory.path().join("guest.lbx"), "Guest");
    let session = owner.create_link(0, 1).unwrap();
    let mut signed = ticket(&owner, session);
    assert!(Ticket::parse_link("https://attacker.invalid/invite").is_err());
    assert!(Ticket::parse_link(&format!("lockbox://invite/{}", "a".repeat(20000))).is_err());
    signed.body.space_name = "Different".into();
    assert!(Ticket::parse_link(&signed.link().unwrap()).is_err());
    let ticket = ticket(&owner, session);
    guest.profile.as_mut().unwrap().provider.bucket = "other-bucket".into();
    assert!(
        guest
            .request_link(
                &ticket.link().unwrap(),
                &ticket.verification_code().unwrap().to_string(),
                0
            )
            .is_err()
    );
    assert!(guest.joining_link().is_none());
    guest.profile.as_mut().unwrap().provider.bucket = "test-bucket".into();
    guest
        .request_link(
            &ticket.link().unwrap(),
            &ticket.verification_code().unwrap().to_string(),
            0,
        )
        .unwrap();
    let proof = owner.pairing_plans(0).unwrap()[0].outgoing[0]
        .bytes
        .0
        .clone();
    let mut bad = proof.clone();
    bad.push(b' ');
    assert!(
        guest
            .receive_pairing(session, Slot::Bootstrap, &bad, 0)
            .is_err()
    );
    assert!(guest.joining_link().unwrap().request.is_none());
    guest
        .receive_pairing(session, Slot::Bootstrap, &proof, 0)
        .unwrap();
    assert!(guest.joining_link().unwrap().request.is_some());
    let mut old = serde_json::to_value(guest.profile.as_ref().unwrap()).unwrap();
    old["schema_version"] = 6.into();
    let old: crate::vault::profile::BootstrapProfile = serde_json::from_value(old).unwrap();
    assert!(!old.validate());
}

#[test]
fn failed_link_save_cannot_export_or_publish_until_exact_session_is_committed() {
    let directory = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(Arc::new(MemoryWitness::default()));
    let path = directory.path().join("owner.lbx");
    let mut owner = profile(&store, &path, "Owner");
    let temporary = crate::vault::file::sibling(&path, "tmp");
    std::fs::create_dir(&temporary).unwrap();
    assert!(owner.create_link(0, 1).is_err());
    let session = owner.issued_links().next().unwrap().ticket.body.id;
    assert!(owner.export_link(session, false).is_err());
    assert!(owner.pairing_plans(0).is_err());
    std::fs::remove_dir(&temporary).unwrap();
    let plans = owner.pairing_plans(0).unwrap();
    assert_eq!(plans.len(), 1);
    assert_eq!(plans[0].ticket.body.id, session);
    assert!(owner.export_link(session, false).is_err());
    let slots: Vec<_> = plans[0]
        .outgoing
        .iter()
        .map(|delivery| delivery.slot)
        .collect();
    owner.acknowledge_pairing(session, &slots).unwrap();
    assert!(
        owner
            .export_link(session, false)
            .unwrap()
            .starts_with("lockbox://i/")
    );
}

#[test]
fn restoring_a_pre_cancel_profile_cannot_reactivate_a_link() {
    let directory = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(Arc::new(MemoryWitness::default()));
    let path = directory.path().join("owner.lbx");
    let mut owner = profile(&store, &path, "Owner");
    let session = owner.create_link(0, 1).unwrap();
    let before_cancel = std::fs::read(&path).unwrap();
    owner.cancel_link(session).unwrap();
    drop(owner);
    std::fs::write(&path, before_cancel).unwrap();
    let mut restored = store
        .open(&path, &SecretString::from("test master".to_owned()))
        .unwrap();
    assert!(restored.signing_error().is_some());
    assert!(restored.create_link(0, 1).is_err());
    assert!(restored.pairing_plans(0).is_err());
}

#[test]
fn a_signed_rejection_for_one_request_cannot_be_replayed_as_global_link_closure() {
    let directory = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(Arc::new(MemoryWitness::default()));
    let mut owner = profile(&store, &directory.path().join("owner.lbx"), "Owner");
    let mut guest = profile(&store, &directory.path().join("guest.lbx"), "Guest");
    let session = owner.create_link(0, 1).unwrap();
    let ticket = ticket(&owner, session);
    guest
        .request_link(
            &ticket.link().unwrap(),
            &ticket.verification_code().unwrap().to_string(),
            0,
        )
        .unwrap();
    let rejection = Closure::create(
        &ticket,
        ClosedReason::Rejected,
        Some(Hash([17; 32])),
        &owner.profile.as_ref().unwrap().sync_secret(),
    )
    .unwrap();
    assert!(
        guest
            .receive_pairing(session, Slot::Status, &canonical(&rejection).unwrap(), 0)
            .is_err()
    );
    assert!(guest.joining_link().unwrap().closed.is_none());
}

#[test]
fn short_reference_pins_exact_signed_ticket_and_rejects_ambiguous_encoding() {
    let directory = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(Arc::new(MemoryWitness::default()));
    let mut owner = profile(&store, &directory.path().join("owner.lbx"), "Owner");
    let session = owner.create_link(0, 1).unwrap();
    let ticket = ticket(&owner, session);
    let reference = ticket.reference().unwrap();
    let link = reference.link();
    assert!(link.len() < 100);
    assert!(link.len() * 10 < ticket.link().unwrap().len());
    assert_eq!(
        LinkReference::parse(&format!("  {link}\n")).unwrap(),
        reference
    );
    assert!(
        reference
            .decode_ticket(&canonical(&ticket).unwrap())
            .is_ok()
    );
    for bad in [
        format!("{link}="),
        format!("{link}/extra"),
        format!("{link}#fragment"),
        "lockbox://i//AA".into(),
        "lockbox://i/VGVhbQ/AA".into(),
        format!("lockbox://i/{}/{}", "a".repeat(600), "a".repeat(43)),
    ] {
        assert!(LinkReference::parse(&bad).is_err(), "accepted {bad}");
    }
    let other = owner.create_link(0, 1).unwrap();
    let other = self::ticket(&owner, other);
    assert!(
        reference
            .decode_ticket(&canonical(&other).unwrap())
            .is_err()
    );
    let mut wrong_route = reference.clone();
    wrong_route.space_name = "Elsewhere".into();
    assert!(
        wrong_route
            .decode_ticket(&canonical(&ticket).unwrap())
            .is_err()
    );
    let mut noncanonical = canonical(&ticket).unwrap();
    noncanonical.push(b' ');
    assert!(reference.decode_ticket(&noncanonical).is_err());
    assert!(
        reference
            .decode_ticket(&vec![b' '; Slot::Ticket(reference.ticket).budget() + 1])
            .is_err()
    );
    let mut forged = ticket.clone();
    forged.signature.0[0] ^= 1;
    assert!(
        forged
            .reference()
            .unwrap()
            .decode_ticket(&canonical(&forged).unwrap())
            .is_err()
    );
    let mut unicode_route = reference;
    unicode_route.space_name = "Семья / 100%".into();
    assert_eq!(
        LinkReference::parse(&unicode_route.link()).unwrap(),
        unicode_route
    );
}

#[test]
fn short_resolution_checks_channel_code_storage_and_expiry_before_contact() {
    let directory = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(Arc::new(MemoryWitness::default()));
    let mut owner = profile(&store, &directory.path().join("owner.lbx"), "Owner");
    let mut guest = profile(&store, &directory.path().join("guest.lbx"), "Guest");
    let session = owner.create_link(0, 1).unwrap();
    let ticket = ticket(&owner, session);
    let reference = ticket.reference().unwrap();
    let hash = reference.ticket;
    let bytes = canonical(&ticket).unwrap();
    let code = ticket.verification_code().unwrap().to_string();
    guest
        .request_link(&reference.link(), &"00".repeat(32), 0)
        .unwrap();
    assert!(guest.pairing_plans(0).unwrap().is_empty());
    assert!(
        guest
            .receive_pairing(hash, Slot::Ticket(hash), &bytes, 0)
            .is_err()
    );
    assert!(guest.joining_link().is_none());
    assert!(guest.profile.as_ref().unwrap().pairing.outgoing.is_empty());
    guest.dismiss_join_link(hash).unwrap();
    guest.profile.as_mut().unwrap().provider.bucket = "elsewhere".into();
    guest.request_link(&reference.link(), &code, 0).unwrap();
    assert!(
        guest
            .receive_pairing(hash, Slot::Ticket(hash), &bytes, 0)
            .is_err()
    );
    assert!(guest.joining_link().is_none());
    guest.dismiss_join_link(hash).unwrap();
    guest.profile.as_mut().unwrap().provider.bucket = "test-bucket".into();
    guest.request_link(&reference.link(), &code, 0).unwrap();
    assert!(
        guest
            .receive_pairing(hash, Slot::Ticket(hash), &bytes, 86400)
            .is_err()
    );
    assert!(guest.joining_link().is_none());
    assert!(guest.profile.as_ref().unwrap().pairing.outgoing.is_empty());
    guest.dismiss_join_link(hash).unwrap();
    assert!(!guest.pairing_waits_to_join());
    assert!(
        guest
            .receive_pairing(hash, Slot::Ticket(hash), &bytes, 0)
            .is_err()
    );
}

#[test]
fn short_link_readiness_and_pending_resolution_survive_restart_and_remain_single_use() {
    let directory = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(Arc::new(MemoryWitness::default()));
    let owner_path = directory.path().join("owner.lbx");
    let guest_path = directory.path().join("guest.lbx");
    let mut owner = profile(&store, &owner_path, "Owner");
    let mut guest = profile(&store, &guest_path, "Alice");
    let session = owner.create_link(0, 1).unwrap();
    let ticket = ticket(&owner, session);
    let hash = ticket.hash().unwrap();
    owner
        .acknowledge_pairing(session, &[Slot::Bootstrap])
        .unwrap();
    assert!(!owner.link_ready(session));
    assert!(owner.export_link(session, false).is_err());
    let mut messages = Messages::new();
    // This helper represents both publication and its durable acknowledgement.
    owner.retry_pairing().unwrap();
    round(&mut owner, &mut messages, 0);
    let link = owner.export_link(session, false).unwrap();
    let code = owner.export_link(session, true).unwrap();
    guest.request_link(&link, &code, 0).unwrap();
    assert!(guest.joining_link().is_none());
    assert!(guest.pairing_waits_to_join());
    drop(owner);
    drop(guest);
    let password = SecretString::from("test master".to_owned());
    let mut owner = store.open(&owner_path, &password).unwrap();
    let mut guest = store.open(&guest_path, &password).unwrap();
    assert_eq!(owner.export_link(session, false).unwrap(), link);
    assert_eq!(guest.resolving_link().unwrap().reference.ticket, hash);
    let mut downgraded = serde_json::to_value(guest.profile.as_ref().unwrap()).unwrap();
    downgraded["schema_version"] = 7.into();
    let downgraded: crate::vault::profile::BootstrapProfile =
        serde_json::from_value(downgraded).unwrap();
    assert!(!downgraded.validate());
    pump(&mut owner, &mut guest, &mut messages, 1);
    let request = guest
        .joining_link()
        .unwrap()
        .request
        .as_ref()
        .unwrap()
        .hash()
        .unwrap();
    assert!(
        owner
            .approve_link_request(session, request, Role::Reader, false, 1)
            .is_err()
    );
    owner
        .approve_link_request(session, request, Role::Reader, true, 1)
        .unwrap();
    pump(&mut owner, &mut guest, &mut messages, 1);
    assert!(!guest.joining_link().unwrap().joined);
    guest.consent_link(session, 1).unwrap();
    pump(&mut owner, &mut guest, &mut messages, 1);
    assert!(guest.joining_link().unwrap().joined);
    let mut other = profile(&store, &directory.path().join("other.lbx"), "Other");
    other.request_link(&link, &code, 2).unwrap();
    pump(&mut owner, &mut other, &mut messages, 2);
    assert_eq!(
        other.joining_link().unwrap().closed,
        Some(ClosedReason::Used)
    );
    assert_eq!(owner.space_members().unwrap().len(), 2);
}

#[test]
fn schema_seven_links_gain_short_delivery_without_changing_the_signed_invitation() {
    let directory = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(Arc::new(MemoryWitness::default()));
    let mut owner = profile(&store, &directory.path().join("owner.lbx"), "Owner");
    let session = owner.create_link(0, 1).unwrap();
    let ticket = ticket(&owner, session);
    owner
        .profile
        .as_mut()
        .unwrap()
        .pairing
        .outgoing
        .retain(|delivery| !matches!(delivery.slot, Slot::Ticket(_)));
    let mut legacy = serde_json::to_value(owner.profile.as_ref().unwrap()).unwrap();
    legacy["schema_version"] = 7.into();
    owner.profile = Some(serde_json::from_value(legacy).unwrap()).into();
    assert!(owner.profile.as_ref().unwrap().validate());
    owner.save().unwrap();
    assert!(!owner.link_ready(session));
    let mut messages = Messages::new();
    round(&mut owner, &mut messages, 0);
    let reference = LinkReference::parse(&owner.export_link(session, false).unwrap()).unwrap();
    assert_eq!(reference.ticket, ticket.hash().unwrap());
    assert_eq!(
        Ticket::parse_link(&ticket.link().unwrap())
            .unwrap()
            .hash()
            .unwrap(),
        reference.ticket
    );
    assert_eq!(
        serde_json::to_value(owner.profile.as_ref().unwrap()).unwrap()["schema_version"],
        8
    );
}

#[test]
fn managed_invitation_delivers_storage_only_after_exact_device_consent_and_revokes_after_removal() {
    use super::managed::{CredentialResult, CredentialTask};
    use crate::sync::transport::storj::issuer::MemberCredentials;
    use zeroize::Zeroizing;
    let directory = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(Arc::new(MemoryWitness::default()));
    let owner_path = directory.path().join("owner.lbx");
    let guest_path = directory.path().join("guest.lbx");
    let mut owner = profile(&store, &owner_path, "Owner");
    let mut guest = profile(&store, &guest_path, "Alice");
    let device = guest.device_certificate().unwrap().body.device;
    owner.profile.as_mut().unwrap().pairing.issuer = Some("test-only-parent".into());
    guest.profile.as_mut().unwrap().provider = crate::vault::ProviderConfiguration {
        base_url: String::new(),
        bucket: String::new(),
        access_key: String::new(),
        secret_key: String::new(),
    };
    let now = 1;
    let id = owner.create_link(now, 1).unwrap();
    let mut mailbox = Messages::new();
    round(&mut owner, &mut mailbox, now);
    let link = owner.export_link(id, false).unwrap();
    assert!(link.starts_with("lockbox://pair/"));
    assert!(link.len() < 2600, "fixture link length {}", link.len());
    let parsed = ManagedLink::parse(&link).unwrap();
    let public = String::from_utf8(canonical(&parsed).unwrap()).unwrap();
    for private in [
        "fictional-secret",
        "test-only-parent",
        "test-only-device-secret",
    ] {
        assert!(!public.contains(private));
    }
    let code = owner.export_link(id, true).unwrap();
    assert!(guest.request_link(&link, &"0".repeat(64), now).is_err());
    guest.request_link(&link, &code, now).unwrap();
    pump(&mut owner, &mut guest, &mut mailbox, now);
    let request = guest
        .joining_link()
        .unwrap()
        .request
        .as_ref()
        .unwrap()
        .hash()
        .unwrap();
    owner
        .approve_link_request(id, request, Role::Reader, true, now)
        .unwrap();
    pump(&mut owner, &mut guest, &mut mailbox, now);
    assert!(owner.next_credential_task(0).unwrap().is_none());
    assert!(guest.awaiting_member_storage());
    guest.consent_link(id, now).unwrap();
    pump(&mut owner, &mut guest, &mut mailbox, now);
    assert!(!guest.joining_link().unwrap().joined);
    // A registered grant is represented by a persisted revocation handle. The
    // Go SDK scope and remote registration adapter are exercised separately.
    owner
        .profile
        .as_mut()
        .unwrap()
        .pairing
        .device_grants
        .insert(device, "test-only-child".into());
    owner.save_pairing().unwrap();
    assert!(
        matches!(owner.next_credential_task(0).unwrap(),Some(CredentialTask::Register{device:target,..}) if target == device)
    );
    let result = |target| {
        CredentialResult::Registered(
            id,
            request,
            target,
            MemberCredentials {
                endpoint: "https://gateway.storjshare.io".into(),
                access: Zeroizing::new("device-access".into()),
                secret: Zeroizing::new("test-only-device-secret".into()),
            },
        )
    };
    assert!(
        owner
            .finish_credential_task(result(Hash::default()))
            .is_err()
    );
    assert!(!owner.has_delivery(id, Slot::Receipt(request)));
    owner.finish_credential_task(result(device)).unwrap();
    owner.renew_mailbox(id).unwrap();
    guest
        .resume_managed_mailbox(id, &owner.export_link(id, false).unwrap())
        .unwrap();
    pump(&mut owner, &mut guest, &mut mailbox, now);
    assert!(guest.joining_link().unwrap().joined);
    assert_eq!(owner.space_members().unwrap().len(), 2);
    let encrypted_receipt = &mailbox[&(
        parsed.body.ticket.body.space_name,
        id,
        Slot::Receipt(request),
    )];
    assert!(!String::from_utf8_lossy(encrypted_receipt).contains("test-only-device-secret"));
    drop(guest);
    let restored = store
        .open(guest_path, &SecretString::from("test master".to_owned()))
        .unwrap();
    assert_eq!(
        restored.profile.as_ref().unwrap().provider.secret_key,
        "test-only-device-secret"
    );
    owner.forget_link(id).unwrap();
    let members = owner
        .space_members()
        .unwrap()
        .into_iter()
        .filter(|(c, _)| c.body.device != device)
        .collect();
    owner.set_space_members(members).unwrap();
    drop(owner);
    let mut owner = store
        .open(owner_path, &SecretString::from("test master".to_owned()))
        .unwrap();
    assert!(
        matches!(owner.next_credential_task(0).unwrap(), Some(CredentialTask::Revoke{device:target,..}) if target == device)
    );
    owner
        .finish_credential_task(CredentialResult::Revoked(device))
        .unwrap();
    assert!(owner.next_credential_task(0).unwrap().is_none());
}

#[test]
fn chat_consent_is_bound_to_the_signed_terms_and_exact_returned_request_after_restart() {
    let directory = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(Arc::new(MemoryWitness::default()));
    let owner_path = directory.path().join("owner.lbx");
    let guest_path = directory.path().join("guest.lbx");
    let mut owner = profile(&store, &owner_path, "Owner");
    let mut guest = profile(&store, &guest_path, "Alice");
    let mut other = profile(&store, &directory.path().join("other.lbx"), "Alice");
    assert!(owner.create_chat_link(0, 1, Role::Reader).is_err());
    owner.profile.as_mut().unwrap().pairing.issuer = Some("test-only-parent".into());
    assert!(owner.create_chat_link(0, 1, Role::Owner).is_err());
    let session = owner.create_chat_link(0, 1, Role::Reader).unwrap();
    let another = owner.create_chat_link(0, 1, Role::Reader).unwrap();
    let mut mailbox = Messages::new();
    round(&mut owner, &mut mailbox, 0);
    let url = owner.export_link(session, false).unwrap();
    let signed = ticket(&owner, session);
    assert_eq!(signed.body.chat_role, Some(Role::Reader));
    let mut tampered = signed.clone();
    tampered.body.chat_role = Some(Role::Editor);
    assert!(tampered.verify_ticket().is_err());
    let code = signed.verification_code().unwrap().to_string();
    assert!(guest.request_link(&url, &code, 0).is_err());
    assert!(
        guest
            .request_link(&signed.link().unwrap(), &code, 0)
            .is_err()
    );
    assert!(guest.join_chat_link(&signed.link().unwrap(), 0).is_err());
    assert!(guest.joining_link().is_none());
    guest.join_chat_link(&url, 0).unwrap();
    assert!(guest.join_chat_link(&url, 86400).is_err());
    let persisted = serde_json::to_value(guest.profile.as_ref().unwrap()).unwrap();
    assert_eq!(persisted["schema_version"], 10);
    let mut downgraded = persisted.clone();
    downgraded["schema_version"] = 9.into();
    let downgraded: crate::vault::profile::BootstrapProfile =
        serde_json::from_value(downgraded).unwrap();
    assert!(!downgraded.validate());
    let mut missing_consent = persisted;
    missing_consent["pairing"]["joining"][session.to_string()]
        .as_object_mut()
        .unwrap()
        .remove("chat_join");
    let missing_consent: crate::vault::profile::BootstrapProfile =
        serde_json::from_value(missing_consent).unwrap();
    assert!(!missing_consent.validate());
    other.join_chat_link(&url, 0).unwrap();
    round(&mut guest, &mut mailbox, 0);
    let confirmation = guest.confirmation_link().unwrap();
    assert_eq!(
        ConfirmationLink::parse(&confirmation.link()).unwrap(),
        confirmation
    );
    for bad in [
        format!("{}/", confirmation.link()),
        confirmation.link().to_uppercase(),
        format!("{}?name=Alice", confirmation.link()),
    ] {
        assert!(ConfirmationLink::parse(&bad).is_err());
    }
    assert!(owner.review_chat_link(&confirmation, 0).is_err());
    pump(&mut owner, &mut other, &mut mailbox, 1);
    let competing = other.confirmation_link().unwrap();
    assert_ne!(competing.request, confirmation.request);
    assert!(owner.approve_chat_link(&confirmation, 1).is_err());
    pump(&mut owner, &mut guest, &mut mailbox, 1);
    let wrong_ticket = ConfirmationLink {
        ticket: ticket(&owner, another).hash().unwrap(),
        ..confirmation
    };
    assert!(owner.approve_chat_link(&wrong_ticket, 1).is_err());
    assert!(
        owner
            .approve_link_request(session, confirmation.request, Role::Reader, true, 1)
            .is_err()
    );
    assert!(owner.review_chat_link(&confirmation, 86400).is_err());
    let (_, contact) = owner.review_chat_link(&confirmation, 1).unwrap();
    assert_eq!(
        contact.body.certificate.hash().unwrap(),
        guest.device_certificate().unwrap().hash().unwrap()
    );
    assert_eq!(owner.space_members().unwrap().len(), 1);

    // An independently valid offer to the same device with the same terms lacks
    // the controller's signature on this exact ticket/request pair.
    let unrelated = owner
        .issue_invitation(
            guest.device_certificate().unwrap().clone(),
            Role::Reader,
            Some(86400),
        )
        .unwrap();
    let seal_offer = |offer: &Invitation| {
        Envelope::seal(
            &signed,
            confirmation.request,
            Kind::Offer,
            &offer.recipient().body,
            offer,
        )
        .unwrap()
        .bytes()
        .unwrap()
    };
    assert!(
        guest
            .receive_pairing(
                session,
                Slot::Offer(confirmation.request),
                &seal_offer(&unrelated),
                1
            )
            .is_err()
    );
    let cert = guest.device_certificate().unwrap().clone();
    let signed_offer = |role, deadline, id| {
        Machine::offer_with_id(
            owner.sync_state().unwrap(),
            &owner.profile.as_ref().unwrap().sync_secret(),
            Some(&signed.body.space_name),
            cert.clone(),
            role,
            Some(deadline),
            Some(id),
        )
        .unwrap()
    };
    let correct_id = confirmation.offer_id().unwrap();
    for (role, deadline, id, arrival) in [
        (Role::Editor, 86400, correct_id, 1),
        (Role::Reader, 86401, correct_id, 1),
        (Role::Reader, 86400, wrong_ticket.offer_id().unwrap(), 1),
        (Role::Reader, 86400, competing.offer_id().unwrap(), 1),
        (Role::Reader, 86400, correct_id, 86400),
    ] {
        let bytes = seal_offer(&signed_offer(role, deadline, id));
        assert!(
            guest
                .receive_pairing(session, Slot::Offer(confirmation.request), &bytes, arrival)
                .is_err()
        );
    }
    assert!(guest.joining_link().unwrap().offer.is_none());
    owner.approve_chat_link(&confirmation, 1).unwrap();
    assert!(owner.approve_chat_link(&competing, 1).is_err());

    drop(owner);
    drop(guest);
    let password = SecretString::from("test master".to_owned());
    let mut owner = store.open(&owner_path, &password).unwrap();
    let mut guest = store.open(&guest_path, &password).unwrap();
    assert_eq!(guest.confirmation_link().unwrap(), confirmation);
    round(&mut owner, &mut mailbox, 2);
    round(&mut guest, &mut mailbox, 2);
    assert!(guest.joining_link().unwrap().offer.is_some());
    drop(guest);
    let mut guest = store.open(&guest_path, &password).unwrap();
    pump(&mut owner, &mut guest, &mut mailbox, 2);
    assert!(guest.joining_link().unwrap().consented);
    let members = owner.space_members().unwrap();
    assert_eq!(members.len(), 2);
    assert!(members.iter().any(|(c, role)| c.body.device
        == guest.device_certificate().unwrap().body.device
        && *role == Role::Reader));
    assert!(!other.joining_link().unwrap().consented);
}

#[test]
fn legacy_managed_ticket_requires_the_original_two_channel_verification() {
    let directory = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(Arc::new(MemoryWitness::default()));
    let mut owner = profile(&store, &directory.path().join("owner.lbx"), "Owner");
    let mut guest = profile(&store, &directory.path().join("guest.lbx"), "Guest");
    owner.profile.as_mut().unwrap().pairing.issuer = Some("test-only-parent".into());
    let id = owner.create_link(0, 1).unwrap();
    let legacy = ticket(&owner, id);
    assert!(
        !serde_json::to_value(&legacy.body)
            .unwrap()
            .as_object()
            .unwrap()
            .contains_key("chat_role")
    );
    let url = owner.issued_links().next().unwrap().public_link().unwrap();
    assert!(guest.join_chat_link(&url, 0).is_err());
    assert!(guest.joining_link().is_none());
    guest
        .request_link(&url, &legacy.verification_code().unwrap().to_string(), 0)
        .unwrap();
    pump(&mut owner, &mut guest, &mut Messages::new(), 0);
    let request = guest
        .joining_link()
        .unwrap()
        .request
        .as_ref()
        .unwrap()
        .hash()
        .unwrap();
    assert!(guest.confirmation_link().is_err());
    assert!(
        owner
            .approve_chat_link(
                &ConfirmationLink {
                    ticket: legacy.hash().unwrap(),
                    request
                },
                0
            )
            .is_err()
    );
    assert!(owner.issued_links().next().unwrap().approval.is_none());
}

#[test]
fn additional_device_needs_a_chat_ticket_matching_its_existing_member_role() {
    let directory = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(Arc::new(MemoryWitness::default()));
    let mut owner = profile(&store, &directory.path().join("owner.lbx"), "Owner");
    let mut member = profile(&store, &directory.path().join("member.lbx"), "Member");
    crate::vault::sharing_tests::admit(&mut owner, &mut member, Role::Editor);
    let root = member
        .profile
        .as_ref()
        .unwrap()
        .unlock_root(&SecretString::from("test recovery".to_owned()))
        .unwrap();
    let (device, certificate) = crate::sync::protocol::DeviceSecret::generate(&root).unwrap();
    owner.profile.as_mut().unwrap().pairing.issuer = Some("test-only-parent".into());
    for role in [Role::Reader, Role::Editor] {
        let session = owner.create_chat_link(0, 1, role).unwrap();
        let ticket = ticket(&owner, session);
        let contact = Contact::create(&ticket, "New laptop", certificate.clone(), &device).unwrap();
        let confirmation = ConfirmationLink {
            ticket: ticket.hash().unwrap(),
            request: contact.hash().unwrap(),
        };
        let frame = Envelope::seal(
            &ticket,
            confirmation.request,
            Kind::Request,
            &ticket.body.controller.body,
            &contact,
        )
        .unwrap();
        owner
            .receive_pairing(
                session,
                Slot::Request(confirmation.request),
                &frame.bytes().unwrap(),
                1,
            )
            .unwrap();
        if role == Role::Reader {
            assert!(matches!(
                owner.review_chat_link(&confirmation, 1),
                Err(VaultError::InvitationRoleMismatch)
            ));
            assert!(matches!(
                owner.approve_chat_link(&confirmation, 1),
                Err(VaultError::InvitationRoleMismatch)
            ));
        } else {
            owner.approve_chat_link(&confirmation, 1).unwrap();
        }
    }
}

fn request_on_new_link(
    owner: &mut Vault,
    certificate: crate::sync::protocol::Signed<crate::sync::protocol::Certificate>,
    device: &crate::sync::protocol::DeviceSecret,
) -> (Hash, Hash) {
    let session = owner.create_link(0, 1).unwrap();
    let ticket = ticket(owner, session);
    let contact = Contact::create(&ticket, "Device", certificate, device).unwrap();
    let request = contact.hash().unwrap();
    let frame = Envelope::seal(
        &ticket,
        request,
        Kind::Request,
        &ticket.body.controller.body,
        &contact,
    )
    .unwrap();
    owner
        .receive_pairing(session, Slot::Request(request), &frame.bytes().unwrap(), 1)
        .unwrap();
    (session, request)
}

fn approved_invitation(owner: &Vault, session: Hash) -> Hash {
    owner
        .issued_links()
        .find(|link| link.ticket.body.id == session)
        .unwrap()
        .approval
        .as_ref()
        .unwrap()
        .invitation
        .unwrap()
}

#[test]
fn removing_a_users_last_device_withdraws_only_that_users_pending_offers() {
    let directory = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(Arc::new(MemoryWitness::default()));
    let mut owner = profile(&store, &directory.path().join("owner.lbx"), "Owner");
    let mut member = profile(&store, &directory.path().join("member.lbx"), "Member");
    let other = profile(&store, &directory.path().join("other.lbx"), "Other");
    crate::vault::sharing_tests::admit(&mut owner, &mut member, Role::Editor);
    let removed = member.device_certificate().unwrap();
    // A second, never admitted device of the same user asks through a link.
    let root = member
        .profile
        .as_ref()
        .unwrap()
        .unlock_root(&SecretString::from("test recovery".to_owned()))
        .unwrap();
    let (laptop, laptop_certificate) =
        crate::sync::protocol::DeviceSecret::generate(&root).unwrap();
    let (own_session, own_request) =
        request_on_new_link(&mut owner, laptop_certificate.clone(), &laptop);
    owner
        .approve_link_request(own_session, own_request, Role::Editor, true, 1)
        .unwrap();
    let own_link_offer = approved_invitation(&owner, own_session);
    let own_file_offer = owner
        .issue_invitation(laptop_certificate.clone(), Role::Editor, Some(500))
        .unwrap()
        .id();
    // Another party's outstanding approval and offer must stay untouched.
    let other_certificate = other.device_certificate().unwrap();
    let (other_session, other_request) = request_on_new_link(
        &mut owner,
        other_certificate.clone(),
        &other.profile.as_ref().unwrap().sync_secret(),
    );
    owner
        .approve_link_request(other_session, other_request, Role::Reader, true, 1)
        .unwrap();
    let other_link_offer = approved_invitation(&owner, other_session);
    let other_file_offer = owner
        .issue_invitation(other_certificate, Role::Reader, Some(500))
        .unwrap()
        .id();
    let offer = owner.profile.as_ref().unwrap().sharing.issued[&own_link_offer]
        .invitation
        .clone();
    let consent = Machine::accept_invitation(
        &offer,
        &owner.space_descriptor().unwrap(),
        &laptop,
        &laptop_certificate,
    )
    .unwrap();

    assert!(owner.remove_space_device(removed.body.device).unwrap());

    assert!(
        owner
            .space_members()
            .unwrap()
            .iter()
            .all(|(c, _)| c.body.user != removed.body.user)
    );
    for id in [own_link_offer, own_file_offer] {
        assert_eq!(
            owner.invitation_status(id, 2).unwrap(),
            InvitationStatus::Cancelled
        );
    }
    assert_eq!(
        closed_reason(&owner, own_session),
        Some(ClosedReason::Cancelled)
    );
    assert!(matches!(
        owner.admit_invitation(consent, 2),
        Err(VaultError::Sync(Error::InvitationCancelled))
    ));
    owner.advance_pairing(2).unwrap();
    for id in [other_link_offer, other_file_offer] {
        assert_eq!(
            owner.invitation_status(id, 2).unwrap(),
            InvitationStatus::Pending
        );
    }
    assert_eq!(closed_reason(&owner, other_session), None);
    assert!(
        owner
            .issued_links()
            .find(|link| link.ticket.body.id == other_session)
            .unwrap()
            .approval
            .is_some()
    );
}

#[test]
fn removing_one_of_several_member_devices_keeps_that_users_pending_offers() {
    let directory = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(Arc::new(MemoryWitness::default()));
    let mut owner = profile(&store, &directory.path().join("owner.lbx"), "Owner");
    let mut member = profile(&store, &directory.path().join("member.lbx"), "Member");
    crate::vault::sharing_tests::admit(&mut owner, &mut member, Role::Editor);
    let removed = member.device_certificate().unwrap();
    let root = member
        .profile
        .as_ref()
        .unwrap()
        .unlock_root(&SecretString::from("test recovery".to_owned()))
        .unwrap();
    let descriptor = owner.space_descriptor().unwrap();
    let (phone, phone_certificate) = crate::sync::protocol::DeviceSecret::generate(&root).unwrap();
    let offer = owner
        .issue_invitation(phone_certificate.clone(), Role::Editor, None)
        .unwrap();
    let consent =
        Machine::accept_invitation(&offer, &descriptor, &phone, &phone_certificate).unwrap();
    owner.admit_invitation(consent, 1).unwrap();
    let (laptop, laptop_certificate) =
        crate::sync::protocol::DeviceSecret::generate(&root).unwrap();
    let (session, request) = request_on_new_link(&mut owner, laptop_certificate, &laptop);
    owner
        .approve_link_request(session, request, Role::Editor, true, 1)
        .unwrap();
    let pending = approved_invitation(&owner, session);

    assert!(!owner.remove_space_device(removed.body.device).unwrap());

    assert!(
        owner
            .space_members()
            .unwrap()
            .iter()
            .all(|(c, _)| c.body.device != removed.body.device)
    );
    assert_eq!(
        owner.invitation_status(offer.id(), 2).unwrap(),
        InvitationStatus::Admitted
    );
    assert_eq!(
        owner.invitation_status(pending, 2).unwrap(),
        InvitationStatus::Pending
    );
    assert_eq!(closed_reason(&owner, session), None);
}

/// A self-signed request any bucket writer can produce for a public ticket.
fn junk_request(ticket: &Ticket, seed: u8) -> (Hash, Vec<u8>) {
    let root = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    let (device, certificate) = crate::sync::protocol::DeviceSecret::generate(&root).unwrap();
    let contact = Contact::create(ticket, &format!("Junk {seed}"), certificate, &device).unwrap();
    let request = contact.hash().unwrap();
    let frame = Envelope::seal(
        ticket,
        request,
        Kind::Request,
        &ticket.body.controller.body,
        &contact,
    )
    .unwrap();
    (request, frame.bytes().unwrap())
}

#[test]
fn rejecting_flooded_requests_frees_room_for_the_real_one_and_keeps_them_rejected() {
    let directory = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(Arc::new(MemoryWitness::default()));
    let path = directory.path().join("owner.lbx");
    let mut owner = profile(&store, &path, "Owner");
    let guest = profile(&store, &directory.path().join("guest.lbx"), "Guest");
    let session = owner.create_link(0, 1).unwrap();
    let ticket = ticket(&owner, session);
    let mut junk = Vec::new();
    for seed in 1..=PairingState::MAX_REQUESTS as u8 {
        let (request, bytes) = junk_request(&ticket, seed);
        owner
            .receive_pairing(session, Slot::Request(request), &bytes, 0)
            .unwrap();
        junk.push((request, bytes));
    }
    let link = owner.issued_links().next().unwrap();
    assert!(link.requests_full());
    // The real request arrives after the flood.
    let real = Contact::create(
        &ticket,
        "Guest",
        guest.device_certificate().unwrap(),
        &guest.profile.as_ref().unwrap().sync_secret(),
    )
    .unwrap();
    let real_hash = real.hash().unwrap();
    let real_bytes = Envelope::seal(
        &ticket,
        real_hash,
        Kind::Request,
        &ticket.body.controller.body,
        &real,
    )
    .unwrap()
    .bytes()
    .unwrap();
    assert!(matches!(
        owner.receive_pairing(session, Slot::Request(real_hash), &real_bytes, 0),
        Err(VaultError::Sync(Error::ResourceBudgetExceeded))
    ));
    // While full, the worker stops listing, so nothing more is consumed.
    let plan = owner.pairing_plans(0).unwrap();
    assert!(!plan[0].list_requests);

    // Rejecting junk frees room, so the real request now fits.
    owner.reject_link_request(session, junk[0].0).unwrap();
    assert!(!owner.issued_links().next().unwrap().requests_full());
    assert!(owner.pairing_plans(0).unwrap()[0].list_requests);
    owner
        .receive_pairing(session, Slot::Request(real_hash), &real_bytes, 0)
        .unwrap();
    let link = owner.issued_links().next().unwrap();
    assert!(link.requests.contains_key(&real_hash));
    assert!(link.requests.len() <= PairingState::MAX_REQUESTS);
    assert!(link.rejected.contains(&junk[0].0));
    // The rejected request stays rejected and does not come back.
    owner
        .receive_pairing(session, Slot::Request(junk[0].0), &junk[0].1, 0)
        .unwrap();
    let link = owner.issued_links().next().unwrap();
    assert!(!link.requests.contains_key(&junk[0].0));
    assert_eq!(link.pending_requests(), PairingState::MAX_REQUESTS);
    assert!(
        owner.pairing_plans(0).unwrap()[0]
            .known_requests
            .contains(&junk[0].0)
    );
    // The pruned profile still loads.
    drop(owner);
    let owner = store
        .open(&path, &SecretString::from("test master".to_owned()))
        .unwrap();
    let link = owner.issued_links().next().unwrap();
    assert!(link.requests.contains_key(&real_hash));
    assert!(link.rejected.contains(&junk[0].0));
}

#[test]
fn endless_flooding_and_rejecting_stops_at_the_link_and_never_blocks_other_links() {
    let directory = tempfile::tempdir().unwrap();
    let store = ProfileStore::new(Arc::new(MemoryWitness::default()));
    let mut owner = profile(&store, &directory.path().join("owner.lbx"), "Owner");
    let session = owner.create_link(0, 1).unwrap();
    let ticket = ticket(&owner, session);
    let max = PairingState::MAX_REQUESTS;
    let mut seed = 1u8;
    let mut rejections = 0;
    // An attacker refills the link and the admin rejects every request.
    while seed < 200 {
        let (request, bytes) = junk_request(&ticket, seed);
        seed += 1;
        if owner
            .receive_pairing(session, Slot::Request(request), &bytes, 0)
            .is_err()
        {
            break;
        }
        owner.reject_link_request(session, request).unwrap();
        rejections += 1;
    }
    let link = owner.issued_links().next().unwrap();
    assert_eq!(rejections, max);
    assert!(link.requests_full());
    assert!(!owner.pairing_plans(0).unwrap()[0].list_requests);
    let queued = owner.profile.as_ref().unwrap().pairing.outgoing.len();
    assert!(queued <= max + 4, "{queued} deliveries queued");
    // Pairing keeps working everywhere else, and the flooded link can be ended.
    let other = owner.create_link(0, 1).unwrap();
    owner.cancel_link(session).unwrap();
    assert_eq!(
        closed_reason(&owner, session),
        Some(ClosedReason::Cancelled)
    );
    assert_eq!(closed_reason(&owner, other), None);
}
