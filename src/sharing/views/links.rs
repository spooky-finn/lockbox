//! Link-first invitation screens. Every approval captures one immutable signed request.

use crate::{
    desktop::{
        context::{Clock, Session, edit_unlocked},
        i18n::{Text, use_language},
        session::Screen,
    },
    sharing::views::{
        role_text,
        verification::{self, CopyTarget, DeviceVerification},
    },
    sync::protocol::{
        Error, Hash, Role,
        pairing::{ClosedReason, ConfirmationLink},
    },
};
use dioxus::prelude::*;

mod chat;
use chat::{ConfirmationReview, JoinDraft, ReturnConfirmation};

enum Command {
    Create(Role),
    Request,
    Join(String),
    ApproveChat(ConfirmationLink),
    Approve(Hash, Hash, Role, bool),
    Reject(Hash, Hash),
    Cancel(Hash),
    Consent(Hash),
    Retry,
    Dismiss(Hash),
    Forget(Hash),
    Renew(Hash),
    Resume(Hash),
}

fn act(command: Command) {
    let state = consume_context::<Session>();
    let now = *(consume_context::<Clock>().0).peek();
    let mut settings = consume_context::<Signal<crate::settings::state::Settings>>();
    edit_unlocked(state, |u| {
        if u.is_editing() || u.sharing.busy() {
            return;
        }
        u.sharing.links.suspend();
        u.error = (|| -> crate::vault::Result<()> {
            match command {
                Command::Create(role) => {
                    if u.vault.has_invite_issuer() {
                        u.vault.create_chat_link(now, u.sharing.links.days, role)?;
                    } else {
                        u.vault.create_link(now, u.sharing.links.days)?;
                    }
                }
                Command::Request | Command::Join(_) => {
                    if let Command::Join(reviewed) = command {
                        if reviewed != u.sharing.links.link {
                            return Err(Error::InvalidInvitation.into());
                        }
                        u.vault.join_chat_link(&reviewed, now)?;
                    } else {
                        u.vault
                            .request_link(&u.sharing.links.link, &u.sharing.links.code, now)?;
                    }
                    u.sharing.joining = true;
                    u.sharing.links.link.clear();
                    u.sharing.links.code.clear();
                    u.sync.suspend();
                }
                Command::ApproveChat(reviewed) => {
                    if ConfirmationLink::parse(&u.sharing.links.confirmation)? != reviewed {
                        return Err(Error::InvalidInvitation.into());
                    }
                    u.sync.suspend();
                    u.vault.approve_chat_link(&reviewed, now)?;
                    u.sharing.links.confirmation.clear();
                }
                Command::Approve(session, request, role, verified) => {
                    u.sync.suspend();
                    u.vault
                        .approve_link_request(session, request, role, verified, now)?;
                }
                Command::Reject(session, request) => {
                    u.vault.reject_link_request(session, request)?
                }
                Command::Cancel(session) => u.vault.cancel_link(session)?,
                Command::Consent(session) => {
                    u.sync.suspend();
                    u.vault.consent_link(session, now)?;
                }
                Command::Retry => u.vault.retry_pairing()?,
                Command::Dismiss(session) => {
                    let pending = u.vault.resolving_link().cloned();
                    u.vault.dismiss_join_link(session)?;
                    if let Some(pending) = pending {
                        u.sharing.links.link = pending.reference.link();
                        u.sharing.links.code = pending.code.to_string();
                    } else {
                        u.sharing.links.link.clear();
                        u.sharing.links.code.clear();
                    }
                }
                Command::Renew(session) => u.vault.renew_mailbox(session)?,
                Command::Resume(session) => {
                    u.vault
                        .resume_managed_mailbox(session, &u.sharing.links.link)?;
                    u.sharing.links.link.clear();
                }
                Command::Forget(session) => u.vault.forget_link(session)?,
            }
            Ok(())
        })()
        .err()
        .map(|error| error.to_string());
        if u.error.is_none() {
            u.sharing.links.wake();
            if !u.vault.pairing_waits_to_join()
                && u.vault.joining_link().is_some_and(|link| link.joined)
            {
                u.error = settings
                    .write()
                    .remember_profile(
                        u.vault.path().to_path_buf(),
                        u.vault
                            .profile_summary()
                            .map(|profile| profile.space_name.to_owned()),
                    )
                    .err();
            }
        }
    });
}

#[component]
pub(super) fn LinkInvitations(blocked: bool) -> Element {
    let state = use_context::<Session>();
    let screen = state.read();
    let Screen::Unlocked(u) = &*screen else {
        return rsx! {};
    };
    if u.is_controller() && !u.sharing.joining {
        rsx! { OwnerLinks { blocked } }
    } else if !u.sharing.joining
        && u.vault.joining_link().is_none()
        && u.vault.resolving_link().is_none()
    {
        rsx! {}
    } else {
        rsx! { JoinLink { blocked } }
    }
}

#[component]
fn OwnerLinks(blocked: bool) -> Element {
    let language = use_language();
    let state = use_context::<Session>();
    let screen = state.read();
    let Screen::Unlocked(u) = &*screen else {
        return rsx! {};
    };
    let mut role = use_signal(|| Role::Reader);
    let mut access_grant = use_signal(|| zeroize::Zeroizing::new(String::new()));
    let checking = u.sharing.links.checking_issuer();
    let managed = u.vault.has_invite_issuer();
    let has_active = u.vault.issued_links().any(|link| link.closed.is_none());
    rsx! {
        section { class: "settings-section stack", aria_label: language.text(Text::LinkInvitations),
            h2 { {language.text(Text::LinkInvitations)} }
            p { class: "muted", {language.text(if managed { Text::ChatOwnerHint } else { Text::LinkOwnerHint })} }
            if !managed {
                details { class: "sharing-file-options",
                    summary { {language.text(Text::AutomaticStorage)} }
                    label { r#for: "invite-grant", {language.text(Text::InviteGrant)} }
                    input { id: "invite-grant", r#type:"password", autocomplete:"off", spellcheck:"false",
                        value: access_grant.read().as_str(), disabled: blocked || checking,
                        oninput: move |event| access_grant.set(zeroize::Zeroizing::new(event.value())) }
                    button { disabled: blocked || checking || access_grant.read().is_empty(), onclick: move |_| {
                        edit_unlocked(state, |u| {
                            let grant = std::mem::take(&mut *access_grant.write());
                            u.error = u.sharing.links.configure_issuer(&u.vault, &grant).err().map(|e|e.to_string());
                        });
                    }, {language.text(if checking {Text::CheckingStorageGrant} else {Text::EnableAutomaticStorage})} }
                }
            }
            if !u.sharing.links.confirmation.is_empty() || u.vault.issued_links().any(|l| l.ticket.body.chat_role.is_some() && l.closed.is_none()) {
                ConfirmationReview { blocked }
            }
            for link in u.vault.issued_links() {
                LinkCard { key: "{link.ticket.body.id}", session: link.ticket.body.id, blocked }
            }
            if managed {
                label { r#for: "link-role", {language.text(Text::SharingAccessRole)} }
                select { id: "link-role", value: if role() == Role::Editor { "editor" } else { "reader" }, disabled: blocked,
                    onchange: move |event| role.set(if event.value() == "editor" { Role::Editor } else { Role::Reader }),
                    option { value: "reader", {language.text(Text::SharingReader)} }
                    option { value: "editor", {language.text(Text::SharingEditor)} }
                }
            }
            details { class: "sharing-file-options",
                summary { {language.text(Text::SharingExpiry)} ": "
                    {language.text(match u.sharing.links.days { 1 => Text::SharingOneDay, 30 => Text::SharingThirtyDays, _ => Text::SharingSevenDays })}
                }
                label { r#for: "link-expiry", {language.text(Text::SharingExpiry)} }
                select { id: "link-expiry", value: "{u.sharing.links.days}", disabled: blocked,
                    onchange: move |event| edit_unlocked(state, |u| { if let Ok(days @ (1 | 7 | 30)) = event.value().parse() { u.sharing.links.days = days; } }),
                    option { value: "1", {language.text(Text::SharingOneDay)} }
                    option { value: "7", {language.text(Text::SharingSevenDays)} }
                    if !managed { option { value: "30", {language.text(Text::SharingThirtyDays)} } }
                }
            }
            button { class: if has_active { "quiet" } else { "primary" }, disabled: blocked, onclick: move |_| act(Command::Create(role())), {language.text(Text::LinkCreate)} }
        }
    }
}

#[component]
fn LinkCard(session: Hash, blocked: bool) -> Element {
    let language = use_language();
    let state = use_context::<Session>();
    let mut copied = use_signal(|| false);
    let screen = state.read();
    let Screen::Unlocked(u) = &*screen else {
        return rsx! {};
    };
    let Some(link) = u
        .vault
        .issued_links()
        .find(|link| link.ticket.body.id == session)
    else {
        return rsx! {};
    };
    let ready = u.vault.link_ready(session);
    rsx! {
        div { class: "sharing-link-card stack",
            if let Some(closed) = &link.closed {
                p { role: "status", {language.text(closed_text(closed.body.reason))} }
                button { class: "quiet", disabled: blocked || !u.vault.can_forget_link(session), onclick: move |_| act(Command::Forget(session)), {language.text(Text::LinkForget)} }
            } else {
                if link.approval.is_none() {
                    p { role: "status", {language.text(if ready { Text::LinkReady } else { Text::LinkUploading })} }
                    div { class: "actions sharing-actions",
                        button { class: "primary", disabled: blocked || !ready, onclick: move |_| copied.set(verification::copy(state, language, CopyTarget::Link(session))), {language.text(Text::LinkCopy)} }
                        if copied() { span { class: "copy-indicator", role: "status", {language.text(Text::Copied)} } }
                        if !ready {
                            button { class: "quiet", disabled: blocked, onclick: move |_| act(Command::Retry), {language.text(Text::LinkRetryUpload)} }
                        }
                    }
                    if let Some(role) = link.ticket.body.chat_role {
                        p { {language.text(role_text(role))} }
                    } else {
                        p { class: "muted", {language.text(Text::LinkCodeHint)} }
                        div { class: "actions sharing-actions",
                            button { class: "quiet", onclick: move |_| copied.set(verification::copy(state, language, CopyTarget::LinkCode(session))), {language.text(Text::SharingCopyCode)} }
                        }
                        details { class: "sharing-message-preview",
                            summary { {language.text(Text::LinkShow)} }
                            if ready {
                                pre { class: "sharing-message", "{link.public_link().unwrap_or_default()}" }
                            }
                            p { {language.text(Text::SharingVerificationCode)} }
                            code { class: "sharing-code", "{link.ticket.verification_code().map(|code| code.to_string()).unwrap_or_default()}" }
                        }
                        if ready && link.pending_requests() == 0 { p { role: "status", {language.text(Text::LinkWaitingRequests)} } }
                    }
                    if link.requests_full() { p { role: "status", {language.text(Text::LinkRequestsFull)} } }
                } else {
                    p { role: "status", {language.text(if link.ticket.body.chat_role.is_some() { Text::ChatApproved } else { Text::LinkApprovedWaiting })} }
                    if link.managed.is_some() && link.approval.as_ref().and_then(|a| a.invitation).is_some_and(|id| matches!(u.vault.invitation_status(id,0), Ok(crate::vault::InvitationStatus::Admitted))) {
                        details {
                            summary { {language.text(Text::ExpiredMailbox)} }
                            button { disabled: blocked, onclick: move |_| act(Command::Renew(session)), {language.text(Text::RenewMailbox)} }
                            button { disabled: blocked, onclick: move |_| copied.set(verification::copy(state, language, CopyTarget::Link(session))), {language.text(Text::LinkCopy)} }
                        }
                    }
                }
                if link.ticket.body.chat_role.is_none() {
                    for (request, _) in link.requests.iter().filter(|(request, _)| !link.rejected.contains(request)) {
                        RequestCard { key: "{session}:{request}", session, request: *request, blocked }
                    }
                }
                button { class: "quiet", disabled: blocked, onclick: move |_| act(Command::Cancel(session)), {language.text(Text::LinkCancel)} }
            }
        }
    }
}

#[component]
fn RequestCard(session: Hash, request: Hash, blocked: bool) -> Element {
    let language = use_language();
    let state = use_context::<Session>();
    let mut verified = use_signal(|| false);
    let mut selected = use_signal(|| Role::Reader);
    let screen = state.read();
    let Screen::Unlocked(u) = &*screen else {
        return rsx! {};
    };
    let Some(link) = u
        .vault
        .issued_links()
        .find(|link| link.ticket.body.id == session)
    else {
        return rsx! {};
    };
    let Some(contact) = link.requests.get(&request) else {
        return rsx! {};
    };
    let certificate = &contact.body.certificate.body;
    let existing_role = u.vault.space_members().ok().and_then(|members| {
        members
            .into_iter()
            .find(|(certificate, _)| certificate.body.user == contact.body.certificate.body.user)
            .map(|(_, role)| role)
    });
    let role = existing_role.unwrap_or(*selected.read());
    rsx! {
        section { class: "sharing-request stack",
            h3 { {crate::sync::protocol::pairing::display_name(&contact.body.username)} }
            p { class: "muted", {language.text(Text::SharingUserId)} }
            code { class: "sharing-code", "{certificate.user}" }
            p { class: "muted", {language.text(Text::SharingDeviceId)} }
            code { class: "sharing-code", "{certificate.device}" }
            if link.approval.is_none() {
                p { class: "muted", {language.text(Text::SharingCompareDeviceHint)} }
                label { class: "sharing-check",
                    input { r#type: "checkbox", checked: verified(), disabled: blocked, onchange: move |event| verified.set(event.checked()) }
                    {language.text(Text::SharingVerifyRecipient)}
                }
                if existing_role.is_none() {
                    label { {language.text(Text::SharingAccessRole)}
                        select { value: if role == Role::Editor { "editor" } else { "reader" }, disabled: blocked,
                            onchange: move |event| selected.set(if event.value() == "editor" { Role::Editor } else { Role::Reader }),
                            option { value: "reader", {language.text(Text::SharingReader)} }
                            option { value: "editor", {language.text(Text::SharingEditor)} }
                        }
                    }
                } else { p { {language.text(role_text(role))} } }
                div { class: "actions sharing-actions",
                    button { class: "primary", disabled: blocked || !verified(), onclick: move |_| act(Command::Approve(session, request, role, verified())), {language.text(Text::LinkApprove)} }
                    button { class: "quiet", disabled: blocked, onclick: move |_| act(Command::Reject(session, request)), {language.text(Text::LinkReject)} }
                }
            } else if link.approval.as_ref().is_some_and(|approval| approval.request == request) {
                p { {language.text(role_text(link.approval.as_ref().unwrap().role))} }
            } else {
                p { class: "muted", {language.text(Text::LinkOtherRequest)} }
            }
        }
    }
}

#[component]
fn JoinLink(blocked: bool) -> Element {
    let language = use_language();
    let state = use_context::<Session>();
    let screen = state.read();
    let Screen::Unlocked(u) = &*screen else {
        return rsx! {};
    };
    let session = u
        .vault
        .resolving_link()
        .map(|link| link.reference.ticket)
        .or_else(|| u.vault.joining_link().map(|link| link.ticket.body.id));
    rsx! {
        section { class: "settings-section stack", aria_label: language.text(Text::LinkJoin),
            h2 { {language.text(Text::LinkJoin)} }
            if u.vault.resolving_link().is_some() {
                p { role: "status", {language.text(Text::LinkDownloading)} }
                button { class: "quiet", disabled: blocked, onclick: move |_| act(Command::Retry), {language.text(Text::LinkRetry)} }
                button { class: "quiet", disabled: blocked, onclick: move |_| { if let Some(session) = session { act(Command::Dismiss(session)); } }, {language.text(Text::LinkEdit)} }
            } else if let Some(link) = u.vault.joining_link() {
                p { {crate::sync::protocol::pairing::display_name(&link.ticket.body.space_name)} }
                if link.managed.is_some() && link.consented && link.closed.is_none() {
                    details {
                        summary { {language.text(Text::ExpiredMailbox)} }
                        label { r#for:"renewed-invite", {language.text(Text::RenewedMailbox)} }
                        textarea { id:"renewed-invite", maxlength: crate::sync::protocol::pairing::MAX_LINK_BYTES as i64,
                            value: u.sharing.links.link.as_str(), oninput: move |event| edit_unlocked(state, |u| u.sharing.links.link = event.value()) }
                        button { disabled: blocked || u.sharing.links.link.trim().is_empty(), onclick: move |_| { if let Some(id) = session { act(Command::Resume(id)); } }, {language.text(Text::LinkRetry)} }
                    }
                }
                if link.joined {
                    p { role: "status", {language.text(Text::SharingConnectedHint)} }
                } else if let Some(reason) = link.closed {
                    p { role: "status", {language.text(closed_text(reason))} }
                    button { class: "primary", disabled: blocked, onclick: move |_| { if let Some(session) = session { act(Command::Dismiss(session)); } }, {language.text(Text::LinkTryAnother)} }
                } else {
                    if let Some(role) = link.ticket.body.chat_role {
                        p { {language.text(role_text(role))} }
                        if link.consented {
                            p { role: "status", {language.text(Text::LinkConnecting)} }
                        } else if link.request.is_some() && link.proof_verified {
                            ReturnConfirmation {}
                        } else {
                            p { role: "status", {language.text(Text::LinkChecking)} }
                        }
                    } else if !link.proof_verified {
                        p { role: "status", {language.text(Text::LinkChecking)} }
                    } else if let Some(offer) = &link.offer {
                        if link.consented {
                            p { role: "status", {language.text(Text::LinkConnecting)} }
                        } else {
                            p { {language.text(Text::LinkAccessOffered)} }
                            p { {language.text(role_text(offer.role()))} }
                            button { class: "primary", disabled: blocked, onclick: move |_| { if let Some(session) = session { act(Command::Consent(session)); } }, {language.text(Text::LinkConsent)} }
                        }
                    } else {
                        p { role: "status", {language.text(Text::LinkWaitingApproval)} }
                    }
                    if link.ticket.body.chat_role.is_none() { DeviceVerification {} }
                    button { class: "quiet", disabled: blocked, onclick: move |_| act(Command::Retry), {language.text(Text::LinkRetry)} }
                    if !link.consented {
                        button { class: "quiet", disabled: blocked, onclick: move |_| { if let Some(session) = session { act(Command::Dismiss(session)); } }, {language.text(Text::LinkWithdraw)} }
                    }
                }
            } else {
                JoinDraft { blocked }
            }
        }
    }
}

fn closed_text(reason: ClosedReason) -> Text {
    match reason {
        ClosedReason::Used => Text::LinkUsed,
        ClosedReason::Cancelled => Text::LinkCancelled,
        ClosedReason::Expired => Text::LinkExpired,
        ClosedReason::Rejected => Text::LinkRejected,
    }
}

#[cfg(test)]
#[path = "../tests/chat_links.rs"]
mod tests;
