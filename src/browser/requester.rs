//! Who asked for browser consent, as the kernel and code signatures report it.
//!
//! The deep link and the relay's messages say whatever their sender chose, so they
//! cannot name the requester. On macOS the desktop asks the kernel which process
//! owns the relay socket, then checks that process's parent: the browser that started
//! the relay as its native messaging host. The parent must be an app bundle signed
//! with a Developer ID or by the Mac App Store, and its name is shown in the prompt.
//! A shell, a script, an ad-hoc signed or unsigned program, or Apple's own tools
//! therefore cannot raise a consent prompt by running the relay or a socket of their
//! own. Not covered: a same-user process that changes the browser's native messaging
//! manifest, an extension or the browser itself.
use std::{io, os::unix::net::UnixStream};

/// Linux has no code signatures to check, so requests stay unverified there, as before.
#[cfg(not(target_os = "macos"))]
pub(super) fn verify(_: &UnixStream) -> io::Result<Option<String>> {
    Ok(None)
}

/// Developer ID applications and Mac App Store apps. Apple's own system code, Apple
/// Development certificates and ad-hoc signatures do not match.
#[cfg(target_os = "macos")]
const SIGNED_APP: &str = "anchor apple generic and \
    (certificate leaf[field.1.2.840.113635.100.6.1.9] exists \
    or certificate 1[field.1.2.840.113635.100.6.2.6] exists \
    and certificate leaf[field.1.2.840.113635.100.6.1.13] exists)";

#[cfg(target_os = "macos")]
pub(super) fn refused(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, reason)
}

/// The kernel's audit token for the process that connected the socket.
/// Index 1 is the effective uid, index 5 the pid, index 7 the pid version.
#[cfg(target_os = "macos")]
pub(super) fn peer_token(stream: &UnixStream) -> io::Result<[u32; 8]> {
    use std::os::fd::AsRawFd;
    let mut token = [0u32; 8];
    let mut length = std::mem::size_of_val(&token) as libc::socklen_t;
    let status = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERTOKEN,
            token.as_mut_ptr().cast(),
            &mut length,
        )
    };
    if status != 0 || length as usize != std::mem::size_of_val(&token) {
        return Err(refused("socket peer is unknown"));
    }
    Ok(token)
}

/// Returns the requesting browser's name, or `PermissionDenied` when it is not verified.
#[cfg(target_os = "macos")]
pub(super) fn verify(stream: &UnixStream) -> io::Result<Option<String>> {
    let token = peer_token(stream)?;
    let user = unsafe { libc::geteuid() };
    let relay_pid = token[5] as libc::pid_t;
    let relay = process(relay_pid)?;
    let browser_pid = relay.pbi_ppid as libc::pid_t;
    let browser = process(browser_pid)?;
    if token[1] != user || relay.pbi_uid != user || browser.pbi_uid != user {
        return Err(refused("request comes from another user"));
    }
    let name = signed_app(browser_pid)?;
    // Neither process exited and had its pid reused while the signature was checked.
    let (relay_now, browser_now) = (process(relay_pid)?, process(browser_pid)?);
    if relay_now.pbi_ppid != relay.pbi_ppid
        || started(&relay_now) != started(&relay)
        || started(&browser_now) != started(&browser)
    {
        return Err(refused("requesting process changed"));
    }
    Ok(Some(name))
}

#[cfg(target_os = "macos")]
fn process(pid: libc::pid_t) -> io::Result<libc::proc_bsdinfo> {
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let read =
        unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, (&raw mut info).cast(), size) };
    if pid <= 0 || read != size {
        return Err(refused("requesting process is gone"));
    }
    Ok(info)
}

#[cfg(target_os = "macos")]
fn started(info: &libc::proc_bsdinfo) -> (u64, u64) {
    (info.pbi_start_tvsec, info.pbi_start_tvusec)
}

/// Checks the running code with the kernel's view of its signature, not a file path.
#[cfg(target_os = "macos")]
fn signed_app(pid: libc::pid_t) -> io::Result<String> {
    use security_framework::os::macos::code_signing::{
        Flags, GuestAttributes, SecCode, SecRequirement,
    };
    let mut attributes = GuestAttributes::new();
    attributes.set_pid(pid);
    let code = SecCode::copy_guest_with_attribues(None, &attributes, Flags::NONE)
        .map_err(|_| refused("requesting app is not signed"))?;
    let requirement: SecRequirement = SIGNED_APP.parse().map_err(io::Error::other)?;
    code.check_validity(Flags::NONE, &requirement)
        .map_err(|_| refused("requesting app is not a signed browser"))?;
    let bundle = code
        .path(Flags::NONE)
        .ok()
        .and_then(|url| url.to_path())
        .is_some_and(|path| path.extension().is_some_and(|ext| ext == "app"));
    if !bundle {
        return Err(refused("requesting program is not an app"));
    }
    // The folder name is not covered by the signature (a renamed copy of any signed
    // app keeps a valid signature), so the prompt uses the sealed Info.plist.
    signed_name(&code)
        .and_then(|name| clean_name(&name))
        .ok_or_else(|| refused("requesting app has no signed name"))
}

/// CFBundleDisplayName or CFBundleName from the Info.plist sealed by the signature.
#[cfg(target_os = "macos")]
fn signed_name(code: &security_framework::os::macos::code_signing::SecCode) -> Option<String> {
    use core_foundation::{
        base::{CFType, TCFType},
        dictionary::{CFDictionary, CFDictionaryRef},
        string::{CFString, CFStringRef},
    };
    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        static kSecCodeInfoPList: CFStringRef;
        fn SecCodeCopySigningInformation(
            code: *const std::ffi::c_void,
            flags: u32,
            information: *mut CFDictionaryRef,
        ) -> i32;
    }
    const SIGNING_INFORMATION: u32 = 1 << 1;
    let mut information: CFDictionaryRef = std::ptr::null();
    // A SecCodeRef is accepted wherever a SecStaticCodeRef is expected.
    let status = unsafe {
        SecCodeCopySigningInformation(
            code.as_concrete_TypeRef().cast(),
            SIGNING_INFORMATION,
            &mut information,
        )
    };
    if status != 0 || information.is_null() {
        return None;
    }
    let information: CFDictionary<CFString, CFType> =
        unsafe { CFDictionary::wrap_under_create_rule(information) };
    let key = unsafe { CFString::wrap_under_get_rule(kSecCodeInfoPList) };
    let plist = information
        .find(&key)?
        .downcast::<CFDictionary>()
        .map(|plist| unsafe {
            CFDictionary::<CFString, CFType>::wrap_under_get_rule(plist.as_concrete_TypeRef())
        })?;
    ["CFBundleDisplayName", "CFBundleName"]
        .into_iter()
        .find_map(|field| {
            plist
                .find(CFString::from_static_string(field))?
                .downcast::<CFString>()
                .map(|name| name.to_string())
        })
}

/// The app's name, without characters that could disguise it in the prompt.
#[cfg(target_os = "macos")]
fn clean_name(name: &str) -> Option<String> {
    let name: String = name
        .chars()
        .filter(|&c| {
            !c.is_control()
                && !matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'..='\u{2069}' | '\u{FEFF}')
        })
        .take(64)
        .collect();
    let name = name.trim();
    (!name.is_empty()).then(|| name.to_owned())
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use security_framework::os::macos::code_signing::{
        Flags, SecCode, SecRequirement, SecStaticCode,
    };

    #[test]
    fn prompt_names_are_cleaned() {
        for (raw, name) in [
            ("Example Browser", Some("Example Browser")),
            (" Example ", Some("Example")),
            ("Exa\u{202E}ppa", Some("Exappa")),
            ("\u{200B}", None),
            ("", None),
        ] {
            assert_eq!(clean_name(raw).as_deref(), name, "{raw:?}");
        }
    }

    #[test]
    fn prompt_name_comes_from_the_signed_info_plist() {
        use security_framework::os::macos::code_signing::GuestAttributes;
        // Any running signed process works; Finder is always there.
        let finder = std::process::Command::new("/usr/bin/pgrep")
            .args(["-x", "Finder"])
            .output()
            .unwrap();
        let Some(pid) = String::from_utf8_lossy(&finder.stdout)
            .lines()
            .next()
            .and_then(|pid| pid.trim().parse::<libc::pid_t>().ok())
        else {
            return; // headless runner without a Finder
        };
        let mut attributes = GuestAttributes::new();
        attributes.set_pid(pid);
        let code = SecCode::copy_guest_with_attribues(None, &attributes, Flags::NONE).unwrap();
        assert_eq!(signed_name(&code).as_deref(), Some("Finder"));
    }

    #[test]
    fn requester_must_be_a_third_party_signed_app() {
        // This test binary is ad-hoc signed or unsigned.
        assert!(signed_app(std::process::id() as libc::pid_t).is_err());
        // Apple's own apps carry no Developer ID or App Store certificate.
        let requirement: SecRequirement = SIGNED_APP.parse().unwrap();
        let terminal = core_foundation::url::CFURL::from_path(
            "/System/Applications/Utilities/Terminal.app",
            true,
        )
        .unwrap();
        let terminal = SecStaticCode::from_path(&terminal, Flags::NONE).unwrap();
        assert!(terminal.check_validity(Flags::NONE, &requirement).is_err());
        assert!(
            terminal
                .check_validity(Flags::NONE, &"anchor apple".parse().unwrap())
                .is_ok()
        );
    }
}
