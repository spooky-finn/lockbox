//! Which app answered the deep link, as the kernel reports it.
//!
//! Any app can claim the lockbox:// scheme, and Launch Services may hand the link to
//! it. Holding the link's token therefore proves nothing about who answered. On macOS
//! the relay asks the kernel for the audit token of the process that connected, looks
//! up the code running in exactly that process (a later exec does not count), and
//! accepts it only when it is a Lockbox app that belongs with this relay:
//!
//! - the bundle the relay itself is in (`Lockbox.app/Contents/MacOS/lockbox-browser-host`),
//!   or the `lockbox` binary next to the relay (`target/release`, `/usr/bin`);
//! - the bundle `ext/scripts/setup-desktop.mjs` creates next to a `target/release`
//!   relay (`target/Lockbox.app`);
//! - `Lockbox.app` in `/Applications` or `~/Applications`, where
//!   `scripts/install-macos-release.sh` and the release guide put it.
//!
//! Files are compared by device and inode, so letter case and symlinks in the paths
//! do not matter. Not covered: a same-user process that replaces those files or the
//! browser's native messaging manifest, and code injected into an unhardened local
//! build. Linux has no such check yet, as before.
use std::{io, os::unix::net::UnixStream};

#[cfg(not(target_os = "macos"))]
pub(super) fn verify(_: &UnixStream) -> io::Result<()> {
    Ok(())
}

/// Fails with `PermissionDenied` unless a Lockbox app of this relay answered.
#[cfg(target_os = "macos")]
pub(super) fn verify(stream: &UnixStream) -> io::Result<()> {
    let relay = std::env::current_exe().and_then(std::fs::canonicalize)?;
    verify_against(stream, &candidates(&relay, dirs::home_dir().as_deref()))
}

#[cfg(target_os = "macos")]
use std::path::{Path, PathBuf};

/// Code paths of the Lockbox apps that may answer this relay. A bundle is listed both
/// as the bundle and as its main executable, whichever the system reports.
#[cfg(target_os = "macos")]
fn candidates(relay: &Path, home: Option<&Path>) -> Vec<PathBuf> {
    fn bundle(paths: &mut Vec<PathBuf>, app: PathBuf) {
        paths.push(app.join("Contents/MacOS/lockbox"));
        paths.push(app);
    }
    let mut paths = Vec::new();
    if let Some(directory) = relay.parent() {
        paths.push(directory.join("lockbox"));
        let contents = directory.parent();
        let app = contents.and_then(Path::parent);
        if directory.file_name() == Some("MacOS".as_ref())
            && contents.and_then(Path::file_name) == Some("Contents".as_ref())
            && let Some(app) = app.filter(|app| app.extension() == Some("app".as_ref()))
        {
            paths.push(app.to_owned());
        } else if let Some(parent) = contents {
            bundle(&mut paths, parent.join("Lockbox.app"));
        }
    }
    bundle(&mut paths, PathBuf::from("/Applications/Lockbox.app"));
    if let Some(home) = home {
        bundle(&mut paths, home.join("Applications/Lockbox.app"));
    }
    paths
}

#[cfg(target_os = "macos")]
fn same_file(left: &Path, right: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (std::fs::metadata(left), std::fs::metadata(right)) {
        (Ok(left), Ok(right)) => left.dev() == right.dev() && left.ino() == right.ino(),
        _ => false,
    }
}

#[cfg(target_os = "macos")]
fn verify_against(stream: &UnixStream, expected: &[PathBuf]) -> io::Result<()> {
    use super::requester::{peer_token, refused};
    let token = peer_token(stream)?;
    if token[1] != unsafe { libc::geteuid() } {
        return Err(refused("answer comes from another user"));
    }
    let path = code_path(&token)?;
    if expected.iter().any(|candidate| same_file(&path, candidate)) {
        Ok(())
    } else {
        Err(refused("another app answered the Lockbox link"))
    }
}

/// The audit token names one process incarnation, so a process that connected and
/// then exec'd a Lockbox binary is not found.
#[cfg(target_os = "macos")]
fn code_path(token: &[u32; 8]) -> io::Result<PathBuf> {
    use super::requester::refused;
    use core_foundation::{base::TCFType, data::CFData};
    use security_framework::os::macos::code_signing::{Flags, GuestAttributes, SecCode};
    let bytes: Vec<u8> = token.iter().flat_map(|value| value.to_ne_bytes()).collect();
    let data = CFData::from_buffer(&bytes);
    let mut attributes = GuestAttributes::new();
    attributes.set_audit_token(data.as_concrete_TypeRef());
    let code = SecCode::copy_guest_with_attribues(None, &attributes, Flags::NONE)
        .map_err(|_| refused("answering process is gone"))?;
    code.path(Flags::NONE)
        .ok()
        .and_then(|url| url.to_path())
        .ok_or_else(|| refused("answering program has no path"))
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    #[test]
    fn candidates_cover_release_bundle_and_local_setup() {
        let home = Path::new("/Users/example");
        let release = candidates(
            Path::new("/Applications/Lockbox.app/Contents/MacOS/lockbox-browser-host"),
            Some(home),
        );
        for path in [
            "/Applications/Lockbox.app",
            "/Applications/Lockbox.app/Contents/MacOS/lockbox",
            "/Users/example/Applications/Lockbox.app",
        ] {
            assert!(release.contains(&PathBuf::from(path)), "{path}");
        }
        // No other copy, such as an old target/Lockbox.app, answers the release relay.
        assert_eq!(release.len(), 6);
        let local = candidates(
            Path::new("/work/lockbox/target/release/lockbox-browser-host"),
            Some(home),
        );
        for path in [
            "/work/lockbox/target/release/lockbox",
            "/work/lockbox/target/Lockbox.app",
            "/work/lockbox/target/Lockbox.app/Contents/MacOS/lockbox",
            "/Applications/Lockbox.app",
        ] {
            assert!(local.contains(&PathBuf::from(path)), "{path}");
        }
        assert!(
            !local
                .iter()
                .any(|path| path.starts_with("/work/lockbox/target/debug"))
        );
    }

    #[test]
    fn only_the_listed_program_is_accepted() {
        let (relay, desktop) = UnixStream::pair().unwrap();
        let this = std::env::current_exe().unwrap();
        // The peer of a socket pair is this test process itself.
        assert!(verify_against(&relay, std::slice::from_ref(&this)).is_ok());
        let other = tempfile::NamedTempFile::new().unwrap();
        let error = verify_against(&relay, &[other.path().to_owned()]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        drop(desktop);
    }

    #[test]
    fn a_stale_audit_token_finds_no_process() {
        let (relay, _desktop) = UnixStream::pair().unwrap();
        let mut token = super::super::requester::peer_token(&relay).unwrap();
        assert!(code_path(&token).is_ok());
        // What an exec or a reused pid would leave behind.
        token[7] = token[7].wrapping_add(1);
        assert!(code_path(&token).is_err());
    }
}
