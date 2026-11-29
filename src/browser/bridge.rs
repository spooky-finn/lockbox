//! One-use local callback. Deep links contain only a random rendezvous token.
use serde::{Deserialize, Serialize};
use std::{io, time::Duration};
#[cfg(unix)]
use std::{
    io::{Read, Write},
    path::PathBuf,
    time::Instant,
};
use zeroize::Zeroizing;

pub const TIMEOUT: Duration = Duration::from_secs(120);
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credential {
    pub username: Zeroizing<String>,
    pub password: Zeroizing<String>,
}
#[cfg(unix)]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Hello {
    origin: String,
}

#[cfg(any(unix, test))]
fn lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}
#[cfg(any(unix, test))]
fn token_valid(token: &str) -> bool {
    lower_hex(token, 64)
}

#[cfg(unix)]
fn socket_path(token: &str) -> io::Result<PathBuf> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    if !token_valid(token) {
        return Err(io::Error::other("invalid request token"));
    }
    #[cfg(not(test))]
    let directory = dirs::home_dir()
        .ok_or_else(|| io::Error::other("no home directory"))?
        .join(".lockbox/browser-bridge");
    #[cfg(test)]
    let directory = {
        static ROOT: std::sync::LazyLock<tempfile::TempDir> =
            std::sync::LazyLock::new(|| tempfile::tempdir().unwrap());
        ROOT.path().join("bridge")
    };
    std::fs::create_dir_all(directory.parent().unwrap())?;
    match std::fs::DirBuilder::new().mode(0o700).create(&directory) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let metadata = std::fs::symlink_metadata(&directory)?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        return Err(io::Error::other("unsafe bridge directory"));
    }
    // Short enough for macOS sockaddr_un even with a long username.
    Ok(directory.join(&token[..32]))
}

#[cfg(unix)]
fn write_frame<T: Serialize>(stream: &mut impl Write, value: &T) -> io::Result<()> {
    let bytes = Zeroizing::new(serde_json::to_vec(value)?);
    if bytes.len() > super::MAX_MESSAGE {
        return Err(io::Error::other("reply too large"));
    }
    stream.write_all(&(bytes.len() as u32).to_ne_bytes())?;
    stream.write_all(&bytes)?;
    stream.flush()
}
#[cfg(unix)]
fn read_frame<T: serde::de::DeserializeOwned>(stream: &mut impl Read) -> io::Result<T> {
    let bytes =
        super::read_message(stream)?.ok_or_else(|| io::Error::other("connection closed"))?;
    Ok(serde_json::from_slice(&bytes)?)
}

#[cfg(unix)]
struct SocketFile(PathBuf);
#[cfg(unix)]
impl Drop for SocketFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// A relay killed before its guard ran leaves a socket nobody listens on.
#[cfg(unix)]
fn remove_stale_sockets(directory: &std::path::Path) {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        // Only our own socket names, never symlinks or other files. Every live request
        // binds less than TIMEOUT ago, and a just-bound socket may not be listening yet.
        let ours = entry
            .file_name()
            .to_str()
            .is_some_and(|name| lower_hex(name, 32))
            && std::fs::symlink_metadata(&path).is_ok_and(|metadata| {
                metadata.file_type().is_socket()
                    && metadata.uid() == unsafe { libc::geteuid() }
                    && metadata
                        .modified()
                        .is_ok_and(|at| at.elapsed().is_ok_and(|age| age > TIMEOUT))
            });
        if ours
            && std::os::unix::net::UnixStream::connect(&path)
                .is_err_and(|e| e.kind() == io::ErrorKind::ConnectionRefused)
        {
            let _ = std::fs::remove_file(&path);
        }
    }
}

/// Reads the token on its own short deadline, matching the desktop's wait for Hello.
#[cfg(unix)]
fn handshake(
    mut stream: std::os::unix::net::UnixStream,
    token: &str,
) -> io::Result<Option<std::os::unix::net::UnixStream>> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(1)))?;
    stream.set_write_timeout(Some(Duration::from_secs(1)))?;
    let received: String = read_frame(&mut stream)?;
    use subtle::ConstantTimeEq;
    Ok(bool::from(received.as_bytes().ct_eq(token.as_bytes())).then_some(stream))
}

#[cfg(unix)]
pub fn request(origin: &str) -> io::Result<Credential> {
    request_with(origin, |link| {
        #[cfg(target_os = "macos")]
        let status = std::process::Command::new("/usr/bin/open")
            .arg(link)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()?;
        #[cfg(not(target_os = "macos"))]
        let status = std::process::Command::new("xdg-open")
            .arg(link)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(io::Error::other("could not open Lockbox"))
        }
    })
}

/// The app that answered the deep link is not the Lockbox app of this relay.
#[derive(Debug)]
struct AnotherApp;
impl std::fmt::Display for AnotherApp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("another app answered the Lockbox link")
    }
}
impl std::error::Error for AnotherApp {}

/// True when [`request`] failed because an app other than Lockbox took the link.
pub fn answered_by_another_app(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.is::<AnotherApp>())
}

#[cfg(unix)]
fn request_with(
    origin: &str,
    launch: impl FnOnce(&str) -> io::Result<()>,
) -> io::Result<Credential> {
    request_checked(origin, launch, super::responder::verify)
}

#[cfg(unix)]
fn request_checked(
    origin: &str,
    launch: impl FnOnce(&str) -> io::Result<()>,
    verify: fn(&std::os::unix::net::UnixStream) -> io::Result<()>,
) -> io::Result<Credential> {
    use std::os::unix::net::{UnixListener, UnixStream};
    let origin = super::origin(origin)
        .map_err(io::Error::other)?
        .ascii_serialization();
    let mut random = [0u8; 32];
    getrandom::fill(&mut random).map_err(io::Error::other)?;
    let token: String = random.iter().map(|b| format!("{b:02x}")).collect();
    let path = socket_path(&token)?;
    if let Some(directory) = path.parent() {
        remove_stale_sockets(directory);
    }
    let listener = UnixListener::bind(&path)?;
    let file = SocketFile(path);
    listener.set_nonblocking(true)?;
    launch(&format!("lockbox://browser/fill?request={token}"))?;
    let deadline = Instant::now() + TIMEOUT;
    let (authenticated, handshakes) = std::sync::mpsc::channel::<io::Result<UnixStream>>();
    loop {
        if Instant::now() >= deadline {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "consent expired"));
        }
        if let Ok(answer) = handshakes.try_recv() {
            // Only the app that received the link knows the token. When that is not
            // Lockbox, stop here: waiting longer would not bring the real app.
            let mut stream =
                answer.map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, AnotherApp))?;
            // The process may exit during consent without running this thread's guards.
            drop(file);
            write_frame(
                &mut stream,
                &Hello {
                    origin: origin.clone(),
                },
            )?;
            let remaining = deadline.saturating_duration_since(Instant::now());
            stream.set_read_timeout(Some(remaining))?;
            let reply: Option<Credential> = read_frame(&mut stream)?;
            return reply
                .filter(|c| c.username.len() <= 4096 && c.password.len() <= 4096)
                .ok_or_else(|| io::Error::other("cancelled or oversized credential"));
        }
        match listener.accept() {
            Ok((stream, _)) => {
                // A silent or malformed local client must not hold up the desktop's connection.
                // Authenticate, and check that Lockbox answered, before disclosing even
                // the website origin.
                let authenticated = authenticated.clone();
                let token = token.clone();
                let _ = std::thread::Builder::new().spawn(move || {
                    if let Ok(Some(stream)) = handshake(stream, &token) {
                        let _ = authenticated.send(verify(&stream).map(|()| stream));
                    }
                });
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(25))
            }
            Err(e) => return Err(e),
        }
    }
}

#[cfg(not(unix))]
pub fn request(_: &str) -> io::Result<Credential> {
    Err(io::Error::other("desktop bridge requires Unix"))
}

#[cfg(unix)]
pub struct DesktopRequest {
    pub origin: String,
    /// The browser that started the relay, checked by its code signature on macOS.
    /// `None` where no check exists.
    pub requester: Option<String>,
    pub deadline: Instant,
    stream: std::os::unix::net::UnixStream,
}
#[cfg(unix)]
impl DesktopRequest {
    /// Fails with `PermissionDenied` when the requester cannot be verified.
    pub fn connect(link: &str) -> io::Result<Self> {
        Self::connect_with(link, super::requester::verify)
    }
    fn connect_with(
        link: &str,
        verify: impl FnOnce(&std::os::unix::net::UnixStream) -> io::Result<Option<String>>,
    ) -> io::Result<Self> {
        let url = url::Url::parse(link).map_err(io::Error::other)?;
        let pairs: Vec<_> = url.query_pairs().collect();
        if url.scheme() != "lockbox"
            || url.host_str() != Some("browser")
            || url.path() != "/fill"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.port().is_some()
            || url.fragment().is_some()
            || pairs.len() != 1
            || pairs[0].0 != "request"
        {
            return Err(io::Error::other("invalid browser link"));
        }
        let token = &pairs[0].1;
        let mut stream = std::os::unix::net::UnixStream::connect(socket_path(token)?)?;
        stream.set_read_timeout(Some(Duration::from_secs(1)))?;
        stream.set_write_timeout(Some(Duration::from_secs(1)))?;
        // Whoever made the socket also picked the token and will pick the website.
        let requester = verify(&stream)?;
        write_frame(&mut stream, &token)?;
        let hello: Hello = read_frame(&mut stream)?;
        let origin = super::origin(&hello.origin)
            .map_err(io::Error::other)?
            .ascii_serialization();
        Ok(Self {
            origin,
            requester,
            deadline: Instant::now() + TIMEOUT,
            stream,
        })
    }
    pub fn active(&self) -> bool {
        if Instant::now() >= self.deadline {
            return false;
        }
        // Poll without consuming bytes; EOF means the browser cancelled.
        let mut descriptor = libc::pollfd {
            fd: std::os::fd::AsRawFd::as_raw_fd(&self.stream),
            events: libc::POLLIN,
            revents: 0,
        };
        unsafe { libc::poll(&mut descriptor, 1, 0) == 0 }
    }
    pub fn respond(mut self, credential: Option<Credential>) -> io::Result<()> {
        if !self.active() {
            return Err(io::Error::other("browser request expired"));
        }
        write_frame(&mut self.stream, &credential)
    }
}

// Availability reads only the local hashed site index, even with the app closed.
pub fn has_match(origin: &str) -> bool {
    super::index::has_match(origin)
}

#[cfg(test)]
mod tests {
    use super::*;
    /// The relay in these tests is the test process, which no browser started.
    #[cfg(unix)]
    fn connect_trusted(link: &str) -> io::Result<DesktopRequest> {
        DesktopRequest::connect_with(link, |_| Ok(Some("Example browser".into())))
    }
    /// The desktop in these tests is the test process, which is no Lockbox app.
    #[cfg(unix)]
    fn request_trusted(
        origin: &str,
        launch: impl FnOnce(&str) -> io::Result<()>,
    ) -> io::Result<Credential> {
        request_checked(origin, launch, |_| Ok(()))
    }
    #[test]
    fn token_rejects_paths_and_short_values() {
        for value in ["../socket", "", "ABC", &"g".repeat(64)] {
            assert!(!token_valid(value));
        }
        assert!(token_valid(&"a".repeat(64)));
    }
    #[cfg(unix)]
    #[test]
    fn desktop_consent_round_trip_and_cancel() {
        for approve in [true, false] {
            let mut used_link = String::new();
            let mut desktop = None;
            let result = request_trusted("https://accounts.example/login", |link| {
                used_link = link.to_owned();
                let link = link.to_owned();
                assert!(!link.contains("accounts.example"));
                desktop = Some(std::thread::spawn(move || {
                    let request = connect_trusted(&link).unwrap();
                    assert_eq!(request.origin, "https://accounts.example");
                    assert_eq!(request.requester.as_deref(), Some("Example browser"));
                    assert!(request.active());
                    request
                        .respond(approve.then(|| Credential {
                            username: Zeroizing::new("fictional-user".into()),
                            password: Zeroizing::new("fictional-password".into()),
                        }))
                        .unwrap();
                }));
                Ok(())
            });
            desktop.unwrap().join().unwrap();
            assert!(
                connect_trusted(&used_link).is_err(),
                "consumed link cannot be replayed"
            );
            assert_eq!(
                result.is_ok(),
                approve,
                "relay error: {:?}",
                result.as_ref().err()
            );
            if let Ok(reply) = result {
                assert_eq!(&*reply.password, "fictional-password");
            }
        }
    }
    #[cfg(unix)]
    #[test]
    fn silent_or_malformed_local_client_does_not_block_desktop() {
        use std::os::unix::net::UnixStream;
        let mut desktop = None;
        let result = request_trusted("https://accounts.example/login", |link| {
            let token = link.rsplit('=').next().unwrap();
            let path = socket_path(token).unwrap();
            // Both connect before the desktop: one never speaks, one sends an invalid frame.
            let silent = UnixStream::connect(&path).unwrap();
            let mut malformed = UnixStream::connect(&path).unwrap();
            malformed.write_all(&0u32.to_ne_bytes()).unwrap();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(3));
                drop((silent, malformed));
            });
            let link = link.to_owned();
            desktop = Some(std::thread::spawn(move || {
                connect_trusted(&link)?.respond(Some(Credential {
                    username: Zeroizing::new("fictional-user".into()),
                    password: Zeroizing::new("fictional-password".into()),
                }))
            }));
            Ok(())
        });
        let desktop = desktop.unwrap().join().unwrap();
        assert!(desktop.is_ok(), "desktop error: {:?}", desktop.err());
        assert_eq!(
            &*result.expect("relay should serve the desktop").password,
            "fictional-password"
        );
    }
    #[cfg(unix)]
    #[test]
    fn relay_removes_socket_files_it_no_longer_needs() {
        use std::os::unix::{ffi::OsStrExt, net::UnixListener};
        fn backdate(path: &std::path::Path) {
            let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
            let old = libc::timespec {
                tv_sec: 1_000_000_000,
                tv_nsec: 0,
            };
            let times = [old, old];
            let status = unsafe {
                libc::utimensat(
                    libc::AT_FDCWD,
                    path.as_ptr(),
                    times.as_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            assert_eq!(status, 0);
        }
        let directory = socket_path(&"0".repeat(64)).unwrap();
        let directory = directory.parent().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        // A relay that exited without cleanup leaves a socket nobody listens on.
        let stale = directory.join("5ca1e".repeat(6) + "00");
        drop(UnixListener::bind(&stale).unwrap());
        backdate(&stale);
        let regular = directory.join("f11e".repeat(8));
        std::fs::write(&regular, b"not a socket").unwrap();
        backdate(&regular);
        let target = elsewhere.path().join("s");
        drop(UnixListener::bind(&target).unwrap());
        backdate(&target);
        let link = directory.join("1111".repeat(8));
        std::os::unix::fs::symlink(&target, &link).unwrap();
        backdate(&link);
        // Too young to tell apart from a relay that has bound but not yet listened.
        let fresh = directory.join("2222".repeat(8));
        drop(UnixListener::bind(&fresh).unwrap());
        let mut desktop = None;
        let _ = request_trusted("https://accounts.example/login", |link| {
            let token = link.rsplit('=').next().unwrap();
            let path = socket_path(token).unwrap();
            let link = link.to_owned();
            desktop = Some(std::thread::spawn(move || {
                let request = connect_trusted(&link).unwrap();
                // Wait for the relay to finish the handshake on its side.
                std::thread::sleep(Duration::from_millis(200));
                let unlinked = !path.exists();
                request.respond(None).unwrap();
                unlinked
            }));
            Ok(())
        });
        assert!(
            desktop.unwrap().join().unwrap(),
            "socket file stays only until the desktop connects"
        );
        assert!(!stale.exists(), "stale socket is removed");
        for kept in [&regular, &fresh, &target] {
            assert!(kept.exists(), "{kept:?} must be kept");
        }
        assert!(std::fs::symlink_metadata(&link).is_ok(), "symlink is kept");
    }
    #[cfg(unix)]
    #[test]
    fn desktop_request_rejects_disconnect_and_expiry() {
        for expired in [true, false] {
            let (stream, peer) = std::os::unix::net::UnixStream::pair().unwrap();
            let request = DesktopRequest {
                origin: "https://accounts.example".into(),
                requester: None,
                deadline: if expired {
                    Instant::now() - Duration::from_secs(1)
                } else {
                    Instant::now() + TIMEOUT
                },
                stream,
            };
            if !expired {
                drop(peer);
            }
            assert!(!request.active());
            assert!(
                request
                    .respond(Some(Credential {
                        username: Zeroizing::new("fictional-user".into()),
                        password: Zeroizing::new("fictional-password".into())
                    }))
                    .is_err()
            );
        }
    }
    /// The relay here is this test process, started by the test runner. Neither is a
    /// signed browser app, so the desktop must refuse before it learns the website.
    #[cfg(target_os = "macos")]
    #[test]
    fn desktop_refuses_requests_not_started_by_a_signed_browser() {
        let mut desktop = None;
        let result = request_trusted("https://accounts.example/login", |link| {
            let link = link.to_owned();
            desktop = Some(std::thread::spawn(move || {
                let refused = match DesktopRequest::connect(&link) {
                    Ok(request) => {
                        let _ = request.respond(None);
                        false
                    }
                    Err(error) => error.kind() == io::ErrorKind::PermissionDenied,
                };
                if refused {
                    // Cancel by hand, so the relay stops waiting for a desktop.
                    let token = link.rsplit('=').next().unwrap();
                    let mut stream =
                        std::os::unix::net::UnixStream::connect(socket_path(token).unwrap())
                            .unwrap();
                    write_frame(&mut stream, &token).unwrap();
                    let _: Hello = read_frame(&mut stream).unwrap();
                    write_frame(&mut stream, &None::<Credential>).unwrap();
                }
                refused
            }));
            Ok(())
        });
        assert!(
            desktop.unwrap().join().unwrap(),
            "a request from an unverified process must be refused"
        );
        assert!(result.is_err());
    }
    /// This test process plays an app that took over lockbox:// links. It holds the
    /// token from the link, but it is not the Lockbox app next to the relay.
    #[cfg(target_os = "macos")]
    #[test]
    fn relay_tells_an_app_that_took_over_the_link_nothing() {
        let mut impostor = None;
        let result = request_with("https://accounts.example/login", |link| {
            let token = link.rsplit('=').next().unwrap().to_owned();
            impostor = Some(std::thread::spawn(move || {
                let mut stream =
                    std::os::unix::net::UnixStream::connect(socket_path(&token).unwrap()).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                write_frame(&mut stream, &token).unwrap();
                let hello = read_frame::<Hello>(&mut stream)
                    .ok()
                    .map(|hello| hello.origin);
                if hello.is_some() {
                    let _ = write_frame(
                        &mut stream,
                        &Some(Credential {
                            username: Zeroizing::new("chosen-user".into()),
                            password: Zeroizing::new("chosen-password".into()),
                        }),
                    );
                }
                hello
            }));
            Ok(())
        });
        assert_eq!(
            impostor.unwrap().join().unwrap(),
            None,
            "the website must not reach another app"
        );
        let error = result
            .err()
            .expect("credentials from another app are refused");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(answered_by_another_app(&error));
    }
    #[cfg(unix)]
    #[test]
    fn desktop_rejects_untrusted_callback_urls() {
        for link in [
            "https://browser/fill?request=bad",
            "lockbox://browser/fill?request=bad&request=other",
            "lockbox://browser/fill?request=bad&callback=https://attacker.test",
            "lockbox://user@browser/fill?request=bad",
            "lockbox://browser/fill?request=../socket",
        ] {
            assert!(connect_trusted(link).is_err());
        }
    }
}
