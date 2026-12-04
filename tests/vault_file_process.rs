#![cfg(target_os = "macos")]

use std::{
    fs::{self, File},
    io::Write,
    os::{
        fd::AsRawFd,
        unix::{ffi::OsStrExt, process::CommandExt},
    },
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    time::{Duration, Instant},
};

fn append_path(request: &mut Vec<u8>, path: &Path) {
    let path = path.as_os_str().as_bytes();
    request.extend_from_slice(&(path.len() as u32).to_le_bytes());
    request.extend_from_slice(path);
}

fn write_request(path: &Path, kind: u8, declared_len: u64, contents: &[u8]) -> Vec<u8> {
    let mut request = vec![kind];
    append_path(&mut request, path);
    request.extend_from_slice(&declared_len.to_le_bytes());
    request.extend_from_slice(contents);
    request
}

fn spawn_helper(profile: &Path, leases: &[&File]) -> Child {
    let fds: Vec<_> = leases.iter().map(|file| file.as_raw_fd()).collect();
    let mut command = Command::new(env!("CARGO_BIN_EXE_lockbox"));
    command
        .arg("--lockbox-vault-file-worker-v1")
        .args(fds.iter().map(ToString::to_string))
        .env("HOME", profile.parent().unwrap())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    unsafe {
        command.pre_exec(move || {
            for fd in &fds {
                if libc::fcntl(*fd, libc::F_SETFD, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    command.spawn().unwrap()
}

fn await_condition(child: &mut Child, mut ready: impl FnMut(&mut Child) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !ready(child) {
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the vault helper did not make progress");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn finish_helper(mut child: Child) -> Output {
    await_condition(&mut child, |child| child.try_wait().unwrap().is_some());
    child.wait_with_output().unwrap()
}

fn run_helper(profile: &Path, leases: &[&File], request: &[u8]) -> Output {
    let mut child = spawn_helper(profile, leases);
    child.stdin.take().unwrap().write_all(request).unwrap();
    finish_helper(child)
}

fn fixture(directory: &Path, name: &str) -> (PathBuf, File) {
    let profile = directory.join(format!("{name}.lbx"));
    let lock = File::create(directory.join(format!("{name}.lbx.lock"))).unwrap();
    lock.try_lock().unwrap();
    (profile, lock)
}

#[test]
fn helper_replaces_ciphertext_and_keeps_the_previous_version() {
    let directory = tempfile::tempdir().unwrap();
    let (profile, lease) = fixture(directory.path(), "Тест vault");
    fs::write(&profile, b"previous ciphertext").unwrap();
    let data = b"new ciphertext";
    let reply = run_helper(
        &profile,
        &[&lease],
        &write_request(&profile, 2, data.len() as u64, data),
    );

    assert!(reply.status.success());
    assert_eq!(reply.stdout, 0i32.to_le_bytes());
    assert_eq!(fs::read(&profile).unwrap(), data);
    assert_eq!(
        fs::read(profile.with_extension("lbx.bak")).unwrap(),
        b"previous ciphertext"
    );
}

#[test]
fn dropping_the_acknowledgement_pipe_does_not_revert_a_completed_write() {
    let directory = tempfile::tempdir().unwrap();
    let (profile, lease) = fixture(directory.path(), "lost acknowledgement");
    fs::write(&profile, b"old ciphertext").unwrap();
    let mut child = spawn_helper(&profile, &[&lease]);
    drop(child.stdout.take());
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&write_request(&profile, 2, 14, b"new ciphertext"))
        .unwrap();
    let _ = finish_helper(child);

    assert_eq!(fs::read(&profile).unwrap(), b"new ciphertext");
    assert_eq!(
        fs::read(profile.with_extension("lbx.bak")).unwrap(),
        b"old ciphertext"
    );
}

#[test]
fn helper_never_commits_a_truncated_request_or_a_different_vault() {
    let directory = tempfile::tempdir().unwrap();
    let (profile, lease) = fixture(directory.path(), "kept");
    let (other, _other_lease) = fixture(directory.path(), "other");
    fs::write(&profile, b"kept ciphertext").unwrap();
    fs::write(&other, b"other ciphertext").unwrap();

    let reply = run_helper(
        &profile,
        &[&lease],
        &write_request(&profile, 2, 100, b"partial"),
    );
    assert_ne!(reply.stdout, 0i32.to_le_bytes());
    let reply = run_helper(&other, &[&lease], &write_request(&other, 2, 4, b"next"));
    assert_ne!(reply.stdout, 0i32.to_le_bytes());
    assert_eq!(fs::read(&profile).unwrap(), b"kept ciphertext");
    assert_eq!(fs::read(&other).unwrap(), b"other ciphertext");
}

#[test]
fn helper_retains_the_lease_if_the_parent_descriptor_closes() {
    let directory = tempfile::tempdir().unwrap();
    let (profile, parent_lease) = fixture(directory.path(), "leased");
    let mut child = spawn_helper(&profile, &[&parent_lease]);
    let mut pipe = child.stdin.take().unwrap();
    pipe.write_all(&write_request(&profile, 1, 4, b"p"))
        .unwrap();
    let staging = profile.with_extension("lbx.tmp");
    await_condition(&mut child, |_| staging.exists());

    // Closing without unlock models the kernel's descriptor cleanup on death.
    drop(parent_lease);
    let other = File::open(profile.with_extension("lbx.lock")).unwrap();
    let blocked = matches!(other.try_lock(), Err(fs::TryLockError::WouldBlock));
    drop(pipe);
    let reply = finish_helper(child);
    assert!(blocked);
    assert_ne!(reply.stdout, 0i32.to_le_bytes());
    assert!(!profile.exists());
    assert!(other.try_lock().is_ok());
}

#[test]
fn helper_renames_a_vault_and_its_backup_and_removes_both_on_delete() {
    let directory = tempfile::tempdir().unwrap();
    let (profile, source_lease) = fixture(directory.path(), "source");
    let (destination, destination_lease) = fixture(directory.path(), "destination");
    fs::write(&profile, b"ciphertext").unwrap();
    fs::write(profile.with_extension("lbx.bak"), b"previous ciphertext").unwrap();
    let mut request = vec![5];
    append_path(&mut request, &profile);
    append_path(&mut request, &destination);
    let reply = run_helper(&profile, &[&source_lease, &destination_lease], &request);
    assert_eq!(reply.stdout, 0i32.to_le_bytes());
    assert!(!profile.exists());
    assert_eq!(fs::read(&destination).unwrap(), b"ciphertext");
    let backup = destination.with_extension("lbx.bak");
    assert_eq!(fs::read(&backup).unwrap(), b"previous ciphertext");

    let mut request = vec![6];
    append_path(&mut request, &destination);
    let reply = run_helper(&destination, &[&destination_lease], &request);
    assert_eq!(reply.stdout, 0i32.to_le_bytes());
    assert!(!destination.exists());
    assert!(!backup.exists());
    assert!(destination.with_extension("lbx.lock").is_file());
}
