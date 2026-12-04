//! The desktop's local file worker. Only bounded paths and ciphertext cross its
//! pipes. Borrowed file leases keep mutations exclusive even if the parent dies.

use super::{
    ExclusiveFile, MAX_VAULT_BYTES, Result, VaultError, delete_locked, flush_locked, private_file,
    profile_lock_path, regular_file, rename_locked, rename_new, replace_from, sibling, sync_dir,
};
use std::{
    ffi::OsString,
    fs::{self, File, Metadata, TryLockError},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, BorrowedFd, RawFd},
        unix::{
            ffi::{OsStrExt, OsStringExt},
            fs::MetadataExt,
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
};

const HELPER_ARG: &str = "--lockbox-vault-file-worker-v1";
const MAX_PATH_BYTES: usize = libc::PATH_MAX as usize;
const NOT_A_VAULT: i32 = -1;
const RESOURCE_LIMIT: i32 = -2;
const PROFILE_IN_USE: i32 = -3;
static DESKTOP_PROCESS: AtomicBool = AtomicBool::new(false);

#[repr(u8)]
#[derive(Clone, Copy)]
enum Operation {
    Create = 1,
    Replace = 2,
    SyncDirectory = 3,
    Flush = 4,
    Rename = 5,
    Delete = 6,
    RestoreBackup = 7,
}

/// Invoked before desktop initialization. A child never launches Dioxus.
pub fn desktop_file_process() {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() != Some(HELPER_ARG.as_ref()) {
        DESKTOP_PROCESS.store(true, Ordering::Release);
        return;
    }

    let code = result_code(serve(args, &mut io::stdin().lock()));
    let mut output = io::stdout().lock();
    let _ = output
        .write_all(&code.to_le_bytes())
        .and_then(|()| output.flush());
    std::process::exit(0);
}

pub(super) fn enabled() -> bool {
    DESKTOP_PROCESS.load(Ordering::Acquire)
}

pub(super) fn persist(
    path: &Path,
    header: &[u8],
    ciphertext: &[u8],
    create_new: bool,
    lease: &ExclusiveFile,
) -> Result<()> {
    let op = if create_new {
        Operation::Create
    } else {
        Operation::Replace
    };
    match invoke(op, path, lease, None, |pipe| {
        let len = (header.len() + ciphertext.len()) as u64;
        pipe.write_all(&len.to_le_bytes())?;
        pipe.write_all(header)?;
        pipe.write_all(ciphertext)
    })? {
        Outcome::Reported(code) => decode(code, path),
        Outcome::Interrupted if exact_contents(path, header, ciphertext) => Ok(()),
        Outcome::Interrupted => Err(interrupted()),
    }
}

pub(super) fn flush(path: &Path, lease: &ExclusiveFile, file: bool) -> io::Result<()> {
    let op = if file {
        Operation::Flush
    } else {
        Operation::SyncDirectory
    };
    let response = invoke(op, path, lease, None, |_| Ok(()))?;
    match response {
        Outcome::Reported(0) => Ok(()),
        Outcome::Reported(code) if code > 0 => Err(io::Error::from_raw_os_error(code)),
        _ => Err(io::Error::other(
            "vault file helper did not confirm the flush",
        )),
    }
}

pub(super) fn rename(
    source: &Path,
    destination: &Path,
    source_lease: &ExclusiveFile,
    destination_lease: Option<&ExclusiveFile>,
) -> Result<()> {
    let previous_file = fs::symlink_metadata(source)?;
    let previous_backup = fs::symlink_metadata(sibling(source, "bak")).ok();
    match invoke(
        Operation::Rename,
        source,
        source_lease,
        destination_lease,
        |pipe| write_path(pipe, destination),
    )? {
        Outcome::Reported(code) => decode(code, destination),
        Outcome::Interrupted => {
            if has_inode(destination, &previous_file) && !source.try_exists()? {
                return Ok(());
            }
            let backup_path = sibling(source, "bak");
            let destination_backup = sibling(destination, "bak");
            if previous_backup.is_some_and(|backup| has_inode(&destination_backup, &backup))
                && !backup_path.try_exists()?
            {
                let restored = invoke(
                    Operation::RestoreBackup,
                    source,
                    source_lease,
                    destination_lease,
                    |pipe| write_path(pipe, destination),
                )?;
                if !matches!(restored, Outcome::Reported(0)) && !backup_path.try_exists()? {
                    return Err(
                        io::Error::other("vault file helper did not restore the backup").into(),
                    );
                }
            }
            Err(interrupted())
        }
    }
}

pub(super) fn delete(path: &Path, lease: &ExclusiveFile) -> Result<()> {
    match invoke(Operation::Delete, path, lease, None, |_| Ok(()))? {
        Outcome::Reported(code) => decode(code, path),
        Outcome::Interrupted if !path.try_exists()? => Ok(()),
        Outcome::Interrupted => Err(interrupted()),
    }
}

enum Outcome {
    Reported(i32),
    /// The child has been reaped and cannot perform another write.
    Interrupted,
}

fn invoke(
    op: Operation,
    path: &Path,
    lease: &ExclusiveFile,
    other: Option<&ExclusiveFile>,
    send_body: impl FnOnce(&mut dyn Write) -> io::Result<()>,
) -> io::Result<Outcome> {
    let source = lease.duplicate_for_child()?;
    let destination = other.map(ExclusiveFile::duplicate_for_child).transpose()?;
    let source_fd = source.as_raw_fd();
    let destination_fd = destination.as_ref().map(AsRawFd::as_raw_fd);
    let mut command = Command::new(std::env::current_exe()?);
    command
        .arg(HELPER_ARG)
        .arg(source_fd.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if let Some(fd) = destination_fd {
        command.arg(fd.to_string());
    }
    // The duplicates are close-on-exec in the desktop. Only this child inherits
    // them. Its death closes its references without unlocking the live desktop.
    unsafe {
        command.pre_exec(move || {
            for fd in [Some(source_fd), destination_fd].into_iter().flatten() {
                if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let mut child = command.spawn()?;
    let sent = (|| {
        let mut pipe = child.stdin.take().expect("piped file worker input");
        pipe.write_all(&[op as u8])?;
        write_path(&mut pipe, path)?;
        send_body(&mut pipe)
    })();
    let mut reply = [0; 4];
    let reply = child
        .stdout
        .take()
        .expect("piped file worker output")
        .read_exact(&mut reply)
        .map(|()| i32::from_le_bytes(reply));
    let success = loop {
        match child.wait() {
            Ok(status) => break status.success(),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    };
    match reply {
        Ok(code) if success && (code != 0 || sent.is_ok()) => Ok(Outcome::Reported(code)),
        _ => Ok(Outcome::Interrupted),
    }
}

fn write_path(writer: &mut dyn Write, path: &Path) -> io::Result<()> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_PATH_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid vault path length",
        ));
    }
    writer.write_all(&(bytes.len() as u32).to_le_bytes())?;
    writer.write_all(bytes)
}

fn read_path(reader: &mut impl Read) -> io::Result<PathBuf> {
    let mut len = [0; 4];
    reader.read_exact(&mut len)?;
    let len = u32::from_le_bytes(len) as usize;
    if len == 0 || len > MAX_PATH_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid vault path length",
        ));
    }
    let mut bytes = vec![0; len];
    reader.read_exact(&mut bytes)?;
    Ok(PathBuf::from(OsString::from_vec(bytes)))
}

fn serve(mut args: impl Iterator<Item = OsString>, reader: &mut impl Read) -> Result<()> {
    let source_fd = parse_fd(args.next())?;
    let destination_fd = args.next().map(|arg| parse_fd(Some(arg))).transpose()?;
    if destination_fd == Some(source_fd) || args.next().is_some() {
        return Err(VaultError::ProfileInUse);
    }
    let mut op = [0];
    reader.read_exact(&mut op)?;
    let path = read_path(reader)?;
    let _lease = inherited_lease(source_fd, &path)?;

    match op[0] {
        1 | 2 => {
            let mut len = [0; 8];
            reader.read_exact(&mut len)?;
            let len = u64::from_le_bytes(len);
            if len > MAX_VAULT_BYTES as u64 {
                return Err(VaultError::ResourceLimit);
            }
            let write = |file: &mut File| {
                if io::copy(&mut reader.take(len), file)? != len {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                end_of_request(reader)
            };
            if op[0] == Operation::Create as u8 {
                create_staged(&path, write)
            } else {
                replace_from(&path, write)
            }
        }
        3 => {
            end_of_request(reader)?;
            Ok(sync_dir(&path)?)
        }
        4 => {
            end_of_request(reader)?;
            Ok(flush_locked(&path)?)
        }
        5 | 7 => {
            let destination = read_path(reader)?;
            end_of_request(reader)?;
            if path.parent() != destination.parent() {
                return Err(VaultError::InvalidVaultFilename);
            }
            let _destination = match destination_fd {
                Some(fd) => Some(inherited_lease(fd, &destination)?),
                None if same_inode(&path, &destination) => None,
                None => return Err(VaultError::ProfileInUse),
            };
            if op[0] == Operation::Rename as u8 {
                rename_locked(&path, &destination)
            } else {
                Ok(rename_new(
                    &sibling(&destination, "bak"),
                    &sibling(&path, "bak"),
                )?)
            }
        }
        6 => {
            end_of_request(reader)?;
            delete_locked(&path)
        }
        _ => Err(io::Error::from_raw_os_error(libc::EINVAL).into()),
    }
}

fn end_of_request(reader: &mut impl Read) -> io::Result<()> {
    if reader.read(&mut [0])? == 0 {
        Ok(())
    } else {
        Err(io::ErrorKind::InvalidData.into())
    }
}

fn create_staged(path: &Path, write: impl FnOnce(&mut File) -> io::Result<()>) -> Result<()> {
    let tmp = sibling(path, "tmp");
    let result = (|| {
        let mut file = private_file(&tmp)?;
        write(&mut file)?;
        file.sync_all()?;
        drop(file);
        rename_new(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.map_err(Into::into)
}

fn parse_fd(arg: Option<OsString>) -> Result<RawFd> {
    arg.and_then(|arg| arg.into_string().ok())
        .and_then(|arg| arg.parse().ok())
        .filter(|fd| *fd > 2)
        .ok_or(VaultError::ProfileInUse)
}

fn inherited_lease(fd: RawFd, path: &Path) -> Result<File> {
    // The process enters helper mode before starting threads. A successful
    // F_GETFD proves the descriptor is open for the duration of this borrow.
    let retained = unsafe {
        if libc::fcntl(fd, libc::F_GETFD) == -1 {
            return Err(VaultError::ProfileInUse);
        }
        BorrowedFd::borrow_raw(fd).try_clone_to_owned()?
    };
    let file = File::from(retained);
    let expected = fs::metadata(profile_lock_path(path)?)?;
    let inherited = file.metadata()?;
    if !expected.is_file() || !same_file(&expected, &inherited) {
        return Err(VaultError::ProfileInUse);
    }
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(VaultError::ProfileInUse),
        Err(TryLockError::Error(error)) => Err(error.into()),
    }
}

fn same_file(left: &Metadata, right: &Metadata) -> bool {
    left.dev() == right.dev() && left.ino() == right.ino()
}

fn same_inode(left: &Path, right: &Path) -> bool {
    fs::symlink_metadata(left)
        .ok()
        .zip(fs::symlink_metadata(right).ok())
        .is_some_and(|(left, right)| same_file(&left, &right))
}

fn has_inode(path: &Path, previous: &Metadata) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| same_file(&metadata, previous))
}

fn exact_contents(path: &Path, header: &[u8], ciphertext: &[u8]) -> bool {
    let Ok(mut file) = regular_file(path, MAX_VAULT_BYTES) else {
        return false;
    };
    let mut bytes = [0; 32 * 1024];
    let chunk_size = bytes.len();
    for expected in [header, ciphertext]
        .into_iter()
        .flat_map(|part| part.chunks(chunk_size))
    {
        let buffer = &mut bytes[..expected.len()];
        if file.read_exact(buffer).is_err() || buffer != expected {
            return false;
        }
    }
    matches!(file.read(&mut bytes[..1]), Ok(0))
}

fn result_code(result: Result<()>) -> i32 {
    match result {
        Ok(()) => 0,
        Err(VaultError::AlreadyExists(_)) => libc::EEXIST,
        Err(VaultError::NotAVault) => NOT_A_VAULT,
        Err(VaultError::ResourceLimit) => RESOURCE_LIMIT,
        Err(VaultError::ProfileInUse) => PROFILE_IN_USE,
        Err(VaultError::Io(error)) => error.raw_os_error().unwrap_or(libc::EIO),
        Err(_) => libc::EIO,
    }
}

fn decode(code: i32, path: &Path) -> Result<()> {
    match code {
        0 => Ok(()),
        NOT_A_VAULT => Err(VaultError::NotAVault),
        RESOURCE_LIMIT => Err(VaultError::ResourceLimit),
        PROFILE_IN_USE => Err(VaultError::ProfileInUse),
        libc::EEXIST => Err(VaultError::AlreadyExists(path.to_path_buf())),
        code if code > 0 => Err(io::Error::from_raw_os_error(code).into()),
        _ => Err(interrupted()),
    }
}

fn interrupted() -> VaultError {
    io::Error::other("the vault file worker was interrupted").into()
}
