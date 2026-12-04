//! Private files, exclusive process locks and durable encrypted-file replacement.
//! Directory synchronization remains explicit in the Vault witness orchestration.

use crate::{
    platform::files::{create_new_private, rename_new},
    vault::{Result, VaultError, lease::ExclusiveFile},
};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

#[cfg(target_os = "macos")]
mod process;
#[cfg(target_os = "macos")]
pub use process::desktop_file_process;

pub(super) const MAX_VAULT_BYTES: usize = 256 * 1024 * 1024;
pub(super) const MAX_IDENTITY_BYTES: usize = 64 * 1024;

fn regular_file(path: &Path, max: usize) -> Result<File> {
    check_metadata(&fs::metadata(path)?, max)?;
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // A pathname replaced with a FIFO between stat/open must not block.
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    check_metadata(&file.metadata()?, max)?;
    Ok(file)
}

fn check_metadata(metadata: &fs::Metadata, max: usize) -> Result<()> {
    if !metadata.is_file() {
        return Err(VaultError::NotAVault);
    }
    if metadata.len() > max as u64 {
        return Err(VaultError::ResourceLimit);
    }
    Ok(())
}

pub(super) fn read_bounded(path: &Path, max: usize) -> Result<Vec<u8>> {
    let file = regular_file(path, max)?;
    let mut bytes = Vec::new();
    file.take(max as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > max {
        return Err(VaultError::ResourceLimit);
    }
    Ok(bytes)
}

pub(super) fn read_header(path: &Path) -> Result<Vec<u8>> {
    let file = regular_file(path, MAX_VAULT_BYTES)?;
    let mut bytes = Vec::new();
    let max = super::format::HEADER_LEN + super::recovery::SLOTS_LEN + 16;
    file.take(max as u64).read_to_end(&mut bytes)?;
    Ok(bytes)
}

pub(super) fn sibling(path: &Path, extension: &str) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".");
    name.push(extension);
    path.with_file_name(name)
}

/// The caller holds the source lease. Return a destination lease unless both
/// names resolve to the same path on a case-insensitive filesystem.
pub(super) fn rename_vault(
    source: &Path,
    destination: &Path,
    source_lease: &ExclusiveFile,
) -> Result<Option<ExclusiveFile>> {
    check_metadata(&fs::symlink_metadata(source)?, MAX_VAULT_BYTES)?;
    let source = source.canonicalize()?;
    let destination = source.with_file_name(destination.file_name().expect("validated filename"));
    let same_path = check_destination(&source, &destination)?;
    let destination_lock = if same_path {
        None
    } else {
        Some(lock_profile(&destination)?)
    };

    #[cfg(target_os = "macos")]
    if process::enabled() {
        process::rename(
            &source,
            &destination,
            source_lease,
            destination_lock.as_ref(),
        )?;
        return Ok(destination_lock);
    }
    let _ = source_lease;
    rename_locked(&source, &destination)?;
    Ok(destination_lock)
}

fn rename_locked(source: &Path, destination: &Path) -> Result<()> {
    let backup = sibling(source, "bak");
    let destination_backup = sibling(destination, "bak");
    check_destination(&backup, &destination_backup)?;
    let moved_backup = match fs::symlink_metadata(&backup) {
        Ok(metadata) => {
            check_metadata(&metadata, MAX_VAULT_BYTES)?;
            rename_new(&backup, &destination_backup)?;
            true
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => return Err(error.into()),
    };
    if let Err(error) = rename_new(source, destination) {
        if moved_backup && let Err(restore) = rename_new(&destination_backup, &backup) {
            return Err(io::Error::other(format!(
                "{error}. Could not move the backup back from {}: {restore}",
                destination_backup.display()
            ))
            .into());
        }
        return Err(error.into());
    }
    Ok(())
}

fn check_destination(source: &Path, destination: &Path) -> Result<bool> {
    match fs::symlink_metadata(destination) {
        Ok(metadata) => {
            if metadata.is_file()
                && source
                    .canonicalize()
                    .is_ok_and(|path| destination.canonicalize().is_ok_and(|other| path == other))
            {
                Ok(true)
            } else {
                Err(VaultError::AlreadyExists(destination.to_path_buf()))
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// Stable sidecar: replacing the encrypted file must not release the process lock.
pub(super) fn lock_profile(path: &Path) -> Result<ExclusiveFile> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let file = options.open(profile_lock_path(path)?)?;
    ExclusiveFile::acquire(file).map_err(|error| match error {
        fs::TryLockError::WouldBlock => VaultError::ProfileInUse,
        fs::TryLockError::Error(error) => VaultError::Io(error),
    })
}

fn profile_lock_path(path: &Path) -> Result<PathBuf> {
    let parent = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let canonical =
        parent.canonicalize()?.join(path.file_name().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "profile filename required")
        })?);
    let canonical = if path.exists() {
        path.canonicalize()?
    } else {
        canonical
    };

    Ok(sibling(&canonical, "lock"))
}

/// Readable and writable by the owner only.
fn private_file(path: &Path) -> io::Result<File> {
    // Unlink stale sidecars themselves, then exclusively create the new file.
    // Never truncate a symlink target through a predictable temporary pathname.
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }

    create_new_private(path)
}

/// Makes the rename itself durable, not only the file contents.
pub(super) fn sync_dir(path: &Path) -> io::Result<()> {
    #[cfg(not(unix))]
    let _ = path;
    #[cfg(unix)]
    {
        let dir = path.parent().filter(|p| !p.as_os_str().is_empty());
        File::open(dir.unwrap_or(Path::new(".")))?.sync_all()?;
    }

    Ok(())
}

pub(super) fn sync_vault_dir(path: &Path, lease: Option<&ExclusiveFile>) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    if let Some(lease) = lease.filter(|_| process::enabled()) {
        return process::flush(path, lease, false);
    }
    let _ = lease;
    sync_dir(path)
}

pub(super) fn flush_vault(path: &Path, lease: Option<&ExclusiveFile>) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    if let Some(lease) = lease.filter(|_| process::enabled()) {
        return process::flush(path, lease, true);
    }
    let _ = lease;
    flush_locked(path)
}

fn flush_locked(path: &Path) -> io::Result<()> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)?
        .sync_all()?;
    sync_dir(path)
}

pub(super) fn persist(
    path: &Path,
    header: &[u8],
    ciphertext: &[u8],
    create_new: bool,
    lease: Option<&ExclusiveFile>,
) -> Result<()> {
    #[cfg(target_os = "macos")]
    if process::enabled() {
        let lease = lease.ok_or(VaultError::ProfileInUse)?;
        check_size(header, ciphertext)?;
        return process::persist(path, header, ciphertext, create_new, lease);
    }
    let _ = lease;
    if create_new {
        create(path, header, ciphertext)
    } else {
        replace(path, header, ciphertext)
    }
}

pub(super) fn delete_vault(path: &Path, lease: &ExclusiveFile) -> Result<()> {
    #[cfg(target_os = "macos")]
    if process::enabled() {
        return process::delete(path, lease);
    }
    let _ = lease;
    delete_locked(path)
}

fn delete_locked(path: &Path) -> Result<()> {
    for suffix in ["tmp", "bak.tmp", "bak"] {
        match fs::remove_file(sibling(path, suffix)) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    fs::remove_file(path)?;
    Ok(())
}

pub(super) fn create(path: &Path, header: &[u8], ciphertext: &[u8]) -> Result<()> {
    check_size(header, ciphertext)?;
    let mut file = create_new_private(path).map_err(|error| {
        if error.kind() == io::ErrorKind::AlreadyExists {
            VaultError::AlreadyExists(path.to_path_buf())
        } else {
            VaultError::Io(error)
        }
    })?;
    let result = write_synced(&mut file, header, ciphertext);

    if result.is_err() {
        let _ = fs::remove_file(path);
    }
    result?;
    Ok(())
}

pub(super) fn replace(path: &Path, header: &[u8], ciphertext: &[u8]) -> Result<()> {
    check_size(header, ciphertext)?;
    replace_from(path, |file| {
        file.write_all(header)?;
        file.write_all(ciphertext)
    })
}

fn replace_from(path: &Path, write: impl FnOnce(&mut File) -> io::Result<()>) -> Result<()> {
    let tmp = sibling(path, "tmp");
    {
        let mut file = private_file(&tmp)?;
        write(&mut file)?;
        file.sync_all()?;
    }

    if path.exists() {
        let backup = sibling(path, "bak");
        let backup_tmp = sibling(&backup, "tmp");
        let mut source = File::open(path)?;
        let mut target = private_file(&backup_tmp)?;
        io::copy(&mut source, &mut target)?;
        target.sync_all()?;
        fs::rename(&backup_tmp, &backup)?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

fn write_synced(file: &mut File, header: &[u8], ciphertext: &[u8]) -> io::Result<()> {
    file.write_all(header)?;
    file.write_all(ciphertext)?;
    file.sync_all()
}

fn check_size(header: &[u8], ciphertext: &[u8]) -> Result<()> {
    if header.len().saturating_add(ciphertext.len()) > MAX_VAULT_BYTES {
        return Err(VaultError::ResourceLimit);
    }
    Ok(())
}
