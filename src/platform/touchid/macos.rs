//! Secure Enclave biometric encryption with locally stored sealed envelopes.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::mpsc,
};

use block2::RcBlock;
use objc2::runtime::Bool;
use objc2_foundation::{NSError, NSString};
use objc2_local_authentication::{LAContext, LAPolicy};
use security_framework::passwords::{PasswordOptions, delete_generic_password_options};
use zeroize::Zeroizing;

use crate::platform::touchid::Biometrics;

#[path = "secure_enclave.rs"]
mod secure_enclave;

const ENVELOPE_SERVICE: &str = "lockbox.touch-id.v3";
const PROTECTED_SERVICE: &str = "lockbox.touch-id.v2";
const LEGACY_SERVICE: &str = "lockbox";
const MAX_ENVELOPE_BYTES: u64 = 65536;
const POLICY: LAPolicy = LAPolicy::DeviceOwnerAuthenticationWithBiometrics;

pub struct MacBiometrics;

#[allow(deprecated)] // `domainState` replaces it only from macOS 15.
fn current_domain_state(context: &LAContext) -> Option<Vec<u8>> {
    unsafe { context.evaluatedPolicyDomainState() }.map(|data| data.to_vec())
}

/// A context that never accepts an earlier unlock of the Mac in place of a
/// fresh fingerprint (0 is the documented default; it is set so it stays).
fn fresh_context() -> objc2::rc::Retained<LAContext> {
    let context = unsafe { LAContext::new() };
    unsafe { context.setTouchIDAuthenticationAllowableReuseDuration(0.0) };
    context
}

fn describe(error: &NSError) -> String {
    // LAError codes: userCancel, systemCancel, appCancel, biometryLockout.
    match error.code() {
        -2 | -4 | -9 => "cancelled".to_owned(),
        -1 => "fingerprint not recognized".to_owned(),
        -8 => "Touch ID is locked after failed attempts — enter the passphrase".to_owned(),
        _ => error.localizedDescription().to_string(),
    }
}

impl Biometrics for MacBiometrics {
    fn domain_state(&self) -> Option<Vec<u8>> {
        if !secure_enclave::available() {
            return None;
        }
        let context = unsafe { LAContext::new() };
        unsafe { context.canEvaluatePolicy_error(POLICY) }.ok()?;
        current_domain_state(&context)
    }

    fn authenticate(&self, reason: &str) -> Result<Vec<u8>, String> {
        let context = fresh_context();
        let (sender, receiver) = mpsc::channel();
        let reply = RcBlock::new(move |ok: Bool, error: *mut NSError| {
            let result = if ok.as_bool() {
                Ok(())
            } else {
                Err(unsafe { error.as_ref() }
                    .map(describe)
                    .unwrap_or_else(|| "unknown error".to_owned()))
            };

            let _ = sender.send(result);
        });
        unsafe {
            context.evaluatePolicy_localizedReason_reply(
                POLICY,
                &NSString::from_str(reason),
                &reply,
            )
        };
        receiver
            .recv()
            .map_err(|_| "Touch ID did not respond".to_owned())??;
        current_domain_state(&context).ok_or_else(|| "no fingerprint data".to_owned())
    }

    fn load(&self, account: &str, reason: &str) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        let path = envelope_path(account).map_err(|error| error.to_string())?;
        let Some(envelope) = read_envelope(&path).map_err(|error| error.to_string())? else {
            // An older build's login Keychain item can require the macOS
            // password after every rebuild. A vault passphrase unlock reseals it.
            return Ok(None);
        };
        // The enclave must authorize decryption with a fresh context.
        let context = fresh_context();
        unsafe { context.setLocalizedReason(&NSString::from_str(reason)) };
        secure_enclave::open(&envelope, account, &context)
            .map(Some)
            .map_err(|error| error.to_string())
    }

    fn store(&self, account: &str, data: &[u8]) -> Result<(), String> {
        purge_legacy(account);
        let path = envelope_path(account).map_err(|error| error.to_string())?;
        let envelope = secure_enclave::seal(data, account).map_err(|error| error.to_string())?;
        write_envelope(&path, &envelope).map_err(|error| error.to_string())?;
        let _ = delete_generic_password_options(old_envelope_options(account));
        Ok(())
    }

    fn delete(&self, account: &str) {
        purge_legacy(account);
        if let Ok(path) = envelope_path(account) {
            let _ = fs::remove_file(path);
            let _ = delete_generic_password_options(old_envelope_options(account));
        }
    }
}

impl MacBiometrics {
    pub(super) fn new(touch_id_vaults: &[String]) -> Self {
        // Retire old unlock keys of every Touch ID vault, opened this run or not.
        // Store/delete repeat this for the vault they touch.
        for account in touch_id_vaults {
            purge_legacy(account);
        }
        Self
    }
}

fn envelope_path(account: &str) -> io::Result<PathBuf> {
    // Vault::id() is a lowercase hex encoding of the 16-byte vault salt.
    if account.len() != 32
        || !account
            .bytes()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid vault identifier",
        ));
    }
    let base = dirs::config_dir()
        .ok_or_else(|| io::Error::other("missing application support directory"))?;
    Ok(base
        .join("lockbox")
        .join("touch-id")
        .join(format!("{account}.envelope")))
}

fn read_envelope(path: &Path) -> io::Result<Option<Vec<u8>>> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Touch ID envelope file",
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_ENVELOPE_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_ENVELOPE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Touch ID envelope is too large",
        ));
    }
    Ok(Some(bytes))
}

fn write_envelope(path: &Path, envelope: &[u8]) -> io::Result<()> {
    let directory = path
        .parent()
        .ok_or_else(|| io::Error::other("missing Touch ID directory"))?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)?;
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    file.write_all(envelope)?;
    file.as_file().sync_all()?;
    file.persist(path)?;
    File::open(directory)?.sync_all()
}

fn old_envelope_options(account: &str) -> PasswordOptions {
    let mut options = PasswordOptions::new_generic_password(ENVELOPE_SERVICE, account);
    options.set_access_synchronized(Some(false));
    options
}

/// The obsolete items lockbox itself created for this vault: never the current
/// envelope, and never items of other vaults or other apps.
fn legacy_options(account: &str) -> [PasswordOptions; 2] {
    // Obsolete protected items go when the running build can access them;
    // unsigned builds cannot address this access group (-34018).
    let mut retired = PasswordOptions::new_generic_password(PROTECTED_SERVICE, account);
    retired.use_protected_keychain();
    [
        PasswordOptions::new_generic_password(LEGACY_SERVICE, account),
        retired,
    ]
}

/// Best effort: a failed cleanup never blocks the current envelope, so Touch
/// ID keeps working, and the passphrase never depends on the Keychain.
fn purge_legacy(account: &str) {
    if account.is_empty() {
        return;
    }

    for options in legacy_options(account) {
        let _ = delete_generic_password_options(options);
    }
}

#[cfg(test)]
#[allow(deprecated)] // Inspect the dictionaries passed to Security.framework.
mod tests {
    use super::*;
    use core_foundation::{base::TCFType, boolean::CFBoolean, string::CFString};
    use security_framework_sys::item::{
        kSecAttrAccount, kSecAttrService, kSecAttrSynchronizable, kSecUseDataProtectionKeychain,
    };
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
    };

    #[test]
    fn sealed_envelopes_survive_reopening_the_store() {
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("touch-id");
        let path = directory.join("test.envelope");

        assert!(read_envelope(&path).unwrap().is_none());
        write_envelope(&path, b"first sealed record").unwrap();
        write_envelope(&path, b"replacement").unwrap();
        assert_eq!(read_envelope(&path).unwrap().unwrap(), b"replacement");
        assert_eq!(
            fs::metadata(&directory).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);

        fs::remove_file(&path).unwrap();
        assert!(read_envelope(&path).unwrap().is_none());
    }

    #[test]
    fn envelope_reads_reject_symlinks_and_oversized_files() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("test.envelope");
        let target = temp.path().join("target");
        fs::write(&target, b"unrelated bytes").unwrap();
        symlink(&target, &path).unwrap();
        assert!(read_envelope(&path).is_err());
        fs::remove_file(&path).unwrap();
        fs::write(&path, vec![0; 65537]).unwrap();
        assert!(read_envelope(&path).is_err());
    }

    #[test]
    fn legacy_cleanup_targets_only_one_vault_in_only_the_old_services() {
        let service = unsafe { CFString::wrap_under_get_rule(kSecAttrService) };
        let account = unsafe { CFString::wrap_under_get_rule(kSecAttrAccount) };
        let value = |options: &PasswordOptions, wanted: &CFString| {
            options
                .query
                .iter()
                .find(|(key, _)| key == wanted)
                .map(|(_, value)| value.clone())
        };
        let options = legacy_options("vault-a");

        for (options, old) in options.iter().zip([LEGACY_SERVICE, PROTECTED_SERVICE]) {
            assert_eq!(
                value(options, &service),
                Some(CFString::from(old).into_CFType())
            );
            // Without an account the query would match every item of the service.
            assert_eq!(
                value(options, &account),
                Some(CFString::from("vault-a").into_CFType())
            );
            assert_ne!(old, ENVELOPE_SERVICE);
        }
    }

    #[test]
    fn old_envelope_cleanup_targets_the_local_keychain() {
        let options = old_envelope_options("test-account");
        let protected = unsafe { CFString::wrap_under_get_rule(kSecUseDataProtectionKeychain) };
        assert!(!options.query.iter().any(|(key, _)| key == &protected));
        let sync = unsafe { CFString::wrap_under_get_rule(kSecAttrSynchronizable) };
        assert!(options.query.iter().any(|(key, value)| {
            key == &sync && value == &CFBoolean::false_value().into_CFType()
        }));
    }

    #[test]
    fn finger_prompts_never_reuse_an_earlier_unlock() {
        let context = fresh_context();
        assert_eq!(
            unsafe { context.touchIDAuthenticationAllowableReuseDuration() },
            0.0
        );
    }

    #[test]
    fn malformed_and_unsupported_envelopes_release_no_data() {
        for envelope in [
            b"not an envelope".as_slice(),
            br#"{"version":2,"enclaveKey":"","ephemeralPublicKey":"","ciphertext":""}"#,
            &[0; 65537],
        ] {
            let context = unsafe { LAContext::new() };
            unsafe { context.setInteractionNotAllowed(true) };
            assert!(secure_enclave::open(envelope, "test-account", &context).is_err());
        }
    }

    #[test]
    #[ignore = "OS probe: requires Secure Enclave and enrolled Touch ID"]
    fn stored_envelope_requires_biometric_interaction() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("test.envelope");
        let account = "touch-id-probe";
        let envelope = secure_enclave::seal(&[7; 32], account).unwrap();
        write_envelope(&path, &envelope).unwrap();
        let stored = read_envelope(&path).unwrap().unwrap();
        assert_eq!(stored, envelope);
        assert!(!stored.windows(32).any(|bytes| bytes == [7; 32]));
        let context = unsafe { LAContext::new() };
        unsafe { context.setInteractionNotAllowed(true) };
        // A real enclave operation must fail authentication after reading the
        // ciphertext. Missing entitlements or malformed data do not prove gating.
        let error = secure_enclave::open(&stored, account, &context).unwrap_err();
        assert_eq!(error.domain().to_string(), "com.apple.LocalAuthentication");
        assert_eq!(error.code(), -1004, "{error}"); // LAErrorNotInteractive
    }
}
