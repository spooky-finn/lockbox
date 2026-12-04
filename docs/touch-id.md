# Touch ID storage

Touch ID works with `cargo run --locked` on a Mac with a Secure Enclave and an
enrolled fingerprint. It does not require an Apple signing identity, Keychain
access entitlements, or a provisioning profile. macOS builds compile a small
CryptoKit bridge using the Swift compiler from Xcode Command Line Tools.

## Protection

Each optional vault unlock record is encrypted using AES-256-GCM. A new ephemeral
P-256 key performs ECDH with a Secure Enclave public key; HKDF-SHA256 derives the
encryption key using the domain `lockbox.touch-id.v3` and the vault identifier.
The identifier also authenticates the ciphertext, preventing envelope substitution
between vaults. The ephemeral private key is discarded after encryption.

The Secure Enclave private key uses `WhenUnlockedThisDeviceOnly` and the
`privateKeyUsage` + `biometryCurrentSet` access-control flags. CryptoKit exports
only its encrypted, device-bound `dataRepresentation`. Decryption must reconstruct
this key and perform ECDH inside the enclave. That operation requires an enrolled
fingerprint; an earlier application-level authentication check cannot authorize it.
Every read uses a fresh `LAContext`. Cancellation and authentication errors release
no vault key. There is no device-password or software-only decryption fallback.

Lockbox stores the opaque enclave representation, ephemeral public key, and
ciphertext in a private file per vault under
`~/Library/Application Support/lockbox/touch-id`. Each write atomically replaces
the file. Reading the envelope does not depend on the code signature of the
build that wrote it.
The enclave's encrypted representation is device-bound, rather than bound to an
app signing identity: another process that obtains the envelope can request
authentication on the same Mac, but still needs a fingerprint to decrypt it.

Adding or removing enrolled fingerprints invalidates access. The application
also checks the saved enrollment state and requires the passphrase after
seven days. That seven-day check is application policy, not an enclave expiry:
a process that copied the envelope earlier can still use it later. To keep the
window short, the preferences record when each envelope was saved, and startup
and the lock screen delete an expired envelope without a fingerprint prompt.
A clock set more than five minutes behind the saving time also counts as
expired. Every prompt uses a context with a zero Touch ID reuse window, so an
earlier unlock of the Mac never stands in for a fresh fingerprint.
Password unlock refreshes the encrypted envelope without a biometric prompt:
encryption needs only the enclave public key. The root signing-key capsule
retains its independent password encryption.

## Migration

Startup deletes the legacy generic-password items with service `lockbox` whose
account is a vault with Touch ID turned on; reads, writes, and disabling do the
same for their vault. Secrets are never read, and other accounts of that service
are left alone. Cleanup is best effort. The separate
`lockbox.profile-witness.v1` service keeps its own Keychain integration.

Obsolete `lockbox.touch-id.v2` data protection Keychain items of the same vaults
are also deleted when the running build has access. Unsigned builds cannot delete
those already protected items; they never read them.
After upgrading from a version that stored envelopes in the login Keychain,
unlock each Touch ID-enabled vault once with its passphrase. This generates the
local file and lets Lockbox attempt to delete the old `lockbox.touch-id.v3`
item without reading it. macOS may deny deletion if the item belongs to an
older build. Migration cannot revoke keys copied from older storage.

## Validation

`cargo test --locked --lib touchid` checks workflow failure paths,
private file storage, legacy cleanup queries, and malformed or unsupported envelopes without
accessing the user's Keychain or requiring hardware authentication.

The ignored `stored_envelope_requires_biometric_interaction` test
requires a Secure Enclave and enrolled Touch ID. It creates one random encrypted
envelope in a temporary directory, confirms the stored bytes are the envelope, and attempts real
enclave decryption with interaction disabled. Only the LocalAuthentication
`notInteractive` error counts as proof of biometric enforcement. Missing signing
entitlements, missing files, and malformed envelopes fail the probe. The file is
removed afterward. No signing setup is required:

```sh
cargo test --locked --lib stored_envelope_requires_biometric_interaction -- --ignored
```

Before release, also verify successful biometric unlock, cancellation, disabling
Touch ID, enrollment changes, legacy-item cleanup, and password-based refresh
on a real Mac.

Apple documents [Secure Enclave key protection](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave),
[CryptoKit's encrypted enclave representation](https://developer.apple.com/documentation/cryptokit/storing-cryptokit-keys-in-the-keychain),
and [Keychain signing requirements](https://developer.apple.com/documentation/technotes/tn3137-on-mac-keychains).
