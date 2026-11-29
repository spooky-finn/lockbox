# Lockbox browser companion

The extension is a proxy for the desktop app. It sends the selected HTTPS origin,
opens Lockbox through a `lockbox://browser/fill?request=…` deep link, and fills the
one login explicitly approved in Lockbox. Unlocking, Touch ID, vault files,
account selection and editing stay in the desktop app. The extension has no
passphrase input, vault file access, password generator or vault session.

## Install on macOS

Requirements: Node.js 20+, Rust/native desktop build dependencies, Firefox 140+
or Chrome 120+. Start in the repository root:

```sh
cargo build --locked --release --bin lockbox --bin lockbox-browser-host
npm --prefix ext run check
node ext/scripts/setup-desktop.mjs
```

The last command creates `target/Lockbox.app` and registers its `lockbox://` URL
scheme with Launch Services. Keep the bundle at that path. Run the command again
after rebuilding the desktop binary, then quit/reopen the app. Open this bundle when using browser autofill;
a separate `cargo run` process does not receive the bundle's deep links and can
hold a competing vault lease. Lock/close the vault in that separate process first.

Firefox:

1. Register the thin native relay once. This creates a random per-install add-on
   ID in `ext/.gecko-id` (owner-only, ignored by Git) and allows only that ID:

   ```sh
   node ext/scripts/register-host.mjs --browser firefox \
     --host "$PWD/target/release/lockbox-browser-host"
   npm --prefix ext run build
   ```

   The build puts the same ID into `ext/dist/firefox/manifest.json`. Keep
   `ext/.gecko-id`: deleting it and registering again creates a different ID.
2. Open `about:debugging#/runtime/this-firefox`.
3. Remove an older Lockbox temporary add-on if it points to another directory or
   shows the ID `lockbox@lockbox.local`.
4. Click **Load Temporary Add-on**, select `ext/dist/firefox/manifest.json`.
   `about:debugging` must show the ID from `ext/.gecko-id`.
5. Open an HTTPS login page. Click the extensions puzzle, then **Lockbox** and
   **Open Lockbox**. To keep its icon visible, pin Lockbox from the extensions menu.
6. Unlock in the desktop app using its normal password or Touch ID flow. The
   browser request shows the exact website. Click **Fill** beside an account.
7. Return to the browser and submit the filled form yourself.

Temporary Firefox add-ons disappear on browser restart. Load the manifest again.
After extension changes, rebuild and click **Reload** in `about:debugging`.
Permanent Firefox distribution requires Mozilla signing.

Why a per-install ID: a temporary add-on does not own its ID, and Firefox lets any
add-on whose ID is in the native manifest start the relay. Older setups allowed the
shared ID `lockbox@lockbox.local`, which any other add-on can declare to check
which sites have saved logins and to request fills. Without `ext/.gecko-id` the
build still uses that shared ID, so an existing registration keeps working, and
the build prints a warning. To switch an existing Firefox setup:

1. Inspect the old manifest
   (`~/Library/Application Support/Mozilla/NativeMessagingHosts/app.lockbox.browser.json`).
   If `allowed_extensions` is `["lockbox@lockbox.local"]`, delete that file yourself;
   registration never replaces it.
2. Run the registration and build from step 1 above.
3. In `about:debugging`, remove the old Lockbox temporary add-on and load
   `ext/dist/firefox/manifest.json` again.

Builds made elsewhere, such as release ZIPs, keep the shared ID and do not match a
per-install registration.

Chrome:

1. Open `chrome://extensions`, enable **Developer mode**, click **Load unpacked**,
   select `ext/dist/chrome` and copy the extension ID.
2. Register the relay:

   ```sh
   node ext/scripts/register-host.mjs --browser chrome \
     --extension-id YOUR_CHROME_EXTENSION_ID \
     --host "$PWD/target/release/lockbox-browser-host"
   ```

3. Open an HTTPS login page and use **Open Lockbox** as above.

Registration refuses to overwrite an existing native manifest. If it already
points to the same host binary and extension ID, rebuilding the binary is enough.
Inspect the existing manifest before changing its path. The macOS Firefox manifest
is `~/Library/Application Support/Mozilla/NativeMessagingHosts/app.lockbox.browser.json`.

The native relay supports Unix sockets. The supplied deep-link installer is macOS
only; Linux requires separate desktop URL-handler registration. Windows support
is not implemented for this bridge.

## Saved-login badge

The extension checks the active HTTPS origin against a local site index, even
when Lockbox is closed or its vaults are locked. The relay returns only a
boolean; account names and passwords are not returned. Checks do not launch or
foreground the app. A match shows a **1** badge on the toolbar button; unlocking
and explicit account selection are still required before filling.

The index lives in `~/.lockbox/browser-sites/`, with one `.sites` file per vault.
Files contain only keyed digests (HMAC-SHA256) of deduplicated HTTPS origins
(scheme, hostname, effective port), never the origins themselves, paths, query
strings, usernames or passwords. The digest key is the `key` file next to them;
the relay creates it on its first check, and Lockbox writes no index until then,
so a device that never used the extension keeps no site list. The directory is
owner-only (`0700`), files are `0600` on Unix. **The key must stay readable while
Lockbox is closed, so anyone who can read both files can still test guessed sites
against them.** The index is local to this device and is not synced or stored by
the extension.

After installing the extension, or after updating from a version that wrote
plaintext `.json` lists, unlock each vault once to create its index. Any vault
open or save removes those older plaintext lists. Successful vault opens and saves
refresh the index, including account deletion, URL changes and synced changes
saved locally. Locking or quitting preserves it; deleting a vault in Lockbox
removes its index. Vaults edited elsewhere remain at their last indexed state
until reopened locally. Removing a vault file externally does not remove its
index. To clear the index, quit Lockbox and delete `~/.lockbox/browser-sites/`;
the next check creates a new key and opening a vault recreates its file. Index
write errors are logged and do not prevent saving the encrypted vault.

A match never opens the popup by itself: that would take focus from the page,
and the website could tell from its blur or visibility events that a login for
it is saved. Click the toolbar button to open Lockbox. The browser must be
focused. Checks run on page load, tab/window activation and every five seconds. No account index is persisted in the extension.

The extension uses the `tabs` permission to read the active website URL and sends
only its HTTPS origin to the local relay. Clicking **Open Lockbox** requests
optional access to that website for form filling. Password filling still
requires desktop account selection and explicit consent.

## What to expect

The popup immediately displays **Lockbox extension loaded**. Native connection
errors appear below it. If clicking Open Lockbox does nothing, verify that the
native manifest is registered and rerun `node ext/scripts/setup-desktop.mjs`.
The popup can close while the app is in front; the background keeps the request.
Reopening it shows progress and a **Cancel request** button. Requests expire after
two minutes. Closing the browser connection or cancelling rejects pending consent.

**Another app answered the Lockbox link**: Launch Services gave the link to an
app that is not the Lockbox of this relay, such as a second copy of Lockbox.app
in another folder. The website was not shared with it. Quit other Lockbox copies
and remove copies you no longer use. If your Lockbox.app lives somewhere other
than the places listed under **Security boundary**, register the native host from
that bundle (`…/Lockbox.app/Contents/MacOS/lockbox-browser-host`) instead; see
**Registration refuses to overwrite** above for replacing a manifest. Setups
made as described here, from `target/` or from a Lockbox.app in Applications,
need no new registration.

No exact match: add/edit the login in Lockbox, or unlock the vault containing it.
Autofill uses exact HTTPS scheme/host/effective port. Navigation or changed forms
can block filling even after approval; retry from the intended login page.

Only visible fields in the top-level page are supported. For multiple forms,
focus the password field first. Cross-origin actions, GET forms, unsafe submit
method/action overrides, iframes, hidden/disabled/read-only/offscreen fields,
ambiguous forms and truncated values are refused. SPA forms are supported when
unambiguous. Shadow DOM and username-only steps require manual entry.

## Security boundary

- Deep links carry a random one-use identifier, never the website's password,
  passphrase, vault path or a callback URL. The website origin comes from
  the browser-owned native request through the local connection.
- The relay has no vault APIs. Old unlock/generate/credential requests are rejected.
- A private owner-only directory holds random Unix sockets. The desktop proves
  possession of the full request token before the relay discloses the origin.
  The reply goes back on that connection; no HTTP listener, browser URL callback,
  credential files, clipboard, cloud server or telemetry is involved.
- On macOS the desktop asks the kernel which process owns the relay socket and
  checks that process's parent, the browser that started the relay. It must be an
  app signed with a Developer ID or by the Mac App Store, and the prompt shows its
  name (**Requested by: …**). Requests started by a shell, a script, an ad-hoc
  signed or unsigned program (including unsigned Chromium builds) or Apple's own
  tools are refused before the website is read, and Lockbox shows a notice. The
  native manifest must point to the relay binary itself, not to a wrapper script.
  After a browser updates itself, restart it if requests are refused. Linux does
  not check the requester.
- Any app can claim the `lockbox://` scheme, so the deep link may reach another
  app. On macOS the relay asks the kernel which process answered and accepts only
  a Lockbox app that belongs with this relay, before it discloses the website or
  accepts a login: the bundle the relay is in, the `lockbox` binary next to it,
  `target/Lockbox.app` next to a `target/release` relay (made by
  `setup-desktop.mjs`), or `Lockbox.app` in `/Applications` or `~/Applications`.
  Any other app, including an old copy of Lockbox elsewhere, learns only the
  random request identifier, and the request fails at once. Linux does not check
  which app answered.
- Unlocking does not approve autofill. The user selects an exact-origin account
  in the app. Approval rechecks the current unlocked vault and entry origin.
- The extension checks the active tab before and after desktop consent. The page
  script binds a one-use token to the inspected document and fields and rechecks
  form safety before filling. Navigation and unsafe changes abort the operation.
- Secrets are wiped on Rust buffer drop. Browser JS/IPC/DOM copies cannot be
  guaranteed erased. A website can read credentials filled into its own form.
- A compromised OS or browser is outside this boundary, and so is a process
  running as the same user that changes the browser, its extensions or the native
  manifest. This implementation has not received an independent security audit.

## Verification

```sh
cargo test --locked browser:: --lib
cargo test --locked --test browser_host
npm --prefix ext run check
```

Optional real Firefox test uses a disposable profile:

```sh
FIREFOX_BIN="/path/to/firefox" npm --prefix ext test
```

Manual end-to-end check: build/install both desktop and relay, open a test HTTPS
login page, request autofill, unlock with password or Touch ID, choose an account,
return to Firefox, verify filled fields. Repeat with cancellation, no match,
locked vault, browser restart and navigation before approval.

References: [Mozilla native messaging](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Native_messaging),
[Apple URL scheme registration](https://developer.apple.com/library/archive/documentation/General/Reference/InfoPlistKeyReference/Articles/CoreFoundationKeys.html),
[Firefox temporary installation](https://extensionworkshop.com/documentation/develop/temporary-installation-in-firefox/).
