# Responsive desktop UI

## Boundaries

- Record data and persistence belong to `records` and the vault command API.
- `Draft::set_field` updates one zeroized input buffer. Do not clone an entry to
  detect a keystroke: entries can include large attachments.
- `Control` commands change only transient editor controls, never persisted data.
- Multi-field edits use `edit_draft` without cloning a comparison snapshot.
  Dirty checks compare the draft with the saved record only when leaving it.
- Record edits schedule autosave after 600 ms of inactivity. Explicit save,
  navigation and lock can flush earlier. An ordered background writer holds the
  live vault, file lease and signer during drafts, sync and administrative
  commands. Paired transfers hold both vaults until they finish. The UI polls
  completion without waiting for the writer.
- During incoming sync the UI shares a read-only view of the previous committed
  records without cloning attachments. It accepts edits while the writer
  applies the incoming journal. A save against a changed record stays in the
  editor for manual conflict review. An unrelated incoming change allows the
  queued save. A removed record can be saved under a fresh ID.
- Lock clears the visible records and clipboard immediately. The worker drains
  pending commits and the final draft before releasing the leases. Normal quit
  defers window or application closure until the flush finishes. An interrupted
  commit is reconciled before its result can authorize a subsequent write.
- On macOS the file writer starts a helper over inherited private pipes for
  encrypted vault and backup mutations and durability flushes. The helper
  inherits the matching file lease. Signing keys remain with the vault worker,
  which advances the installation witness after the file commit is durable.
- Vault saves remain transactional. Do not bypass durable writes or weaken KDF
  parameters to make interaction appear faster.

## Reactive work

The app shell subscribes to memoized lock state and window title. Workspace layout,
toolbar status, sidebar controls and search input subscribe to separate comparable
values. A session edit recomputes these selectors, but equal values leave their
components idle. The tree sidebar also subscribes to the vault path and an
in-memory records revision.
Record commands, verified projection replacement and receive rollback invalidate
that revision. It is never serialized or used for signing or durable ordering.
Only record-version changes rebuild the sorted folder/entry position index.
Normalized-query changes filter through that index without re-sorting siblings or
cloning a second metadata equality key. The filtered display hierarchy is memoized,
so identical result rows retain their identity. Empty/nonempty search transitions
separately invalidate expansion behavior.

A dedicated tree component shields its retained VNodes from unrelated session
updates. Its render cache tracks previous/current selection and changed collapsed
folders, rebuilding only affected rows and ancestor branches. Unchanged branches
retain their VNode identity for Dioxus to skip. Collapse evicts descendant VNodes
before unmount; reopening creates fresh component instances. Topology changes and
lock clear the cache. Folder summaries cache counts and breadcrumbs by selection
and record version; record counts use a descendant ID set rather than repeated
ancestor walks for every entry.

Shared-history review keys its rendered view by a process-local profile revision,
record version, pending exchange and signing status. Every mutable borrow of the
profile changes its revision, even if the final write fails. Typing and selection
compare these small values without hashing the journal. Signing and sync commands
retain their own verification. Review reveal controls and language changes also
refresh the rendered view.

The caches retain IDs, titles, folder names and search-match decisions only, never
passwords, notes, attachments, usernames or URLs. On lock they become empty. Folder
selectors cache their paths and exclusion rules by record version and excluded
folder; icon search runs only when its query changes. This is not virtualization.

The one-second clock is subscribed to by the TOTP row, not the complete entry card.
Copy indicators expire through scoped timers rather than clock-driven card renders.
Pending double-click cancellation uses nonreactive state; successful copies publish
clipboard status without notifying the session unless an error changes.

Regression tests use 1,000 records and 100 folders to verify that typing does not
scan metadata, project/sort the tree, or rebuild folder options. They also verify
that selecting and expanding reuse the hierarchy, saved changes refresh it, and
clock ticks do not render the complete entry card.

Native WebView navigation stays in `assets/tree-navigation.js`, with a document
capture listener disposed on sidebar unmount. Consumed navigation keys never reach
Dioxus's delegated synchronous listener. The script handles workspace events and body/HTML
focus, which native WebViews can retain after pointer selection. Controls outside
the workspace keep their own arrows; detached trees ignore queued input. Up/Down
and Home/End change the selected visible row without scrolling. Left/Right collapse, expand, or select a parent or
child. Tab focus alone does not select. Inputs, composition, modified keys, modal
dialogs and controls with their own arrow behavior retain native handling.

The WebView sends only row IDs and action kinds through its scoped evaluator.
Rust validates IDs, records activity and routes selection through `navigate`, so
unsaved edits retain Save/Discard/Cancel protection. Keyboard folder selection
preserves its disclosure state; explicit folder clicks still toggle it. Ignore
queued navigation while a confirmation is pending; never replace its destination.

Passive WebView listeners combine trusted pointer movement and wheel input into
at most one asynchronous activity notification per second. Rust checks expiry
and the native screen lock before resetting inactivity. Pointer presses and
keyboard shortcuts retain synchronous handling.

## Appearance and feedback

Theme preferences are independent of vault contents. Presets supply coherent
light/dark surfaces; contrast-adjusted semantic ink must meet 4.5:1 on each
surface. Gradients interpolate checked surfaces, not arbitrary accent fills.
Legacy custom preferences load unchanged until a preset is explicitly chosen.

Creation feedback is a UI-only event emitted after a successful first save.
Validation failures, failed writes, subsequent saves and closing an untouched
draft must not celebrate. Use a bounded compositor-friendly animation, no flashes,
no input blocking, and honor reduced motion with a static status message.

## Validation and next measurements

```sh
cargo fmt --all -- --check
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
node --test tests/*.test.mjs
```

Use a fictional vault on each supported WebView for interactive validation.
Profile typing and button-to-paint latency separately with 100, 1,000 and 10,000
records, nested folders and large attachments. Record median and p95 values,
including release-build timings. Compare search, tree expansion, editor controls,
first save and subsequent saves. Never log real credentials or record contents.

Remaining work requires measurement: session-wide render notifications and very
large tree virtualization. Measure time to paint independently of total durable
commit time when profiling a busy vault writer.
