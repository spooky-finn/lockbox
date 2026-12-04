# Vault File Process Implementation Plan

> **For agentic workers:** Use test-driven development to implement and verify each step. The owner integrates the shared desktop and vault interfaces.

**Goal:** Keep rendering and editing responsive during encrypted vault mutations.

**Architecture:** The desktop dispatches ordered vault work and polls completed results. A child process performs file operations on ciphertext while the vault worker owns signing and the session leases. A draft based on a record changed by an incoming commit pauses saving for a manual choice.

**Tech stack:** Rust, Dioxus, macOS child processes and inherited pipes.

**Spec:** [Encrypted vault file operations](../specs/2026-12-04-vault-file-process-design.md)

## Tasks

- [x] Implement and test the signed executable's file-helper mode and private parent client. Check real replacement, backup, failure before rename, and ambiguous completion. Keep process selection at the desktop entry point so existing library callers retain their behavior.
- [x] Make committed record storage shareable with a read-only view. Reuse the existing snapshot boundary for metadata and ensure the view cannot persist or sign. Keep handoff work bounded independently of record and attachment size.
- [x] Drive synchronization and autosave from one ordered background vault writer. Prove that editing and rendering continue while a commit is stalled, late results cannot reopen a locked vault, and a writer failure cannot make a stale view writable.
- [x] Use record-specific revisions and explicit conflict actions for any draft started during an incoming commit. Cover remote deletion, unrelated edits, and new edits arriving during a save.
- [x] Route remaining desktop mutations through the same file client and off the event loop. Keep the original ordering across multi-vault operations and asynchronous session shutdown.
- [x] Run the Rust and JavaScript suites, exercise a slow synthetic exchange, and install and validate the signed macOS release.

## Release verification

The 50 MiB shared-vault fixture completed its background exchange in 3.39 seconds. The p95 time for processing selection, polling the runtime, and rendering the Rust virtual DOM was 0.14 ms over 242 samples. This diagnostic uses the in-memory provider and excludes WebKit paint. The five IPC integration tests also passed against the signed installed executable. The installed app launched with an isolated home directory and exited after native Quit.
