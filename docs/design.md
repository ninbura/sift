# Sift Design

## Goals

Sift is a local MCP server and CLI for curating large inboxes and managing folders over IMAP/SMTP. It treats **Proton Mail Bridge** as a first-class target while remaining compatible with standard IMAP/SMTP servers.

Key goals:

1. **Inbox curation at scale** — aggregate thousands of messages by sender and domain using header-only IMAP fetches so an AI assistant (or human via CLI) does not pull full message bodies into context just to clear newsletters and notifications.
2. **Full folder and message management** — list, create, rename, consolidate, and delete empty folders; move, label, flag, and trash messages in paced batches; send email over SMTP so Sift can serve as a complete drop-in mail MCP server.
3. **Strong safety defaults** — soft-delete to `Trash` only, empty-only folder deletion, dry-run by default on bulk operations, and a local undo log for every batch mutation.
4. **Clean, portable architecture** — keep domain logic, protocol framing, and I/O cleanly separated in `sift-core` (this also keeps the option open to port the project from Rust to Blood in the future).

## Workspace layout

- `crates/sift-core` — Pure library: configuration (`serde` with `deny_unknown_fields`), redacted `Secret`, mailbox classification (`ProtonBridge` vs `GenericImap`), safety validation, batch/undo log models, and traits for IMAP/SMTP/store I/O.
- `crates/sift-mcp` — Stdio MCP server exposing Sift's tool surface over `sift-core`.
- `crates/sift-cli` — Thin `sift` binary providing `sift serve`, `sift doctor`, `sift tools`, and (in later milestones) interactive triage subcommands.

## Proton Mail Bridge vs. Generic IMAP

| Behaviour | `proton_bridge` (default) | `generic_imap` |
|---|---|---|
| IMAP endpoint | `127.0.0.1:1143` (`STARTTLS`) | User-configured host/port (`ImplicitTls` default `993`) |
| SMTP endpoint | `127.0.0.1:1025` (`STARTTLS`) | User-configured host/port (`StartTls` default `587`) |
| Custom folders | Exclusive under `Folders/<Name>` | Server hierarchy (excluding system mailboxes) |
| Custom labels | Additive under `Labels/<Name>` (applied via `UID COPY`) | Optional / disabled unless configured |
| Self-signed localhost cert | Supported via pinned cert or explicit localhost opt-in | Standard WebPKI roots by default |
| Batch mutation pacing | Chunked `UID MOVE` (default 100 UIDs/batch) with retry/backoff | Same chunked batching |

## Planned MCP tool surface

### Read & triage (read-only)

- `list_folders` — list System, `Folders/*`, and `Labels/*` mailboxes with total and unread counts.
- `sender_summary` — aggregate a folder by sender address and domain (count, date range, sample subjects, attachment count, `List-Unsubscribe` presence).
- `list_messages` — compact header listing for a folder with pagination.
- `search_messages` — header-level search by sender, recipient, subject, date range, flags, or attachment presence.
- `read_message` — fetch full parsed message body and attachment metadata for a specific UID.

### Folder management

- `create_folder` — create a folder (under `Folders/` on Bridge) or label (`Labels/`).
- `rename_folder` — rename a user folder or label (rejects system mailboxes).
- `delete_folder` — delete a user folder or label only when verified empty.
- `consolidate_folder` — batch-move all messages from a source folder to a destination folder (`dry_run = true` default), optionally deleting the source once verified empty.

### Message management & undo

- `move_messages` — batch `UID MOVE` messages between folders and record an undo batch.
- `trash_messages` — batch `UID MOVE` messages to `Trash` and record an undo batch.
- `bulk_trash_by_sender` — match messages by sender address or domain with optional `exclude_uids` (`dry_run = true` default), moving matches to `Trash` and recording an undo batch.
- `set_flags` — mark messages seen/unseen or flagged/unflagged.
- `label_messages` / `unlabel_messages` — add or remove Bridge `Labels/*` without moving the message.
- `undo_batch` — move messages from a recorded batch back to their original folder using Message-ID / UID verification.

### Sending

- `send_email` — send email through the configured SMTP server (e.g. Bridge `127.0.0.1:1025`) with explicit recipient/subject/body parameters.

## Credential model

- Configuration files (`~/.config/sift/config.toml`) store endpoints, username, backend profile, and safety limits — never passwords.
- Passwords are resolved at runtime from the OS keyring (`Secret Service` on Linux, `Keychain` on macOS, `Credential Manager` on Windows) or an explicit environment variable / file descriptor for headless testing.
- All secret values are held in `sift_core::Secret` so they cannot accidentally leak into logs, error messages, or MCP tool output.
