# Sift

A local IMAP/SMTP MCP server and CLI for inbox curation and folder management, built in Rust with first-class **Proton Mail Bridge** support and generic IMAP compatibility.

> [!note] Status
> Early development (workspace scaffold). See [`docs/design.md`](docs/design.md) for the planned tool surface and safety model.

## Why Sift

Built-in mail MCP servers often only let an assistant list, read, and send individual emails. Curating a large inbox—grouping thousands of messages by sender, filing receipts and license keys into folders, consolidating overlapping folders, and safely trashing the rest—needs folder management, header-only bulk triage, and strong safety rails.

Sift talks directly to **Proton Mail Bridge** (`127.0.0.1:1143` IMAP / `127.0.0.1:1025` SMTP) or any standard IMAP/SMTP server, keeping credentials in the OS keyring (or environment) and never storing plaintext passwords in config files.

## Safety guarantees

- **Trash-first deletion:** Trashing moves messages to `Trash` (`UID MOVE`). Sift never permanently expunges messages from `Trash`.
- **Empty-only folder deletion:** System mailboxes and non-empty folders cannot be deleted. Folder consolidation moves messages first, verifies the source is empty, and only then removes it.
- **Dry-run bulk actions:** Sender/domain bulk trash and folder consolidation default to `dry_run = true` so you see exact counts and sample subjects before anything moves.
- **Undoable batches:** Every move or trash records a local append-only batch log so mistakes can be moved back cleanly.
- **Redacted secrets:** Credentials are wrapped in a redacted type and never written to logs or stdout.

## Building

Requires the Rust toolchain pinned in `rust-toolchain.toml`:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -p sift-cli -- tools
```

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
