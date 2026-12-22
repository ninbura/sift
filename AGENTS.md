# Working on Sift

For humans and agents (Claude Code, Codex, Antigravity, and Lumo Code all read
this file). Architecture notes live in `docs/design.md`; read that before
changing core types, IMAP/SMTP semantics, or MCP tool contracts.

## Maintainers (`sift-lab`)

Maintainers keep private planning, roadmap, and workflow notes in
`git@github.com:ninbura/sift-lab.git`.

- If `~/.config/sift/lab-path` exists (one line with the local path to
  `sift-lab`), run `git -C <path> pull --ff-only` and read `<path>/README.md`
  before starting work.
- If `~/.config/sift/lab-path` is missing and the user is a maintainer (or asks
  to link the lab), **first ask** whether they already have `sift-lab` cloned
  somewhere on the machine. If not, clone `git@github.com:ninbura/sift-lab.git`
  into the same parent directory as the main `sift` checkout (resolve via
  `git rev-parse --git-common-dir` so it works from git worktrees), write the
  absolute path to `~/.config/sift/lab-path`, and read its `README.md`.
- Outside contributors can ignore this section. Never commit anything from
  `sift-lab` into this public repo.

## Before you push

```sh
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

The toolchain is pinned in `rust-toolchain.toml`.

## Naming and trademark rules

- The project, repository, binary, and crates are named **Sift** (`sift`,
  `sift-core`, `sift-mcp`, `sift-cli`).
- Tagline: "local IMAP/SMTP MCP server and CLI for inbox curation and folder
  management, with first-class Proton Mail Bridge support".
- Never use `proton` or `protonmail` as a prefix or primary name for any crate,
  binary, config directory, or package.
- Never include Proton logos, wordmarks, or proprietary artwork.

## Mail safety rules

- **Soft-delete only by default:** trashing messages moves them to the configured
  `Trash` folder (`UID MOVE`). Never run `EXPUNGE` inside `Trash` or permanently
  destroy messages unless an explicit, opt-in permanent-delete path is built and
  confirmed by the user.
- **Empty-only folder deletion:** refuse to delete system mailboxes or any
  non-empty folder. Folder consolidation must move messages out first, verify
  the source folder is empty, and only then delete it.
- **Dry-run by default on bulk mutations:** sender/domain bulk trash and
  consolidation operations default to `dry_run = true` and return counts plus
  sample subjects before mutating anything.
- **Reversible audit log:** every message move or trash writes an append-only
  record (batch ID, UID, Message-ID, sender, subject, source, destination) so a
  batch can be undone cleanly.
- **Secrets stay redacted:** credentials and passwords use `sift_core::Secret`,
  whose `Debug` and `Display` always emit `[REDACTED]`. Never log, print, or
  serialize secrets to stdout/stderr or audit logs.

## How the code is shaped

- `sift-core` is a pure library: domain types, config, redacted secrets,
  mailbox classification (Proton Mail Bridge `Folders/*` & `Labels/*` and
  generic IMAP), safety invariants, and trait boundaries for IMAP/SMTP/store
  I/O so unit tests run against in-memory fakes.
- `sift-mcp` is the stdio MCP server exposing Sift's read, triage, folder,
  mutation, undo, and SMTP send tools over `sift-core`.
- `sift-cli` is a thin harness (`sift`) over `sift-mcp` and `sift-core`. Keep
  logic in `sift-core`.
- Errors: `thiserror` in library crates, `anyhow` in `sift-cli`. Error messages
  name the offending folder, field, or setting and explain why it failed.
- Config types use `serde` with `#[serde(deny_unknown_fields)]` so typos fail
  loudly.
- Keep `sift-core` protocol-driven and modular; the project may be ported from
  Rust to Blood in the future, so clean boundaries between domain rules,
  wire I/O, and MCP schemas pay off.

## Style

- Simple beats clever. Avoid unnecessary traits, generics, or builders until
  there is a real second use.
- No `unwrap`/`expect`/`todo!`/`unimplemented!`/`dbg!` outside tests (enforced
  by clippy).
- `unsafe` is forbidden.
- New dependencies go in `[workspace.dependencies]` with a short comment saying
  why they earn their place.
- Comments explain why, not what. Doc comments on public items.
- Unit tests live next to the code.

## Commits and PRs

- Commit subjects: `area: what changed`, lower case (`mailbox: guard system folder deletion`).
- No AI `Co-authored-by` trailers in commit messages.
- One PR per change. Keep descriptions short: what, why, how it was tested.
- The repo is public. Never commit personal email addresses, real folder lists,
  message snippets, hostnames, or credentials. Use synthetic example values
  (`alice@example.test`, `Folders/Receipts`).
