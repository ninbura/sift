//! Protocol-level IMAP backend trait.
//!
//! Keeping wire IMAP behind a narrow async trait allows [`crate::engine::MailEngine`]
//! to enforce all Sift safety invariants identically over both in-memory fakes
//! and live/mock TCP+TLS IMAP sessions.

use std::future::Future;

use crate::error::Result;
use crate::mailbox::MailboxInfo;
use crate::types::{MessageSummary, MoveBatchResult, RawMessage, UidListing};

/// Low-level IMAP operations consumed by [`crate::engine::MailEngine`].
pub trait ImapBackend: Send {
    /// List all selectable mailboxes with live message and unread counts.
    fn list_mailboxes(&mut self) -> impl Future<Output = Result<Vec<MailboxInfo>>> + Send;

    /// Query live message, unread counts, and special-use metadata for a single mailbox.
    fn mailbox_status(&mut self, mailbox: &str)
        -> impl Future<Output = Result<MailboxInfo>> + Send;

    /// List direct or nested child mailbox names under `mailbox` (for empty-only delete guards).
    fn list_children(&mut self, mailbox: &str) -> impl Future<Output = Result<Vec<String>>> + Send;

    /// Issue read-only `EXAMINE` and return live `(exists, uid_validity)` from the server.
    fn examine_mailbox(
        &mut self,
        mailbox: &str,
    ) -> impl Future<Output = Result<(u32, Option<u32>)>> + Send;

    /// Create a new mailbox on the server.
    fn create_mailbox(&mut self, mailbox: &str) -> impl Future<Output = Result<()>> + Send;

    /// Rename an existing mailbox on the server.
    fn rename_mailbox(&mut self, from: &str, to: &str) -> impl Future<Output = Result<()>> + Send;

    /// Delete a mailbox on the server. Callers must enforce empty-only safety first.
    fn delete_mailbox(&mut self, mailbox: &str) -> impl Future<Output = Result<()>> + Send;

    /// Return sorted UIDs (and `UIDVALIDITY`) in `mailbox` matching an RFC 3501 `UID SEARCH` criteria string.
    fn list_uids(
        &mut self,
        mailbox: &str,
        imap_search_criteria: &str,
    ) -> impl Future<Output = Result<UidListing>> + Send;

    /// Fetch header-only metadata for `uids` in `mailbox` without marking `\Seen`.
    fn fetch_headers(
        &mut self,
        mailbox: &str,
        uids: &[u32],
    ) -> impl Future<Output = Result<Vec<MessageSummary>>> + Send;

    /// Fetch raw RFC 5322 bytes and flags for a single `uid` without marking `\Seen`.
    fn fetch_raw_message(
        &mut self,
        mailbox: &str,
        uid: u32,
    ) -> impl Future<Output = Result<RawMessage>> + Send;

    /// Move `uids` from `source` to `destination` using `UID MOVE`.
    ///
    /// When `expected_uid_validity` is `Some(v)`, the backend must verify the mailbox's
    /// live `UIDVALIDITY` matches `v` before moving any messages.
    fn move_uids(
        &mut self,
        source: &str,
        destination: &str,
        uids: &[u32],
        expected_uid_validity: Option<u32>,
    ) -> impl Future<Output = Result<MoveBatchResult>> + Send;

    /// Close the IMAP session cleanly.
    fn logout(&mut self) -> impl Future<Output = Result<()>> + Send;
}
