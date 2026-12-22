//! Domain types for messages, sender aggregation, queries, and folder consolidation.

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};

/// Parsed email address with optional display name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailAddress {
    /// Human-readable display name, if present.
    pub name: Option<String>,
    /// Normalized lowercase `local@domain` address.
    pub address: String,
}

impl EmailAddress {
    /// Construct an [`EmailAddress`] with a normalized lowercase address.
    pub fn new(name: Option<String>, address: impl AsRef<str>) -> Self {
        let clean_name = name.map(|n| n.trim().to_owned()).filter(|n| !n.is_empty());
        Self {
            name: clean_name,
            address: address.as_ref().trim().to_ascii_lowercase(),
        }
    }

    /// Return the lowercase domain portion after `@`, or `"unknown"` when absent.
    pub fn domain(&self) -> &str {
        self.address
            .rsplit_once('@')
            .map(|(_, d)| d)
            .filter(|d| !d.is_empty())
            .unwrap_or("unknown")
    }
}

/// Compact header-only summary of a single IMAP message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageSummary {
    /// Mailbox-scoped IMAP UID.
    pub uid: u32,
    /// RFC 5322 `Message-ID` header, if present.
    pub message_id: Option<String>,
    /// Primary sender address from `From`.
    pub from: Option<EmailAddress>,
    /// Recipient addresses from `To`.
    pub to: Vec<EmailAddress>,
    /// Decoded `Subject` line.
    pub subject: String,
    /// Message timestamp (`INTERNALDATE`, falling back to header `Date`).
    pub date: Option<DateTime<Utc>>,
    /// Message size in bytes (`RFC822.SIZE`).
    pub size: u32,
    /// Whether `\Seen` is set.
    pub seen: bool,
    /// Whether `\Flagged` is set.
    pub flagged: bool,
    /// Whether `\Answered` is set.
    pub answered: bool,
    /// Whether `BODYSTRUCTURE` indicates one or more attachments.
    pub has_attachments: bool,
    /// Whether a non-empty `List-Unsubscribe` header is present.
    pub has_list_unsubscribe: bool,
}

/// Attachment metadata extracted by [`crate::triage::parse_raw_message`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentMeta {
    /// Filename if declared in `Content-Disposition` or `Content-Type`.
    pub filename: Option<String>,
    /// MIME media type (for example `application/pdf`).
    pub content_type: String,
    /// Decoded payload size in bytes.
    pub size: usize,
    /// Whether the part is marked `inline`.
    pub is_inline: bool,
}

/// Parsed full message returned by `read_message`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageDetail {
    /// Mailbox-scoped IMAP UID.
    pub uid: u32,
    /// RFC 5322 `Message-ID` header, if present.
    pub message_id: Option<String>,
    /// `From` addresses.
    pub from: Vec<EmailAddress>,
    /// `To` addresses.
    pub to: Vec<EmailAddress>,
    /// `Cc` addresses.
    pub cc: Vec<EmailAddress>,
    /// Decoded `Subject` line.
    pub subject: String,
    /// Parsed RFC 5322 `Date` header in UTC, if present.
    pub date: Option<DateTime<Utc>>,
    /// Raw IMAP flags currently set on the message.
    pub flags: Vec<String>,
    /// Plain-text body, if present.
    pub text_body: Option<String>,
    /// HTML body, if present.
    pub html_body: Option<String>,
    /// Attachment metadata list (without raw binary bytes).
    pub attachments: Vec<AttachmentMeta>,
    /// `List-Unsubscribe` header value, if present.
    pub list_unsubscribe: Option<String>,
}

/// Raw RFC 5322 message payload fetched from an IMAP backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawMessage {
    /// Mailbox-scoped IMAP UID.
    pub uid: u32,
    /// Raw IMAP flags set on the message.
    pub flags: Vec<String>,
    /// Raw RFC 5322 message bytes.
    pub raw_bytes: Vec<u8>,
}

/// Aggregated statistics for a single normalized sender address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SenderStats {
    /// Normalized lowercase email address (or `"unknown"` when missing).
    pub sender: String,
    /// Normalized lowercase domain.
    pub domain: String,
    /// Most recently seen display name for this sender, if any.
    pub display_name: Option<String>,
    /// Total messages from this sender in the scanned mailbox.
    pub message_count: usize,
    /// Unread messages from this sender.
    pub unread_count: usize,
    /// Combined `RFC822.SIZE` across all messages from this sender.
    pub total_size_bytes: u64,
    /// Number of messages from this sender that contain attachments.
    pub attachment_message_count: usize,
    /// Whether any message from this sender included a `List-Unsubscribe` header.
    pub has_list_unsubscribe: bool,
    /// Oldest message timestamp seen for this sender.
    pub oldest_date: Option<DateTime<Utc>>,
    /// Newest message timestamp seen for this sender.
    pub newest_date: Option<DateTime<Utc>>,
    /// Distinct sample subjects (newest first, up to the requested limit).
    pub sample_subjects: Vec<String>,
    /// Sample UIDs (newest first, up to the requested limit).
    pub sample_uids: Vec<u32>,
}

/// Aggregated statistics rolled up by sender domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainStats {
    /// Normalized lowercase sender domain.
    pub domain: String,
    /// Total messages from this domain.
    pub message_count: usize,
    /// Unread messages from this domain.
    pub unread_count: usize,
    /// Combined size in bytes.
    pub total_size_bytes: u64,
    /// Distinct sender addresses observed in this domain.
    pub unique_senders: usize,
    /// Whether any message from this domain included `List-Unsubscribe`.
    pub has_list_unsubscribe: bool,
    /// Top sender addresses within this domain (sorted by count descending).
    pub top_senders: Vec<String>,
}

/// Parameters for `sender_summary`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SenderSummaryRequest {
    /// Mailbox to scan (for example `INBOX`).
    pub folder: String,
    /// Maximum number of sample subjects/UIDs to include per sender.
    pub max_samples: usize,
    /// Optional cap on the number of top senders and domains returned.
    pub top_n: Option<usize>,
}

impl SenderSummaryRequest {
    /// Construct a request for `folder` with sensible defaults (5 samples, all senders).
    pub fn new(folder: impl Into<String>) -> Self {
        Self {
            folder: folder.into(),
            max_samples: 5,
            top_n: None,
        }
    }
}

/// Result of header-only sender and domain aggregation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SenderSummaryReport {
    /// Mailbox that was scanned.
    pub folder: String,
    /// Total number of messages inspected.
    pub total_messages_scanned: usize,
    /// Per-sender rollups sorted descending by message count.
    pub senders: Vec<SenderStats>,
    /// Per-domain rollups sorted descending by message count.
    pub domains: Vec<DomainStats>,
}

/// Pagination request for `list_messages`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListMessagesRequest {
    /// Mailbox to list.
    pub folder: String,
    /// Number of messages to skip.
    pub offset: usize,
    /// Maximum number of messages to return (clamped to 1..=500).
    pub limit: usize,
    /// Return highest UIDs (newest) first when `true`.
    pub newest_first: bool,
}

impl ListMessagesRequest {
    /// Construct a default listing request (50 newest messages from offset 0).
    pub fn new(folder: impl Into<String>) -> Self {
        Self {
            folder: folder.into(),
            offset: 0,
            limit: 50,
            newest_first: true,
        }
    }
}

/// Header-level search criteria for `search_messages`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchQuery {
    /// Mailbox to search.
    pub folder: String,
    /// Case-insensitive substring match against `From` (address or display name).
    pub from: Option<String>,
    /// Case-insensitive substring match against `To` (address or display name).
    pub to: Option<String>,
    /// Case-insensitive substring match against `Subject`.
    pub subject: Option<String>,
    /// Include messages on or after this UTC date.
    pub since: Option<NaiveDate>,
    /// Include messages strictly before this UTC date.
    pub before: Option<NaiveDate>,
    /// Filter by `\Seen` flag.
    pub seen: Option<bool>,
    /// Filter by `\Flagged` flag.
    pub flagged: Option<bool>,
    /// Filter by attachment presence.
    pub has_attachments: Option<bool>,
    /// Filter by `List-Unsubscribe` header presence.
    pub has_list_unsubscribe: Option<bool>,
    /// Pagination offset.
    pub offset: usize,
    /// Maximum number of matches to return (clamped to 1..=500).
    pub limit: usize,
}

impl SearchQuery {
    /// Construct an unfiltered search query for `folder` (limit 50).
    pub fn new(folder: impl Into<String>) -> Self {
        Self {
            folder: folder.into(),
            from: None,
            to: None,
            subject: None,
            since: None,
            before: None,
            seen: None,
            flagged: None,
            has_attachments: None,
            has_list_unsubscribe: None,
            offset: 0,
            limit: 50,
        }
    }
}

/// UID listing returned by an IMAP backend alongside the mailbox's `UIDVALIDITY`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UidListing {
    /// Mailbox `UIDVALIDITY` observed when the UIDs were queried.
    pub uid_validity: Option<u32>,
    /// Sorted matching UIDs.
    pub uids: Vec<u32>,
}

/// Outcome of a low-level `UID MOVE` batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MoveBatchResult {
    /// Number of messages confirmed moved (from `COPYUID` when provided, else requested count).
    pub confirmed_count: usize,
}

/// Paginated list of compact message summaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessagePage {
    /// Mailbox queried.
    pub folder: String,
    /// Mailbox `UIDVALIDITY` observed during this query (for safe follow-up mutations).
    pub uid_validity: Option<u32>,
    /// Total matching messages before pagination.
    pub total_messages: usize,
    /// Offset applied.
    pub offset: usize,
    /// Effective page size limit.
    pub limit: usize,
    /// `true` when additional messages remain past the consumed UID window.
    pub has_more: bool,
    /// Returned message summaries.
    pub messages: Vec<MessageSummary>,
}

/// Parameters for `consolidate_folder`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsolidateRequest {
    /// Source mailbox to drain.
    pub source: String,
    /// Destination mailbox receiving all messages.
    pub destination: String,
    /// Delete `source` after verifying it is empty (`false` by default).
    pub delete_source: bool,
    /// Override dry-run mode (`None` uses `Config::safety.dry_run_by_default`, which is `true`).
    pub dry_run: Option<bool>,
}

/// Outcome of `consolidate_folder` (either preview or executed move).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsolidateReport {
    /// Source mailbox name.
    pub source: String,
    /// Destination mailbox name.
    pub destination: String,
    /// Whether this run was a non-mutating preview.
    pub dry_run: bool,
    /// Number of messages found in `source` before moving.
    pub matched_count: usize,
    /// Number of messages moved (`0` in dry-run).
    pub moved_count: usize,
    /// Sample subjects from `source` for review.
    pub sample_subjects: Vec<String>,
    /// Whether `source` was deleted after verifying it was empty.
    pub source_deleted: bool,
    /// Messages still present in `source` at completion.
    pub remaining_in_source: u32,
}
