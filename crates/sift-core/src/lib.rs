//! Core domain types, configuration, credentials, mailbox rules, IMAP client,
//! header-only triage engine, and safety invariants for Sift.

pub mod config;
pub mod credentials;
pub mod engine;
pub mod error;
pub mod imap;
pub mod mailbox;
pub mod secret;
pub mod triage;
pub mod types;

pub use config::{
    is_loopback_host, BackendProfile, Config, ImapConfig, SafetyConfig, SmtpConfig, TlsMode,
};
pub use credentials::{
    resolve_credential, resolve_default_password, CredentialSource, KeyringStore, OsKeyringStore,
    DEFAULT_KEYRING_SERVICE, DEFAULT_PASSWORD_ENV, DEFAULT_PASSWORD_FD_ENV,
};
pub use engine::MailEngine;
pub use error::{Error, Result};
pub use imap::{AsyncImapClient, ImapBackend};
pub use mailbox::{
    classify_mailbox, classify_mailbox_with_context, decode_mutf7, encode_mutf7,
    is_configured_trash, is_descendant_mailbox, is_system_mailbox, normalize_folder_name,
    normalize_label_name, unescape_imap_quoted, validate_consolidate, validate_folder_delete,
    validate_folder_delete_for_profile, validate_folder_rename, MailboxInfo, MailboxKind,
};
pub use secret::Secret;
pub use types::{
    AttachmentMeta, ConsolidateReport, ConsolidateRequest, DomainStats, EmailAddress,
    ListMessagesRequest, MessageDetail, MessagePage, MessageSummary, MoveBatchResult, RawMessage,
    SearchQuery, SenderStats, SenderSummaryReport, SenderSummaryRequest, UidListing,
};
