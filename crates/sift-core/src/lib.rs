//! Core domain types, configuration, mailbox rules, and safety invariants for Sift.

pub mod config;
pub mod error;
pub mod mailbox;
pub mod secret;

pub use config::{BackendProfile, Config, ImapConfig, SafetyConfig, SmtpConfig, TlsMode};
pub use error::{Error, Result};
pub use mailbox::{
    classify_mailbox, normalize_folder_name, validate_folder_delete, MailboxInfo, MailboxKind,
};
pub use secret::Secret;
