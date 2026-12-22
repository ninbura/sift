//! Error types for `sift-core`.

use thiserror::Error;

/// Convenience result alias using [`Error`].
pub type Result<T> = std::result::Result<T, Error>;

/// Domain, configuration, credential, and protocol errors returned by `sift-core`.
#[derive(Debug, Error)]
pub enum Error {
    /// Configuration failed validation.
    #[error("invalid config ({field}): {reason}")]
    InvalidConfig {
        /// The offending configuration field.
        field: String,
        /// Why the value is invalid.
        reason: String,
    },

    /// Parsing a TOML configuration document failed.
    #[error("failed to parse config TOML: {0}")]
    ConfigParse(#[from] toml::de::Error),

    /// A requested folder or label name is invalid or empty.
    #[error("invalid mailbox name '{name}': {reason}")]
    InvalidMailboxName {
        /// The offending mailbox name.
        name: String,
        /// Why the name was rejected.
        reason: String,
    },

    /// A safety rail blocked a destructive or unsafe operation.
    #[error("safety check blocked operation on '{target}': {reason}")]
    SafetyViolation {
        /// The mailbox or action targeted.
        target: String,
        /// Why the safety check rejected it.
        reason: String,
    },

    /// Resolving credentials from env, file descriptor, or OS keyring failed.
    ///
    /// Never contains secret values.
    #[error("failed to resolve credentials from {source_name}: {reason}")]
    Credentials {
        /// Where Sift looked for credentials (e.g. env var name or keyring service).
        source_name: String,
        /// Why credential resolution failed.
        reason: String,
    },

    /// TLS configuration or handshake failed.
    #[error("TLS error: {reason}")]
    Tls {
        /// Description of the TLS failure.
        reason: String,
    },

    /// IMAP connection, authentication, or command failed.
    ///
    /// Never contains passwords or credential secrets.
    #[error("IMAP {operation} failed: {detail}")]
    Imap {
        /// High-level operation name (e.g. `connect`, `login`, `list_folders`).
        operation: String,
        /// Sanitized error detail.
        detail: String,
    },

    /// A requested mailbox or message UID does not exist.
    #[error("not found ({target}): {reason}")]
    NotFound {
        /// Missing resource identifier (mailbox name or UID).
        target: String,
        /// Context for why it could not be found.
        reason: String,
    },

    /// Parsing message headers, MIME content, or protocol metadata failed.
    #[error("failed to parse {target}: {reason}")]
    Parse {
        /// What was being parsed.
        target: String,
        /// Why parsing failed.
        reason: String,
    },

    /// Underlying I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
