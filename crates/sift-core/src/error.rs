//! Error types for `sift-core`.

use thiserror::Error;

/// Convenience result alias using [`Error`].
pub type Result<T> = std::result::Result<T, Error>;

/// Domain and configuration errors returned by `sift-core`.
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

    /// A requested folder name is invalid or empty.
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
}
