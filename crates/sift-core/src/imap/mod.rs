//! Async IMAP backend trait, TLS transport configuration, and wire client.

pub mod backend;
pub mod client;
pub mod tls;

pub use backend::ImapBackend;
pub use client::AsyncImapClient;
pub use tls::build_tls_client_config;
