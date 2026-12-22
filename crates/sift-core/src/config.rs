//! Configuration model for Sift.
//!
//! Configuration files store endpoints, profile selection, username, and safety
//! limits — never passwords. Unknown fields fail loudly via `deny_unknown_fields`.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// Mail server backend profile.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendProfile {
    /// Proton Mail Bridge on localhost (`Folders/*` and `Labels/*` prefixes,
    /// `127.0.0.1:1143` IMAP and `127.0.0.1:1025` SMTP over STARTTLS).
    #[default]
    ProtonBridge,
    /// Standard IMAP/SMTP server without Bridge-specific folder prefixes.
    GenericImap,
}

/// Transport security mode for IMAP and SMTP connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsMode {
    /// Upgrade a plaintext TCP connection using `STARTTLS`.
    StartTls,
    /// Negotiate TLS immediately on connect (IMAPS / SMTPS).
    ImplicitTls,
    /// Plaintext TCP without TLS (only for local loopback test servers).
    Plaintext,
}

/// IMAP connection settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImapConfig {
    /// IMAP server hostname or IP address.
    pub host: String,
    /// IMAP server port.
    pub port: u16,
    /// Transport security mode.
    pub tls: TlsMode,
    /// Allow a self-signed certificate when connecting to a loopback address.
    pub allow_localhost_self_signed: bool,
    /// Optional path to a PEM CA/server certificate to trust (for pinned Bridge certs).
    #[serde(default)]
    pub ca_cert_path: Option<PathBuf>,
}

impl Default for ImapConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_owned(),
            port: 1143,
            tls: TlsMode::StartTls,
            allow_localhost_self_signed: true,
            ca_cert_path: None,
        }
    }
}

/// SMTP connection settings for `send_email`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmtpConfig {
    /// SMTP server hostname or IP address.
    pub host: String,
    /// SMTP server port.
    pub port: u16,
    /// Transport security mode.
    pub tls: TlsMode,
    /// Allow a self-signed certificate when connecting to a loopback address.
    pub allow_localhost_self_signed: bool,
    /// Optional path to a PEM CA/server certificate to trust.
    #[serde(default)]
    pub ca_cert_path: Option<PathBuf>,
}

impl Default for SmtpConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_owned(),
            port: 1025,
            tls: TlsMode::StartTls,
            allow_localhost_self_signed: true,
            ca_cert_path: None,
        }
    }
}

/// Safety rails controlling destructive and bulk operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SafetyConfig {
    /// Target mailbox for soft deletion (`UID MOVE`).
    pub trash_folder: String,
    /// Maximum UIDs moved per IMAP command to avoid upstream rate limits.
    pub batch_size: usize,
    /// Bulk mutations preview changes without moving anything unless overridden.
    pub dry_run_by_default: bool,
    /// Permanent deletion (`EXPUNGE` inside `Trash`) stays disabled by default.
    pub allow_permanent_delete: bool,
}

impl Default for SafetyConfig {
    fn default() -> Self {
        Self {
            trash_folder: "Trash".to_owned(),
            batch_size: 100,
            dry_run_by_default: true,
            allow_permanent_delete: false,
        }
    }
}

/// Top-level Sift configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Mail server backend profile.
    #[serde(default)]
    pub profile: BackendProfile,
    /// Account username (email address); password comes from keyring or env.
    #[serde(default)]
    pub username: Option<String>,
    /// IMAP endpoint settings.
    #[serde(default)]
    pub imap: ImapConfig,
    /// SMTP endpoint settings.
    #[serde(default)]
    pub smtp: SmtpConfig,
    /// Safety rails.
    #[serde(default)]
    pub safety: SafetyConfig,
}

impl Config {
    /// Parse and validate a TOML configuration string.
    pub fn from_toml(input: &str) -> Result<Self> {
        let cfg: Self = toml::from_str(input)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate configuration invariants.
    pub fn validate(&self) -> Result<()> {
        validate_endpoint(
            "imap",
            &self.imap.host,
            self.imap.port,
            self.imap.tls,
            self.imap.allow_localhost_self_signed,
        )?;
        validate_endpoint(
            "smtp",
            &self.smtp.host,
            self.smtp.port,
            self.smtp.tls,
            self.smtp.allow_localhost_self_signed,
        )?;
        if self.safety.trash_folder.trim().is_empty() {
            return Err(Error::InvalidConfig {
                field: "safety.trash_folder".to_owned(),
                reason: "must not be empty".to_owned(),
            });
        }
        if self.safety.batch_size == 0 || self.safety.batch_size > 1000 {
            return Err(Error::InvalidConfig {
                field: "safety.batch_size".to_owned(),
                reason: "must be between 1 and 1000".to_owned(),
            });
        }
        if self.safety.allow_permanent_delete {
            return Err(Error::InvalidConfig {
                field: "safety.allow_permanent_delete".to_owned(),
                reason: "permanent deletion is not supported; use Trash-first soft deletion"
                    .to_owned(),
            });
        }
        Ok(())
    }
}

fn validate_endpoint(
    prefix: &str,
    host: &str,
    port: u16,
    tls: TlsMode,
    allow_localhost_self_signed: bool,
) -> Result<()> {
    if host.trim().is_empty() {
        return Err(Error::InvalidConfig {
            field: format!("{prefix}.host"),
            reason: "must not be empty".to_owned(),
        });
    }
    if port == 0 {
        return Err(Error::InvalidConfig {
            field: format!("{prefix}.port"),
            reason: "must be between 1 and 65535".to_owned(),
        });
    }
    if allow_localhost_self_signed && !is_loopback_host(host) {
        return Err(Error::InvalidConfig {
            field: format!("{prefix}.allow_localhost_self_signed"),
            reason: format!("only permitted for loopback hosts, not '{host}'"),
        });
    }
    if tls == TlsMode::Plaintext && !is_loopback_host(host) {
        return Err(Error::InvalidConfig {
            field: format!("{prefix}.tls"),
            reason: format!(
                "plaintext transport is only permitted for loopback hosts, not '{host}'"
            ),
        });
    }
    Ok(())
}

/// Returns `true` when `host` refers to the local loopback interface.
pub fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_target_proton_bridge_safely() {
        let cfg = Config::default();
        cfg.validate().unwrap();
        assert_eq!(cfg.profile, BackendProfile::ProtonBridge);
        assert_eq!(cfg.imap.host, "127.0.0.1");
        assert_eq!(cfg.imap.port, 1143);
        assert_eq!(cfg.smtp.port, 1025);
        assert_eq!(cfg.safety.trash_folder, "Trash");
        assert!(cfg.safety.dry_run_by_default);
        assert!(!cfg.safety.allow_permanent_delete);
    }

    #[test]
    fn rejects_unknown_fields() {
        let err = Config::from_toml("bogus_key = true\n").unwrap_err();
        assert!(err.to_string().contains("unknown field"));
    }

    #[test]
    fn rejects_self_signed_for_remote_host() {
        let toml = r#"
profile = "generic_imap"

[imap]
host = "imap.example.test"
port = 993
tls = "implicit_tls"
allow_localhost_self_signed = true
"#;
        let err = Config::from_toml(toml).unwrap_err();
        assert!(err.to_string().contains("loopback hosts"));
    }

    #[test]
    fn rejects_plaintext_for_remote_host() {
        let toml = r#"
profile = "generic_imap"

[imap]
host = "imap.example.test"
port = 143
tls = "plaintext"
allow_localhost_self_signed = false
"#;
        let err = Config::from_toml(toml).unwrap_err();
        assert!(err.to_string().contains("plaintext transport"));
    }

    #[test]
    fn rejects_permanent_delete_flag() {
        let toml = r#"
[safety]
trash_folder = "Trash"
batch_size = 50
dry_run_by_default = true
allow_permanent_delete = true
"#;
        let err = Config::from_toml(toml).unwrap_err();
        assert!(err.to_string().contains("allow_permanent_delete"));
    }

    #[test]
    fn recognizes_loopback_hosts() {
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("127.0.0.42"));
        assert!(is_loopback_host("::1"));
        assert!(is_loopback_host("[::1]"));
        assert!(is_loopback_host("LOCALHOST"));
        assert!(!is_loopback_host("imap.example.test"));
        assert!(!is_loopback_host("10.0.0.1"));
    }
}
