//! Credential resolution for IMAP/SMTP accounts.
//!
//! Resolution prefers explicit headless sources (`SIFT_IMAP_PASSWORD` env var
//! or `SIFT_PASSWORD_FD` file descriptor) and falls back to the OS keyring
//! (`Secret Service` on Linux, `Keychain` on macOS, `Credential Manager` on
//! Windows). Every resolved credential is wrapped in [`Secret`].

use std::env::{self, VarError};
use std::fs::File;
use std::io::Read;

use crate::error::{Error, Result};
use crate::secret::Secret;

/// Default service name stored in the OS keyring.
pub const DEFAULT_KEYRING_SERVICE: &str = "sift";

/// Default environment variable checked for an IMAP/SMTP password.
pub const DEFAULT_PASSWORD_ENV: &str = "SIFT_IMAP_PASSWORD";

/// Default environment variable naming a readable file descriptor carrying the password.
pub const DEFAULT_PASSWORD_FD_ENV: &str = "SIFT_PASSWORD_FD";

/// Maximum bytes read from a credential file descriptor (guards against runaway streams).
const MAX_PASSWORD_BYTES: u64 = 16 * 1024;

/// Explicit source for obtaining an account password.
#[derive(Debug, Clone)]
pub enum CredentialSource {
    /// Read from the OS keyring under `(service, username)`.
    Keyring {
        /// Keyring service identifier (defaults to [`DEFAULT_KEYRING_SERVICE`]).
        service: String,
        /// Account username (typically the email address).
        username: String,
    },
    /// Read from an environment variable.
    EnvVar(String),
    /// Read from an inherited Unix file descriptor via `/dev/fd/<fd>` or `/proc/self/fd/<fd>`.
    FileDescriptor(u32),
    /// In-memory secret (primarily for tests and programmatic callers).
    Explicit(Secret),
}

/// Pluggable keyring backend so unit tests never touch the host OS keyring.
pub trait KeyringStore {
    /// Look up a password for `(service, username)`.
    fn get_password(&self, service: &str, username: &str) -> Result<Secret>;
}

/// Real OS keyring implementation backed by the `keyring` crate.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsKeyringStore;

impl KeyringStore for OsKeyringStore {
    fn get_password(&self, service: &str, username: &str) -> Result<Secret> {
        let entry = keyring::Entry::new(service, username).map_err(|err| Error::Credentials {
            source_name: format!("keyring:{service}"),
            reason: format!("could not initialize keyring entry for '{username}': {err}"),
        })?;
        let raw = entry.get_password().map_err(|err| Error::Credentials {
            source_name: format!("keyring:{service}"),
            reason: format!("could not read password for '{username}': {err}"),
        })?;
        ensure_non_empty(raw, &format!("keyring:{service}"))
    }
}

/// Resolve a password from an explicit [`CredentialSource`] using the host OS keyring.
pub fn resolve_credential(source: &CredentialSource) -> Result<Secret> {
    resolve_credential_with_store(source, &OsKeyringStore)
}

/// Resolve a password from an explicit [`CredentialSource`] using a custom [`KeyringStore`].
pub fn resolve_credential_with_store<K: KeyringStore>(
    source: &CredentialSource,
    keyring: &K,
) -> Result<Secret> {
    match source {
        CredentialSource::Explicit(secret) => {
            if secret.is_empty() {
                Err(Error::Credentials {
                    source_name: "explicit".to_owned(),
                    reason: "password must not be empty".to_owned(),
                })
            } else {
                Ok(secret.clone())
            }
        }
        CredentialSource::EnvVar(var) => resolve_from_env(var),
        CredentialSource::FileDescriptor(fd) => resolve_from_fd(*fd),
        CredentialSource::Keyring { service, username } => {
            if username.trim().is_empty() {
                return Err(Error::Credentials {
                    source_name: format!("keyring:{service}"),
                    reason: "username must not be empty for keyring lookup".to_owned(),
                });
            }
            keyring.get_password(service, username)
        }
    }
}

/// Resolve an account password using Sift's default precedence:
///
/// 1. `SIFT_IMAP_PASSWORD` environment variable (if set)
/// 2. `SIFT_PASSWORD_FD` file descriptor (if set)
/// 3. OS keyring entry under `(DEFAULT_KEYRING_SERVICE, username)`
pub fn resolve_default_password(username: &str) -> Result<Secret> {
    resolve_default_password_with(
        username,
        DEFAULT_KEYRING_SERVICE,
        |var| env::var(var),
        &OsKeyringStore,
    )
}

/// Testable version of [`resolve_default_password`] with injectable env lookup and keyring.
pub fn resolve_default_password_with<F, K>(
    username: &str,
    service: &str,
    env_lookup: F,
    keyring: &K,
) -> Result<Secret>
where
    F: Fn(&str) -> std::result::Result<String, VarError>,
    K: KeyringStore,
{
    match env_lookup(DEFAULT_PASSWORD_ENV) {
        Ok(raw) => return ensure_non_empty(raw, &format!("env:{DEFAULT_PASSWORD_ENV}")),
        Err(VarError::NotUnicode(_)) => {
            return Err(Error::Credentials {
                source_name: format!("env:{DEFAULT_PASSWORD_ENV}"),
                reason: "environment variable contains invalid UTF-8".to_owned(),
            });
        }
        Err(VarError::NotPresent) => {}
    }

    match env_lookup(DEFAULT_PASSWORD_FD_ENV) {
        Ok(fd_str) => {
            let fd: u32 = fd_str.trim().parse().map_err(|_| Error::Credentials {
                source_name: format!("env:{DEFAULT_PASSWORD_FD_ENV}"),
                reason: "expected a non-negative integer file descriptor".to_owned(),
            })?;
            return resolve_from_fd(fd);
        }
        Err(VarError::NotUnicode(_)) => {
            return Err(Error::Credentials {
                source_name: format!("env:{DEFAULT_PASSWORD_FD_ENV}"),
                reason: "environment variable contains invalid UTF-8".to_owned(),
            });
        }
        Err(VarError::NotPresent) => {}
    }

    resolve_credential_with_store(
        &CredentialSource::Keyring {
            service: service.to_owned(),
            username: username.to_owned(),
        },
        keyring,
    )
}

/// Read a password from an environment variable.
pub fn resolve_from_env(var_name: &str) -> Result<Secret> {
    match env::var(var_name) {
        Ok(raw) => ensure_non_empty(raw, &format!("env:{var_name}")),
        Err(VarError::NotPresent) => Err(Error::Credentials {
            source_name: format!("env:{var_name}"),
            reason: "environment variable is not set".to_owned(),
        }),
        Err(VarError::NotUnicode(_)) => Err(Error::Credentials {
            source_name: format!("env:{var_name}"),
            reason: "environment variable contains invalid UTF-8".to_owned(),
        }),
    }
}

/// Read a password from an inherited Unix file descriptor without `unsafe` code.
pub fn resolve_from_fd(fd: u32) -> Result<Secret> {
    let source_name = format!("fd:{fd}");
    // `/dev/fd/<n>` works on both macOS and Linux; fall back to `/proc/self/fd/<n>` on Linux.
    let file = File::open(format!("/dev/fd/{fd}"))
        .or_else(|_| File::open(format!("/proc/self/fd/{fd}")))
        .map_err(|err| Error::Credentials {
            source_name: source_name.clone(),
            reason: format!("unable to open file descriptor: {err}"),
        })?;
    resolve_from_reader(file, &source_name)
}

/// Read and trim a trailing newline from any [`Read`] source into a [`Secret`].
pub fn resolve_from_reader<R: Read>(reader: R, source_name: &str) -> Result<Secret> {
    let mut buf = String::new();
    let mut limited = reader.take(MAX_PASSWORD_BYTES + 1);
    limited
        .read_to_string(&mut buf)
        .map_err(|err| Error::Credentials {
            source_name: source_name.to_owned(),
            reason: format!("unable to read UTF-8 secret: {err}"),
        })?;
    if buf.len() as u64 > MAX_PASSWORD_BYTES {
        return Err(Error::Credentials {
            source_name: source_name.to_owned(),
            reason: format!("secret exceeds maximum allowed size ({MAX_PASSWORD_BYTES} bytes)"),
        });
    }
    // Strip only a single trailing newline (\n or \r\n) so intentional spaces in passwords survive.
    let trimmed = buf
        .strip_suffix("\r\n")
        .or_else(|| buf.strip_suffix('\n'))
        .unwrap_or(&buf);
    ensure_non_empty(trimmed.to_owned(), source_name)
}

fn ensure_non_empty(value: String, source_name: &str) -> Result<Secret> {
    if value.is_empty() {
        return Err(Error::Credentials {
            source_name: source_name.to_owned(),
            reason: "password must not be empty".to_owned(),
        });
    }
    Ok(Secret::new(value))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::ffi::OsString;
    use std::io::Cursor;

    use super::*;

    struct FakeKeyring {
        entries: HashMap<(String, String), String>,
    }

    impl KeyringStore for FakeKeyring {
        fn get_password(&self, service: &str, username: &str) -> Result<Secret> {
            self.entries
                .get(&(service.to_owned(), username.to_owned()))
                .cloned()
                .ok_or_else(|| Error::Credentials {
                    source_name: format!("keyring:{service}"),
                    reason: format!("no entry for '{username}'"),
                })
                .map(Secret::new)
        }
    }

    #[test]
    fn env_takes_precedence_over_keyring() {
        let mut entries = HashMap::new();
        entries.insert(
            ("sift".to_owned(), "alice@example.test".to_owned()),
            "from-keyring".to_owned(),
        );
        let keyring = FakeKeyring { entries };

        let secret = resolve_default_password_with(
            "alice@example.test",
            "sift",
            |var| {
                if var == DEFAULT_PASSWORD_ENV {
                    Ok("from-env".to_owned())
                } else {
                    Err(VarError::NotPresent)
                }
            },
            &keyring,
        )
        .unwrap();
        assert_eq!(secret.expose(), "from-env");
    }

    #[test]
    fn falls_back_to_keyring_when_env_absent() {
        let mut entries = HashMap::new();
        entries.insert(
            ("sift".to_owned(), "alice@example.test".to_owned()),
            "from-keyring".to_owned(),
        );
        let keyring = FakeKeyring { entries };

        let secret = resolve_default_password_with(
            "alice@example.test",
            "sift",
            |_| Err(VarError::NotPresent),
            &keyring,
        )
        .unwrap();
        assert_eq!(secret.expose(), "from-keyring");
    }

    #[test]
    fn non_utf8_password_env_fails_loudly_without_falling_back() {
        let mut entries = HashMap::new();
        entries.insert(
            ("sift".to_owned(), "alice@example.test".to_owned()),
            "from-keyring".to_owned(),
        );
        let keyring = FakeKeyring { entries };

        let err = resolve_default_password_with(
            "alice@example.test",
            "sift",
            |var| {
                if var == DEFAULT_PASSWORD_ENV {
                    Err(VarError::NotUnicode(OsString::from("bad")))
                } else {
                    Err(VarError::NotPresent)
                }
            },
            &keyring,
        )
        .unwrap_err();
        assert!(err.to_string().contains("invalid UTF-8"));
    }

    #[test]
    fn reader_strips_single_trailing_newline_only() {
        let s = resolve_from_reader(Cursor::new("  pass with spaces \r\n"), "test-fd").unwrap();
        assert_eq!(s.expose(), "  pass with spaces ");

        let err = resolve_from_reader(Cursor::new("\n"), "test-fd").unwrap_err();
        assert!(err.to_string().contains("empty"));
    }

    #[test]
    fn rejects_invalid_fd_env_without_leaking_value() {
        let keyring = FakeKeyring {
            entries: HashMap::new(),
        };
        let secret_mistake = "hunter2-secret-value";
        let err = resolve_default_password_with(
            "alice@example.test",
            "sift",
            |var| {
                if var == DEFAULT_PASSWORD_FD_ENV {
                    Ok(secret_mistake.to_owned())
                } else {
                    Err(VarError::NotPresent)
                }
            },
            &keyring,
        )
        .unwrap_err();
        let rendered = err.to_string();
        assert!(rendered.contains(DEFAULT_PASSWORD_FD_ENV));
        assert!(!rendered.contains(secret_mistake));
    }

    #[test]
    fn explicit_empty_secret_rejected() {
        let keyring = FakeKeyring {
            entries: HashMap::new(),
        };
        let err =
            resolve_credential_with_store(&CredentialSource::Explicit(Secret::new("")), &keyring)
                .unwrap_err();
        assert!(err.to_string().contains("empty"));
    }

    #[test]
    fn trace_logging_is_compiled_out_to_protect_imap_credentials() {
        assert!(log::STATIC_MAX_LEVEL < log::LevelFilter::Trace);
    }
}
