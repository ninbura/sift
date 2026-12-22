//! Mailbox classification and safety rules for Proton Mail Bridge and generic IMAP.

use serde::{Deserialize, Serialize};

use crate::config::BackendProfile;
use crate::error::{Error, Result};

const SYSTEM_MAILBOXES: &[&str] = &[
    "INBOX", "Sent", "Drafts", "Trash", "Spam", "Archive", "All Mail", "Starred", "Junk",
];

/// Logical category of an IMAP mailbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailboxKind {
    /// Built-in system mailbox (`INBOX`, `Trash`, `Sent`, etc.).
    System,
    /// User-created exclusive folder (under `Folders/` on Proton Mail Bridge).
    Folder,
    /// User-created additive label (under `Labels/` on Proton Mail Bridge).
    Label,
    /// Any other server-defined mailbox.
    Other,
}

/// Summary metadata for a single mailbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailboxInfo {
    /// Full IMAP mailbox name (for example `Folders/Receipts`).
    pub name: String,
    /// Logical kind derived from the backend profile.
    pub kind: MailboxKind,
    /// Total message count in the mailbox.
    pub message_count: u32,
    /// Unread (`\Seen`-absent) message count in the mailbox.
    pub unread_count: u32,
}

/// Classify a mailbox name according to the active backend profile.
pub fn classify_mailbox(profile: BackendProfile, name: &str) -> MailboxKind {
    if SYSTEM_MAILBOXES
        .iter()
        .any(|sys| sys.eq_ignore_ascii_case(name))
    {
        return MailboxKind::System;
    }

    match profile {
        BackendProfile::ProtonBridge => {
            if name.starts_with("Folders/") {
                MailboxKind::Folder
            } else if name.starts_with("Labels/") {
                MailboxKind::Label
            } else {
                MailboxKind::Other
            }
        }
        BackendProfile::GenericImap => MailboxKind::Folder,
    }
}

/// Normalize a user-supplied folder name for creation under the active profile.
///
/// On Proton Mail Bridge, bare names such as `"Receipts"` are placed under
/// `"Folders/Receipts"`. Names already prefixed with `"Folders/"` are kept as-is.
pub fn normalize_folder_name(profile: BackendProfile, raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_matches('/');
    if trimmed.is_empty() {
        return Err(Error::InvalidMailboxName {
            name: raw.to_owned(),
            reason: "folder name must not be empty".to_owned(),
        });
    }
    if trimmed.chars().any(char::is_control) {
        return Err(Error::InvalidMailboxName {
            name: raw.to_owned(),
            reason: "folder name must not contain control characters".to_owned(),
        });
    }
    if SYSTEM_MAILBOXES
        .iter()
        .any(|sys| sys.eq_ignore_ascii_case(trimmed))
    {
        return Err(Error::InvalidMailboxName {
            name: raw.to_owned(),
            reason: "cannot create or overwrite a system mailbox".to_owned(),
        });
    }

    match profile {
        BackendProfile::ProtonBridge => {
            if trimmed.starts_with("Folders/") {
                Ok(trimmed.to_owned())
            } else if trimmed.starts_with("Labels/") {
                Err(Error::InvalidMailboxName {
                    name: raw.to_owned(),
                    reason: "use label creation for 'Labels/*' mailboxes".to_owned(),
                })
            } else {
                Ok(format!("Folders/{trimmed}"))
            }
        }
        BackendProfile::GenericImap => Ok(trimmed.to_owned()),
    }
}

/// Verify that a mailbox is safe to delete.
///
/// System mailboxes and non-empty folders are always rejected.
pub fn validate_folder_delete(info: &MailboxInfo) -> Result<()> {
    if info.kind == MailboxKind::System {
        return Err(Error::SafetyViolation {
            target: info.name.clone(),
            reason: "system mailboxes cannot be deleted".to_owned(),
        });
    }
    if info.message_count > 0 {
        return Err(Error::SafetyViolation {
            target: info.name.clone(),
            reason: format!(
                "mailbox still contains {} message(s); move or consolidate them first",
                info.message_count
            ),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_proton_bridge_mailboxes() {
        assert_eq!(
            classify_mailbox(BackendProfile::ProtonBridge, "INBOX"),
            MailboxKind::System
        );
        assert_eq!(
            classify_mailbox(BackendProfile::ProtonBridge, "All Mail"),
            MailboxKind::System
        );
        assert_eq!(
            classify_mailbox(BackendProfile::ProtonBridge, "Folders/Receipts"),
            MailboxKind::Folder
        );
        assert_eq!(
            classify_mailbox(BackendProfile::ProtonBridge, "Labels/Urgent"),
            MailboxKind::Label
        );
    }

    #[test]
    fn normalizes_bridge_folder_names() {
        assert_eq!(
            normalize_folder_name(BackendProfile::ProtonBridge, "Receipts").unwrap(),
            "Folders/Receipts"
        );
        assert_eq!(
            normalize_folder_name(BackendProfile::ProtonBridge, "Folders/Software Keys").unwrap(),
            "Folders/Software Keys"
        );
        assert_eq!(
            normalize_folder_name(BackendProfile::GenericImap, "Receipts").unwrap(),
            "Receipts"
        );
    }

    #[test]
    fn refuses_deleting_system_or_non_empty_mailbox() {
        let system = MailboxInfo {
            name: "INBOX".to_owned(),
            kind: MailboxKind::System,
            message_count: 0,
            unread_count: 0,
        };
        assert!(validate_folder_delete(&system).is_err());

        let non_empty = MailboxInfo {
            name: "Folders/Old".to_owned(),
            kind: MailboxKind::Folder,
            message_count: 3,
            unread_count: 0,
        };
        assert!(validate_folder_delete(&non_empty).is_err());

        let empty = MailboxInfo {
            name: "Folders/Old".to_owned(),
            kind: MailboxKind::Folder,
            message_count: 0,
            unread_count: 0,
        };
        assert!(validate_folder_delete(&empty).is_ok());
    }
}
