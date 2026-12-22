//! Mailbox classification, normalization, Modified UTF-7 encoding, and safety rules
//! for Proton Mail Bridge and generic IMAP.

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
    if is_system_mailbox(name) {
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

/// Returns `true` if `name` matches a protected built-in system mailbox.
pub fn is_system_mailbox(name: &str) -> bool {
    SYSTEM_MAILBOXES
        .iter()
        .any(|sys| sys.eq_ignore_ascii_case(name.trim()))
}

fn validate_raw_mailbox_name(raw: &str, kind_label: &str) -> Result<String> {
    let trimmed = raw.trim().trim_matches('/');
    if trimmed.is_empty() {
        return Err(Error::InvalidMailboxName {
            name: raw.to_owned(),
            reason: format!("{kind_label} name must not be empty"),
        });
    }
    if trimmed.chars().any(char::is_control) {
        return Err(Error::InvalidMailboxName {
            name: raw.to_owned(),
            reason: format!("{kind_label} name must not contain control characters"),
        });
    }
    if trimmed.split('/').any(|seg| seg.trim().is_empty()) {
        return Err(Error::InvalidMailboxName {
            name: raw.to_owned(),
            reason: format!("{kind_label} name must not contain empty path segments"),
        });
    }
    if is_system_mailbox(trimmed) {
        return Err(Error::InvalidMailboxName {
            name: raw.to_owned(),
            reason: "cannot create, rename, or overwrite a system mailbox".to_owned(),
        });
    }
    Ok(trimmed.to_owned())
}

/// Normalize a user-supplied folder name for creation under the active profile.
///
/// On Proton Mail Bridge, bare names such as `"Receipts"` are placed under
/// `"Folders/Receipts"`. Names already prefixed with `"Folders/"` are kept as-is.
pub fn normalize_folder_name(profile: BackendProfile, raw: &str) -> Result<String> {
    let trimmed = validate_raw_mailbox_name(raw, "folder")?;

    match profile {
        BackendProfile::ProtonBridge => {
            if trimmed.eq_ignore_ascii_case("Folders") || trimmed.eq_ignore_ascii_case("Labels") {
                return Err(Error::InvalidMailboxName {
                    name: raw.to_owned(),
                    reason: "cannot target a reserved Bridge namespace root".to_owned(),
                });
            }
            if let Some(rest) = trimmed.strip_prefix("Folders/") {
                if rest.trim().is_empty() {
                    return Err(Error::InvalidMailboxName {
                        name: raw.to_owned(),
                        reason: "folder name after 'Folders/' must not be empty".to_owned(),
                    });
                }
                Ok(trimmed)
            } else if trimmed.starts_with("Labels/") {
                Err(Error::InvalidMailboxName {
                    name: raw.to_owned(),
                    reason: "use label creation for 'Labels/*' mailboxes".to_owned(),
                })
            } else {
                Ok(format!("Folders/{trimmed}"))
            }
        }
        BackendProfile::GenericImap => Ok(trimmed),
    }
}

/// Normalize a user-supplied label name under the active profile.
///
/// On Proton Mail Bridge, bare names such as `"Urgent"` are placed under
/// `"Labels/Urgent"`. Generic IMAP does not support Bridge-style additive labels.
pub fn normalize_label_name(profile: BackendProfile, raw: &str) -> Result<String> {
    let trimmed = validate_raw_mailbox_name(raw, "label")?;

    match profile {
        BackendProfile::ProtonBridge => {
            if trimmed.eq_ignore_ascii_case("Labels") || trimmed.eq_ignore_ascii_case("Folders") {
                return Err(Error::InvalidMailboxName {
                    name: raw.to_owned(),
                    reason: "cannot target a reserved Bridge namespace root".to_owned(),
                });
            }
            if let Some(rest) = trimmed.strip_prefix("Labels/") {
                if rest.trim().is_empty() {
                    return Err(Error::InvalidMailboxName {
                        name: raw.to_owned(),
                        reason: "label name after 'Labels/' must not be empty".to_owned(),
                    });
                }
                Ok(trimmed)
            } else if trimmed.starts_with("Folders/") {
                Err(Error::InvalidMailboxName {
                    name: raw.to_owned(),
                    reason: "use folder creation for 'Folders/*' mailboxes".to_owned(),
                })
            } else {
                Ok(format!("Labels/{trimmed}"))
            }
        }
        BackendProfile::GenericImap => Err(Error::InvalidMailboxName {
            name: raw.to_owned(),
            reason: "additive 'Labels/*' mailboxes require the proton_bridge profile".to_owned(),
        }),
    }
}

/// Validate and normalize source and destination names for a mailbox rename.
///
/// Rejects system mailboxes, reserved Bridge namespace roots, and cross-namespace
/// renames between `Folders/*` and `Labels/*` on Proton Mail Bridge.
pub fn validate_folder_rename(
    profile: BackendProfile,
    from: &str,
    to: &str,
) -> Result<(String, String)> {
    let from_trimmed = from.trim().trim_matches('/');
    if from_trimmed.is_empty() {
        return Err(Error::InvalidMailboxName {
            name: from.to_owned(),
            reason: "source mailbox name must not be empty".to_owned(),
        });
    }
    if classify_mailbox(profile, from_trimmed) == MailboxKind::System {
        return Err(Error::SafetyViolation {
            target: from_trimmed.to_owned(),
            reason: "system mailboxes cannot be renamed".to_owned(),
        });
    }
    let from_clean = validate_raw_mailbox_name(from_trimmed, "source mailbox")?;

    let (norm_from, norm_to) = match profile {
        BackendProfile::ProtonBridge => {
            let from_kind = classify_mailbox(profile, &from_clean);
            match from_kind {
                MailboxKind::Label => {
                    let target = normalize_label_name(profile, to)?;
                    (from_clean, target)
                }
                MailboxKind::Folder => {
                    let target = normalize_folder_name(profile, to)?;
                    (from_clean, target)
                }
                MailboxKind::Other => {
                    // Bare user name on Bridge defaults to Folders/.
                    let source = normalize_folder_name(profile, &from_clean)?;
                    let target = normalize_folder_name(profile, to)?;
                    (source, target)
                }
                MailboxKind::System => unreachable!("checked above"),
            }
        }
        BackendProfile::GenericImap => {
            let target = normalize_folder_name(profile, to)?;
            (from_clean, target)
        }
    };

    if norm_from == norm_to {
        return Err(Error::InvalidMailboxName {
            name: to.to_owned(),
            reason: format!("source and destination mailbox are identical ('{norm_from}')"),
        });
    }

    Ok((norm_from, norm_to))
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

/// Validate source and destination mailboxes before consolidating messages.
pub fn validate_consolidate(
    profile: BackendProfile,
    source: &str,
    destination: &str,
    delete_source: bool,
) -> Result<()> {
    let src = source.trim();
    let dst = destination.trim();
    if src.is_empty() {
        return Err(Error::InvalidMailboxName {
            name: source.to_owned(),
            reason: "source mailbox must not be empty".to_owned(),
        });
    }
    if dst.is_empty() {
        return Err(Error::InvalidMailboxName {
            name: destination.to_owned(),
            reason: "destination mailbox must not be empty".to_owned(),
        });
    }
    let same = if is_system_mailbox(src) && is_system_mailbox(dst) {
        src.eq_ignore_ascii_case(dst)
    } else {
        src == dst
    };
    if same {
        return Err(Error::SafetyViolation {
            target: src.to_owned(),
            reason: "source and destination mailboxes must be different".to_owned(),
        });
    }
    if delete_source && classify_mailbox(profile, src) == MailboxKind::System {
        return Err(Error::SafetyViolation {
            target: src.to_owned(),
            reason: "system mailboxes cannot be deleted after consolidation".to_owned(),
        });
    }
    Ok(())
}

const MUTF7_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,";

/// Encode a UTF-8 mailbox name into RFC 3501 Section 5.1.3 Modified UTF-7.
///
/// Pure printable ASCII names without `&` pass through unchanged.
pub fn encode_mutf7(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut non_ascii: Vec<u16> = Vec::new();

    let flush_non_ascii = |buf: &mut Vec<u16>, out: &mut String| {
        if buf.is_empty() {
            return;
        }
        out.push('&');
        let mut bytes = Vec::with_capacity(buf.len() * 2);
        for unit in buf.drain(..) {
            bytes.extend_from_slice(&unit.to_be_bytes());
        }
        encode_modified_base64(&bytes, out);
        out.push('-');
    };

    for ch in input.chars() {
        let cp = ch as u32;
        if (0x20..=0x7e).contains(&cp) {
            flush_non_ascii(&mut non_ascii, &mut out);
            if ch == '&' {
                out.push_str("&-");
            } else {
                out.push(ch);
            }
        } else {
            let mut units = [0u16; 2];
            non_ascii.extend_from_slice(ch.encode_utf16(&mut units));
        }
    }
    flush_non_ascii(&mut non_ascii, &mut out);
    out
}

/// Decode an RFC 3501 Modified UTF-7 mailbox name back into UTF-8.
///
/// If the server sent malformed Modified UTF-7, returns the original string
/// unchanged so listing does not fail on exotic server names.
pub fn decode_mutf7(input: &str) -> String {
    if !input.contains('&') {
        return input.to_owned();
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] != b'&' {
            // Preserve any non-ASCII UTF-8 bytes verbatim if server uses UTF8=ACCEPT.
            if let Some(ch) = input[i..].chars().next() {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
            continue;
        }

        let start = i + 1;
        let Some(rel_end) = bytes[start..].iter().position(|&b| b == b'-') else {
            return input.to_owned();
        };
        let end = start + rel_end;
        if end == start {
            out.push('&');
        } else {
            let Some(decoded_bytes) = decode_modified_base64(&bytes[start..end]) else {
                return input.to_owned();
            };
            if decoded_bytes.len() % 2 != 0 {
                return input.to_owned();
            }
            let units: Vec<u16> = decoded_bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes(*c))
                .collect();
            let Ok(text) = String::from_utf16(&units) else {
                return input.to_owned();
            };
            out.push_str(&text);
        }
        i = end + 1;
    }

    out
}

fn encode_modified_base64(bytes: &[u8], out: &mut String) {
    let mut i = 0;
    while i < bytes.len() {
        let b0 = bytes[i];
        let b1 = bytes.get(i + 1).copied();
        let b2 = bytes.get(i + 2).copied();

        out.push(MUTF7_ALPHABET[(b0 >> 2) as usize] as char);
        match (b1, b2) {
            (Some(b1), Some(b2)) => {
                out.push(MUTF7_ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
                out.push(MUTF7_ALPHABET[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
                out.push(MUTF7_ALPHABET[(b2 & 0x3f) as usize] as char);
            }
            (Some(b1), None) => {
                out.push(MUTF7_ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
                out.push(MUTF7_ALPHABET[((b1 & 0x0f) << 2) as usize] as char);
            }
            (None, _) => {
                out.push(MUTF7_ALPHABET[((b0 & 0x03) << 4) as usize] as char);
            }
        }
        i += 3;
    }
}

fn decode_modified_base64(input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;

    for &b in input {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b',' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    // Unused trailing bits in Modified Base64 must be zero.
    if bits > 0 && (acc & ((1 << bits) - 1)) != 0 {
        return None;
    }
    Some(out)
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
    fn normalizes_bridge_folder_and_label_names() {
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
        assert_eq!(
            normalize_label_name(BackendProfile::ProtonBridge, "Urgent").unwrap(),
            "Labels/Urgent"
        );
        assert_eq!(
            normalize_label_name(BackendProfile::ProtonBridge, "Labels/Follow Up").unwrap(),
            "Labels/Follow Up"
        );
        assert!(normalize_label_name(BackendProfile::GenericImap, "Urgent").is_err());
        assert!(normalize_folder_name(BackendProfile::ProtonBridge, "Labels/Urgent").is_err());
        assert!(normalize_label_name(BackendProfile::ProtonBridge, "Folders/Receipts").is_err());
    }

    #[test]
    fn validates_folder_rename_rules() {
        assert_eq!(
            validate_folder_rename(BackendProfile::ProtonBridge, "Folders/Old", "Archive 2026")
                .unwrap(),
            ("Folders/Old".to_owned(), "Folders/Archive 2026".to_owned())
        );
        assert_eq!(
            validate_folder_rename(BackendProfile::ProtonBridge, "Labels/Old", "New").unwrap(),
            ("Labels/Old".to_owned(), "Labels/New".to_owned())
        );
        assert!(validate_folder_rename(BackendProfile::ProtonBridge, "INBOX", "MyInbox").is_err());
        assert!(
            validate_folder_rename(BackendProfile::ProtonBridge, "Folders/Old", "Labels/New")
                .is_err()
        );
        assert!(validate_folder_rename(
            BackendProfile::ProtonBridge,
            "Folders/Same",
            "Folders/Same"
        )
        .is_err());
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

    #[test]
    fn validates_consolidate_safety() {
        assert!(validate_consolidate(
            BackendProfile::ProtonBridge,
            "Folders/Old",
            "Folders/Old",
            false
        )
        .is_err());
        assert!(validate_consolidate(
            BackendProfile::ProtonBridge,
            "INBOX",
            "Folders/Triage",
            true
        )
        .is_err());
        assert!(validate_consolidate(
            BackendProfile::ProtonBridge,
            "INBOX",
            "Folders/Triage",
            false
        )
        .is_ok());
    }

    #[test]
    fn round_trips_modified_utf7() {
        let cases = [
            ("INBOX", "INBOX"),
            ("Folders/Software Keys", "Folders/Software Keys"),
            ("Folders/R&D", "Folders/R&-D"),
            ("Folders/Café", "Folders/Caf&AOk-"),
            ("Folders/日本語", "Folders/&ZeVnLIqe-"),
            ("Folders/Mail 📬", "Folders/Mail &2D3c7A-"),
        ];
        for (utf8, expected_mutf7) in cases {
            let encoded = encode_mutf7(utf8);
            assert_eq!(encoded, expected_mutf7, "encode {utf8}");
            assert_eq!(decode_mutf7(&encoded), utf8, "decode {expected_mutf7}");
        }
    }
}
