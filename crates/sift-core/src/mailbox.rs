//! Mailbox classification, normalization, Modified UTF-7 encoding, and safety rules
//! for Proton Mail Bridge and generic IMAP.

use serde::{Deserialize, Serialize};

use crate::config::BackendProfile;
use crate::error::{Error, Result};

const SYSTEM_MAILBOXES: &[&str] = &[
    "INBOX",
    "Sent",
    "Sent Items",
    "Sent Messages",
    "Drafts",
    "Trash",
    "Deleted Items",
    "Deleted Messages",
    "Spam",
    "Junk",
    "Junk E-mail",
    "Archive",
    "All Mail",
    "Starred",
    "[Gmail]/All Mail",
    "[Gmail]/Trash",
    "[Gmail]/Spam",
    "[Gmail]/Sent Mail",
    "[Gmail]/Drafts",
    "[Gmail]/Starred",
    "INBOX.Trash",
    "INBOX.Sent",
    "INBOX.Drafts",
    "INBOX.Spam",
    "INBOX.Junk",
    "INBOX.Archive",
];

/// Logical category of an IMAP mailbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailboxKind {
    /// Built-in system mailbox (`INBOX`, `Trash`, `Sent`, etc.) or RFC 6154 special-use mailbox.
    System,
    /// User-created exclusive folder (under `Folders/` on Proton Mail Bridge).
    Folder,
    /// User-created additive label (under `Labels/` on Proton Mail Bridge).
    Label,
    /// Any other server-defined mailbox (including Bridge namespace roots).
    Other,
}

/// Summary metadata for a single mailbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailboxInfo {
    /// Full IMAP mailbox name (for example `Folders/Receipts`).
    pub name: String,
    /// Logical kind derived from the backend profile and server special-use flags.
    pub kind: MailboxKind,
    /// Total message count in the mailbox.
    pub message_count: u32,
    /// Unread (`\Seen`-absent) message count in the mailbox.
    pub unread_count: u32,
    /// RFC 6154 special-use attributes reported by `LIST` (for example `\Trash`, `\Sent`).
    #[serde(default)]
    pub special_use: Vec<String>,
}

/// Classify a mailbox name according to the active backend profile.
pub fn classify_mailbox(profile: BackendProfile, name: &str) -> MailboxKind {
    classify_mailbox_with_context(profile, name, false, "Trash")
}

/// Classify a mailbox name taking server special-use attributes and configured `trash_folder`
/// into account.
pub fn classify_mailbox_with_context(
    profile: BackendProfile,
    name: &str,
    has_special_use: bool,
    configured_trash: &str,
) -> MailboxKind {
    let cleaned = trim_mailbox_slashes(name);
    if has_special_use
        || is_system_mailbox(cleaned)
        || is_configured_trash(cleaned, configured_trash)
    {
        return MailboxKind::System;
    }

    match profile {
        BackendProfile::ProtonBridge => {
            if has_prefix_ignore_ascii_case(cleaned, "Folders/") {
                MailboxKind::Folder
            } else if has_prefix_ignore_ascii_case(cleaned, "Labels/") {
                MailboxKind::Label
            } else {
                MailboxKind::Other
            }
        }
        BackendProfile::GenericImap => MailboxKind::Folder,
    }
}

/// Trim surrounding whitespace and hierarchy slashes from a mailbox name.
pub fn trim_mailbox_slashes(name: &str) -> &str {
    name.trim().trim_matches('/')
}

/// Returns `true` if `name` matches a protected built-in system mailbox.
pub fn is_system_mailbox(name: &str) -> bool {
    let cleaned = trim_mailbox_slashes(name);
    SYSTEM_MAILBOXES
        .iter()
        .any(|sys| sys.eq_ignore_ascii_case(cleaned))
}

/// Returns `true` if `name` matches the configured `safety.trash_folder`.
pub fn is_configured_trash(name: &str, configured_trash: &str) -> bool {
    let cleaned = trim_mailbox_slashes(name);
    let trash = trim_mailbox_slashes(configured_trash);
    !trash.is_empty() && cleaned.eq_ignore_ascii_case(trash)
}

fn has_prefix_ignore_ascii_case(haystack: &str, prefix: &str) -> bool {
    haystack
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

fn strip_prefix_ignore_ascii_case<'a>(haystack: &'a str, prefix: &str) -> Option<&'a str> {
    if has_prefix_ignore_ascii_case(haystack, prefix) {
        Some(&haystack[prefix.len()..])
    } else {
        None
    }
}

fn validate_raw_mailbox_name(
    raw: &str,
    kind_label: &str,
    configured_trash: &str,
) -> Result<String> {
    let trimmed = trim_mailbox_slashes(raw);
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
    if is_system_mailbox(trimmed) || is_configured_trash(trimmed, configured_trash) {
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
/// `"Folders/Receipts"`. Names already prefixed with `"Folders/"` (in any ASCII
/// casing) are canonicalized to `"Folders/..."`.
pub fn normalize_folder_name(profile: BackendProfile, raw: &str) -> Result<String> {
    normalize_folder_name_with_trash(profile, raw, "Trash")
}

/// Like [`normalize_folder_name`], also guarding against targeting `configured_trash`.
pub fn normalize_folder_name_with_trash(
    profile: BackendProfile,
    raw: &str,
    configured_trash: &str,
) -> Result<String> {
    let trimmed = validate_raw_mailbox_name(raw, "folder", configured_trash)?;

    match profile {
        BackendProfile::ProtonBridge => {
            if trimmed.eq_ignore_ascii_case("Folders") || trimmed.eq_ignore_ascii_case("Labels") {
                return Err(Error::InvalidMailboxName {
                    name: raw.to_owned(),
                    reason: "cannot target a reserved Bridge namespace root".to_owned(),
                });
            }
            if let Some(rest) = strip_prefix_ignore_ascii_case(&trimmed, "Folders/") {
                if rest.trim().is_empty() {
                    return Err(Error::InvalidMailboxName {
                        name: raw.to_owned(),
                        reason: "folder name after 'Folders/' must not be empty".to_owned(),
                    });
                }
                Ok(format!("Folders/{rest}"))
            } else if has_prefix_ignore_ascii_case(&trimmed, "Labels/") {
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
    normalize_label_name_with_trash(profile, raw, "Trash")
}

/// Like [`normalize_label_name`], also guarding against targeting `configured_trash`.
pub fn normalize_label_name_with_trash(
    profile: BackendProfile,
    raw: &str,
    configured_trash: &str,
) -> Result<String> {
    let trimmed = validate_raw_mailbox_name(raw, "label", configured_trash)?;

    match profile {
        BackendProfile::ProtonBridge => {
            if trimmed.eq_ignore_ascii_case("Labels") || trimmed.eq_ignore_ascii_case("Folders") {
                return Err(Error::InvalidMailboxName {
                    name: raw.to_owned(),
                    reason: "cannot target a reserved Bridge namespace root".to_owned(),
                });
            }
            if let Some(rest) = strip_prefix_ignore_ascii_case(&trimmed, "Labels/") {
                if rest.trim().is_empty() {
                    return Err(Error::InvalidMailboxName {
                        name: raw.to_owned(),
                        reason: "label name after 'Labels/' must not be empty".to_owned(),
                    });
                }
                Ok(format!("Labels/{rest}"))
            } else if has_prefix_ignore_ascii_case(&trimmed, "Folders/") {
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
/// Rejects system mailboxes, configured trash, reserved Bridge namespace roots,
/// and cross-namespace renames between `Folders/*` and `Labels/*` on Proton Mail Bridge.
pub fn validate_folder_rename(
    profile: BackendProfile,
    from: &str,
    to: &str,
) -> Result<(String, String)> {
    validate_folder_rename_with_trash(profile, from, to, "Trash")
}

/// Like [`validate_folder_rename`], also protecting `configured_trash`.
pub fn validate_folder_rename_with_trash(
    profile: BackendProfile,
    from: &str,
    to: &str,
    configured_trash: &str,
) -> Result<(String, String)> {
    let from_trimmed = trim_mailbox_slashes(from);
    if from_trimmed.is_empty() {
        return Err(Error::InvalidMailboxName {
            name: from.to_owned(),
            reason: "source mailbox name must not be empty".to_owned(),
        });
    }
    if classify_mailbox_with_context(profile, from_trimmed, false, configured_trash)
        == MailboxKind::System
    {
        return Err(Error::SafetyViolation {
            target: from_trimmed.to_owned(),
            reason: "system mailboxes cannot be renamed".to_owned(),
        });
    }
    let from_clean = validate_raw_mailbox_name(from_trimmed, "source mailbox", configured_trash)?;

    let (norm_from, norm_to) = match profile {
        BackendProfile::ProtonBridge => {
            if from_clean.eq_ignore_ascii_case("Folders")
                || from_clean.eq_ignore_ascii_case("Labels")
            {
                return Err(Error::SafetyViolation {
                    target: from_clean,
                    reason: "reserved Bridge namespace roots cannot be renamed".to_owned(),
                });
            }
            match classify_mailbox_with_context(profile, &from_clean, false, configured_trash) {
                MailboxKind::Label => {
                    let source =
                        normalize_label_name_with_trash(profile, &from_clean, configured_trash)?;
                    let target = normalize_label_name_with_trash(profile, to, configured_trash)?;
                    (source, target)
                }
                MailboxKind::Folder => {
                    let source =
                        normalize_folder_name_with_trash(profile, &from_clean, configured_trash)?;
                    let target = normalize_folder_name_with_trash(profile, to, configured_trash)?;
                    (source, target)
                }
                MailboxKind::Other => {
                    let source =
                        normalize_folder_name_with_trash(profile, &from_clean, configured_trash)?;
                    let target = normalize_folder_name_with_trash(profile, to, configured_trash)?;
                    (source, target)
                }
                MailboxKind::System => unreachable!("checked above"),
            }
        }
        BackendProfile::GenericImap => {
            let target = normalize_folder_name_with_trash(profile, to, configured_trash)?;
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
/// System mailboxes, non-user Bridge namespace mailboxes (`Other`), and non-empty
/// folders are always rejected.
pub fn validate_folder_delete(info: &MailboxInfo) -> Result<()> {
    validate_folder_delete_for_profile(BackendProfile::GenericImap, info, "Trash")
}

/// Verify that a mailbox is safe to delete under `profile` and `configured_trash`.
pub fn validate_folder_delete_for_profile(
    profile: BackendProfile,
    info: &MailboxInfo,
    configured_trash: &str,
) -> Result<()> {
    let cleaned = trim_mailbox_slashes(&info.name);
    if info.kind == MailboxKind::System
        || !info.special_use.is_empty()
        || is_system_mailbox(cleaned)
        || is_configured_trash(cleaned, configured_trash)
    {
        return Err(Error::SafetyViolation {
            target: info.name.clone(),
            reason: "system or special-use mailboxes cannot be deleted".to_owned(),
        });
    }
    if profile == BackendProfile::ProtonBridge
        && !matches!(info.kind, MailboxKind::Folder | MailboxKind::Label)
    {
        return Err(Error::SafetyViolation {
            target: info.name.clone(),
            reason:
                "on Proton Mail Bridge, only 'Folders/*' and 'Labels/*' mailboxes may be deleted"
                    .to_owned(),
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
    validate_consolidate_with_trash(profile, source, destination, delete_source, "Trash")
}

/// Like [`validate_consolidate`], also protecting `configured_trash` and Bridge-specific rules.
pub fn validate_consolidate_with_trash(
    profile: BackendProfile,
    source: &str,
    destination: &str,
    delete_source: bool,
    configured_trash: &str,
) -> Result<()> {
    let src = trim_mailbox_slashes(source);
    let dst = trim_mailbox_slashes(destination);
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

    let src_kind = classify_mailbox_with_context(profile, src, false, configured_trash);
    let dst_kind = classify_mailbox_with_context(profile, dst, false, configured_trash);

    let same = if src_kind == MailboxKind::System && dst_kind == MailboxKind::System {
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

    if profile == BackendProfile::ProtonBridge {
        if src.eq_ignore_ascii_case("All Mail") || dst.eq_ignore_ascii_case("All Mail") {
            return Err(Error::SafetyViolation {
                target: "All Mail".to_owned(),
                reason: "Proton Mail Bridge does not support moving messages to or from 'All Mail'"
                    .to_owned(),
            });
        }
        // Moving between Bridge Folders/* and Labels/* does not relocate messages cleanly.
        if (src_kind == MailboxKind::Label) != (dst_kind == MailboxKind::Label) {
            return Err(Error::SafetyViolation {
                target: format!("{src} -> {dst}"),
                reason:
                    "cannot consolidate between exclusive folders and additive Bridge 'Labels/*'"
                        .to_owned(),
            });
        }
    }

    if delete_source {
        if src_kind == MailboxKind::System {
            return Err(Error::SafetyViolation {
                target: src.to_owned(),
                reason: "system mailboxes cannot be deleted after consolidation".to_owned(),
            });
        }
        if profile == BackendProfile::ProtonBridge
            && !matches!(src_kind, MailboxKind::Folder | MailboxKind::Label)
        {
            return Err(Error::SafetyViolation {
                target: src.to_owned(),
                reason: "on Proton Mail Bridge, only 'Folders/*' and 'Labels/*' mailboxes may be deleted"
                    .to_owned(),
            });
        }
        // Refuse deleting a parent folder when moving mail into one of its descendants.
        if is_descendant_mailbox(dst, src) {
            return Err(Error::SafetyViolation {
                target: src.to_owned(),
                reason: format!(
                    "cannot delete '{src}' because destination '{dst}' is a subfolder inside it"
                ),
            });
        }
    }
    Ok(())
}

/// Returns `true` when `candidate` is a strict child/descendant of `parent` under `/` or `.`.
pub fn is_descendant_mailbox(candidate: &str, parent: &str) -> bool {
    let cand = trim_mailbox_slashes(candidate);
    let par = trim_mailbox_slashes(parent);
    if par.is_empty() || cand.len() <= par.len() {
        return false;
    }
    cand.strip_prefix(par)
        .is_some_and(|rest| rest.starts_with('/') || rest.starts_with('.'))
}

/// Unescape IMAP quoted-string backslash escapes (`\"` -> `"` and `\\` -> `\`).
pub fn unescape_imap_quoted(input: &str) -> String {
    if !input.contains('\\') {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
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
    fn classifies_proton_bridge_and_provider_system_mailboxes() {
        assert_eq!(
            classify_mailbox(BackendProfile::ProtonBridge, "INBOX"),
            MailboxKind::System
        );
        assert_eq!(
            classify_mailbox(BackendProfile::ProtonBridge, "Trash/"),
            MailboxKind::System
        );
        assert_eq!(
            classify_mailbox(BackendProfile::GenericImap, "[Gmail]/Trash"),
            MailboxKind::System
        );
        assert_eq!(
            classify_mailbox(BackendProfile::GenericImap, "INBOX.Trash"),
            MailboxKind::System
        );
        assert_eq!(
            classify_mailbox_with_context(BackendProfile::GenericImap, "Papierkorb", true, "Trash"),
            MailboxKind::System
        );
        assert_eq!(
            classify_mailbox_with_context(BackendProfile::GenericImap, "MyBin", false, "MyBin"),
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
        assert_eq!(
            classify_mailbox(BackendProfile::ProtonBridge, "Folders"),
            MailboxKind::Other
        );
    }

    #[test]
    fn normalizes_bridge_folder_and_label_names_case_insensitively() {
        assert_eq!(
            normalize_folder_name(BackendProfile::ProtonBridge, "Receipts").unwrap(),
            "Folders/Receipts"
        );
        assert_eq!(
            normalize_folder_name(BackendProfile::ProtonBridge, "folders/Receipts").unwrap(),
            "Folders/Receipts"
        );
        assert_eq!(
            normalize_label_name(BackendProfile::ProtonBridge, "labels/Urgent").unwrap(),
            "Labels/Urgent"
        );
        assert!(normalize_folder_name(BackendProfile::ProtonBridge, "labels/Urgent").is_err());
        assert!(normalize_label_name(BackendProfile::ProtonBridge, "folders/Receipts").is_err());
        assert!(normalize_label_name(BackendProfile::GenericImap, "Urgent").is_err());
    }

    #[test]
    fn validates_folder_rename_and_delete_guards() {
        assert_eq!(
            validate_folder_rename(BackendProfile::ProtonBridge, "Folders/Old", "Archive 2026")
                .unwrap(),
            ("Folders/Old".to_owned(), "Folders/Archive 2026".to_owned())
        );
        assert!(validate_folder_rename_with_trash(
            BackendProfile::GenericImap,
            "MyTrash",
            "Renamed",
            "MyTrash"
        )
        .is_err());
        assert!(
            validate_folder_rename(BackendProfile::ProtonBridge, "Folders", "MyFolders").is_err()
        );

        let bridge_root = MailboxInfo {
            name: "Folders".to_owned(),
            kind: MailboxKind::Other,
            message_count: 0,
            unread_count: 0,
            special_use: Vec::new(),
        };
        assert!(validate_folder_delete_for_profile(
            BackendProfile::ProtonBridge,
            &bridge_root,
            "Trash"
        )
        .is_err());

        let special = MailboxInfo {
            name: "Papierkorb".to_owned(),
            kind: MailboxKind::Folder,
            message_count: 0,
            unread_count: 0,
            special_use: vec!["\\Trash".to_owned()],
        };
        assert!(validate_folder_delete(&special).is_err());
    }

    #[test]
    fn validates_consolidate_bridge_and_descendant_rules() {
        assert!(validate_consolidate(
            BackendProfile::ProtonBridge,
            "Folders/A",
            "Folders/A/B",
            true
        )
        .is_err());
        assert!(validate_consolidate(
            BackendProfile::ProtonBridge,
            "Folders/A",
            "Labels/Tag",
            false
        )
        .is_err());
        assert!(validate_consolidate(
            BackendProfile::ProtonBridge,
            "All Mail",
            "Folders/Archive",
            false
        )
        .is_err());
        assert!(validate_consolidate(
            BackendProfile::ProtonBridge,
            "Folders/A",
            "Folders/A/B",
            false
        )
        .is_ok());
    }

    #[test]
    fn unescapes_imap_quoted_strings() {
        assert_eq!(unescape_imap_quoted(r#"Offer \"50%\""#), r#"Offer "50%""#);
        assert_eq!(unescape_imap_quoted(r#"a\\b\"c"#), r#"a\b"c"#);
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
