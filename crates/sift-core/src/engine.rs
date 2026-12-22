//! High-level mail operations and safety enforcement over any [`ImapBackend`].

use crate::config::Config;
use crate::error::{Error, Result};
use crate::imap::ImapBackend;
use crate::mailbox::{
    classify_mailbox_with_context, normalize_folder_name_with_trash,
    normalize_label_name_with_trash, trim_mailbox_slashes, validate_consolidate_with_trash,
    validate_folder_delete_for_profile, validate_folder_rename_with_trash, MailboxInfo,
};
use crate::triage::{
    aggregate_senders, build_imap_search_criteria, chunk_uids, filter_messages, parse_raw_message,
};
use crate::types::{
    ConsolidateReport, ConsolidateRequest, ListMessagesRequest, MessageDetail, MessagePage,
    MessageSummary, SearchQuery, SenderSummaryReport, SenderSummaryRequest,
};

const MAX_PAGE_LIMIT: usize = 500;
const CONSOLIDATE_SAMPLE_SUBJECTS: usize = 10;

/// Orchestrates Sift's read, triage, and folder operations while enforcing safety rails.
pub struct MailEngine<B: ImapBackend> {
    config: Config,
    backend: B,
}

impl<B: ImapBackend> MailEngine<B> {
    /// Construct a new [`MailEngine`] after validating `config`.
    pub fn new(config: Config, backend: B) -> Result<Self> {
        config.validate()?;
        Ok(Self { config, backend })
    }

    /// Borrow the active configuration.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Borrow the underlying IMAP backend.
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// Mutably borrow the underlying IMAP backend.
    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    /// List all selectable mailboxes with live message and unread counts.
    pub async fn list_folders(&mut self) -> Result<Vec<MailboxInfo>> {
        self.backend.list_mailboxes().await
    }

    /// Aggregate a folder by normalized sender address and domain using header-only fetches.
    pub async fn sender_summary(
        &mut self,
        request: &SenderSummaryRequest,
    ) -> Result<SenderSummaryReport> {
        let folder = require_non_empty_folder(&request.folder)?;
        let listing = self.backend.list_uids(&folder, "ALL").await?;
        let headers = self.backend.fetch_headers(&folder, &listing.uids).await?;
        Ok(aggregate_senders(
            &folder,
            &headers,
            request.max_samples,
            request.top_n,
        ))
    }

    /// List compact message headers in a folder with pagination.
    pub async fn list_messages(&mut self, request: &ListMessagesRequest) -> Result<MessagePage> {
        let folder = require_non_empty_folder(&request.folder)?;
        let limit = clamp_limit(request.limit);
        let listing = self.backend.list_uids(&folder, "ALL").await?;
        let mut uids = listing.uids;
        if request.newest_first {
            uids.reverse();
        }

        let total_messages = uids.len();
        let page_uids: Vec<u32> = uids.into_iter().skip(request.offset).take(limit).collect();
        let consumed = page_uids.len();

        let mut messages = self.backend.fetch_headers(&folder, &page_uids).await?;
        sort_summaries(&mut messages, request.newest_first);

        let has_more = request.offset.saturating_add(consumed) < total_messages;
        Ok(MessagePage {
            folder,
            uid_validity: listing.uid_validity,
            total_messages,
            offset: request.offset,
            limit,
            has_more,
            messages,
        })
    }

    /// Search message headers by sender, recipient, subject, date range, flags, or attachments.
    pub async fn search_messages(&mut self, query: &SearchQuery) -> Result<MessagePage> {
        let folder = require_non_empty_folder(&query.folder)?;
        let limit = clamp_limit(query.limit);
        let criteria = build_imap_search_criteria(query);
        let listing = self.backend.list_uids(&folder, &criteria).await?;
        let headers = self.backend.fetch_headers(&folder, &listing.uids).await?;

        let mut matched = filter_messages(&headers, query);
        sort_summaries(&mut matched, true);

        let total_messages = matched.len();
        let page: Vec<MessageSummary> =
            matched.into_iter().skip(query.offset).take(limit).collect();
        let has_more = query.offset.saturating_add(page.len()) < total_messages;

        Ok(MessagePage {
            folder,
            uid_validity: listing.uid_validity,
            total_messages,
            offset: query.offset,
            limit,
            has_more,
            messages: page,
        })
    }

    /// Fetch and parse a full MIME message without modifying its `\Seen` flag.
    pub async fn read_message(&mut self, folder: &str, uid: u32) -> Result<MessageDetail> {
        let folder = require_non_empty_folder(folder)?;
        if uid == 0 {
            return Err(Error::NotFound {
                target: format!("{folder}#0"),
                reason: "IMAP UIDs must be >= 1".to_owned(),
            });
        }
        let raw = self.backend.fetch_raw_message(&folder, uid).await?;
        parse_raw_message(raw.uid, raw.flags, &raw.raw_bytes)
    }

    /// Create a user folder (`is_label = false`) or Bridge label (`is_label = true`).
    ///
    /// Returns the normalized mailbox name that was created.
    pub async fn create_folder(&mut self, raw_name: &str, is_label: bool) -> Result<String> {
        let normalized = if is_label {
            normalize_label_name_with_trash(
                self.config.profile,
                raw_name,
                &self.config.safety.trash_folder,
            )?
        } else {
            normalize_folder_name_with_trash(
                self.config.profile,
                raw_name,
                &self.config.safety.trash_folder,
            )?
        };
        self.backend.create_mailbox(&normalized).await?;
        Ok(normalized)
    }

    /// Rename a user folder or label. Rejects system mailboxes, configured trash,
    /// RFC 6154 special-use mailboxes, and cross-namespace renames.
    ///
    /// Returns `(normalized_from, normalized_to)`.
    pub async fn rename_folder(&mut self, from: &str, to: &str) -> Result<(String, String)> {
        let (norm_from, norm_to) = validate_folder_rename_with_trash(
            self.config.profile,
            from,
            to,
            &self.config.safety.trash_folder,
        )?;
        // Also check server-reported special-use flags on the source mailbox.
        let status = self.backend.mailbox_status(&norm_from).await?;
        if !status.special_use.is_empty() {
            return Err(Error::SafetyViolation {
                target: norm_from,
                reason: format!(
                    "special-use mailbox ({}) cannot be renamed",
                    status.special_use.join(", ")
                ),
            });
        }
        self.backend.rename_mailbox(&norm_from, &norm_to).await?;
        Ok((norm_from, norm_to))
    }

    /// Delete a user folder or label only after verifying it is not a system or
    /// special-use mailbox, has no child subfolders, and is empty per both live
    /// `STATUS` and live `EXAMINE`.
    ///
    /// Note: RFC 3501 IMAP does not provide an atomic delete-if-empty command, so
    /// Sift performs live `STATUS` + live `EXAMINE` + child-mailbox checks right
    /// before issuing `DELETE`.
    pub async fn delete_folder(&mut self, name: &str) -> Result<MailboxInfo> {
        let mailbox = require_non_empty_folder(name)?;
        // Reject known system/configured-trash/non-user mailboxes before touching the server.
        let provisional = MailboxInfo {
            name: mailbox.clone(),
            kind: classify_mailbox_with_context(
                self.config.profile,
                &mailbox,
                false,
                &self.config.safety.trash_folder,
            ),
            message_count: 0,
            unread_count: 0,
            special_use: Vec::new(),
        };
        validate_folder_delete_for_profile(
            self.config.profile,
            &provisional,
            &self.config.safety.trash_folder,
        )?;

        self.verify_and_delete_empty(&mailbox).await
    }

    /// Move all messages from `source` into `destination`, optionally deleting `source`
    /// only after confirming it has no remaining messages or child folders.
    ///
    /// Defaults to `dry_run = true` (per `Config::safety.dry_run_by_default`).
    /// Persistent batch undo-log recording lands in Step 2; if a multi-chunk move
    /// fails partway through, the returned error reports how many messages were
    /// already confirmed moved.
    pub async fn consolidate_folder(
        &mut self,
        request: &ConsolidateRequest,
    ) -> Result<ConsolidateReport> {
        let source = require_non_empty_folder(&request.source)?;
        let destination = require_non_empty_folder(&request.destination)?;
        validate_consolidate_with_trash(
            self.config.profile,
            &source,
            &destination,
            request.delete_source,
            &self.config.safety.trash_folder,
        )?;

        // Confirm both mailboxes exist and inspect special-use flags before doing anything.
        let src_status = self.backend.mailbox_status(&source).await?;
        let _dst_status = self.backend.mailbox_status(&destination).await?;
        if request.delete_source {
            // Check system/special-use + child folders even during dry_run so callers learn early.
            let provisional = MailboxInfo {
                message_count: 0,
                ..src_status.clone()
            };
            validate_folder_delete_for_profile(
                self.config.profile,
                &provisional,
                &self.config.safety.trash_folder,
            )?;
            let children = self.backend.list_children(&source).await?;
            if !children.is_empty() {
                return Err(Error::SafetyViolation {
                    target: source.clone(),
                    reason: format!(
                        "mailbox has {} subfolder(s) ({}); consolidate or remove children first",
                        children.len(),
                        children.join(", ")
                    ),
                });
            }
        }

        let listing = self.backend.list_uids(&source, "ALL").await?;
        let mut uids = listing.uids;
        let matched_count = uids.len();

        // Fetch up to 10 newest subjects for the preview/report.
        let sample_uids: Vec<u32> = uids
            .iter()
            .rev()
            .take(CONSOLIDATE_SAMPLE_SUBJECTS)
            .copied()
            .collect();
        let mut sample_headers = self.backend.fetch_headers(&source, &sample_uids).await?;
        sort_summaries(&mut sample_headers, true);
        let sample_subjects: Vec<String> = sample_headers
            .into_iter()
            .map(|h| h.subject)
            .filter(|s| !s.is_empty())
            .collect();

        let dry_run = request
            .dry_run
            .unwrap_or(self.config.safety.dry_run_by_default);

        if dry_run {
            return Ok(ConsolidateReport {
                source,
                destination,
                dry_run: true,
                matched_count,
                moved_count: 0,
                sample_subjects,
                source_deleted: false,
                remaining_in_source: src_status.message_count,
            });
        }

        uids.sort_unstable();
        let mut moved_count = 0usize;
        for chunk in chunk_uids(&uids, self.config.safety.batch_size) {
            match self
                .backend
                .move_uids(&source, &destination, &chunk, listing.uid_validity)
                .await
            {
                Ok(res) => moved_count += res.confirmed_count,
                Err(err) => {
                    return Err(Error::Imap {
                        operation: format!("consolidate '{source}' -> '{destination}'"),
                        detail: format!(
                            "aborted after moving {moved_count}/{matched_count} message(s): {err}"
                        ),
                    });
                }
            }
        }

        let after_status = self.backend.mailbox_status(&source).await?;
        let mut source_deleted = false;
        if request.delete_source {
            self.verify_and_delete_empty(&source).await?;
            source_deleted = true;
        }

        Ok(ConsolidateReport {
            source,
            destination,
            dry_run: false,
            matched_count,
            moved_count,
            sample_subjects,
            source_deleted,
            remaining_in_source: after_status.message_count,
        })
    }

    async fn verify_and_delete_empty(&mut self, mailbox: &str) -> Result<MailboxInfo> {
        let status = self.backend.mailbox_status(mailbox).await?;
        validate_folder_delete_for_profile(
            self.config.profile,
            &status,
            &self.config.safety.trash_folder,
        )?;

        let children = self.backend.list_children(mailbox).await?;
        if !children.is_empty() {
            return Err(Error::SafetyViolation {
                target: mailbox.to_owned(),
                reason: format!(
                    "mailbox has {} subfolder(s) ({}); remove or move subfolders first",
                    children.len(),
                    children.join(", ")
                ),
            });
        }

        let (exists, _) = self.backend.examine_mailbox(mailbox).await?;
        if exists > 0 {
            return Err(Error::SafetyViolation {
                target: mailbox.to_owned(),
                reason: format!(
                    "live EXAMINE reported {exists} message(s); refusing to delete non-empty mailbox"
                ),
            });
        }

        self.backend.delete_mailbox(&status.name).await?;
        Ok(status)
    }

    /// Close the underlying IMAP session cleanly.
    pub async fn logout(&mut self) -> Result<()> {
        self.backend.logout().await
    }
}

fn require_non_empty_folder(raw: &str) -> Result<String> {
    let trimmed = trim_mailbox_slashes(raw);
    if trimmed.is_empty() {
        return Err(Error::InvalidMailboxName {
            name: raw.to_owned(),
            reason: "mailbox name must not be empty".to_owned(),
        });
    }
    Ok(trimmed.to_owned())
}

fn clamp_limit(limit: usize) -> usize {
    if limit == 0 {
        50
    } else {
        limit.min(MAX_PAGE_LIMIT)
    }
}

fn sort_summaries(items: &mut [MessageSummary], newest_first: bool) {
    if newest_first {
        items.sort_by_key(|a| std::cmp::Reverse(a.uid));
    } else {
        items.sort_by_key(|a| a.uid);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use chrono::{TimeZone, Utc};

    use super::*;
    use crate::config::BackendProfile;
    use crate::mailbox::is_descendant_mailbox;
    use crate::types::{EmailAddress, MoveBatchResult, RawMessage, UidListing};

    struct FakeMessage {
        summary: MessageSummary,
        raw: Vec<u8>,
    }

    struct FakeBackend {
        profile: BackendProfile,
        trash_folder: String,
        mailboxes: BTreeMap<String, Vec<FakeMessage>>,
        special_use: BTreeMap<String, Vec<String>>,
        uid_validity: u32,
        bump_uid_validity_on_move: bool,
        move_batches: Vec<Vec<u32>>,
        fail_to_drain_one: bool,
    }

    impl FakeBackend {
        fn bridge_fixture() -> Self {
            let mut mailboxes = BTreeMap::new();
            mailboxes.insert(
                "INBOX".to_owned(),
                vec![
                    mk_msg(
                        1,
                        "news@shop.example.test",
                        "Promo 1",
                        10,
                        false,
                        false,
                        true,
                    ),
                    mk_msg(
                        2,
                        "news@shop.example.test",
                        "Promo 2",
                        12,
                        true,
                        false,
                        true,
                    ),
                    mk_msg(
                        3,
                        "billing@cloud.example.test",
                        "Receipt #99",
                        15,
                        false,
                        true,
                        false,
                    ),
                ],
            );
            mailboxes.insert("Trash".to_owned(), Vec::new());
            mailboxes.insert(
                "Folders/Old Receipts".to_owned(),
                vec![
                    mk_msg(
                        10,
                        "billing@cloud.example.test",
                        "Receipt #1",
                        1,
                        true,
                        true,
                        false,
                    ),
                    mk_msg(
                        11,
                        "billing@cloud.example.test",
                        "Receipt #2",
                        2,
                        true,
                        true,
                        false,
                    ),
                    mk_msg(
                        12,
                        "billing@cloud.example.test",
                        "Receipt #3",
                        3,
                        true,
                        true,
                        false,
                    ),
                ],
            );
            mailboxes.insert("Folders/Receipts".to_owned(), Vec::new());
            mailboxes.insert("Folders/Empty".to_owned(), Vec::new());
            mailboxes.insert("Folders/Parent".to_owned(), Vec::new());
            mailboxes.insert("Folders/Parent/Child".to_owned(), Vec::new());
            Self {
                profile: BackendProfile::ProtonBridge,
                trash_folder: "Trash".to_owned(),
                mailboxes,
                special_use: BTreeMap::new(),
                uid_validity: 42,
                bump_uid_validity_on_move: false,
                move_batches: Vec::new(),
                fail_to_drain_one: false,
            }
        }
    }

    fn mk_msg(
        uid: u32,
        from: &str,
        subject: &str,
        day: u32,
        seen: bool,
        has_att: bool,
        has_unsub: bool,
    ) -> FakeMessage {
        let raw = format!(
            "From: {from}\r\nTo: alice@example.test\r\nSubject: {subject}\r\nMessage-ID: <m-{uid}@example.test>\r\nDate: Tue, {day:02} Dec 2026 10:00:00 +0000\r\n\r\nBody for {subject}\r\n"
        );
        FakeMessage {
            summary: MessageSummary {
                uid,
                message_id: Some(format!("<m-{uid}@example.test>")),
                from: Some(EmailAddress::new(None, from)),
                to: vec![EmailAddress::new(None, "alice@example.test")],
                subject: subject.to_owned(),
                date: Some(Utc.with_ymd_and_hms(2026, 12, day, 10, 0, 0).unwrap()),
                size: raw.len() as u32,
                seen,
                flagged: false,
                answered: false,
                has_attachments: has_att,
                has_list_unsubscribe: has_unsub,
            },
            raw: raw.into_bytes(),
        }
    }

    impl ImapBackend for FakeBackend {
        async fn list_mailboxes(&mut self) -> Result<Vec<MailboxInfo>> {
            Ok(self
                .mailboxes
                .iter()
                .map(|(name, msgs)| {
                    let su = self.special_use.get(name).cloned().unwrap_or_default();
                    MailboxInfo {
                        name: name.clone(),
                        kind: classify_mailbox_with_context(
                            self.profile,
                            name,
                            !su.is_empty(),
                            &self.trash_folder,
                        ),
                        message_count: msgs.len() as u32,
                        unread_count: msgs.iter().filter(|m| !m.summary.seen).count() as u32,
                        special_use: su,
                    }
                })
                .collect())
        }

        async fn mailbox_status(&mut self, mailbox: &str) -> Result<MailboxInfo> {
            let msgs = self.mailboxes.get(mailbox).ok_or_else(|| Error::NotFound {
                target: mailbox.to_owned(),
                reason: "mailbox does not exist".to_owned(),
            })?;
            let su = self.special_use.get(mailbox).cloned().unwrap_or_default();
            Ok(MailboxInfo {
                name: mailbox.to_owned(),
                kind: classify_mailbox_with_context(
                    self.profile,
                    mailbox,
                    !su.is_empty(),
                    &self.trash_folder,
                ),
                message_count: msgs.len() as u32,
                unread_count: msgs.iter().filter(|m| !m.summary.seen).count() as u32,
                special_use: su,
            })
        }

        async fn list_children(&mut self, mailbox: &str) -> Result<Vec<String>> {
            Ok(self
                .mailboxes
                .keys()
                .filter(|k| is_descendant_mailbox(k, mailbox))
                .cloned()
                .collect())
        }

        async fn examine_mailbox(&mut self, mailbox: &str) -> Result<(u32, Option<u32>)> {
            let msgs = self.mailboxes.get(mailbox).ok_or_else(|| Error::NotFound {
                target: mailbox.to_owned(),
                reason: "mailbox does not exist".to_owned(),
            })?;
            Ok((msgs.len() as u32, Some(self.uid_validity)))
        }

        async fn create_mailbox(&mut self, mailbox: &str) -> Result<()> {
            if self.mailboxes.contains_key(mailbox) {
                return Err(Error::Imap {
                    operation: "create".to_owned(),
                    detail: format!("mailbox '{mailbox}' already exists"),
                });
            }
            self.mailboxes.insert(mailbox.to_owned(), Vec::new());
            Ok(())
        }

        async fn rename_mailbox(&mut self, from: &str, to: &str) -> Result<()> {
            let msgs = self.mailboxes.remove(from).ok_or_else(|| Error::NotFound {
                target: from.to_owned(),
                reason: "source mailbox does not exist".to_owned(),
            })?;
            self.mailboxes.insert(to.to_owned(), msgs);
            Ok(())
        }

        async fn delete_mailbox(&mut self, mailbox: &str) -> Result<()> {
            self.mailboxes
                .remove(mailbox)
                .ok_or_else(|| Error::NotFound {
                    target: mailbox.to_owned(),
                    reason: "mailbox does not exist".to_owned(),
                })?;
            Ok(())
        }

        async fn list_uids(&mut self, mailbox: &str, _criteria: &str) -> Result<UidListing> {
            let msgs = self.mailboxes.get(mailbox).ok_or_else(|| Error::NotFound {
                target: mailbox.to_owned(),
                reason: "mailbox does not exist".to_owned(),
            })?;
            let mut uids: Vec<u32> = msgs.iter().map(|m| m.summary.uid).collect();
            uids.sort_unstable();
            Ok(UidListing {
                uid_validity: Some(self.uid_validity),
                uids,
            })
        }

        async fn fetch_headers(
            &mut self,
            mailbox: &str,
            uids: &[u32],
        ) -> Result<Vec<MessageSummary>> {
            let msgs = self.mailboxes.get(mailbox).ok_or_else(|| Error::NotFound {
                target: mailbox.to_owned(),
                reason: "mailbox does not exist".to_owned(),
            })?;
            Ok(msgs
                .iter()
                .filter(|m| uids.contains(&m.summary.uid))
                .map(|m| m.summary.clone())
                .collect())
        }

        async fn fetch_raw_message(&mut self, mailbox: &str, uid: u32) -> Result<RawMessage> {
            let msgs = self.mailboxes.get(mailbox).ok_or_else(|| Error::NotFound {
                target: mailbox.to_owned(),
                reason: "mailbox does not exist".to_owned(),
            })?;
            let msg =
                msgs.iter()
                    .find(|m| m.summary.uid == uid)
                    .ok_or_else(|| Error::NotFound {
                        target: format!("{mailbox}#{uid}"),
                        reason: "UID not found".to_owned(),
                    })?;
            Ok(RawMessage {
                uid,
                flags: if msg.summary.seen {
                    vec!["\\Seen".to_owned()]
                } else {
                    Vec::new()
                },
                raw_bytes: msg.raw.clone(),
            })
        }

        async fn move_uids(
            &mut self,
            source: &str,
            destination: &str,
            uids: &[u32],
            expected_uid_validity: Option<u32>,
        ) -> Result<MoveBatchResult> {
            if self.bump_uid_validity_on_move {
                self.uid_validity += 1;
            }
            if let Some(exp) = expected_uid_validity {
                if exp != self.uid_validity {
                    return Err(Error::SafetyViolation {
                        target: source.to_owned(),
                        reason: "UIDVALIDITY changed".to_owned(),
                    });
                }
            }
            self.move_batches.push(uids.to_vec());
            let mut moved = Vec::new();
            let src = self
                .mailboxes
                .get_mut(source)
                .ok_or_else(|| Error::NotFound {
                    target: source.to_owned(),
                    reason: "source missing".to_owned(),
                })?;
            let mut remaining = Vec::new();
            for msg in src.drain(..) {
                if uids.contains(&msg.summary.uid)
                    && !(self.fail_to_drain_one && msg.summary.uid == 12)
                {
                    moved.push(msg);
                } else {
                    remaining.push(msg);
                }
            }
            *src = remaining;
            let count = moved.len();
            let dst = self
                .mailboxes
                .get_mut(destination)
                .ok_or_else(|| Error::NotFound {
                    target: destination.to_owned(),
                    reason: "destination missing".to_owned(),
                })?;
            dst.extend(moved);
            Ok(MoveBatchResult {
                confirmed_count: count,
            })
        }

        async fn logout(&mut self) -> Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn delete_folder_enforces_empty_non_system_and_no_subfolders() {
        let mut engine = MailEngine::new(Config::default(), FakeBackend::bridge_fixture()).unwrap();

        assert!(engine.delete_folder("INBOX").await.is_err());
        assert!(engine.delete_folder("Trash/").await.is_err());
        assert!(engine.delete_folder("Folders/Old Receipts").await.is_err());
        // Parent folder with child subfolder must not be deleted even when empty.
        let parent_err = engine.delete_folder("Folders/Parent").await.unwrap_err();
        assert!(parent_err.to_string().contains("subfolder"));

        let deleted = engine.delete_folder("Folders/Empty").await.unwrap();
        assert_eq!(deleted.name, "Folders/Empty");
        assert!(!engine.backend().mailboxes.contains_key("Folders/Empty"));
    }

    #[tokio::test]
    async fn protects_configured_trash_and_special_use_mailboxes() {
        let mut cfg = Config {
            profile: BackendProfile::GenericImap,
            ..Config::default()
        };
        cfg.safety.trash_folder = "MyBin".to_owned();

        let mut backend = FakeBackend::bridge_fixture();
        backend.profile = BackendProfile::GenericImap;
        backend.trash_folder = "MyBin".to_owned();
        backend.mailboxes.insert("MyBin".to_owned(), Vec::new());
        backend
            .mailboxes
            .insert("Papierkorb".to_owned(), Vec::new());
        backend
            .special_use
            .insert("Papierkorb".to_owned(), vec!["\\Trash".to_owned()]);

        let mut engine = MailEngine::new(cfg, backend).unwrap();
        assert!(engine.delete_folder("MyBin").await.is_err());
        assert!(engine.rename_folder("MyBin", "Other").await.is_err());
        assert!(engine.delete_folder("Papierkorb").await.is_err());
        assert!(engine.rename_folder("Papierkorb", "Other").await.is_err());
    }

    #[tokio::test]
    async fn consolidate_defaults_to_dry_run_then_chunks_and_deletes_when_empty() {
        let mut cfg = Config::default();
        cfg.safety.batch_size = 2;
        let mut engine = MailEngine::new(cfg, FakeBackend::bridge_fixture()).unwrap();

        let preview = engine
            .consolidate_folder(&ConsolidateRequest {
                source: "Folders/Old Receipts".to_owned(),
                destination: "Folders/Receipts".to_owned(),
                delete_source: true,
                dry_run: None,
            })
            .await
            .unwrap();
        assert!(preview.dry_run);
        assert_eq!(preview.matched_count, 3);
        assert_eq!(preview.moved_count, 0);
        assert!(!preview.source_deleted);
        assert_eq!(engine.backend().mailboxes["Folders/Old Receipts"].len(), 3);

        let executed = engine
            .consolidate_folder(&ConsolidateRequest {
                source: "Folders/Old Receipts".to_owned(),
                destination: "Folders/Receipts".to_owned(),
                delete_source: true,
                dry_run: Some(false),
            })
            .await
            .unwrap();
        assert!(!executed.dry_run);
        assert_eq!(executed.moved_count, 3);
        assert!(executed.source_deleted);
        assert_eq!(executed.remaining_in_source, 0);
        assert_eq!(engine.backend().move_batches, vec![vec![10, 11], vec![12]]);
        assert_eq!(engine.backend().mailboxes["Folders/Receipts"].len(), 3);
        assert!(!engine
            .backend()
            .mailboxes
            .contains_key("Folders/Old Receipts"));
    }

    #[tokio::test]
    async fn consolidate_aborts_on_uidvalidity_change_and_refuses_non_empty_delete() {
        let mut backend = FakeBackend::bridge_fixture();
        backend.bump_uid_validity_on_move = true;
        let mut engine = MailEngine::new(Config::default(), backend).unwrap();

        let err = engine
            .consolidate_folder(&ConsolidateRequest {
                source: "Folders/Old Receipts".to_owned(),
                destination: "Folders/Receipts".to_owned(),
                delete_source: false,
                dry_run: Some(false),
            })
            .await
            .unwrap_err();
        assert!(err.to_string().contains("UIDVALIDITY"));

        let mut backend2 = FakeBackend::bridge_fixture();
        backend2.fail_to_drain_one = true;
        let mut engine2 = MailEngine::new(Config::default(), backend2).unwrap();
        let err2 = engine2
            .consolidate_folder(&ConsolidateRequest {
                source: "Folders/Old Receipts".to_owned(),
                destination: "Folders/Receipts".to_owned(),
                delete_source: true,
                dry_run: Some(false),
            })
            .await
            .unwrap_err();
        assert!(err2.to_string().contains("still contains 1 message"));
        assert!(engine2
            .backend()
            .mailboxes
            .contains_key("Folders/Old Receipts"));
    }

    #[tokio::test]
    async fn sender_summary_and_search_work_over_fake_backend() {
        let mut engine = MailEngine::new(Config::default(), FakeBackend::bridge_fixture()).unwrap();
        let report = engine
            .sender_summary(&SenderSummaryRequest::new("INBOX"))
            .await
            .unwrap();
        assert_eq!(report.total_messages_scanned, 3);
        assert_eq!(report.senders[0].sender, "news@shop.example.test");
        assert_eq!(report.senders[0].message_count, 2);

        let mut query = SearchQuery::new("INBOX");
        query.has_attachments = Some(true);
        let page = engine.search_messages(&query).await.unwrap();
        assert_eq!(page.total_messages, 1);
        assert_eq!(page.uid_validity, Some(42));
        assert_eq!(page.messages[0].uid, 3);

        let detail = engine.read_message("INBOX", 3).await.unwrap();
        assert_eq!(detail.subject, "Receipt #99");
        assert!(detail.text_body.unwrap().contains("Body for Receipt #99"));
        assert!(detail.html_body.is_none());
    }
}
