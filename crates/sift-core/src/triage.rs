//! Header-only sender/domain aggregation, search filtering, MIME parsing,
//! and IMAP protocol formatting helpers.
//!
//! All functions in this module are pure (no network or disk I/O) so domain
//! rules can be tested deterministically and kept portable.

use std::collections::{BTreeMap, HashMap, HashSet};

use chrono::{DateTime, Days, NaiveDate, Utc};
use imap_proto::BodyStructure;
use mail_parser::{HeaderName, MessageParser, PartKind};

use crate::error::{Error, Result};
use crate::types::{
    AttachmentMeta, DomainStats, EmailAddress, MessageDetail, MessageSummary, SearchQuery,
    SenderStats, SenderSummaryReport,
};

/// Normalize a raw email address string to trimmed lowercase.
pub fn normalize_email(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

/// Canonicalize a `Message-ID` so summaries and parsed details always match
/// (`<id@host>` with angle brackets preserved).
pub fn normalize_message_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let inner = trimmed
        .strip_prefix('<')
        .and_then(|s| s.strip_suffix('>'))
        .unwrap_or(trimmed)
        .trim();
    if inner.is_empty() {
        return None;
    }
    Some(format!("<{inner}>"))
}

/// Extract the lowercase domain portion of an email address (or `"unknown"`).
pub fn extract_domain(email: &str) -> String {
    let normalized = normalize_email(email);
    normalized
        .rsplit_once('@')
        .map(|(_, d)| d.to_owned())
        .filter(|d| !d.is_empty())
        .unwrap_or_else(|| "unknown".to_owned())
}

/// Decode an RFC 2047 encoded header value (for example an IMAP `ENVELOPE`
/// subject or display name) into clean UTF-8 text.
pub fn decode_rfc2047(raw: &[u8]) -> String {
    if raw.is_empty() {
        return String::new();
    }
    if !raw.windows(2).any(|w| w == b"=?") {
        return String::from_utf8_lossy(raw).trim().to_owned();
    }

    let mut synthetic = Vec::with_capacity(raw.len() + 14);
    synthetic.extend_from_slice(b"Subject: ");
    synthetic.extend_from_slice(raw);
    synthetic.extend_from_slice(b"\r\n\r\n");

    if let Some(parsed) = MessageParser::new().parse_headers(&synthetic) {
        if let Some(subject) = parsed.subject() {
            return subject.trim().to_owned();
        }
    }
    String::from_utf8_lossy(raw).trim().to_owned()
}

/// Parse an RFC 5322 `Date` header string into UTC.
pub fn parse_rfc5322_date(raw: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc2822(raw.trim())
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

/// Extract a non-empty `List-Unsubscribe` header value from a fetched header block.
pub fn parse_list_unsubscribe_header(raw_header_block: &[u8]) -> Option<String> {
    if raw_header_block.is_empty() {
        return None;
    }
    let mut synthetic = Vec::with_capacity(raw_header_block.len() + 4);
    synthetic.extend_from_slice(raw_header_block);
    if !raw_header_block.ends_with(b"\r\n\r\n") {
        synthetic.extend_from_slice(b"\r\n\r\n");
    }
    if let Some(parsed) = MessageParser::new().parse_headers(&synthetic) {
        if let Some(hdr) = parsed.headers().get(HeaderName::ListUnsubscribe) {
            let text = String::from_utf8_lossy(hdr.raw_value()).trim().to_owned();
            if !text.is_empty() {
                return Some(text);
            }
        }
    }
    let raw_str = String::from_utf8_lossy(raw_header_block);
    for line in raw_str.lines() {
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("list-unsubscribe") {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_owned());
                }
            }
        }
    }
    None
}

/// Inspect an IMAP `BODYSTRUCTURE` tree to detect whether the message has attachments.
pub fn has_attachments_in_bodystructure(bs: &BodyStructure<'_>) -> bool {
    match bs {
        BodyStructure::Basic { common, .. } | BodyStructure::Text { common, .. } => {
            if is_attachment_disposition(common.disposition.as_ref()) {
                return true;
            }
            let is_text = common.ty.ty.eq_ignore_ascii_case("text");
            let is_inline = common
                .disposition
                .as_ref()
                .is_some_and(|d| d.ty.eq_ignore_ascii_case("inline"));
            if !is_text && !is_inline {
                let has_name_param = common.ty.params.as_ref().is_some_and(|params| {
                    params.iter().any(|(k, _)| k.eq_ignore_ascii_case("name"))
                });
                if has_name_param || common.ty.ty.eq_ignore_ascii_case("application") {
                    return true;
                }
            }
            false
        }
        BodyStructure::Message { common, body, .. } => {
            if is_attachment_disposition(common.disposition.as_ref()) {
                return true;
            }
            has_attachments_in_bodystructure(body)
        }
        BodyStructure::Multipart { common, bodies, .. } => {
            if is_attachment_disposition(common.disposition.as_ref()) {
                return true;
            }
            bodies.iter().any(has_attachments_in_bodystructure)
        }
    }
}

fn is_attachment_disposition(disp: Option<&imap_proto::ContentDisposition<'_>>) -> bool {
    let Some(disp) = disp else {
        return false;
    };
    if disp.ty.eq_ignore_ascii_case("attachment") {
        return true;
    }
    !disp.ty.eq_ignore_ascii_case("inline")
        && disp.params.as_ref().is_some_and(|params| {
            params
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("filename"))
        })
}

/// Parse a raw RFC 5322 message into a structured [`MessageDetail`].
pub fn parse_raw_message(uid: u32, flags: Vec<String>, raw: &[u8]) -> Result<MessageDetail> {
    let parsed = MessageParser::new()
        .parse(raw)
        .ok_or_else(|| Error::Parse {
            target: format!("message uid {uid}"),
            reason: "mail parser returned no message".to_owned(),
        })?;

    let from = collect_addresses(parsed.from());
    let to = collect_addresses(parsed.to());
    let cc = collect_addresses(parsed.cc());
    let subject = parsed.subject().unwrap_or_default().trim().to_owned();
    let message_id = parsed.message_id().and_then(normalize_message_id);

    let date = parsed
        .date()
        .and_then(|dt| DateTime::from_timestamp(dt.to_timestamp(), 0));

    let text_parts: Vec<String> = parsed.text_bodies().map(|s| s.into_owned()).collect();
    let text_body = if text_parts.is_empty() {
        None
    } else {
        Some(text_parts.join("\n"))
    };

    // Only collect genuine HTML parts so plain-text emails are not duplicated as synthesized HTML.
    let html_parts: Vec<String> = parsed
        .html_body()
        .filter(|part| matches!(part.kind(), PartKind::Html))
        .filter_map(|part| part.text().map(|s| s.into_owned()))
        .collect();
    let html_body = if html_parts.is_empty() {
        None
    } else {
        Some(html_parts.join("\n"))
    };

    let attachments = parsed
        .attachments()
        .map(|part| {
            let content_type = part
                .content_type()
                .map(|ct| match ct.subtype() {
                    Some(sub) => format!("{}/{}", ct.ctype(), sub),
                    None => ct.ctype().to_owned(),
                })
                .unwrap_or_else(|| "application/octet-stream".to_owned());
            AttachmentMeta {
                filename: part.attachment_name().map(str::to_owned),
                content_type,
                size: part.decoded_len(),
                is_inline: part.is_inline(),
            }
        })
        .collect();

    let list_unsubscribe = parsed
        .headers()
        .get(HeaderName::ListUnsubscribe)
        .map(|hdr| String::from_utf8_lossy(hdr.raw_value()).trim().to_owned())
        .filter(|v| !v.is_empty());

    Ok(MessageDetail {
        uid,
        message_id,
        from,
        to,
        cc,
        subject,
        date,
        flags,
        text_body,
        html_body,
        attachments,
        list_unsubscribe,
    })
}

fn collect_addresses(list: Option<mail_parser::AddressList<'_>>) -> Vec<EmailAddress> {
    let Some(list) = list else {
        return Vec::new();
    };
    list.mailboxes()
        .filter_map(|mb| {
            let addr = mb.address()?;
            Some(EmailAddress::new(mb.name().map(str::to_owned), addr))
        })
        .collect()
}

/// Aggregate a slice of header summaries into per-sender and per-domain rollups.
pub fn aggregate_senders(
    folder: &str,
    headers: &[MessageSummary],
    max_samples: usize,
    top_n: Option<usize>,
) -> SenderSummaryReport {
    struct SenderAcc {
        domain: String,
        display_name: Option<String>,
        message_count: usize,
        unread_count: usize,
        total_size_bytes: u64,
        attachment_message_count: usize,
        has_list_unsubscribe: bool,
        oldest_date: Option<DateTime<Utc>>,
        newest_date: Option<DateTime<Utc>>,
        samples: Vec<(Option<DateTime<Utc>>, u32, String)>,
    }

    let mut by_sender: HashMap<String, SenderAcc> = HashMap::new();

    for msg in headers {
        let (sender_key, domain, display_name) = match &msg.from {
            Some(from) if !from.address.is_empty() => (
                normalize_email(&from.address),
                from.domain().to_owned(),
                from.name.clone(),
            ),
            _ => ("unknown".to_owned(), "unknown".to_owned(), None),
        };

        let entry = by_sender.entry(sender_key).or_insert_with(|| SenderAcc {
            domain,
            display_name: None,
            message_count: 0,
            unread_count: 0,
            total_size_bytes: 0,
            attachment_message_count: 0,
            has_list_unsubscribe: false,
            oldest_date: None,
            newest_date: None,
            samples: Vec::new(),
        });

        entry.message_count += 1;
        if !msg.seen {
            entry.unread_count += 1;
        }
        entry.total_size_bytes += u64::from(msg.size);
        if msg.has_attachments {
            entry.attachment_message_count += 1;
        }
        if msg.has_list_unsubscribe {
            entry.has_list_unsubscribe = true;
        }
        if let Some(dt) = msg.date {
            entry.oldest_date = Some(entry.oldest_date.map_or(dt, |cur| cur.min(dt)));
            if entry.newest_date.is_none_or(|cur| dt >= cur) {
                entry.newest_date = Some(dt);
                if display_name.is_some() {
                    entry.display_name = display_name;
                }
            }
        } else if entry.display_name.is_none() && display_name.is_some() {
            entry.display_name = display_name;
        }
        entry.samples.push((msg.date, msg.uid, msg.subject.clone()));
    }

    let mut senders: Vec<SenderStats> = by_sender
        .into_iter()
        .map(|(sender, mut acc)| {
            acc.samples
                .sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

            let mut sample_subjects = Vec::new();
            let mut seen_subjects = HashSet::new();
            let mut sample_uids = Vec::new();

            for (_, uid, subject) in acc.samples {
                if sample_uids.len() < max_samples {
                    sample_uids.push(uid);
                }
                if sample_subjects.len() < max_samples
                    && !subject.is_empty()
                    && seen_subjects.insert(subject.clone())
                {
                    sample_subjects.push(subject);
                }
                if sample_uids.len() >= max_samples && sample_subjects.len() >= max_samples {
                    break;
                }
            }

            SenderStats {
                sender,
                domain: acc.domain,
                display_name: acc.display_name,
                message_count: acc.message_count,
                unread_count: acc.unread_count,
                total_size_bytes: acc.total_size_bytes,
                attachment_message_count: acc.attachment_message_count,
                has_list_unsubscribe: acc.has_list_unsubscribe,
                oldest_date: acc.oldest_date,
                newest_date: acc.newest_date,
                sample_subjects,
                sample_uids,
            }
        })
        .collect();

    senders.sort_by(|a, b| {
        b.message_count
            .cmp(&a.message_count)
            .then_with(|| a.sender.cmp(&b.sender))
    });

    struct DomainAcc {
        message_count: usize,
        unread_count: usize,
        total_size_bytes: u64,
        has_list_unsubscribe: bool,
        senders: Vec<(usize, String)>,
    }

    let mut by_domain: BTreeMap<String, DomainAcc> = BTreeMap::new();
    for s in &senders {
        let entry = by_domain
            .entry(s.domain.clone())
            .or_insert_with(|| DomainAcc {
                message_count: 0,
                unread_count: 0,
                total_size_bytes: 0,
                has_list_unsubscribe: false,
                senders: Vec::new(),
            });
        entry.message_count += s.message_count;
        entry.unread_count += s.unread_count;
        entry.total_size_bytes += s.total_size_bytes;
        entry.has_list_unsubscribe |= s.has_list_unsubscribe;
        entry.senders.push((s.message_count, s.sender.clone()));
    }

    let mut domains: Vec<DomainStats> = by_domain
        .into_iter()
        .map(|(domain, mut acc)| {
            acc.senders
                .sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
            let unique_senders = acc.senders.len();
            let top_senders = acc
                .senders
                .into_iter()
                .take(max_samples.max(1))
                .map(|(_, addr)| addr)
                .collect();
            DomainStats {
                domain,
                message_count: acc.message_count,
                unread_count: acc.unread_count,
                total_size_bytes: acc.total_size_bytes,
                unique_senders,
                has_list_unsubscribe: acc.has_list_unsubscribe,
                top_senders,
            }
        })
        .collect();

    domains.sort_by(|a, b| {
        b.message_count
            .cmp(&a.message_count)
            .then_with(|| a.domain.cmp(&b.domain))
    });

    if let Some(limit) = top_n {
        senders.truncate(limit);
        domains.truncate(limit);
    }

    SenderSummaryReport {
        folder: folder.to_owned(),
        total_messages_scanned: headers.len(),
        senders,
        domains,
    }
}

/// Filter header summaries according to [`SearchQuery`].
///
/// Runs client-side after lossless server-side IMAP `UID SEARCH` pre-filtering so
/// UTC date boundaries, RFC 2047 decoded headers, UTF-8 terms, attachment flags,
/// and `List-Unsubscribe` filters behave identically across all IMAP servers.
pub fn filter_messages(headers: &[MessageSummary], query: &SearchQuery) -> Vec<MessageSummary> {
    let from_needle = query
        .from
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase);
    let to_needle = query
        .to
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase);
    let subject_needle = query
        .subject
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase);

    headers
        .iter()
        .filter(|msg| {
            if let Some(needle) = &from_needle {
                let matched = msg.from.as_ref().is_some_and(|addr| {
                    addr.address.to_lowercase().contains(needle)
                        || addr
                            .name
                            .as_deref()
                            .is_some_and(|n| n.to_lowercase().contains(needle))
                });
                if !matched {
                    return false;
                }
            }
            if let Some(needle) = &to_needle {
                let matched = msg.to.iter().any(|addr| {
                    addr.address.to_lowercase().contains(needle)
                        || addr
                            .name
                            .as_deref()
                            .is_some_and(|n| n.to_lowercase().contains(needle))
                });
                if !matched {
                    return false;
                }
            }
            if let Some(needle) = &subject_needle {
                if !msg.subject.to_lowercase().contains(needle) {
                    return false;
                }
            }
            if let Some(since) = query.since {
                let Some(dt) = msg.date else {
                    return false;
                };
                if dt.date_naive() < since {
                    return false;
                }
            }
            if let Some(before) = query.before {
                let Some(dt) = msg.date else {
                    return false;
                };
                if dt.date_naive() >= before {
                    return false;
                }
            }
            if let Some(seen) = query.seen {
                if msg.seen != seen {
                    return false;
                }
            }
            if let Some(flagged) = query.flagged {
                if msg.flagged != flagged {
                    return false;
                }
            }
            if let Some(has_att) = query.has_attachments {
                if msg.has_attachments != has_att {
                    return false;
                }
            }
            if let Some(has_unsub) = query.has_list_unsubscribe {
                if msg.has_list_unsubscribe != has_unsub {
                    return false;
                }
            }
            true
        })
        .cloned()
        .collect()
}

/// Build an RFC 3501 `UID SEARCH` criteria string guaranteed to return a superset
/// of [`filter_messages`] matches.
///
/// - `SEEN`/`UNSEEN` and `FLAGGED`/`UNFLAGGED` are exact on the server.
/// - `SINCE`/`BEFORE` are widened by ±1 day so timezone offsets in `INTERNALDATE`
///   cannot cause false negatives before exact UTC filtering in [`filter_messages`].
/// - `FROM`/`TO`/`SUBJECT` are evaluated client-side on decoded headers so RFC 2047
///   encoded headers and quoted characters are never missed by raw server search.
pub fn build_imap_search_criteria(query: &SearchQuery) -> String {
    let mut terms = Vec::new();

    if let Some(since) = query.since {
        let widened = since.checked_sub_days(Days::new(1)).unwrap_or(since);
        terms.push(format!("SINCE {}", format_imap_date(widened)));
    }
    if let Some(before) = query.before {
        let widened = before.checked_add_days(Days::new(1)).unwrap_or(before);
        terms.push(format!("BEFORE {}", format_imap_date(widened)));
    }
    if let Some(seen) = query.seen {
        terms.push(if seen { "SEEN" } else { "UNSEEN" }.to_owned());
    }
    if let Some(flagged) = query.flagged {
        terms.push(if flagged { "FLAGGED" } else { "UNFLAGGED" }.to_owned());
    }

    if terms.is_empty() {
        "ALL".to_owned()
    } else {
        terms.join(" ")
    }
}

/// Format a [`NaiveDate`] as RFC 3501 `date-text` (for example `22-Dec-2026`).
pub fn format_imap_date(date: NaiveDate) -> String {
    date.format("%d-%b-%Y").to_string()
}

/// Format a slice of UIDs into a compact sorted RFC 3501 sequence set
/// (for example `[1, 2, 3, 7, 9, 10]` -> `"1:3,7,9:10"`).
pub fn format_uid_set(uids: &[u32]) -> String {
    if uids.is_empty() {
        return String::new();
    }
    let mut sorted: Vec<u32> = uids.to_vec();
    sorted.sort_unstable();
    sorted.dedup();

    let mut ranges = Vec::new();
    let mut start = sorted[0];
    let mut end = sorted[0];

    for &uid in &sorted[1..] {
        if uid == end.saturating_add(1) {
            end = uid;
        } else {
            push_uid_range(&mut ranges, start, end);
            start = uid;
            end = uid;
        }
    }
    push_uid_range(&mut ranges, start, end);
    ranges.join(",")
}

fn push_uid_range(ranges: &mut Vec<String>, start: u32, end: u32) {
    if start == end {
        ranges.push(start.to_string());
    } else {
        ranges.push(format!("{start}:{end}"));
    }
}

/// Split UIDs into fixed-size chunks (preserving order, deduplicated).
pub fn chunk_uids(uids: &[u32], batch_size: usize) -> Vec<Vec<u32>> {
    let size = batch_size.max(1);
    let mut seen = HashSet::new();
    let unique: Vec<u32> = uids.iter().copied().filter(|u| seen.insert(*u)).collect();
    unique.chunks(size).map(|c| c.to_vec()).collect()
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    fn sample_msg(
        uid: u32,
        from: &str,
        subject: &str,
        day: u32,
        seen: bool,
        has_att: bool,
        has_unsub: bool,
    ) -> MessageSummary {
        MessageSummary {
            uid,
            message_id: Some(format!("<msg-{uid}@example.test>")),
            from: Some(EmailAddress::new(None, from)),
            to: vec![EmailAddress::new(None, "alice@example.test")],
            subject: subject.to_owned(),
            date: Some(Utc.with_ymd_and_hms(2026, 12, day, 12, 0, 0).unwrap()),
            size: 1024,
            seen,
            flagged: false,
            answered: false,
            has_attachments: has_att,
            has_list_unsubscribe: has_unsub,
        }
    }

    #[test]
    fn aggregates_senders_and_domains_deterministically() {
        let msgs = vec![
            sample_msg(
                1,
                "News@Shop.Example.Test",
                "Sale 1",
                10,
                false,
                false,
                true,
            ),
            sample_msg(2, "news@shop.example.test", "Sale 2", 12, true, false, true),
            sample_msg(
                3,
                "orders@shop.example.test",
                "Receipt #1",
                15,
                true,
                true,
                false,
            ),
            sample_msg(
                4,
                "billing@cloud.example.test",
                "Invoice",
                18,
                false,
                true,
                false,
            ),
        ];

        let report = aggregate_senders("INBOX", &msgs, 3, None);
        assert_eq!(report.total_messages_scanned, 4);
        assert_eq!(report.senders.len(), 3);
        assert_eq!(report.senders[0].sender, "news@shop.example.test");
        assert_eq!(report.senders[0].message_count, 2);
        assert_eq!(report.senders[0].unread_count, 1);
        assert!(report.senders[0].has_list_unsubscribe);
        assert_eq!(report.senders[0].sample_subjects, vec!["Sale 2", "Sale 1"]);

        assert_eq!(report.domains.len(), 2);
        assert_eq!(report.domains[0].domain, "shop.example.test");
        assert_eq!(report.domains[0].message_count, 3);
        assert_eq!(report.domains[0].unique_senders, 2);
        assert!(report.domains[0].has_list_unsubscribe);
    }

    #[test]
    fn filters_messages_with_utf8_trimmed_terms_and_flags() {
        let msgs = vec![
            sample_msg(1, "cafe@example.test", "Reçu Café", 10, false, true, false),
            sample_msg(
                2,
                "news@example.test",
                "Weekly Digest",
                15,
                true,
                false,
                true,
            ),
        ];
        let mut q = SearchQuery::new("INBOX");
        q.subject = Some("  café  ".to_owned());
        q.has_attachments = Some(true);

        let matched = filter_messages(&msgs, &q);
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].uid, 1);
        assert_eq!(build_imap_search_criteria(&q), "ALL");
    }

    #[test]
    fn builds_lossless_superset_imap_search_criteria() {
        let mut q = SearchQuery::new("INBOX");
        q.from = Some("promo@example.test".to_owned());
        q.since = NaiveDate::from_ymd_opt(2026, 12, 2);
        q.before = NaiveDate::from_ymd_opt(2026, 12, 10);
        q.seen = Some(false);
        q.flagged = Some(true);

        // Dates are widened by ±1 day so server-local timezone dates never drop UTC matches.
        assert_eq!(
            build_imap_search_criteria(&q),
            "SINCE 01-Dec-2026 BEFORE 11-Dec-2026 UNSEEN FLAGGED"
        );
    }

    #[test]
    fn formats_compact_uid_sets_and_chunks() {
        assert_eq!(format_uid_set(&[5, 1, 2, 3, 9, 10, 2]), "1:3,5,9:10");
        assert_eq!(format_uid_set(&[]), "");
        assert_eq!(
            chunk_uids(&[1, 2, 3, 2, 4, 5], 2),
            vec![vec![1, 2], vec![3, 4], vec![5]]
        );
    }

    #[test]
    fn decodes_rfc2047_and_parses_mime_without_synthesizing_html() {
        assert_eq!(
            decode_rfc2047(b"=?UTF-8?Q?Receipt_=E2=82=AC10?="),
            "Receipt €10"
        );

        let raw = concat!(
            "From: Billing Team <billing@example.test>\r\n",
            "To: Alice <alice@example.test>\r\n",
            "Subject: =?UTF-8?Q?Invoice_#42_=E2=82=AC19?=\r\n",
            "Message-ID: <inv-42@example.test>\r\n",
            "Date: Tue, 22 Dec 2026 08:00:00 +0000\r\n",
            "List-Unsubscribe: <mailto:unsub@example.test>\r\n",
            "MIME-Version: 1.0\r\n",
            "Content-Type: multipart/mixed; boundary=\"bnd\"\r\n",
            "\r\n",
            "--bnd\r\n",
            "Content-Type: text/plain; charset=utf-8\r\n",
            "\r\n",
            "Hello Alice, your invoice is attached.\r\n",
            "--bnd\r\n",
            "Content-Type: application/pdf; name=\"invoice.pdf\"\r\n",
            "Content-Disposition: attachment; filename=\"invoice.pdf\"\r\n",
            "Content-Transfer-Encoding: base64\r\n",
            "\r\n",
            "JVBERi0xLjQK\r\n",
            "--bnd--\r\n",
        );

        let detail = parse_raw_message(42, vec!["\\Seen".to_owned()], raw.as_bytes()).unwrap();
        assert_eq!(detail.uid, 42);
        assert_eq!(detail.message_id.as_deref(), Some("<inv-42@example.test>"));
        assert_eq!(detail.subject, "Invoice #42 €19");
        assert_eq!(detail.from[0].address, "billing@example.test");
        assert_eq!(detail.from[0].name.as_deref(), Some("Billing Team"));
        assert!(detail
            .text_body
            .as_deref()
            .unwrap()
            .contains("invoice is attached"));
        assert!(detail.html_body.is_none());
        assert_eq!(detail.attachments.len(), 1);
        assert_eq!(
            detail.attachments[0].filename.as_deref(),
            Some("invoice.pdf")
        );
        assert_eq!(detail.attachments[0].content_type, "application/pdf");
        assert_eq!(
            detail.list_unsubscribe.as_deref(),
            Some("<mailto:unsub@example.test>")
        );
    }
}
