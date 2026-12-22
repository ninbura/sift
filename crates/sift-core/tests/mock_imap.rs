//! End-to-end integration tests exercising `AsyncImapClient` and `MailEngine`
//! against an in-process mock IMAP4rev1 + STARTTLS/ImplicitTLS server bound to
//! `127.0.0.1:0` with synthetic fixtures (never touches live mail).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::NaiveDate;
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, SanType};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sift_core::{
    AsyncImapClient, BackendProfile, Config, ConsolidateRequest, ImapBackend, ListMessagesRequest,
    MailEngine, MailboxKind, SearchQuery, Secret, SenderSummaryRequest, TlsMode,
};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

#[derive(Clone)]
struct MockMessage {
    uid: u32,
    from_name: Option<String>,
    from_local: String,
    from_host: String,
    to_local: String,
    to_host: String,
    subject_wire: String,
    internal_date: String,
    rfc5322_date: String,
    seen: bool,
    flagged: bool,
    has_attachment: bool,
    list_unsubscribe: Option<String>,
    raw_rfc5322: Vec<u8>,
}

struct MockMailbox {
    no_select: bool,
    special_use: Vec<String>,
    uid_validity: u32,
    messages: Vec<MockMessage>,
}

#[derive(Default)]
struct FaultFlags {
    bye_on_greeting: bool,
    stall_before_greeting: bool,
    reject_search_with_no: bool,
    drop_eof_on_search: bool,
    omit_status_messages: bool,
    inject_unsolicited_fetch: bool,
    no_move_capability: bool,
}

struct MockState {
    expected_user: String,
    expected_pass: String,
    mailboxes: BTreeMap<String, MockMailbox>,
    body_fetch_count: usize,
    login_attempts: usize,
    move_batches: Vec<(String, String, Vec<u32>)>,
    logged_out: bool,
    faults: FaultFlags,
}

#[derive(Clone)]
enum ServerTls {
    Plaintext,
    StartTls(TlsAcceptor),
    ImplicitTls(TlsAcceptor),
}

struct TestCert {
    cert_pem: String,
    acceptor: TlsAcceptor,
}

fn generate_localhost_cert(is_ca: bool) -> TestCert {
    let mut params = CertificateParams::new(vec!["localhost".to_owned()]).expect("cert params");
    params
        .subject_alt_names
        .push(SanType::IpAddress(std::net::IpAddr::V4(
            std::net::Ipv4Addr::LOCALHOST,
        )));
    if is_ca {
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    }
    let key_pair = KeyPair::generate().expect("generate key pair");
    let cert = params
        .self_signed(&key_pair)
        .expect("self-sign localhost cert");

    let cert_pem = cert.pem();
    let key_pem = key_pair.serialize_pem();

    let cert_der =
        CertificateDer::from_pem_slice(cert_pem.as_bytes()).expect("parse generated cert DER");
    let key_der =
        PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).expect("parse generated key DER");

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("configure TLS versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .expect("configure single cert");

    TestCert {
        cert_pem,
        acceptor: TlsAcceptor::from(Arc::new(server_cfg)),
    }
}

struct MockMsgSpec<'a> {
    uid: u32,
    from_name: Option<&'a str>,
    from_local: &'a str,
    from_host: &'a str,
    subject_wire: &'a str,
    subject_plain: &'a str,
    day: u32,
    seen: bool,
    flagged: bool,
    has_attachment: bool,
    list_unsubscribe: Option<&'a str>,
}

fn build_mock_message(spec: MockMsgSpec<'_>) -> MockMessage {
    let MockMsgSpec {
        uid,
        from_name,
        from_local,
        from_host,
        subject_wire,
        subject_plain,
        day,
        seen,
        flagged,
        has_attachment,
        list_unsubscribe,
    } = spec;
    let from_header = match from_name {
        Some(n) => format!("{n} <{from_local}@{from_host}>"),
        None => format!("{from_local}@{from_host}"),
    };
    let unsub_line = list_unsubscribe
        .map(|v| format!("List-Unsubscribe: {v}\r\n"))
        .unwrap_or_default();
    let raw = if has_attachment {
        format!(
            "From: {from_header}\r\n\
             To: alice@example.test\r\n\
             Subject: {subject_wire}\r\n\
             Message-ID: <msg-{uid}@example.test>\r\n\
             Date: Tue, {day:02} Dec 2026 09:00:00 +0000\r\n\
             {unsub_line}\
             MIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=\"sift-bnd\"\r\n\
             \r\n\
             --sift-bnd\r\n\
             Content-Type: text/plain; charset=utf-8\r\n\
             \r\n\
             Body text for {subject_plain}\r\n\
             --sift-bnd\r\n\
             Content-Type: application/pdf; name=\"doc-{uid}.pdf\"\r\n\
             Content-Disposition: attachment; filename=\"doc-{uid}.pdf\"\r\n\
             Content-Transfer-Encoding: base64\r\n\
             \r\n\
             JVBERi0xLjQK\r\n\
             --sift-bnd--\r\n"
        )
    } else {
        format!(
            "From: {from_header}\r\n\
             To: alice@example.test\r\n\
             Subject: {subject_wire}\r\n\
             Message-ID: <msg-{uid}@example.test>\r\n\
             Date: Tue, {day:02} Dec 2026 09:00:00 +0000\r\n\
             {unsub_line}\
             Content-Type: text/plain; charset=utf-8\r\n\
             \r\n\
             Body text for {subject_plain}\r\n"
        )
    };

    MockMessage {
        uid,
        from_name: from_name.map(str::to_owned),
        from_local: from_local.to_owned(),
        from_host: from_host.to_owned(),
        to_local: "alice".to_owned(),
        to_host: "example.test".to_owned(),
        subject_wire: subject_wire.to_owned(),
        internal_date: format!("{day:02}-Dec-2026 09:00:00 +0000"),
        rfc5322_date: format!("Tue, {day:02} Dec 2026 09:00:00 +0000"),
        seen,
        flagged,
        has_attachment,
        list_unsubscribe: list_unsubscribe.map(str::to_owned),
        raw_rfc5322: raw.into_bytes(),
    }
}

fn mb(no_select: bool, special_use: &[&str], messages: Vec<MockMessage>) -> MockMailbox {
    MockMailbox {
        no_select,
        special_use: special_use.iter().map(|s| (*s).to_owned()).collect(),
        uid_validity: 1001,
        messages,
    }
}

fn build_bridge_state() -> MockState {
    let mut mailboxes = BTreeMap::new();

    mailboxes.insert("Folders".to_owned(), mb(true, &[], Vec::new()));
    mailboxes.insert("Labels".to_owned(), mb(true, &[], Vec::new()));

    let mut inbox_msgs = Vec::new();
    for i in 1..=10 {
        let subj = format!("Daily Deal #{i}");
        inbox_msgs.push(build_mock_message(MockMsgSpec {
            uid: i,
            from_name: Some("Shop Deals"),
            from_local: "deals",
            from_host: "shop.example.test",
            subject_wire: &subj,
            subject_plain: &subj,
            day: i,
            seen: i % 2 == 0,
            flagged: false,
            has_attachment: false,
            list_unsubscribe: Some("<mailto:unsub@shop.example.test>"),
        }));
    }
    for i in 11..=15 {
        let subj = format!("Alert #{i}");
        inbox_msgs.push(build_mock_message(MockMsgSpec {
            uid: i,
            from_name: Some("Shop Alerts"),
            from_local: "alerts",
            from_host: "shop.example.test",
            subject_wire: &subj,
            subject_plain: &subj,
            day: i,
            seen: false,
            flagged: false,
            has_attachment: false,
            list_unsubscribe: Some("<https://shop.example.test/unsub>"),
        }));
    }
    inbox_msgs.push(build_mock_message(MockMsgSpec {
        uid: 16,
        from_name: Some("Cloud Billing"),
        from_local: "billing",
        from_host: "cloud.example.test",
        subject_wire: "=?UTF-8?Q?Re=C3=A7u_Caf=C3=A9_#16?=",
        subject_plain: "Reçu Café #16",
        day: 16,
        seen: false,
        flagged: true,
        has_attachment: true,
        list_unsubscribe: None,
    }));
    inbox_msgs.push(build_mock_message(MockMsgSpec {
        uid: 17,
        from_name: Some("Cloud Billing"),
        from_local: "billing",
        from_host: "cloud.example.test",
        subject_wire: r#"Offer "50%" #17"#,
        subject_plain: r#"Offer "50%" #17"#,
        day: 17,
        seen: true,
        flagged: false,
        has_attachment: true,
        list_unsubscribe: None,
    }));

    mailboxes.insert("INBOX".to_owned(), mb(false, &[], inbox_msgs));
    mailboxes.insert("Trash".to_owned(), mb(false, &["\\Trash"], Vec::new()));
    mailboxes.insert(
        "Folders/Software Keys".to_owned(),
        mb(
            false,
            &[],
            vec![
                build_mock_message(MockMsgSpec {
                    uid: 101,
                    from_name: Some("Vendor"),
                    from_local: "keys",
                    from_host: "vendor.example.test",
                    subject_wire: "License Key A",
                    subject_plain: "License Key A",
                    day: 1,
                    seen: true,
                    flagged: true,
                    has_attachment: false,
                    list_unsubscribe: None,
                }),
                build_mock_message(MockMsgSpec {
                    uid: 102,
                    from_name: Some("Vendor"),
                    from_local: "keys",
                    from_host: "vendor.example.test",
                    subject_wire: "License Key B",
                    subject_plain: "License Key B",
                    day: 2,
                    seen: true,
                    flagged: false,
                    has_attachment: false,
                    list_unsubscribe: None,
                }),
                build_mock_message(MockMsgSpec {
                    uid: 103,
                    from_name: Some("Vendor"),
                    from_local: "keys",
                    from_host: "vendor.example.test",
                    subject_wire: "License Key C",
                    subject_plain: "License Key C",
                    day: 3,
                    seen: false,
                    flagged: false,
                    has_attachment: false,
                    list_unsubscribe: None,
                }),
            ],
        ),
    );
    // Folder with embedded quotes in its name to verify STATUS/DELETE quoting safety.
    mailboxes.insert(
        r#"Folders/Quoted "Keep""#.to_owned(),
        mb(
            false,
            &[],
            vec![build_mock_message(MockMsgSpec {
                uid: 201,
                from_name: Some("Keeper"),
                from_local: "keep",
                from_host: "example.test",
                subject_wire: "Important Doc",
                subject_plain: "Important Doc",
                day: 5,
                seen: false,
                flagged: false,
                has_attachment: false,
                list_unsubscribe: None,
            })],
        ),
    );
    mailboxes.insert("Folders/Receipts".to_owned(), mb(false, &[], Vec::new()));
    mailboxes.insert(
        "Folders/Empty Legacy".to_owned(),
        mb(false, &[], Vec::new()),
    );
    mailboxes.insert("Labels/Urgent".to_owned(), mb(false, &[], Vec::new()));

    MockState {
        expected_user: "alice@example.test".to_owned(),
        expected_pass: "mock-bridge-secret".to_owned(),
        mailboxes,
        body_fetch_count: 0,
        login_attempts: 0,
        move_batches: Vec::new(),
        logged_out: false,
        faults: FaultFlags::default(),
    }
}

async fn spawn_mock_imap(
    state: Arc<Mutex<MockState>>,
    tls: ServerTls,
) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock IMAP listener");
    let port = listener.local_addr().expect("local addr").port();

    let handle = tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            let _ = stream.set_nodelay(true);
            match tls {
                ServerTls::Plaintext => {
                    let _ = run_session(stream, state, None, true).await;
                }
                ServerTls::ImplicitTls(acceptor) => {
                    if let Ok(tls_stream) = acceptor.accept(stream).await {
                        let _ = run_session(tls_stream, state, None, true).await;
                    }
                }
                ServerTls::StartTls(acceptor) => {
                    if let Ok(Some(upgraded_tcp)) =
                        run_session(stream, Arc::clone(&state), Some(acceptor.clone()), true).await
                    {
                        if let Ok(tls_stream) = acceptor.accept(upgraded_tcp).await {
                            let _ = run_session(tls_stream, state, None, false).await;
                        }
                    }
                }
            }
        }
    });

    (port, handle)
}

async fn run_session<S>(
    stream: S,
    state: Arc<Mutex<MockState>>,
    starttls: Option<TlsAcceptor>,
    send_greeting: bool,
) -> std::io::Result<Option<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut reader = BufReader::new(stream);
    if send_greeting {
        let (stall, bye, no_move) = {
            let st = state.lock().unwrap();
            (
                st.faults.stall_before_greeting,
                st.faults.bye_on_greeting,
                st.faults.no_move_capability,
            )
        };
        if stall {
            tokio::time::sleep(Duration::from_secs(5)).await;
            return Ok(None);
        }
        if bye {
            write_line(reader.get_mut(), "* BYE Server unavailable").await?;
            return Ok(None);
        }
        let move_cap = if no_move { "" } else { " MOVE" };
        write_line(
            reader.get_mut(),
            &format!("* OK [CAPABILITY IMAP4rev1 STARTTLS{move_cap}] Mock IMAP ready"),
        )
        .await?;
    }

    let mut authed = false;
    let mut selected_mailbox: Option<(String, bool)> = None; // (name, read_write)
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            return Ok(None);
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let Some((tag, rest)) = trimmed.split_once(' ') else {
            continue;
        };
        let rest_upper = rest.to_ascii_uppercase();

        if rest_upper == "STARTTLS" {
            if starttls.is_some() {
                write_line(
                    reader.get_mut(),
                    &format!("{tag} OK Begin TLS negotiation now"),
                )
                .await?;
                return Ok(Some(reader.into_inner()));
            } else {
                write_line(reader.get_mut(), &format!("{tag} BAD STARTTLS unavailable")).await?;
                continue;
            }
        }

        if rest_upper == "CAPABILITY" {
            let no_move = state.lock().unwrap().faults.no_move_capability;
            let move_cap = if no_move { "" } else { " MOVE" };
            write_line(
                reader.get_mut(),
                &format!("* CAPABILITY IMAP4rev1 STARTTLS{move_cap}"),
            )
            .await?;
            write_line(reader.get_mut(), &format!("{tag} OK CAPABILITY completed")).await?;
            continue;
        }

        if rest_upper == "NOOP" {
            write_line(reader.get_mut(), &format!("{tag} OK NOOP completed")).await?;
            continue;
        }

        if rest_upper == "LOGOUT" {
            state.lock().unwrap().logged_out = true;
            write_line(reader.get_mut(), "* BYE Mock IMAP logging out").await?;
            write_line(reader.get_mut(), &format!("{tag} OK LOGOUT completed")).await?;
            return Ok(None);
        }

        if rest_upper.starts_with("LOGIN ") {
            let args = parse_imap_tokens(&rest[6..]);
            let ok = {
                let mut st = state.lock().unwrap();
                st.login_attempts += 1;
                args.len() == 2 && args[0] == st.expected_user && args[1] == st.expected_pass
            };
            if ok {
                authed = true;
                write_line(reader.get_mut(), &format!("{tag} OK LOGIN completed")).await?;
            } else {
                write_line(reader.get_mut(), &format!("{tag} NO Authentication failed")).await?;
            }
            continue;
        }

        if !authed {
            write_line(reader.get_mut(), &format!("{tag} NO Must LOGIN first")).await?;
            continue;
        }

        if rest_upper.starts_with("LIST ") {
            let args = parse_imap_tokens(&rest[5..]);
            let pattern = args.get(1).map(String::as_str).unwrap_or("*");
            let lines: Vec<String> = {
                let st = state.lock().unwrap();
                st.mailboxes
                    .iter()
                    .filter(|(name, _)| pattern == "*" || name.eq_ignore_ascii_case(pattern))
                    .map(|(name, mb)| {
                        let mut attrs: Vec<String> = Vec::new();
                        if mb.no_select {
                            attrs.push("\\Noselect".to_owned());
                            attrs.push("\\HasChildren".to_owned());
                        } else {
                            attrs.push("\\HasNoChildren".to_owned());
                        }
                        attrs.extend(mb.special_use.iter().cloned());
                        format!("* LIST ({}) \"/\" {}", attrs.join(" "), quote_imap(name))
                    })
                    .collect()
            };
            for l in lines {
                write_line(reader.get_mut(), &l).await?;
            }
            write_line(reader.get_mut(), &format!("{tag} OK LIST completed")).await?;
        } else if rest_upper.starts_with("STATUS ") {
            let args = parse_imap_tokens(&rest[7..]);
            let mbox = args.first().cloned().unwrap_or_default();
            let (omit, result) = {
                let st = state.lock().unwrap();
                let res = st.mailboxes.get(&mbox).and_then(|mb| {
                    if mb.no_select {
                        None
                    } else {
                        let total = mb.messages.len();
                        let unseen = mb.messages.iter().filter(|m| !m.seen).count();
                        Some((total, unseen))
                    }
                });
                (st.faults.omit_status_messages, res)
            };
            match result {
                Some((total, unseen)) => {
                    if !omit {
                        write_line(
                            reader.get_mut(),
                            &format!(
                                "* STATUS {} (MESSAGES {total} UNSEEN {unseen})",
                                quote_imap(&mbox)
                            ),
                        )
                        .await?;
                    }
                    write_line(reader.get_mut(), &format!("{tag} OK STATUS completed")).await?;
                }
                None => {
                    write_line(
                        reader.get_mut(),
                        &format!("{tag} NO Mailbox does not exist"),
                    )
                    .await?;
                }
            }
        } else if rest_upper.starts_with("CREATE ") {
            let args = parse_imap_tokens(&rest[7..]);
            let name = args.first().cloned().unwrap_or_default();
            let created = {
                let mut st = state.lock().unwrap();
                if let std::collections::btree_map::Entry::Vacant(e) = st.mailboxes.entry(name) {
                    e.insert(mb(false, &[], Vec::new()));
                    true
                } else {
                    false
                }
            };
            if created {
                write_line(reader.get_mut(), &format!("{tag} OK CREATE completed")).await?;
            } else {
                write_line(
                    reader.get_mut(),
                    &format!("{tag} NO Mailbox already exists"),
                )
                .await?;
            }
        } else if rest_upper.starts_with("RENAME ") {
            let args = parse_imap_tokens(&rest[7..]);
            let ok = if args.len() == 2 {
                let mut st = state.lock().unwrap();
                if !st.mailboxes.contains_key(&args[1]) {
                    if let Some(mb) = st.mailboxes.remove(&args[0]) {
                        st.mailboxes.insert(args[1].clone(), mb);
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            } else {
                false
            };
            if ok {
                write_line(reader.get_mut(), &format!("{tag} OK RENAME completed")).await?;
            } else {
                write_line(reader.get_mut(), &format!("{tag} NO RENAME failed")).await?;
            }
        } else if rest_upper.starts_with("DELETE ") {
            let args = parse_imap_tokens(&rest[7..]);
            let name = args.first().cloned().unwrap_or_default();
            let deleting_selected = selected_mailbox
                .as_ref()
                .is_some_and(|(sel, _)| sel.eq_ignore_ascii_case(&name));
            let deleted = state.lock().unwrap().mailboxes.remove(&name).is_some();
            if deleted {
                write_line(reader.get_mut(), &format!("{tag} OK DELETE completed")).await?;
                if deleting_selected {
                    // Model Proton Bridge (gluon) disconnecting when the selected mailbox is deleted.
                    write_line(
                        reader.get_mut(),
                        "* BYE Mailbox was deleted, have to disconnect",
                    )
                    .await?;
                    return Ok(None);
                }
            } else {
                write_line(
                    reader.get_mut(),
                    &format!("{tag} NO Mailbox does not exist"),
                )
                .await?;
            }
        } else if rest_upper.starts_with("EXAMINE ") || rest_upper.starts_with("SELECT ") {
            let is_examine = rest_upper.starts_with("EXAMINE ");
            let arg_str = if is_examine { &rest[8..] } else { &rest[7..] };
            let args = parse_imap_tokens(arg_str);
            let mbox = args.first().cloned().unwrap_or_default();
            let info = {
                let st = state.lock().unwrap();
                st.mailboxes
                    .get(&mbox)
                    .filter(|mb| !mb.no_select)
                    .map(|mb| (mb.messages.len(), mb.uid_validity))
            };
            match info {
                Some((n, uidv)) => {
                    selected_mailbox = Some((mbox, !is_examine));
                    write_line(reader.get_mut(), &format!("* {n} EXISTS")).await?;
                    write_line(reader.get_mut(), "* 0 RECENT").await?;
                    write_line(
                        reader.get_mut(),
                        &format!("* OK [UIDVALIDITY {uidv}] UIDs valid"),
                    )
                    .await?;
                    let mode = if is_examine {
                        "READ-ONLY"
                    } else {
                        "READ-WRITE"
                    };
                    write_line(reader.get_mut(), &format!("{tag} OK [{mode}] completed")).await?;
                }
                None => {
                    write_line(reader.get_mut(), &format!("{tag} NO Mailbox not found")).await?;
                }
            }
        } else if rest_upper.starts_with("UID SEARCH ") {
            let (reject_no, drop_eof) = {
                let st = state.lock().unwrap();
                (
                    st.faults.reject_search_with_no,
                    st.faults.drop_eof_on_search,
                )
            };
            if drop_eof {
                return Ok(None);
            }
            if reject_no {
                write_line(reader.get_mut(), &format!("{tag} NO Rate limit exceeded")).await?;
                continue;
            }
            let criteria = rest[11..].trim();
            let mbox = selected_mailbox
                .as_ref()
                .map(|(m, _)| m.clone())
                .unwrap_or_default();
            let uids: Vec<u32> = {
                let st = state.lock().unwrap();
                st.mailboxes
                    .get(&mbox)
                    .map(|mb| {
                        mb.messages
                            .iter()
                            .filter(|m| matches_search_criteria(m, criteria))
                            .map(|m| m.uid)
                            .collect()
                    })
                    .unwrap_or_default()
            };
            let uid_line = if uids.is_empty() {
                "* SEARCH".to_owned()
            } else {
                let joined: Vec<String> = uids.iter().map(u32::to_string).collect();
                format!("* SEARCH {}", joined.join(" "))
            };
            write_line(reader.get_mut(), &uid_line).await?;
            write_line(reader.get_mut(), &format!("{tag} OK UID SEARCH completed")).await?;
        } else if rest_upper.starts_with("UID FETCH ") {
            let after = rest[10..].trim();
            let Some((uid_set_str, query_str)) = after.split_once(' ') else {
                write_line(reader.get_mut(), &format!("{tag} BAD Malformed UID FETCH")).await?;
                continue;
            };
            let requested_uids = parse_uid_set(uid_set_str);
            let is_peek = query_str.contains("BODY.PEEK");
            let is_full_body = query_str.contains("BODY.PEEK[]") || query_str.contains("BODY[]");
            let (mbox, read_write) = selected_mailbox
                .clone()
                .unwrap_or_else(|| (String::new(), false));

            let (inject_unsolicited, matched): (bool, Vec<(usize, MockMessage)>) = {
                let mut st = state.lock().unwrap();
                if is_full_body {
                    st.body_fetch_count += 1;
                }
                let inject = st.faults.inject_unsolicited_fetch;
                let items = st
                    .mailboxes
                    .get_mut(&mbox)
                    .map(|mb| {
                        mb.messages
                            .iter_mut()
                            .enumerate()
                            .filter(|(_, m)| requested_uids.contains(&m.uid))
                            .map(|(idx, m)| {
                                // Model RFC 3501: non-PEEK BODY[] in SELECT mode sets \Seen.
                                if is_full_body && !is_peek && read_write {
                                    m.seen = true;
                                }
                                (idx + 1, m.clone())
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                (inject, items)
            };

            if inject_unsolicited {
                // Inject an unsolicited flag-only update for an unrelated UID and a requested UID.
                write_line(reader.get_mut(), "* 1 FETCH (UID 9999 FLAGS (\\Seen))").await?;
                if let Some((seq, first)) = matched.first() {
                    write_line(
                        reader.get_mut(),
                        &format!("* {seq} FETCH (UID {} FLAGS (\\Flagged))", first.uid),
                    )
                    .await?;
                }
            }

            for (seq, msg) in matched {
                let flags = format_flags(&msg);
                if is_full_body {
                    let prefix = format!(
                        "* {seq} FETCH (UID {} FLAGS ({flags}) BODY[] {{{}}}\r\n",
                        msg.uid,
                        msg.raw_rfc5322.len()
                    );
                    reader.get_mut().write_all(prefix.as_bytes()).await?;
                    reader.get_mut().write_all(&msg.raw_rfc5322).await?;
                    reader.get_mut().write_all(b")\r\n").await?;
                } else {
                    let env = format_envelope(&msg);
                    let bs = format_bodystructure(&msg);
                    let hdr_bytes = msg
                        .list_unsubscribe
                        .as_deref()
                        .map(|v| format!("List-Unsubscribe: {v}\r\n\r\n"))
                        .unwrap_or_else(|| "\r\n".to_owned());
                    let prefix = format!(
                        "* {seq} FETCH (UID {} FLAGS ({flags}) INTERNALDATE \"{}\" RFC822.SIZE {} ENVELOPE {env} BODYSTRUCTURE {bs} BODY[HEADER.FIELDS (LIST-UNSUBSCRIBE)] {{{}}}\r\n",
                        msg.uid,
                        msg.internal_date,
                        msg.raw_rfc5322.len(),
                        hdr_bytes.len()
                    );
                    reader.get_mut().write_all(prefix.as_bytes()).await?;
                    reader.get_mut().write_all(hdr_bytes.as_bytes()).await?;
                    reader.get_mut().write_all(b")\r\n").await?;
                }
            }
            write_line(reader.get_mut(), &format!("{tag} OK UID FETCH completed")).await?;
        } else if rest_upper.starts_with("UID MOVE ") {
            let after = rest[9..].trim();
            let Some((uid_set_str, dst_raw)) = after.split_once(' ') else {
                write_line(reader.get_mut(), &format!("{tag} BAD Malformed UID MOVE")).await?;
                continue;
            };
            let uids = parse_uid_set(uid_set_str);
            let dst = parse_imap_tokens(dst_raw)
                .into_iter()
                .next()
                .unwrap_or_default();
            let src = selected_mailbox
                .as_ref()
                .map(|(m, _)| m.clone())
                .unwrap_or_default();

            let moved_uids = {
                let mut st = state.lock().unwrap();
                st.move_batches
                    .push((src.clone(), dst.clone(), uids.clone()));
                if st.mailboxes.contains_key(&src) && st.mailboxes.contains_key(&dst) {
                    let mut moving = Vec::new();
                    if let Some(src_mb) = st.mailboxes.get_mut(&src) {
                        let mut kept = Vec::new();
                        for m in src_mb.messages.drain(..) {
                            if uids.contains(&m.uid) {
                                moving.push(m);
                            } else {
                                kept.push(m);
                            }
                        }
                        src_mb.messages = kept;
                    }
                    let moved_ids: Vec<u32> = moving.iter().map(|m| m.uid).collect();
                    if let Some(dst_mb) = st.mailboxes.get_mut(&dst) {
                        dst_mb.messages.extend(moving);
                    }
                    Some(moved_ids)
                } else {
                    None
                }
            };
            match moved_uids {
                Some(ids) => {
                    if !ids.is_empty() {
                        let list = ids.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
                        write_line(
                            reader.get_mut(),
                            &format!("* OK [COPYUID 1001 {list} {list}] Moved"),
                        )
                        .await?;
                    }
                    write_line(reader.get_mut(), &format!("{tag} OK UID MOVE completed")).await?;
                }
                None => {
                    write_line(reader.get_mut(), &format!("{tag} NO UID MOVE failed")).await?;
                }
            }
        } else {
            write_line(
                reader.get_mut(),
                &format!("{tag} BAD Unsupported command: {rest}"),
            )
            .await?;
        }
    }
}

async fn write_line<W: AsyncWrite + Unpin>(w: &mut W, line: &str) -> std::io::Result<()> {
    w.write_all(line.as_bytes()).await?;
    w.write_all(b"\r\n").await?;
    w.flush().await
}

fn quote_imap(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', r"\\").replace('"', r#"\""#))
}

fn format_flags(msg: &MockMessage) -> String {
    let mut flags = Vec::new();
    if msg.seen {
        flags.push("\\Seen");
    }
    if msg.flagged {
        flags.push("\\Flagged");
    }
    flags.join(" ")
}

fn format_envelope(msg: &MockMessage) -> String {
    let from_name = msg
        .from_name
        .as_deref()
        .map(quote_imap)
        .unwrap_or_else(|| "NIL".to_owned());
    format!(
        "({date} {subj} (({from_name} NIL {fl} {fh})) NIL NIL ((NIL NIL {tl} {th})) NIL NIL NIL {mid})",
        date = quote_imap(&msg.rfc5322_date),
        subj = quote_imap(&msg.subject_wire),
        fl = quote_imap(&msg.from_local),
        fh = quote_imap(&msg.from_host),
        tl = quote_imap(&msg.to_local),
        th = quote_imap(&msg.to_host),
        mid = quote_imap(&format!("<msg-{}@example.test>", msg.uid)),
    )
}

fn format_bodystructure(msg: &MockMessage) -> String {
    if msg.has_attachment {
        format!(
            "((\"TEXT\" \"PLAIN\" (\"CHARSET\" \"utf-8\") NIL NIL \"7BIT\" 40 2)\
             (\"APPLICATION\" \"PDF\" (\"NAME\" \"doc-{0}.pdf\") NIL NIL \"BASE64\" 128 NIL \
             (\"ATTACHMENT\" (\"FILENAME\" \"doc-{0}.pdf\"))) \"MIXED\")",
            msg.uid
        )
    } else {
        "(\"TEXT\" \"PLAIN\" (\"CHARSET\" \"utf-8\") NIL NIL \"7BIT\" 40 2)".to_owned()
    }
}

fn parse_imap_tokens(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut chars = input.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_ascii_whitespace() {
            chars.next();
            continue;
        }
        if c == '"' {
            chars.next();
            let mut val = String::new();
            while let Some(ch) = chars.next() {
                if ch == '\\' {
                    if let Some(esc) = chars.next() {
                        val.push(esc);
                    }
                } else if ch == '"' {
                    break;
                } else {
                    val.push(ch);
                }
            }
            tokens.push(val);
        } else {
            let mut val = String::new();
            while let Some(&ch) = chars.peek() {
                if ch.is_ascii_whitespace() {
                    break;
                }
                val.push(ch);
                chars.next();
            }
            tokens.push(val);
        }
    }
    tokens
}

fn parse_uid_set(spec: &str) -> Vec<u32> {
    let mut out = Vec::new();
    for part in spec.split(',') {
        if let Some((a, b)) = part.split_once(':') {
            if let (Ok(start), Ok(end)) = (a.parse::<u32>(), b.parse::<u32>()) {
                out.extend(start..=end);
            }
        } else if let Ok(uid) = part.parse::<u32>() {
            out.push(uid);
        }
    }
    out
}

fn matches_search_criteria(msg: &MockMessage, criteria: &str) -> bool {
    let tokens = parse_imap_tokens(criteria);
    let mut i = 0;
    while i < tokens.len() {
        match tokens[i].to_ascii_uppercase().as_str() {
            "ALL" => {}
            "SEEN" => {
                if !msg.seen {
                    return false;
                }
            }
            "UNSEEN" => {
                if msg.seen {
                    return false;
                }
            }
            "FLAGGED" => {
                if !msg.flagged {
                    return false;
                }
            }
            "UNFLAGGED" => {
                if msg.flagged {
                    return false;
                }
            }
            "SINCE" => {
                i += 1;
                if let Some(date_str) = tokens.get(i) {
                    if let (Ok(since), Ok(msg_date)) = (
                        NaiveDate::parse_from_str(date_str, "%d-%b-%Y"),
                        NaiveDate::parse_from_str(&msg.internal_date[..11], "%d-%b-%Y"),
                    ) {
                        if msg_date < since {
                            return false;
                        }
                    }
                }
            }
            "BEFORE" => {
                i += 1;
                if let Some(date_str) = tokens.get(i) {
                    if let (Ok(before), Ok(msg_date)) = (
                        NaiveDate::parse_from_str(date_str, "%d-%b-%Y"),
                        NaiveDate::parse_from_str(&msg.internal_date[..11], "%d-%b-%Y"),
                    ) {
                        if msg_date >= before {
                            return false;
                        }
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    true
}

struct TempFileGuard(std::path::PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[tokio::test]
async fn starttls_bridge_folders_triage_and_consolidation() {
    let cert = generate_localhost_cert(true);
    let state = Arc::new(Mutex::new(build_bridge_state()));
    let (port, server_task) =
        spawn_mock_imap(Arc::clone(&state), ServerTls::StartTls(cert.acceptor)).await;

    let mut cfg = Config {
        profile: BackendProfile::ProtonBridge,
        ..Config::default()
    };
    cfg.imap.host = "127.0.0.1".to_owned();
    cfg.imap.port = port;
    cfg.imap.tls = TlsMode::StartTls;
    cfg.imap.allow_localhost_self_signed = true;
    cfg.safety.batch_size = 2;

    let client = AsyncImapClient::connect(
        &cfg,
        "alice@example.test",
        &Secret::new("mock-bridge-secret"),
    )
    .await
    .expect("connect over STARTTLS with localhost self-signed cert");
    let mut engine = MailEngine::new(cfg, client).expect("engine");

    // 1. list_folders skips \Noselect containers and classifies Bridge namespaces.
    let folders = engine.list_folders().await.expect("list_folders");
    assert!(!folders
        .iter()
        .any(|f| f.name == "Folders" || f.name == "Labels"));
    let inbox = folders.iter().find(|f| f.name == "INBOX").unwrap();
    assert_eq!(inbox.kind, MailboxKind::System);
    assert_eq!(inbox.message_count, 17);
    assert_eq!(inbox.unread_count, 11);

    // Quoted folder name is decoded and reports its true count (1, never 0).
    let quoted_folder = folders
        .iter()
        .find(|f| f.name == r#"Folders/Quoted "Keep""#)
        .unwrap();
    assert_eq!(quoted_folder.message_count, 1);

    // 2. sender_summary runs header-only and rolls up senders & domains accurately.
    let summary = engine
        .sender_summary(&SenderSummaryRequest::new("INBOX"))
        .await
        .expect("sender_summary");
    assert_eq!(summary.total_messages_scanned, 17);
    assert_eq!(summary.senders[0].sender, "deals@shop.example.test");
    assert_eq!(summary.senders[0].message_count, 10);
    assert!(summary.senders[0].has_list_unsubscribe);
    assert_eq!(summary.domains[0].domain, "shop.example.test");
    assert_eq!(summary.domains[0].message_count, 15);
    assert_eq!(summary.domains[0].unique_senders, 2);

    // 3. list_messages pagination and quoted-subject unescaping.
    let page1 = engine
        .list_messages(&ListMessagesRequest {
            folder: "INBOX".to_owned(),
            offset: 0,
            limit: 5,
            newest_first: true,
        })
        .await
        .expect("list_messages");
    assert_eq!(page1.total_messages, 17);
    assert_eq!(page1.uid_validity, Some(1001));
    assert_eq!(page1.messages[0].uid, 17);
    assert_eq!(page1.messages[0].subject, r#"Offer "50%" #17"#);
    assert_eq!(page1.messages[1].subject, "Reçu Café #16");

    // 4. search_messages matches quoted subject and UTF-8 subject cleanly.
    let mut quoted_query = SearchQuery::new("INBOX");
    quoted_query.subject = Some(r#"Offer "50%""#.to_owned());
    let quoted_res = engine
        .search_messages(&quoted_query)
        .await
        .expect("search quoted");
    assert_eq!(quoted_res.total_messages, 1);
    assert_eq!(quoted_res.messages[0].uid, 17);

    let mut utf8_query = SearchQuery::new("INBOX");
    utf8_query.subject = Some("  café ".to_owned());
    utf8_query.has_attachments = Some(true);
    let search = engine.search_messages(&utf8_query).await.expect("search");
    assert_eq!(search.total_messages, 1);
    assert_eq!(search.messages[0].uid, 16);
    assert_eq!(state.lock().unwrap().body_fetch_count, 0);

    // 5. read_message preserves Message-ID format, skips synthetic html_body, and keeps \Seen untouched.
    let detail = engine
        .read_message("INBOX", 16)
        .await
        .expect("read_message");
    assert_eq!(detail.subject, "Reçu Café #16");
    assert_eq!(detail.message_id.as_deref(), Some("<msg-16@example.test>"));
    assert_eq!(detail.message_id, page1.messages[1].message_id);
    assert!(detail.html_body.is_none());
    assert_eq!(detail.attachments.len(), 1);
    assert_eq!(state.lock().unwrap().body_fetch_count, 1);
    assert!(
        !state.lock().unwrap().mailboxes["INBOX"]
            .messages
            .iter()
            .find(|m| m.uid == 16)
            .unwrap()
            .seen
    );

    // 6. Folder CRUD and safety rails (including non-empty quoted folder refusal).
    let created = engine
        .create_folder("Tax & Legal", false)
        .await
        .expect("create_folder");
    assert_eq!(created, "Folders/Tax & Legal");

    let created_label = engine
        .create_folder("Action Required", true)
        .await
        .expect("create label");
    assert_eq!(created_label, "Labels/Action Required");

    let (old_name, new_name) = engine
        .rename_folder("Folders/Tax & Legal", "Tax Archive")
        .await
        .expect("rename_folder");
    assert_eq!(old_name, "Folders/Tax & Legal");
    assert_eq!(new_name, "Folders/Tax Archive");

    assert!(engine.delete_folder("INBOX").await.is_err());
    assert!(engine
        .delete_folder(r#"Folders/Quoted "Keep""#)
        .await
        .is_err());
    assert!(engine.delete_folder("Folders/Software Keys").await.is_err());
    engine
        .delete_folder("Folders/Empty Legacy")
        .await
        .expect("delete empty folder");

    // 7. consolidate_folder moves in chunks, deletes source, and keeps session alive (no gluon BYE).
    let dry = engine
        .consolidate_folder(&ConsolidateRequest {
            source: "Folders/Software Keys".to_owned(),
            destination: "Folders/Receipts".to_owned(),
            delete_source: true,
            dry_run: None,
        })
        .await
        .expect("dry run consolidate");
    assert!(dry.dry_run);
    assert_eq!(dry.matched_count, 3);
    assert_eq!(dry.moved_count, 0);

    let real = engine
        .consolidate_folder(&ConsolidateRequest {
            source: "Folders/Software Keys".to_owned(),
            destination: "Folders/Receipts".to_owned(),
            delete_source: true,
            dry_run: Some(false),
        })
        .await
        .expect("real consolidate");
    assert_eq!(real.moved_count, 3);
    assert!(real.source_deleted);

    // Confirm the session is still alive after deleting a previously selected folder!
    let after = engine
        .list_folders()
        .await
        .expect("session stays alive after delete");
    assert!(!after.iter().any(|f| f.name == "Folders/Software Keys"));

    engine.logout().await.expect("logout");
    server_task.await.expect("server task clean");
    assert!(state.lock().unwrap().logged_out);
}

#[tokio::test]
async fn implicit_tls_pins_bridge_ca_true_cert_and_rejects_untrusted() {
    // Proton Mail Bridge exports a self-signed certificate with BasicConstraints CA:TRUE.
    let cert = generate_localhost_cert(true);

    let cert_guard = TempFileGuard(std::env::temp_dir().join(format!(
        "sift-test-ca-{}-{}.pem",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )));
    {
        let mut f = std::fs::File::create(&cert_guard.0).expect("create temp pem");
        f.write_all(cert.cert_pem.as_bytes()).expect("write pem");
    }

    // 1. Pinning a CA:TRUE Bridge cert succeeds with allow_localhost_self_signed = false.
    let state = Arc::new(Mutex::new(build_bridge_state()));
    let (port, task) = spawn_mock_imap(
        Arc::clone(&state),
        ServerTls::ImplicitTls(cert.acceptor.clone()),
    )
    .await;

    let mut cfg = Config::default();
    cfg.imap.port = port;
    cfg.imap.tls = TlsMode::ImplicitTls;
    cfg.imap.allow_localhost_self_signed = false;
    cfg.imap.ca_cert_path = Some(cert_guard.0.clone());

    let mut client = AsyncImapClient::connect(
        &cfg,
        "alice@example.test",
        &Secret::new("mock-bridge-secret"),
    )
    .await
    .expect("connect with pinned CA:TRUE Bridge cert");
    client.logout().await.expect("logout");
    task.await.expect("server task");
    drop(cert_guard);

    // 2. Without pinned cert and allow_localhost_self_signed = false, untrusted cert fails.
    let state2 = Arc::new(Mutex::new(build_bridge_state()));
    let (port2, task2) =
        spawn_mock_imap(Arc::clone(&state2), ServerTls::ImplicitTls(cert.acceptor)).await;

    let mut untrusted_cfg = Config::default();
    untrusted_cfg.imap.port = port2;
    untrusted_cfg.imap.tls = TlsMode::ImplicitTls;
    untrusted_cfg.imap.allow_localhost_self_signed = false;
    untrusted_cfg.imap.ca_cert_path = None;

    let err = AsyncImapClient::connect(
        &untrusted_cfg,
        "alice@example.test",
        &Secret::new("mock-bridge-secret"),
    )
    .await
    .err()
    .expect("untrusted cert must fail");
    assert!(err.to_string().contains("TLS"));
    let _ = task2.await;
}

#[tokio::test]
async fn checked_protocol_layer_rejects_no_eof_missing_status_bye_stall_and_ignores_unsolicited() {
    // A. * BYE greeting must abort before sending LOGIN credentials.
    {
        let mut st = build_bridge_state();
        st.faults.bye_on_greeting = true;
        let state = Arc::new(Mutex::new(st));
        let (port, task) = spawn_mock_imap(Arc::clone(&state), ServerTls::Plaintext).await;
        let mut cfg = Config::default();
        cfg.imap.port = port;
        cfg.imap.tls = TlsMode::Plaintext;
        cfg.imap.allow_localhost_self_signed = false;
        let err = AsyncImapClient::connect(&cfg, "alice@example.test", &Secret::new("secret"))
            .await
            .err()
            .expect("BYE greeting must fail");
        assert!(err.to_string().contains("BYE"));
        let _ = task.await;
        assert_eq!(state.lock().unwrap().login_attempts, 0);
    }

    // B. Stalled greeting triggers connect timeout cleanly.
    {
        let mut st = build_bridge_state();
        st.faults.stall_before_greeting = true;
        let state = Arc::new(Mutex::new(st));
        let (port, task) = spawn_mock_imap(Arc::clone(&state), ServerTls::Plaintext).await;
        let mut cfg = Config::default();
        cfg.imap.port = port;
        cfg.imap.tls = TlsMode::Plaintext;
        cfg.imap.allow_localhost_self_signed = false;
        let err = AsyncImapClient::connect_with_timeout(
            &cfg,
            "alice@example.test",
            &Secret::new("secret"),
            Duration::from_millis(200),
            Duration::from_secs(2),
        )
        .await
        .err()
        .expect("stalled server must time out");
        assert!(err.to_string().contains("timed out"));
        task.abort();
    }

    // C. Tagged NO on UID SEARCH fails loudly (never returns empty results).
    {
        let mut st = build_bridge_state();
        st.faults.reject_search_with_no = true;
        let state = Arc::new(Mutex::new(st));
        let (port, task) = spawn_mock_imap(Arc::clone(&state), ServerTls::Plaintext).await;
        let mut cfg = Config::default();
        cfg.imap.port = port;
        cfg.imap.tls = TlsMode::Plaintext;
        cfg.imap.allow_localhost_self_signed = false;
        let client = AsyncImapClient::connect(
            &cfg,
            "alice@example.test",
            &Secret::new("mock-bridge-secret"),
        )
        .await
        .unwrap();
        let mut engine = MailEngine::new(cfg, client).unwrap();
        let err = engine
            .sender_summary(&SenderSummaryRequest::new("INBOX"))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("Rate limit"));
        engine.logout().await.unwrap();
        let _ = task.await;
    }

    // D. Unexpected EOF marks session dead so follow-up delete_folder fails instead of seeing count=0.
    {
        let mut st = build_bridge_state();
        st.faults.drop_eof_on_search = true;
        let state = Arc::new(Mutex::new(st));
        let (port, task) = spawn_mock_imap(Arc::clone(&state), ServerTls::Plaintext).await;
        let mut cfg = Config::default();
        cfg.imap.port = port;
        cfg.imap.tls = TlsMode::Plaintext;
        cfg.imap.allow_localhost_self_signed = false;
        let client = AsyncImapClient::connect(
            &cfg,
            "alice@example.test",
            &Secret::new("mock-bridge-secret"),
        )
        .await
        .unwrap();
        let mut engine = MailEngine::new(cfg, client).unwrap();
        let err = engine
            .sender_summary(&SenderSummaryRequest::new("INBOX"))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("EOF"));

        let err2 = engine
            .delete_folder("Folders/Software Keys")
            .await
            .unwrap_err();
        assert!(err2.to_string().contains("reconnect required"));
        let _ = task.await;
    }

    // E. Missing STATUS (MESSAGES UNSEEN) data fails loudly and blocks delete_folder.
    {
        let mut st = build_bridge_state();
        st.faults.omit_status_messages = true;
        let state = Arc::new(Mutex::new(st));
        let (port, task) = spawn_mock_imap(Arc::clone(&state), ServerTls::Plaintext).await;
        let mut cfg = Config::default();
        cfg.imap.port = port;
        cfg.imap.tls = TlsMode::Plaintext;
        cfg.imap.allow_localhost_self_signed = false;
        let client = AsyncImapClient::connect(
            &cfg,
            "alice@example.test",
            &Secret::new("mock-bridge-secret"),
        )
        .await
        .unwrap();
        let mut engine = MailEngine::new(cfg, client).unwrap();
        let err = engine
            .delete_folder("Folders/Software Keys")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("STATUS"));
        assert!(state
            .lock()
            .unwrap()
            .mailboxes
            .contains_key("Folders/Software Keys"));
        engine.logout().await.unwrap();
        let _ = task.await;
    }

    // F. Unsolicited flag-only FETCH updates do not create phantom "unknown" messages.
    {
        let mut st = build_bridge_state();
        st.faults.inject_unsolicited_fetch = true;
        let state = Arc::new(Mutex::new(st));
        let (port, task) = spawn_mock_imap(Arc::clone(&state), ServerTls::Plaintext).await;
        let mut cfg = Config::default();
        cfg.imap.port = port;
        cfg.imap.tls = TlsMode::Plaintext;
        cfg.imap.allow_localhost_self_signed = false;
        let client = AsyncImapClient::connect(
            &cfg,
            "alice@example.test",
            &Secret::new("mock-bridge-secret"),
        )
        .await
        .unwrap();
        let mut engine = MailEngine::new(cfg, client).unwrap();
        let report = engine
            .sender_summary(&SenderSummaryRequest::new("INBOX"))
            .await
            .unwrap();
        assert_eq!(report.total_messages_scanned, 17);
        assert!(!report.senders.iter().any(|s| s.sender == "unknown"));

        let detail = engine.read_message("INBOX", 16).await.unwrap();
        assert_eq!(detail.uid, 16);
        engine.logout().await.unwrap();
        let _ = task.await;
    }

    // G. Server without MOVE capability fails cleanly before attempting UID MOVE.
    {
        let mut st = build_bridge_state();
        st.faults.no_move_capability = true;
        let state = Arc::new(Mutex::new(st));
        let (port, task) = spawn_mock_imap(Arc::clone(&state), ServerTls::Plaintext).await;
        let mut cfg = Config::default();
        cfg.imap.port = port;
        cfg.imap.tls = TlsMode::Plaintext;
        cfg.imap.allow_localhost_self_signed = false;
        let client = AsyncImapClient::connect(
            &cfg,
            "alice@example.test",
            &Secret::new("mock-bridge-secret"),
        )
        .await
        .unwrap();
        let mut engine = MailEngine::new(cfg, client).unwrap();
        let err = engine
            .consolidate_folder(&ConsolidateRequest {
                source: "Folders/Software Keys".to_owned(),
                destination: "Folders/Receipts".to_owned(),
                delete_source: false,
                dry_run: Some(false),
            })
            .await
            .unwrap_err();
        assert!(err.to_string().contains("MOVE capability"));
        engine.logout().await.unwrap();
        let _ = task.await;
    }
}

#[tokio::test]
async fn login_failure_never_leaks_password_in_error() {
    let state = Arc::new(Mutex::new(build_bridge_state()));
    let (port, task) = spawn_mock_imap(Arc::clone(&state), ServerTls::Plaintext).await;

    let mut cfg = Config::default();
    cfg.imap.port = port;
    cfg.imap.tls = TlsMode::Plaintext;
    cfg.imap.allow_localhost_self_signed = false;

    let secret = Secret::new("super-secret-wrong-password-12345");
    let err = AsyncImapClient::connect(&cfg, "alice@example.test", &secret)
        .await
        .err()
        .expect("wrong password must fail");
    let rendered = err.to_string();
    assert!(!rendered.contains("super-secret-wrong-password-12345"));
    assert!(rendered.contains("alice@example.test"));
    let _ = task.await;
}

#[tokio::test]
async fn generic_imap_profile_and_large_sender_rollup_and_mutf7_folders() {
    let mut mailboxes = BTreeMap::new();
    let mut inbox_msgs = Vec::new();
    for idx in 1..=240u32 {
        let sender_idx = (idx - 1) % 12;
        let domain_idx = sender_idx % 4;
        let local = format!("sender{sender_idx}");
        let host = format!("d{domain_idx}.example.test");
        let subj = format!("Message #{idx}");
        let unsub = if domain_idx < 2 {
            Some("<mailto:unsub@example.test>")
        } else {
            None
        };
        inbox_msgs.push(build_mock_message(MockMsgSpec {
            uid: idx,
            from_name: Some("Synthetic Sender"),
            from_local: &local,
            from_host: &host,
            subject_wire: &subj,
            subject_plain: &subj,
            day: (idx % 28) + 1,
            seen: idx % 3 == 0,
            flagged: false,
            has_attachment: idx % 10 == 0,
            list_unsubscribe: unsub,
        }));
    }
    mailboxes.insert("INBOX".to_owned(), mb(false, &[], inbox_msgs));
    mailboxes.insert("Papierkorb".to_owned(), mb(false, &["\\Trash"], Vec::new()));

    let state = Arc::new(Mutex::new(MockState {
        expected_user: "bob@example.test".to_owned(),
        expected_pass: "generic-pass".to_owned(),
        mailboxes,
        body_fetch_count: 0,
        login_attempts: 0,
        move_batches: Vec::new(),
        logged_out: false,
        faults: FaultFlags::default(),
    }));

    let (port, task) = spawn_mock_imap(Arc::clone(&state), ServerTls::Plaintext).await;

    let mut cfg = Config {
        profile: BackendProfile::GenericImap,
        ..Config::default()
    };
    cfg.imap.host = "127.0.0.1".to_owned();
    cfg.imap.port = port;
    cfg.imap.tls = TlsMode::Plaintext;
    cfg.imap.allow_localhost_self_signed = false;
    cfg.safety.batch_size = 50;

    let client = AsyncImapClient::connect(&cfg, "bob@example.test", &Secret::new("generic-pass"))
        .await
        .expect("connect generic IMAP");
    let mut engine = MailEngine::new(cfg, client).expect("engine");

    // Localized RFC 6154 \Trash folder must be classified as System and protected from delete/rename.
    assert!(engine.delete_folder("Papierkorb").await.is_err());
    assert!(engine.rename_folder("Papierkorb", "Other").await.is_err());

    // Generic IMAP does not prepend Folders/ and rejects Bridge-style Labels/.
    let created = engine
        .create_folder("Café & Receipts", false)
        .await
        .expect("create unicode generic folder");
    assert_eq!(created, "Café & Receipts");
    assert!(engine.create_folder("Urgent", true).await.is_err());

    let listed = engine.list_folders().await.expect("list folders");
    assert!(listed.iter().any(|f| f.name == "Café & Receipts"));

    engine
        .delete_folder("Café & Receipts")
        .await
        .expect("delete empty unicode folder");

    // Large sender rollup with top_n cap and zero full-body fetches.
    let mut req = SenderSummaryRequest::new("INBOX");
    req.max_samples = 3;
    req.top_n = Some(5);
    let report = engine.sender_summary(&req).await.expect("sender_summary");
    assert_eq!(report.total_messages_scanned, 240);
    assert_eq!(report.senders.len(), 5);
    assert_eq!(report.senders[0].message_count, 20);
    assert_eq!(report.senders[0].sample_subjects.len(), 3);
    assert_eq!(report.domains.len(), 4);
    assert_eq!(report.domains[0].message_count, 60);
    assert_eq!(report.domains[0].unique_senders, 3);
    assert_eq!(state.lock().unwrap().body_fetch_count, 0);

    engine.logout().await.expect("logout");
    task.await.expect("server task");
}
