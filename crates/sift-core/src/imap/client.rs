//! Async IMAP4rev1 wire client over Tokio TCP/TLS streams.

use std::fmt;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use async_imap::types::{Fetch, Flag};
use async_imap::{Client, Session};
use chrono::Utc;
use futures_util::TryStreamExt;
use imap_proto::{Address as ImapAddress, NameAttribute};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use crate::config::{BackendProfile, Config, TlsMode};
use crate::error::{Error, Result};
use crate::imap::backend::ImapBackend;
use crate::imap::tls::{build_tls_client_config, parse_server_name};
use crate::mailbox::{classify_mailbox, decode_mutf7, encode_mutf7, MailboxInfo};
use crate::secret::Secret;
use crate::triage::{
    chunk_uids, decode_rfc2047, format_uid_set, has_attachments_in_bodystructure,
    parse_list_unsubscribe_header, parse_rfc5322_date,
};
use crate::types::{EmailAddress, MessageSummary, RawMessage};

/// Header-only IMAP fetch query used by `sender_summary`, `list_messages`, and `search_messages`.
///
/// Uses `BODY.PEEK[HEADER.FIELDS (LIST-UNSUBSCRIBE)]` so `\Seen` is never mutated.
const HEADER_FETCH_QUERY: &str =
    "(UID FLAGS ENVELOPE INTERNALDATE RFC822.SIZE BODYSTRUCTURE BODY.PEEK[HEADER.FIELDS (LIST-UNSUBSCRIBE)])";

/// Timeout applied to initial TCP connect, TLS handshake, and greeting exchange.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Unified transport stream wrapping plaintext TCP or a Rustls TLS stream.
enum ImapStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl fmt::Debug for ImapStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plain(_) => f.write_str("ImapStream::Plain(..)"),
            Self::Tls(_) => f.write_str("ImapStream::Tls(..)"),
        }
    }
}

impl AsyncRead for ImapStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ImapStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// Authenticated async IMAP client implementing [`ImapBackend`].
pub struct AsyncImapClient {
    profile: BackendProfile,
    fetch_batch_size: usize,
    session: Session<ImapStream>,
}

impl AsyncImapClient {
    /// Connect and authenticate to the IMAP server specified in `config`.
    ///
    /// Supports `StartTls` (Proton Mail Bridge default), `ImplicitTls`, and
    /// loopback-only `Plaintext` (test servers).
    pub async fn connect(config: &Config, username: &str, password: &Secret) -> Result<Self> {
        config.validate()?;
        if username.trim().is_empty() {
            return Err(Error::Credentials {
                source_name: "username".to_owned(),
                reason: "IMAP username must not be empty".to_owned(),
            });
        }
        if password.is_empty() {
            return Err(Error::Credentials {
                source_name: "password".to_owned(),
                reason: "IMAP password must not be empty".to_owned(),
            });
        }

        let host = &config.imap.host;
        let port = config.imap.port;
        let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((host.as_str(), port)))
            .await
            .map_err(|_| Error::Imap {
                operation: "connect".to_owned(),
                detail: format!(
                    "timed out connecting to {host}:{port} after {}s",
                    CONNECT_TIMEOUT.as_secs()
                ),
            })?
            .map_err(|err| Error::Imap {
                operation: "connect".to_owned(),
                detail: format!("could not connect to {host}:{port}: {err}"),
            })?;
        // Avoid Nagle + delayed-ACK stalls on localhost IMAP round-trips (e.g. Bridge).
        let _ = tcp.set_nodelay(true);

        let client: Client<ImapStream> = match config.imap.tls {
            TlsMode::Plaintext => {
                let mut client = Client::new(ImapStream::Plain(tcp));
                read_greeting(&mut client).await?;
                client
            }
            TlsMode::ImplicitTls => {
                let tls_cfg = build_tls_client_config(
                    host,
                    config.imap.allow_localhost_self_signed,
                    config.imap.ca_cert_path.as_deref(),
                )?;
                let server_name = parse_server_name(host)?;
                let tls_stream = TlsConnector::from(tls_cfg)
                    .connect(server_name, tcp)
                    .await
                    .map_err(|err| Error::Tls {
                        reason: format!("implicit TLS handshake to {host}:{port} failed: {err}"),
                    })?;
                let mut client = Client::new(ImapStream::Tls(Box::new(tls_stream)));
                read_greeting(&mut client).await?;
                client
            }
            TlsMode::StartTls => {
                let mut plain_client = Client::new(tcp);
                read_greeting(&mut plain_client).await?;
                plain_client
                    .run_command_and_check_ok("STARTTLS", None)
                    .await
                    .map_err(|err| Error::Imap {
                        operation: "starttls".to_owned(),
                        detail: format!("server rejected STARTTLS: {err}"),
                    })?;
                let raw_tcp = plain_client.into_inner();
                let tls_cfg = build_tls_client_config(
                    host,
                    config.imap.allow_localhost_self_signed,
                    config.imap.ca_cert_path.as_deref(),
                )?;
                let server_name = parse_server_name(host)?;
                let tls_stream = TlsConnector::from(tls_cfg)
                    .connect(server_name, raw_tcp)
                    .await
                    .map_err(|err| Error::Tls {
                        reason: format!("STARTTLS handshake to {host}:{port} failed: {err}"),
                    })?;
                Client::new(ImapStream::Tls(Box::new(tls_stream)))
            }
        };

        let session = client
            .login(username, password.expose())
            .await
            .map_err(|(err, _)| Error::Imap {
                operation: "login".to_owned(),
                detail: sanitize_login_error(username, &err),
            })?;

        Ok(Self {
            profile: config.profile,
            fetch_batch_size: config.safety.batch_size.max(1),
            session,
        })
    }
}

async fn read_greeting<T>(client: &mut Client<T>) -> Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin + fmt::Debug + Send,
{
    let greeting = client.read_response().await.map_err(|err| Error::Imap {
        operation: "greeting".to_owned(),
        detail: format!("failed reading server greeting: {err}"),
    })?;
    if greeting.is_none() {
        return Err(Error::Imap {
            operation: "greeting".to_owned(),
            detail: "server closed connection before sending greeting".to_owned(),
        });
    }
    Ok(())
}

/// Produce a login error message that is guaranteed never to contain any password bytes.
fn sanitize_login_error(username: &str, err: &async_imap::error::Error) -> String {
    match err {
        async_imap::error::Error::No(_) => {
            format!("authentication rejected for '{username}' (check username and password)")
        }
        async_imap::error::Error::Bad(_) => {
            format!("server rejected LOGIN syntax for '{username}'")
        }
        async_imap::error::Error::ConnectionLost => {
            "server closed connection during LOGIN".to_owned()
        }
        _ => format!("authentication failed for '{username}'"),
    }
}

impl ImapBackend for AsyncImapClient {
    async fn list_mailboxes(&mut self) -> Result<Vec<MailboxInfo>> {
        let names: Vec<async_imap::types::Name> = {
            let stream = self
                .session
                .list(Some(""), Some("*"))
                .await
                .map_err(|err| Error::Imap {
                    operation: "list_folders".to_owned(),
                    detail: err.to_string(),
                })?;
            stream.try_collect().await.map_err(|err| Error::Imap {
                operation: "list_folders".to_owned(),
                detail: err.to_string(),
            })?
        };

        let mut results = Vec::new();
        for name in names {
            let is_non_selectable = name.attributes().iter().any(|attr| {
                matches!(attr, NameAttribute::NoSelect)
                    || matches!(attr, NameAttribute::Extension(c) if c.eq_ignore_ascii_case("\\NonExistent"))
            });
            if is_non_selectable {
                continue;
            }
            let wire_name = name.name();
            let display_name = decode_mutf7(wire_name);
            let status = self
                .session
                .status(wire_name, "(MESSAGES UNSEEN)")
                .await
                .map_err(|err| Error::Imap {
                    operation: format!("status '{display_name}'"),
                    detail: err.to_string(),
                })?;

            results.push(MailboxInfo {
                kind: classify_mailbox(self.profile, &display_name),
                name: display_name,
                message_count: status.exists,
                unread_count: status.unseen.unwrap_or(0),
            });
        }

        results.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(results)
    }

    async fn mailbox_status(&mut self, mailbox: &str) -> Result<MailboxInfo> {
        let wire = encode_mutf7(mailbox);
        let status = self
            .session
            .status(&wire, "(MESSAGES UNSEEN)")
            .await
            .map_err(|err| map_mailbox_error("status", mailbox, err))?;

        Ok(MailboxInfo {
            name: mailbox.to_owned(),
            kind: classify_mailbox(self.profile, mailbox),
            message_count: status.exists,
            unread_count: status.unseen.unwrap_or(0),
        })
    }

    async fn create_mailbox(&mut self, mailbox: &str) -> Result<()> {
        let wire = encode_mutf7(mailbox);
        self.session.create(&wire).await.map_err(|err| Error::Imap {
            operation: format!("create '{mailbox}'"),
            detail: err.to_string(),
        })
    }

    async fn rename_mailbox(&mut self, from: &str, to: &str) -> Result<()> {
        let wire_from = encode_mutf7(from);
        let wire_to = encode_mutf7(to);
        self.session
            .rename(&wire_from, &wire_to)
            .await
            .map_err(|err| map_mailbox_error(&format!("rename '{from}' -> '{to}'"), from, err))
    }

    async fn delete_mailbox(&mut self, mailbox: &str) -> Result<()> {
        let wire = encode_mutf7(mailbox);
        self.session
            .delete(&wire)
            .await
            .map_err(|err| map_mailbox_error("delete", mailbox, err))
    }

    async fn list_uids(&mut self, mailbox: &str, imap_search_criteria: &str) -> Result<Vec<u32>> {
        let wire = encode_mutf7(mailbox);
        self.session
            .examine(&wire)
            .await
            .map_err(|err| map_mailbox_error("examine", mailbox, err))?;

        let uid_set = self
            .session
            .uid_search(imap_search_criteria)
            .await
            .map_err(|err| Error::Imap {
                operation: format!("uid_search '{mailbox}'"),
                detail: err.to_string(),
            })?;

        let mut uids: Vec<u32> = uid_set.into_iter().collect();
        uids.sort_unstable();
        Ok(uids)
    }

    async fn fetch_headers(&mut self, mailbox: &str, uids: &[u32]) -> Result<Vec<MessageSummary>> {
        if uids.is_empty() {
            return Ok(Vec::new());
        }
        let wire = encode_mutf7(mailbox);
        self.session
            .examine(&wire)
            .await
            .map_err(|err| map_mailbox_error("examine", mailbox, err))?;

        let mut summaries = Vec::with_capacity(uids.len());
        for chunk in chunk_uids(uids, self.fetch_batch_size) {
            let seq_set = format_uid_set(&chunk);
            let fetches: Vec<Fetch> = {
                let stream = self
                    .session
                    .uid_fetch(&seq_set, HEADER_FETCH_QUERY)
                    .await
                    .map_err(|err| Error::Imap {
                        operation: format!("uid_fetch headers '{mailbox}'"),
                        detail: err.to_string(),
                    })?;
                stream.try_collect().await.map_err(|err| Error::Imap {
                    operation: format!("uid_fetch headers '{mailbox}'"),
                    detail: err.to_string(),
                })?
            };

            for fetch in fetches {
                if let Some(summary) = fetch_to_summary(&fetch) {
                    summaries.push(summary);
                }
            }
        }
        Ok(summaries)
    }

    async fn fetch_raw_message(&mut self, mailbox: &str, uid: u32) -> Result<RawMessage> {
        let wire = encode_mutf7(mailbox);
        self.session
            .examine(&wire)
            .await
            .map_err(|err| map_mailbox_error("examine", mailbox, err))?;

        let fetches: Vec<Fetch> = {
            let stream = self
                .session
                .uid_fetch(uid.to_string(), "(UID FLAGS BODY.PEEK[])")
                .await
                .map_err(|err| Error::Imap {
                    operation: format!("uid_fetch body '{mailbox}' uid={uid}"),
                    detail: err.to_string(),
                })?;
            stream.try_collect().await.map_err(|err| Error::Imap {
                operation: format!("uid_fetch body '{mailbox}' uid={uid}"),
                detail: err.to_string(),
            })?
        };

        let fetch = fetches
            .into_iter()
            .find(|f| f.uid == Some(uid))
            .ok_or_else(|| Error::NotFound {
                target: format!("{mailbox}#{uid}"),
                reason: "message UID not found in mailbox".to_owned(),
            })?;

        let raw_bytes = fetch
            .body()
            .ok_or_else(|| Error::Parse {
                target: format!("{mailbox}#{uid}"),
                reason: "IMAP server returned FETCH response without BODY[] data".to_owned(),
            })?
            .to_vec();

        let flags = fetch.flags().map(|f| format_flag(&f)).collect();

        Ok(RawMessage {
            uid,
            flags,
            raw_bytes,
        })
    }

    async fn move_uids(&mut self, source: &str, destination: &str, uids: &[u32]) -> Result<()> {
        if uids.is_empty() {
            return Ok(());
        }
        let wire_src = encode_mutf7(source);
        let wire_dst = encode_mutf7(destination);
        self.session
            .select(&wire_src)
            .await
            .map_err(|err| map_mailbox_error("select", source, err))?;

        let seq_set = format_uid_set(uids);
        self.session
            .uid_mv(&seq_set, &wire_dst)
            .await
            .map_err(|err| Error::Imap {
                operation: format!("uid_move '{source}' -> '{destination}'"),
                detail: err.to_string(),
            })
    }

    async fn logout(&mut self) -> Result<()> {
        self.session.logout().await.map_err(|err| Error::Imap {
            operation: "logout".to_owned(),
            detail: err.to_string(),
        })
    }
}

fn map_mailbox_error(op: &str, mailbox: &str, err: async_imap::error::Error) -> Error {
    match err {
        async_imap::error::Error::No(msg) => Error::NotFound {
            target: mailbox.to_owned(),
            reason: format!("IMAP {op} rejected by server: {msg}"),
        },
        other => Error::Imap {
            operation: format!("{op} '{mailbox}'"),
            detail: other.to_string(),
        },
    }
}

fn fetch_to_summary(fetch: &Fetch) -> Option<MessageSummary> {
    let uid = fetch.uid?;
    let mut seen = false;
    let mut flagged = false;
    let mut answered = false;

    for flag in fetch.flags() {
        match flag {
            Flag::Seen => seen = true,
            Flag::Flagged => flagged = true,
            Flag::Answered => answered = true,
            _ => {}
        }
    }

    let env = fetch.envelope();
    let from = env
        .and_then(|e| e.from.as_ref())
        .and_then(|addrs| addrs.first())
        .and_then(imap_address_to_email);

    let to = env
        .and_then(|e| e.to.as_ref())
        .map(|addrs| addrs.iter().filter_map(imap_address_to_email).collect())
        .unwrap_or_default();

    let subject = env
        .and_then(|e| e.subject.as_deref())
        .map(decode_rfc2047)
        .unwrap_or_default();

    let message_id = env
        .and_then(|e| e.message_id.as_deref())
        .map(|b| String::from_utf8_lossy(b).trim().to_owned())
        .filter(|s| !s.is_empty());

    let date = fetch
        .internal_date()
        .map(|dt| dt.with_timezone(&Utc))
        .or_else(|| {
            env.and_then(|e| e.date.as_deref())
                .and_then(|b| parse_rfc5322_date(&String::from_utf8_lossy(b)))
        });

    let has_attachments = fetch
        .bodystructure()
        .is_some_and(has_attachments_in_bodystructure);

    let has_list_unsubscribe = fetch
        .header()
        .and_then(parse_list_unsubscribe_header)
        .is_some();

    Some(MessageSummary {
        uid,
        message_id,
        from,
        to,
        subject,
        date,
        size: fetch.size.unwrap_or(0),
        seen,
        flagged,
        answered,
        has_attachments,
        has_list_unsubscribe,
    })
}

fn imap_address_to_email(addr: &ImapAddress<'_>) -> Option<EmailAddress> {
    let mailbox = addr
        .mailbox
        .as_deref()
        .map(|b| String::from_utf8_lossy(b).trim().to_owned())
        .filter(|s| !s.is_empty())?;
    let host = addr
        .host
        .as_deref()
        .map(|b| String::from_utf8_lossy(b).trim().to_owned())
        .filter(|s| !s.is_empty())?;
    let name = addr
        .name
        .as_deref()
        .map(decode_rfc2047)
        .filter(|s| !s.is_empty());

    Some(EmailAddress::new(name, format!("{mailbox}@{host}")))
}

fn format_flag(flag: &Flag<'_>) -> String {
    match flag {
        Flag::Seen => "\\Seen".to_owned(),
        Flag::Answered => "\\Answered".to_owned(),
        Flag::Flagged => "\\Flagged".to_owned(),
        Flag::Deleted => "\\Deleted".to_owned(),
        Flag::Draft => "\\Draft".to_owned(),
        Flag::Recent => "\\Recent".to_owned(),
        Flag::MayCreate => "\\*".to_owned(),
        Flag::Custom(s) => s.to_string(),
    }
}
