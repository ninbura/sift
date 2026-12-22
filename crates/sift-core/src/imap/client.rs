//! Async IMAP4rev1 wire client over Tokio TCP/TLS streams.
//!
//! Uses a checked command layer over `async-imap`'s framing so tagged `NO`/`BAD`,
//! unexpected EOF, parse errors, timeouts, and `* BYE` responses are never
//! silently mistaken for empty results. Any protocol desynchronization or I/O
//! failure marks the session dead so subsequent calls fail loudly.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use async_imap::{Client, Session};
use chrono::{DateTime, Utc};
use imap_proto::{
    Address as ImapAddress, AttributeValue, Capability, MailboxDatum, MessageSection,
    NameAttribute, Response, ResponseCode, SectionPath, Status, StatusAttribute,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use crate::config::{BackendProfile, Config, TlsMode};
use crate::error::{Error, Result};
use crate::imap::backend::ImapBackend;
use crate::imap::tls::{build_tls_client_config, normalize_connect_host, parse_server_name};
use crate::mailbox::{
    classify_mailbox_with_context, decode_mutf7, encode_mutf7, is_descendant_mailbox,
    unescape_imap_quoted, MailboxInfo,
};
use crate::secret::Secret;
use crate::triage::{
    chunk_uids, decode_rfc2047, format_uid_set, has_attachments_in_bodystructure,
    normalize_message_id, parse_list_unsubscribe_header, parse_rfc5322_date,
};
use crate::types::{EmailAddress, MessageSummary, MoveBatchResult, RawMessage, UidListing};

/// Header-only IMAP fetch query used by `sender_summary`, `list_messages`, and `search_messages`.
///
/// Uses `BODY.PEEK[HEADER.FIELDS (LIST-UNSUBSCRIBE)]` so `\Seen` is never mutated.
const HEADER_FETCH_QUERY: &str =
    "(UID FLAGS ENVELOPE INTERNALDATE RFC822.SIZE BODYSTRUCTURE BODY.PEEK[HEADER.FIELDS (LIST-UNSUBSCRIBE)])";

/// RFC 3501 `INTERNALDATE` timestamp format.
const IMAP_INTERNALDATE_FMT: &str = "%d-%b-%Y %H:%M:%S %z";

/// Timeout applied to the entire connect -> TLS/STARTTLS -> greeting -> login flow.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Default timeout applied to each individual IMAP command.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(60);

/// Maximum characters included in sanitized IMAP error details (prevents leaking raw headers).
const MAX_ERROR_DETAIL_CHARS: usize = 256;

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

#[derive(Debug, Clone)]
struct ListedMailbox {
    wire_name: String,
    display_name: String,
    no_select: bool,
    special_use: Vec<String>,
}

/// Authenticated async IMAP client implementing [`ImapBackend`].
pub struct AsyncImapClient {
    profile: BackendProfile,
    trash_folder: String,
    fetch_batch_size: usize,
    command_timeout: Duration,
    supports_move: bool,
    selected_mailbox: Option<String>,
    dead: bool,
    session: Session<ImapStream>,
}

impl AsyncImapClient {
    /// Connect and authenticate to the IMAP server specified in `config`.
    ///
    /// Supports `StartTls` (Proton Mail Bridge default), `ImplicitTls`, and
    /// loopback-only `Plaintext` (test servers). The entire connect-to-login
    /// sequence is bounded by [`CONNECT_TIMEOUT`].
    pub async fn connect(config: &Config, username: &str, password: &Secret) -> Result<Self> {
        Self::connect_with_timeout(config, username, password, CONNECT_TIMEOUT, COMMAND_TIMEOUT)
            .await
    }

    /// Connect with explicit connect and per-command timeouts (useful for tests and custom tuning).
    pub async fn connect_with_timeout(
        config: &Config,
        username: &str,
        password: &Secret,
        connect_timeout: Duration,
        command_timeout: Duration,
    ) -> Result<Self> {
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

        tokio::time::timeout(
            connect_timeout,
            Self::connect_inner(config, username, password, command_timeout),
        )
        .await
        .map_err(|_| Error::Imap {
            operation: "connect".to_owned(),
            detail: format!(
                "timed out connecting/authenticating to {}:{} after {}s",
                config.imap.host.trim(),
                config.imap.port,
                connect_timeout.as_secs()
            ),
        })?
    }

    async fn connect_inner(
        config: &Config,
        username: &str,
        password: &Secret,
        command_timeout: Duration,
    ) -> Result<Self> {
        let connect_host = normalize_connect_host(&config.imap.host);
        let port = config.imap.port;
        let tcp = TcpStream::connect((connect_host, port))
            .await
            .map_err(|err| Error::Imap {
                operation: "connect".to_owned(),
                detail: format!("could not connect to {connect_host}:{port}: {err}"),
            })?;
        // Avoid Nagle + delayed-ACK stalls on localhost IMAP round-trips (e.g. Bridge).
        let _ = tcp.set_nodelay(true);

        // Enforce loopback restriction on the actual connected peer IP (guards against DNS/hosts
        // remapping `localhost` to a remote address).
        let requires_loopback =
            config.imap.tls == TlsMode::Plaintext || config.imap.allow_localhost_self_signed;
        if requires_loopback {
            let peer = tcp.peer_addr().map_err(|err| Error::Imap {
                operation: "connect".to_owned(),
                detail: format!("could not inspect peer address: {err}"),
            })?;
            if !peer.ip().is_loopback() {
                return Err(Error::SafetyViolation {
                    target: format!("{connect_host}:{port}"),
                    reason: format!(
                        "plaintext or self-signed TLS requires a loopback peer IP, connected to {}",
                        peer.ip()
                    ),
                });
            }
        }

        let mut supports_move = false;
        let client: Client<ImapStream> = match config.imap.tls {
            TlsMode::Plaintext => {
                let mut client = Client::new(ImapStream::Plain(tcp));
                supports_move |= read_and_validate_greeting(&mut client).await?;
                client
            }
            TlsMode::ImplicitTls => {
                let tls_cfg = build_tls_client_config(
                    connect_host,
                    config.imap.allow_localhost_self_signed,
                    config.imap.ca_cert_path.as_deref(),
                )?;
                let server_name = parse_server_name(connect_host)?;
                let tls_stream = TlsConnector::from(tls_cfg)
                    .connect(server_name, tcp)
                    .await
                    .map_err(|err| Error::Tls {
                        reason: format!(
                            "implicit TLS handshake to {connect_host}:{port} failed: {err}"
                        ),
                    })?;
                let mut client = Client::new(ImapStream::Tls(Box::new(tls_stream)));
                supports_move |= read_and_validate_greeting(&mut client).await?;
                client
            }
            TlsMode::StartTls => {
                let mut plain_client = Client::new(tcp);
                let _ = read_and_validate_greeting(&mut plain_client).await?;
                plain_client
                    .run_command_and_check_ok("STARTTLS", None)
                    .await
                    .map_err(|err| Error::Imap {
                        operation: "starttls".to_owned(),
                        detail: truncate_detail(&format!("server rejected STARTTLS: {err}")),
                    })?;
                let raw_tcp = plain_client.into_inner();
                let tls_cfg = build_tls_client_config(
                    connect_host,
                    config.imap.allow_localhost_self_signed,
                    config.imap.ca_cert_path.as_deref(),
                )?;
                let server_name = parse_server_name(connect_host)?;
                let tls_stream = TlsConnector::from(tls_cfg)
                    .connect(server_name, raw_tcp)
                    .await
                    .map_err(|err| Error::Tls {
                        reason: format!(
                            "STARTTLS handshake to {connect_host}:{port} failed: {err}"
                        ),
                    })?;
                // RFC 3501: no second greeting is sent after STARTTLS upgrade.
                Client::new(ImapStream::Tls(Box::new(tls_stream)))
            }
        };

        let (session, login_caps) = client
            .login_with_capabilities(username, password.expose())
            .await
            .map_err(|(err, _)| Error::Imap {
                operation: "login".to_owned(),
                detail: sanitize_login_error(username, &err),
            })?;

        if let Some(caps) = login_caps {
            supports_move = caps.has_str("MOVE");
        }

        let mut this = Self {
            profile: config.profile,
            trash_folder: config.safety.trash_folder.clone(),
            fetch_batch_size: config.safety.batch_size.max(1),
            command_timeout,
            supports_move,
            selected_mailbox: None,
            dead: false,
            session,
        };

        // Always query post-auth CAPABILITY when MOVE was not yet confirmed (for example
        // after STARTTLS where pre-TLS greeting capabilities must not be trusted).
        if !this.supports_move {
            this.supports_move = this.query_move_capability().await?;
        }

        Ok(this)
    }

    fn ensure_alive(&self, operation: &str) -> Result<()> {
        if self.dead {
            return Err(Error::Imap {
                operation: operation.to_owned(),
                detail: "IMAP session is closed or desynchronized after a previous error; reconnect required"
                    .to_owned(),
            });
        }
        Ok(())
    }

    /// Run an IMAP command, invoke `on_response` for every untagged response (and the
    /// final `Done` response when `Status::Ok`), and require `Status::Ok`.
    ///
    /// Any I/O error, EOF, timeout, or `* BYE` marks the session dead.
    async fn run_checked_command<F>(
        &mut self,
        operation: &str,
        command: &str,
        not_found_target: Option<&str>,
        mut on_response: F,
    ) -> Result<Option<String>>
    where
        F: FnMut(&Response<'_>),
    {
        self.ensure_alive(operation)?;

        let fut = async {
            let tag = self.session.run_command(command).await.map_err(|err| {
                self.dead = true;
                Error::Imap {
                    operation: operation.to_owned(),
                    detail: truncate_detail(&err.to_string()),
                }
            })?;

            loop {
                let next = self.session.read_response().await;
                match next {
                    Ok(Some(resp)) => {
                        let parsed = resp.parsed();
                        match parsed {
                            Response::Done {
                                tag: resp_tag,
                                status,
                                outcome,
                            } if resp_tag == &tag => {
                                let info = outcome.information.as_deref().map(truncate_detail);
                                match status {
                                    Status::Ok => {
                                        on_response(parsed);
                                        return Ok(info);
                                    }
                                    Status::No => {
                                        let msg = info.unwrap_or_else(|| "NO".to_owned());
                                        if let Some(target) = not_found_target {
                                            return Err(Error::NotFound {
                                                target: target.to_owned(),
                                                reason: format!(
                                                    "IMAP {operation} rejected by server: {msg}"
                                                ),
                                            });
                                        }
                                        return Err(Error::Imap {
                                            operation: operation.to_owned(),
                                            detail: format!("server returned NO: {msg}"),
                                        });
                                    }
                                    Status::Bad => {
                                        let msg = info.unwrap_or_else(|| "BAD".to_owned());
                                        return Err(Error::Imap {
                                            operation: operation.to_owned(),
                                            detail: format!("server returned BAD: {msg}"),
                                        });
                                    }
                                    Status::Bye => {
                                        self.dead = true;
                                        let msg = info.unwrap_or_else(|| "BYE".to_owned());
                                        return Err(Error::Imap {
                                            operation: operation.to_owned(),
                                            detail: format!(
                                                "server closed connection (BYE): {msg}"
                                            ),
                                        });
                                    }
                                    Status::PreAuth => {
                                        self.dead = true;
                                        return Err(Error::Imap {
                                            operation: operation.to_owned(),
                                            detail: "unexpected tagged PREAUTH response".to_owned(),
                                        });
                                    }
                                }
                            }
                            Response::Data {
                                status: Status::Bye,
                                outcome,
                            } => {
                                self.dead = true;
                                let msg = outcome
                                    .information
                                    .as_deref()
                                    .map(truncate_detail)
                                    .unwrap_or_else(|| "server sent BYE".to_owned());
                                if operation == "logout" {
                                    on_response(parsed);
                                } else {
                                    return Err(Error::Imap {
                                        operation: operation.to_owned(),
                                        detail: format!("server disconnected with BYE: {msg}"),
                                    });
                                }
                            }
                            _ => on_response(parsed),
                        }
                    }
                    Ok(None) => {
                        self.dead = true;
                        return Err(Error::Imap {
                            operation: operation.to_owned(),
                            detail: "server closed connection unexpectedly (EOF)".to_owned(),
                        });
                    }
                    Err(err) => {
                        self.dead = true;
                        return Err(Error::Imap {
                            operation: operation.to_owned(),
                            detail: truncate_detail(&err.to_string()),
                        });
                    }
                }
            }
        };

        match tokio::time::timeout(self.command_timeout, fut).await {
            Ok(result) => result,
            Err(_) => {
                self.dead = true;
                Err(Error::Imap {
                    operation: operation.to_owned(),
                    detail: format!(
                        "timed out after {}s; session marked closed",
                        self.command_timeout.as_secs()
                    ),
                })
            }
        }
    }

    async fn query_move_capability(&mut self) -> Result<bool> {
        let mut has_move = false;
        self.run_checked_command("capability", "CAPABILITY", None, |resp| match resp {
            Response::Capabilities(caps) if caps_include_move(caps) => has_move = true,
            Response::Done { outcome, .. } | Response::Data { outcome, .. } => {
                if let Some(ResponseCode::Capabilities(caps)) = &outcome.code {
                    if caps_include_move(caps) {
                        has_move = true;
                    }
                }
            }
            _ => {}
        })
        .await?;
        Ok(has_move)
    }

    async fn list_raw(&mut self, pattern: &str) -> Result<Vec<ListedMailbox>> {
        let cmd = format!("LIST \"\" {}", quote_imap_str(pattern)?);
        let mut items = Vec::new();
        self.run_checked_command("list_folders", &cmd, None, |resp| {
            if let Response::MailboxData(MailboxDatum::List(data)) = resp {
                let wire_name = unescape_imap_quoted(data.name.as_ref());
                let display_name = decode_mutf7(&wire_name);
                let no_select = data.name_attributes.iter().any(|attr| {
                    matches!(attr, NameAttribute::NoSelect)
                        || matches!(attr, NameAttribute::Extension(c) if c.eq_ignore_ascii_case("\\NonExistent"))
                });
                let special_use = extract_special_use_attrs(&data.name_attributes);
                items.push(ListedMailbox {
                    wire_name,
                    display_name,
                    no_select,
                    special_use,
                });
            }
        })
        .await?;
        Ok(items)
    }

    async fn status_checked(
        &mut self,
        wire_name: &str,
        display_name: &str,
        special_use: Vec<String>,
    ) -> Result<MailboxInfo> {
        let cmd = format!("STATUS {} (MESSAGES UNSEEN)", quote_imap_str(wire_name)?);
        let mut messages: Option<u32> = None;
        let mut unseen: Option<u32> = None;

        self.run_checked_command(
            &format!("status '{display_name}'"),
            &cmd,
            Some(display_name),
            |resp| {
                if let Response::MailboxData(MailboxDatum::Status { mailbox, status }) = resp {
                    let echoed_wire = unescape_imap_quoted(mailbox.as_ref());
                    let echoed_display = decode_mutf7(&echoed_wire);
                    if echoed_wire.eq_ignore_ascii_case(wire_name)
                        || echoed_display.eq_ignore_ascii_case(display_name)
                    {
                        for attr in status {
                            match attr {
                                StatusAttribute::Messages(n) => messages = Some(*n),
                                StatusAttribute::Unseen(u) => unseen = Some(*u),
                                _ => {}
                            }
                        }
                    }
                }
            },
        )
        .await?;

        let (Some(message_count), Some(unread_count)) = (messages, unseen) else {
            return Err(Error::Imap {
                operation: format!("status '{display_name}'"),
                detail: "server returned OK without matching STATUS (MESSAGES UNSEEN) counts"
                    .to_owned(),
            });
        };

        let kind = classify_mailbox_with_context(
            self.profile,
            display_name,
            !special_use.is_empty(),
            &self.trash_folder,
        );
        Ok(MailboxInfo {
            name: display_name.to_owned(),
            kind,
            message_count,
            unread_count,
            special_use,
        })
    }

    async fn select_or_examine(
        &mut self,
        mailbox: &str,
        read_only: bool,
    ) -> Result<(u32, Option<u32>)> {
        let wire = encode_mutf7(mailbox);
        let verb = if read_only { "EXAMINE" } else { "SELECT" };
        let op = if read_only { "examine" } else { "select" };
        let cmd = format!("{verb} {}", quote_imap_str(&wire)?);

        let mut exists: Option<u32> = None;
        let mut uid_validity: Option<u32> = None;
        self.run_checked_command(&format!("{op} '{mailbox}'"), &cmd, Some(mailbox), |resp| {
            match resp {
                Response::MailboxData(MailboxDatum::Exists(n)) => exists = Some(*n),
                Response::Data { outcome, .. } | Response::Done { outcome, .. } => {
                    if let Some(ResponseCode::UidValidity(v)) = outcome.code {
                        uid_validity = Some(v);
                    }
                }
                _ => {}
            }
        })
        .await?;

        let exists = exists.ok_or_else(|| Error::Imap {
            operation: format!("{op} '{mailbox}'"),
            detail: "server returned OK without untagged EXISTS count".to_owned(),
        })?;
        self.selected_mailbox = Some(mailbox.to_owned());
        Ok((exists, uid_validity))
    }

    async fn lookup_special_use(&mut self, mailbox: &str) -> Result<Vec<String>> {
        let wire = encode_mutf7(mailbox);
        let items = self.list_raw(&wire).await?;
        Ok(items
            .into_iter()
            .find(|item| {
                item.wire_name.eq_ignore_ascii_case(&wire)
                    || item.display_name.eq_ignore_ascii_case(mailbox)
            })
            .map(|item| item.special_use)
            .unwrap_or_default())
    }
}

async fn read_and_validate_greeting<T>(client: &mut Client<T>) -> Result<bool>
where
    T: AsyncRead + AsyncWrite + Unpin + fmt::Debug + Send,
{
    let greeting = client.read_response().await.map_err(|err| Error::Imap {
        operation: "greeting".to_owned(),
        detail: truncate_detail(&format!("failed reading server greeting: {err}")),
    })?;
    let Some(resp) = greeting else {
        return Err(Error::Imap {
            operation: "greeting".to_owned(),
            detail: "server closed connection before sending greeting".to_owned(),
        });
    };

    match resp.parsed() {
        Response::Data {
            status: Status::Ok,
            outcome,
        } => {
            let has_move = matches!(
                &outcome.code,
                Some(ResponseCode::Capabilities(caps)) if caps_include_move(caps)
            );
            Ok(has_move)
        }
        Response::Data {
            status: Status::Bye,
            outcome,
        } => {
            let msg = outcome
                .information
                .as_deref()
                .map(truncate_detail)
                .unwrap_or_else(|| "server rejected connection".to_owned());
            Err(Error::Imap {
                operation: "greeting".to_owned(),
                detail: format!("server sent BYE in greeting: {msg}"),
            })
        }
        Response::Data {
            status: Status::PreAuth,
            ..
        } => Err(Error::Imap {
            operation: "greeting".to_owned(),
            detail: "server sent PREAUTH greeting; explicit LOGIN is required".to_owned(),
        }),
        other => Err(Error::Imap {
            operation: "greeting".to_owned(),
            detail: truncate_detail(&format!("unexpected IMAP greeting: {other:?}")),
        }),
    }
}

fn caps_include_move(caps: &[Capability<'_>]) -> bool {
    caps.iter()
        .any(|c| matches!(c, Capability::Atom(s) if s.eq_ignore_ascii_case("MOVE")))
}

fn extract_special_use_attrs(attrs: &[NameAttribute<'_>]) -> Vec<String> {
    let mut out = Vec::new();
    for attr in attrs {
        let label = match attr {
            NameAttribute::All => Some("\\All"),
            NameAttribute::Archive => Some("\\Archive"),
            NameAttribute::Drafts => Some("\\Drafts"),
            NameAttribute::Flagged => Some("\\Flagged"),
            NameAttribute::Junk => Some("\\Junk"),
            NameAttribute::Sent => Some("\\Sent"),
            NameAttribute::Trash => Some("\\Trash"),
            NameAttribute::Extension(ext)
                if ext.eq_ignore_ascii_case("\\Important")
                    || ext.eq_ignore_ascii_case("\\Spam") =>
            {
                Some(ext.as_ref())
            }
            _ => None,
        };
        if let Some(s) = label {
            out.push(s.to_owned());
        }
    }
    out
}

fn quote_imap_str(value: &str) -> Result<String> {
    if value.contains('\r') || value.contains('\n') || value.contains('\0') {
        return Err(Error::InvalidMailboxName {
            name: value.to_owned(),
            reason: "IMAP string argument must not contain CR, LF, or NUL".to_owned(),
        });
    }
    Ok(format!(
        "\"{}\"",
        value.replace('\\', r"\\").replace('"', r#"\""#)
    ))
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

fn truncate_detail(input: &str) -> String {
    let clean: String = input
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if clean.chars().count() <= MAX_ERROR_DETAIL_CHARS {
        clean
    } else {
        let mut out: String = clean.chars().take(MAX_ERROR_DETAIL_CHARS).collect();
        out.push_str("...");
        out
    }
}

impl ImapBackend for AsyncImapClient {
    async fn list_mailboxes(&mut self) -> Result<Vec<MailboxInfo>> {
        let listed = self.list_raw("*").await?;
        let mut results = Vec::new();

        for item in listed {
            if item.no_select {
                continue;
            }
            // If a single mailbox becomes unreadable or disappears between LIST and STATUS,
            // skip it rather than aborting the whole folder listing or fabricating count=0.
            match self
                .status_checked(&item.wire_name, &item.display_name, item.special_use)
                .await
            {
                Ok(info) => results.push(info),
                Err(Error::NotFound { .. }) => continue,
                Err(err) => return Err(err),
            }
        }

        results.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(results)
    }

    async fn mailbox_status(&mut self, mailbox: &str) -> Result<MailboxInfo> {
        let wire = encode_mutf7(mailbox);
        let special_use = self.lookup_special_use(mailbox).await?;
        self.status_checked(&wire, mailbox, special_use).await
    }

    async fn list_children(&mut self, mailbox: &str) -> Result<Vec<String>> {
        let listed = self.list_raw("*").await?;
        Ok(listed
            .into_iter()
            .map(|item| item.display_name)
            .filter(|name| is_descendant_mailbox(name, mailbox))
            .collect())
    }

    async fn examine_mailbox(&mut self, mailbox: &str) -> Result<(u32, Option<u32>)> {
        self.select_or_examine(mailbox, true).await
    }

    async fn create_mailbox(&mut self, mailbox: &str) -> Result<()> {
        let wire = encode_mutf7(mailbox);
        let cmd = format!("CREATE {}", quote_imap_str(&wire)?);
        self.run_checked_command(&format!("create '{mailbox}'"), &cmd, None, |_| {})
            .await?;
        Ok(())
    }

    async fn rename_mailbox(&mut self, from: &str, to: &str) -> Result<()> {
        let wire_from = encode_mutf7(from);
        let wire_to = encode_mutf7(to);
        let cmd = format!(
            "RENAME {} {}",
            quote_imap_str(&wire_from)?,
            quote_imap_str(&wire_to)?
        );
        self.run_checked_command(
            &format!("rename '{from}' -> '{to}'"),
            &cmd,
            Some(from),
            |_| {},
        )
        .await?;
        Ok(())
    }

    async fn delete_mailbox(&mut self, mailbox: &str) -> Result<()> {
        // Proton Mail Bridge (gluon) disconnects with `* BYE` if the currently selected
        // mailbox is deleted. Switch the selection away to INBOX first.
        if self
            .selected_mailbox
            .as_deref()
            .is_some_and(|sel| sel.eq_ignore_ascii_case(mailbox))
        {
            let _ = self.select_or_examine("INBOX", true).await?;
        }

        let wire = encode_mutf7(mailbox);
        let cmd = format!("DELETE {}", quote_imap_str(&wire)?);
        self.run_checked_command(&format!("delete '{mailbox}'"), &cmd, Some(mailbox), |_| {})
            .await?;
        Ok(())
    }

    async fn list_uids(&mut self, mailbox: &str, imap_search_criteria: &str) -> Result<UidListing> {
        let (_exists, uid_validity) = self.select_or_examine(mailbox, true).await?;
        let cmd = format!("UID SEARCH {imap_search_criteria}");
        let mut uids = Vec::new();
        self.run_checked_command(&format!("uid_search '{mailbox}'"), &cmd, None, |resp| {
            if let Response::MailboxData(MailboxDatum::Search(found)) = resp {
                uids.extend_from_slice(found);
            }
        })
        .await?;

        uids.sort_unstable();
        uids.dedup();
        Ok(UidListing { uid_validity, uids })
    }

    async fn fetch_headers(&mut self, mailbox: &str, uids: &[u32]) -> Result<Vec<MessageSummary>> {
        if uids.is_empty() {
            return Ok(Vec::new());
        }
        let _ = self.select_or_examine(mailbox, true).await?;

        let mut by_uid: HashMap<u32, MessageSummary> = HashMap::with_capacity(uids.len());
        for chunk in chunk_uids(uids, self.fetch_batch_size) {
            let expected: HashSet<u32> = chunk.iter().copied().collect();
            let seq_set = format_uid_set(&chunk);
            let cmd = format!("UID FETCH {seq_set} {HEADER_FETCH_QUERY}");
            self.run_checked_command(
                &format!("uid_fetch headers '{mailbox}'"),
                &cmd,
                None,
                |resp| {
                    if let Response::Fetch(_, attrs) = resp {
                        if let Some(summary) = attrs_to_summary(attrs, &expected) {
                            by_uid.insert(summary.uid, summary);
                        }
                    }
                },
            )
            .await?;
        }

        let mut summaries: Vec<MessageSummary> = by_uid.into_values().collect();
        summaries.sort_by_key(|m| m.uid);
        Ok(summaries)
    }

    async fn fetch_raw_message(&mut self, mailbox: &str, uid: u32) -> Result<RawMessage> {
        let _ = self.select_or_examine(mailbox, true).await?;
        let cmd = format!("UID FETCH {uid} (UID FLAGS BODY.PEEK[])");
        let mut found: Option<RawMessage> = None;
        self.run_checked_command(
            &format!("uid_fetch body '{mailbox}' uid={uid}"),
            &cmd,
            None,
            |resp| {
                if found.is_some() {
                    return;
                }
                if let Response::Fetch(_, attrs) = resp {
                    let mut found_uid = None;
                    let mut body: Option<&[u8]> = None;
                    let mut flags = Vec::new();
                    for attr in attrs {
                        match attr {
                            AttributeValue::Uid(id) => found_uid = Some(*id),
                            AttributeValue::BodySection {
                                section: None,
                                data: Some(bytes),
                                ..
                            }
                            | AttributeValue::Rfc822(Some(bytes)) => body = Some(bytes.as_ref()),
                            AttributeValue::Flags(raw_flags) => {
                                flags = raw_flags.iter().map(|s| s.to_string()).collect();
                            }
                            _ => {}
                        }
                    }
                    if found_uid == Some(uid) {
                        if let Some(raw_bytes) = body {
                            found = Some(RawMessage {
                                uid,
                                flags,
                                raw_bytes: raw_bytes.to_vec(),
                            });
                        }
                    }
                }
            },
        )
        .await?;

        found.ok_or_else(|| Error::NotFound {
            target: format!("{mailbox}#{uid}"),
            reason: "message UID not found in mailbox".to_owned(),
        })
    }

    async fn move_uids(
        &mut self,
        source: &str,
        destination: &str,
        uids: &[u32],
        expected_uid_validity: Option<u32>,
    ) -> Result<MoveBatchResult> {
        if uids.is_empty() {
            return Ok(MoveBatchResult { confirmed_count: 0 });
        }
        if !self.supports_move {
            return Err(Error::Imap {
                operation: format!("uid_move '{source}' -> '{destination}'"),
                detail: "IMAP server does not advertise RFC 6851 MOVE capability".to_owned(),
            });
        }

        let (_exists, live_uid_validity) = self.select_or_examine(source, false).await?;
        if let Some(expected) = expected_uid_validity {
            if live_uid_validity != Some(expected) {
                return Err(Error::SafetyViolation {
                    target: source.to_owned(),
                    reason: format!(
                        "mailbox UIDVALIDITY changed (expected {expected}, got {live_uid_validity:?}); aborting UID MOVE to avoid moving the wrong messages"
                    ),
                });
            }
        }

        let wire_dst = encode_mutf7(destination);
        let seq_set = format_uid_set(uids);
        let cmd = format!("UID MOVE {seq_set} {}", quote_imap_str(&wire_dst)?);
        let mut copyuid_count = None;
        self.run_checked_command(
            &format!("uid_move '{source}' -> '{destination}'"),
            &cmd,
            None,
            |resp| {
                if let Response::Data { outcome, .. } | Response::Done { outcome, .. } = resp {
                    if let Some(ResponseCode::CopyUid(_, src_uids, _)) = &outcome.code {
                        let count: usize = src_uids
                            .iter()
                            .map(|m| match m {
                                imap_proto::rfc4315::UidSetMember::Uid(_) => 1,
                                imap_proto::rfc4315::UidSetMember::UidRange(r) => {
                                    (*r.end()).saturating_sub(*r.start()) as usize + 1
                                }
                            })
                            .sum();
                        copyuid_count = Some(count);
                    }
                }
            },
        )
        .await?;

        Ok(MoveBatchResult {
            confirmed_count: copyuid_count.unwrap_or(uids.len()),
        })
    }

    async fn logout(&mut self) -> Result<()> {
        if self.dead {
            return Ok(());
        }
        let res = self
            .run_checked_command("logout", "LOGOUT", None, |_| {})
            .await;
        self.dead = true;
        res.map(|_| ())
    }
}

fn attrs_to_summary(
    attrs: &[AttributeValue<'_>],
    expected_uids: &HashSet<u32>,
) -> Option<MessageSummary> {
    let mut uid = None;
    let mut size = 0u32;
    let mut seen = false;
    let mut flagged = false;
    let mut answered = false;
    let mut env = None;
    let mut internal_date = None;
    let mut has_attachments = false;
    let mut has_list_unsubscribe = false;

    for attr in attrs {
        match attr {
            AttributeValue::Uid(id) => uid = Some(*id),
            AttributeValue::Rfc822Size(sz) => size = *sz,
            AttributeValue::Flags(raw_flags) => {
                for f in raw_flags {
                    if f.eq_ignore_ascii_case("\\Seen") {
                        seen = true;
                    } else if f.eq_ignore_ascii_case("\\Flagged") {
                        flagged = true;
                    } else if f.eq_ignore_ascii_case("\\Answered") {
                        answered = true;
                    }
                }
            }
            AttributeValue::Envelope(e) => env = Some(&**e),
            AttributeValue::InternalDate(dt) => {
                internal_date = DateTime::parse_from_str(dt.as_ref(), IMAP_INTERNALDATE_FMT)
                    .ok()
                    .map(|parsed| parsed.with_timezone(&Utc));
            }
            AttributeValue::BodyStructure(bs) => {
                has_attachments = has_attachments_in_bodystructure(bs);
            }
            AttributeValue::BodySection {
                section: Some(SectionPath::Full(MessageSection::Header)),
                data: Some(hdr),
                ..
            }
            | AttributeValue::Rfc822Header(Some(hdr)) => {
                has_list_unsubscribe = parse_list_unsubscribe_header(hdr.as_ref()).is_some();
            }
            _ => {}
        }
    }

    // Ignore unsolicited flag-only FETCH updates: require a requested UID AND an ENVELOPE.
    let uid = uid.filter(|id| expected_uids.contains(id))?;
    let env = env?;

    let from = env
        .from
        .as_ref()
        .and_then(|addrs| addrs.first())
        .and_then(imap_address_to_email);

    let to = env
        .to
        .as_ref()
        .map(|addrs| addrs.iter().filter_map(imap_address_to_email).collect())
        .unwrap_or_default();

    let subject = env
        .subject
        .as_deref()
        .map(decode_envelope_field)
        .unwrap_or_default();

    let message_id = env
        .message_id
        .as_deref()
        .map(|b| unescape_imap_quoted(&String::from_utf8_lossy(b)))
        .and_then(|s| normalize_message_id(&s));

    let date = internal_date.or_else(|| {
        env.date
            .as_deref()
            .and_then(|b| parse_rfc5322_date(&String::from_utf8_lossy(b)))
    });

    Some(MessageSummary {
        uid,
        message_id,
        from,
        to,
        subject,
        date,
        size,
        seen,
        flagged,
        answered,
        has_attachments,
        has_list_unsubscribe,
    })
}

fn decode_envelope_field(raw: &[u8]) -> String {
    let decoded = decode_rfc2047(raw);
    unescape_imap_quoted(&decoded)
}

fn imap_address_to_email(addr: &ImapAddress<'_>) -> Option<EmailAddress> {
    let mailbox = addr
        .mailbox
        .as_deref()
        .map(|b| unescape_imap_quoted(&String::from_utf8_lossy(b)))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())?;
    let host = addr
        .host
        .as_deref()
        .map(|b| unescape_imap_quoted(&String::from_utf8_lossy(b)))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())?;
    let name = addr
        .name
        .as_deref()
        .map(decode_envelope_field)
        .filter(|s| !s.is_empty());

    Some(EmailAddress::new(name, format!("{mailbox}@{host}")))
}
