use std::error::Error as _;
use std::future::Future;
use std::io;
use std::time::Duration;

use lettre::Message;
use lettre::address::Envelope;
use lettre::message::header::{HeaderName, HeaderValue};
use lettre::message::{Attachment, Mailbox, MultiPart};
use lettre::transport::smtp::Error as SmtpError;
use lettre::transport::smtp::authentication::{Credentials, DEFAULT_MECHANISMS};
use lettre::transport::smtp::client::{AsyncSmtpConnection, SmtpConnection, TlsParameters};
use lettre::transport::smtp::commands::{Data, Mail, Rcpt};
use lettre::transport::smtp::extension::{
    ClientId, Extension, MailBodyParameter, MailParameter, ServerInfo,
};
use secrecy::ExposeSecret;

use crate::error::{DeliveryUnknown, Error, Result, enhanced_code};
use crate::types::{Email, SmtpConfig, SmtpSecurity};

const MAX_RETRIES: u32 = 3;
const INITIAL_BACKOFF_MS: u64 = 1000;

/// Per-send transport timeout. A relay that hangs must not stall a shared email
/// job queue, so every connect+send is bounded.
const SEND_TIMEOUT: Duration = Duration::from_secs(20);
/// The slowest transfer, in bytes per second, a large message is still given
/// time for on top of [`SEND_TIMEOUT`].
const MIN_SEND_RATE: f64 = 128.0 * 1024.0;
/// The message is sent by then: only the goodbye is waited for.
const QUIT_TIMEOUT: Duration = Duration::from_secs(1);

const FALLBACK_TEXT: &str = "If this message isn't displaying correctly, please enable HTML in your email settings or try a different email client.";

/// Builds a lettre `Message` from an `Email` and sender address.
fn build_message(email: Email, from: &str) -> Result<Message> {
    let mut multipart = MultiPart::mixed().multipart(MultiPart::alternative_plain_html(
        FALLBACK_TEXT.to_string(),
        email.body,
    ));

    for attachment in email.attachments {
        let attachment = Attachment::new(attachment.filename)
            .body(attachment.data, attachment.content_type.parse()?);
        multipart = multipart.singlepart(attachment);
    }

    // Not an `AddressError`: that one is permanent, and callers drop the
    // recipient for it.
    let from = from.parse().map_err(|e| {
        let e = format!("invalid sender address {from:?}: {e}");
        lettre::error::Error::Io(io::Error::new(io::ErrorKind::InvalidInput, e))
    })?;
    // lettre panics on a display name with a line break followed by text.
    let to = Mailbox::new(
        email.to.name.map(|name| name.replace(['\r', '\n'], " ")),
        email.to.email,
    );
    let mut builder = Message::builder().from(from).to(to).subject(email.subject);

    // Bulk mail carries a one-click unsubscribe so it lands under the
    // Gmail/Yahoo bulk-sender rules; transactional mail leaves it off.
    if let Some(value) = email.list_unsubscribe {
        builder = builder
            .raw_header(HeaderValue::new(
                HeaderName::new_from_ascii_str("List-Unsubscribe"),
                value,
            ))
            .raw_header(HeaderValue::new(
                HeaderName::new_from_ascii_str("List-Unsubscribe-Post"),
                "List-Unsubscribe=One-Click".to_string(),
            ));
    }

    Ok(builder.multipart(multipart)?)
}

/// Returns true if the error is a transport-level error worth retrying. Not a
/// timeout: the next attempt would hold the caller just as long. A message the
/// relay may have taken ([`DeliveryUnknown`]) is no `SmtpTransportError`.
fn is_retryable(err: &Error) -> bool {
    matches!(err, Error::SmtpTransportError(e) if !e.is_permanent() && !is_timeout(e))
}

/// lettre's own `is_timeout` misses the `WouldBlock` that a blocking socket's
/// timeout is on Unix.
fn is_timeout(err: &SmtpError) -> bool {
    std::iter::successors(err.source(), |&e| e.source())
        .filter_map(|e| e.downcast_ref::<io::Error>())
        .any(|e| {
            matches!(
                e.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            )
        })
}

fn credentials(config: &SmtpConfig) -> Credentials {
    Credentials::new(
        config.user.expose_secret().to_string(),
        config.password.expose_secret().to_string(),
    )
}

/// The relay to send through. Every message gets a connection of its own: a
/// reply that a timeout or a cancelled send left unread can then never be taken
/// for the next message's.
struct Relay {
    config: SmtpConfig,
    tls: Option<TlsParameters>,
    timeout: Duration,
}

impl Relay {
    fn new(config: SmtpConfig, timeout: Duration) -> Result<Self> {
        let tls = match config.security {
            SmtpSecurity::None => {
                tracing::warn!(host = %config.host, "SMTP transport is plaintext (no TLS, no auth)");
                None
            }
            SmtpSecurity::Tls | SmtpSecurity::StartTls => {
                Some(TlsParameters::new(config.host.clone())?)
            }
        };
        Ok(Self {
            config,
            tls,
            timeout,
        })
    }

    fn address(&self) -> (&str, u16) {
        (&self.config.host, self.config.port)
    }

    /// TLS from the first byte on.
    fn implicit_tls(&self) -> Option<&TlsParameters> {
        self.tls
            .as_ref()
            .filter(|_| self.config.security == SmtpSecurity::Tls)
    }

    async fn connect(&self) -> core::result::Result<AsyncSmtpConnection, SmtpError> {
        let found = tokio::net::lookup_host(self.address()).await;
        let count = found.map_or(1, |addresses| addresses.count());
        self.connect_to(self.address(), count).await
    }

    /// lettre tries the addresses in turn, each for the timeout given to it.
    /// Dead ones must leave time for the next, and for the message.
    async fn connect_to(
        &self,
        address: impl tokio::net::ToSocketAddrs,
        count: usize,
    ) -> core::result::Result<AsyncSmtpConnection, SmtpError> {
        let hello = ClientId::default();
        let tls = self.implicit_tls().cloned();
        let all = self.timeout.mul_f64(0.75);
        let timeout = Some((self.timeout / 4).min(all.div_f64(count.max(1) as f64)));
        let mut conn =
            AsyncSmtpConnection::connect_tokio1(address, timeout, &hello, tls, None).await?;
        if let Some(tls) = &self.tls {
            if self.config.security == SmtpSecurity::StartTls {
                conn.starttls(tls.clone(), &hello).await?;
            }
            conn.auth(DEFAULT_MECHANISMS, &credentials(&self.config))
                .await?;
        }
        Ok(conn)
    }

    fn connect_blocking(&self) -> core::result::Result<SmtpConnection, SmtpError> {
        let hello = ClientId::default();
        let tls = self.implicit_tls();
        let timeout = Some(self.timeout);
        let mut conn = SmtpConnection::connect(self.address(), timeout, &hello, tls, None)?;
        if let Some(tls) = &self.tls {
            if self.config.security == SmtpSecurity::StartTls {
                conn.starttls(tls, &hello)?;
            }
            conn.auth(DEFAULT_MECHANISMS, &credentials(&self.config))?;
        }
        Ok(conn)
    }

    /// One attempt. lettre bounds only the connect of an async connection, so a
    /// relay that goes quiet after it would hold the send forever.
    async fn send(&self, envelope: &Envelope, raw: &[u8]) -> Result<()> {
        let limit = self.timeout + Duration::from_secs_f64(raw.len() as f64 / MIN_SEND_RATE);
        let mut sending = false;
        let sent = tokio::time::timeout(limit, self.transact(envelope, raw, &mut sending)).await;
        let mut conn = match sent {
            Ok(sent) => sent?,
            Err(_) if sending => return Err(DeliveryUnknown::error(timed_out())),
            Err(_) => return Err(lettre::error::Error::Io(timed_out()).into()),
        };
        let _ = tokio::time::timeout(QUIT_TIMEOUT, conn.quit()).await;
        Ok(())
    }

    /// `sending` turns true once the relay may have the message.
    async fn transact(
        &self,
        envelope: &Envelope,
        raw: &[u8],
        sending: &mut bool,
    ) -> Result<AsyncSmtpConnection> {
        let mut conn = self.connect().await.map_err(before_recipient)?;
        let mail = mail_command(envelope, raw, conn.server_info())?;
        conn.command(mail).await.map_err(before_recipient)?;
        for to in envelope.to() {
            conn.command(Rcpt::new(to.clone(), vec![])).await?;
        }
        conn.command(Data).await.map_err(message_refused)?;
        *sending = true;
        conn.message(raw).await.map_err(after_message)?;
        Ok(conn)
    }

    /// One attempt, with the timeout on each read and write.
    fn send_blocking(&self, envelope: &Envelope, raw: &[u8]) -> Result<()> {
        let mut conn = self.connect_blocking().map_err(before_recipient)?;
        let mail = mail_command(envelope, raw, conn.server_info())?;
        conn.command(mail).map_err(before_recipient)?;
        for to in envelope.to() {
            conn.command(Rcpt::new(to.clone(), vec![]))?;
        }
        conn.command(Data).map_err(message_refused)?;
        conn.message(raw).map_err(after_message)?;
        let _ = conn.set_timeout(Some(QUIT_TIMEOUT));
        let _ = conn.quit();
        Ok(())
    }
}

/// `MAIL` with the extensions the message needs, as lettre's own `send` does it.
fn mail_command(envelope: &Envelope, raw: &[u8], server: &ServerInfo) -> Result<Mail> {
    let mut parameters = vec![];
    let mut addresses = envelope.from().into_iter().chain(envelope.to());
    for (needed, extension, parameter) in [
        (
            addresses.any(|a| !AsRef::<str>::as_ref(a).is_ascii()),
            Extension::SmtpUtfEight,
            MailParameter::SmtpUtfEight,
        ),
        (
            !raw.is_ascii(),
            Extension::EightBitMime,
            MailParameter::Body(MailBodyParameter::EightBitMime),
        ),
    ] {
        if needed {
            if !server.supports_feature(extension) {
                let e = format!("the SMTP relay does not support {extension}");
                let e = io::Error::new(io::ErrorKind::Unsupported, e);
                return Err(lettre::error::Error::Io(e).into());
            }
            parameters.push(parameter);
        }
    }
    Ok(Mail::new(envelope.from().cloned(), parameters))
}

/// The relay has not heard of the recipient yet: a refusal is about our login,
/// address or server. Not a `SmtpTransportError`: that one is permanent, and
/// callers drop the recipient for it.
fn before_recipient(e: SmtpError) -> Error {
    if e.is_permanent() {
        lettre::error::Error::Io(io::Error::other(e)).into()
    } else {
        e.into()
    }
}

/// `RCPT` was accepted: a refusal after it is about the message or us (spam,
/// size, quota, an unverified sender) unless its code names the recipient.
fn message_refused(e: SmtpError) -> Error {
    let code = enhanced_code(&e);
    if e.is_permanent() && !code.starts_with("5.1.") && code != "5.2.1" {
        lettre::error::Error::Io(io::Error::other(e)).into()
    } else {
        e.into()
    }
}

/// Without the relay's answer nobody knows whether it took the message.
fn after_message(e: SmtpError) -> Error {
    if e.status().is_some() {
        message_refused(e)
    } else {
        DeliveryUnknown::error(e)
    }
}

fn timed_out() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        "the SMTP relay did not answer in time",
    )
}

fn log_retry(attempt: u32, backoff: u64) {
    tracing::warn!(
        attempt = attempt + 1,
        max = MAX_RETRIES,
        backoff_ms = backoff,
        "SMTP send failed, retrying"
    );
}

// ============================================================================
// Sync Client
// ============================================================================

pub trait SmtpClient {
    fn send_email(&self, email: Email) -> Result<()>;
}

/// Synchronous SMTP client implementation using lettre.
///
/// The TLS setup is built once, so a client should be constructed once and
/// shared rather than rebuilt per send. Each message gets its own connection.
pub struct SmtpClientImpl {
    relay: Relay,
}

impl SmtpClientImpl {
    /// Prepares the relay described by `config`. Does no I/O.
    ///
    /// # Errors
    /// Returns an error if the relay hostname is unusable.
    pub fn new(config: SmtpConfig) -> Result<Self> {
        Self::with_timeout(config, SEND_TIMEOUT)
    }

    fn with_timeout(config: SmtpConfig, timeout: Duration) -> Result<Self> {
        Ok(SmtpClientImpl {
            relay: Relay::new(config, timeout)?,
        })
    }
}

impl SmtpClient for SmtpClientImpl {
    fn send_email(&self, email: Email) -> Result<()> {
        let message = build_message(email, &self.relay.config.from)?;
        let raw = message.formatted();

        let mut last_err = None;
        for attempt in 0..MAX_RETRIES {
            match self.relay.send_blocking(message.envelope(), &raw) {
                Ok(()) => return Ok(()),
                Err(err) => {
                    if !is_retryable(&err) || attempt + 1 == MAX_RETRIES {
                        return Err(err);
                    }
                    let backoff = INITIAL_BACKOFF_MS * 2u64.pow(attempt);
                    log_retry(attempt, backoff);
                    std::thread::sleep(Duration::from_millis(backoff));
                    last_err = Some(err);
                }
            }
        }

        Err(last_err.expect("retry loop always records an error before exhausting attempts"))
    }
}

// ============================================================================
// Async Client
// ============================================================================

pub trait AsyncSmtpClient {
    /// Dropping the future before it ends leaves open whether the mail was
    /// sent, as [`Error::is_delivery_unknown`] does.
    fn send_email(&self, email: Email) -> impl Future<Output = Result<()>> + Send;
}

/// Asynchronous SMTP client implementation using lettre with Tokio.
///
/// The TLS setup is built once, so a client should be constructed once and
/// shared rather than rebuilt per send. Each message gets its own connection.
pub struct AsyncSmtpClientImpl {
    relay: Relay,
}

impl AsyncSmtpClientImpl {
    /// Prepares the relay described by `config`. Does no I/O.
    ///
    /// # Errors
    /// Returns an error if the relay hostname is unusable.
    pub fn new(config: SmtpConfig) -> Result<Self> {
        Self::with_timeout(config, SEND_TIMEOUT)
    }

    fn with_timeout(config: SmtpConfig, timeout: Duration) -> Result<Self> {
        Ok(AsyncSmtpClientImpl {
            relay: Relay::new(config, timeout)?,
        })
    }
}

impl AsyncSmtpClient for AsyncSmtpClientImpl {
    async fn send_email(&self, email: Email) -> Result<()> {
        let message = build_message(email, &self.relay.config.from)?;
        let raw = message.formatted();

        let mut last_err = None;
        for attempt in 0..MAX_RETRIES {
            match self.relay.send(message.envelope(), &raw).await {
                Ok(()) => return Ok(()),
                Err(err) => {
                    if !is_retryable(&err) || attempt + 1 == MAX_RETRIES {
                        return Err(err);
                    }
                    let backoff = INITIAL_BACKOFF_MS * 2u64.pow(attempt);
                    log_retry(attempt, backoff);
                    tokio::time::sleep(Duration::from_millis(backoff)).await;
                    last_err = Some(err);
                }
            }
        }

        Err(last_err.expect("retry loop always records an error before exhausting attempts"))
    }
}

/// Send one email using an explicit [`SmtpConfig`] — the per-tenant custom
/// sender path, where the config differs per message.
///
/// Makes a **single** attempt bounded by [`SEND_TIMEOUT`]; there is no retry,
/// so a caller draining a shared queue stays responsive and can apply its own
/// backoff policy. Use
/// [`AsyncSmtpClientImpl`] instead when one config serves every message.
pub async fn send_email_with(config: &SmtpConfig, email: Email) -> Result<()> {
    send_once(config, email, SEND_TIMEOUT).await
}

async fn send_once(config: &SmtpConfig, email: Email, timeout: Duration) -> Result<()> {
    let message = build_message(email, &config.from)?;
    Relay::new(config.clone(), timeout)?
        .send(message.envelope(), &message.formatted())
        .await
}

#[cfg(test)]
mod properties {
    use super::*;
    use crate::types::EmailAttachment;

    /// Text from a caller, with line breaks and a header ready to slip in.
    fn text(g: &mut ephyra::Source) -> String {
        (0..g.int(0usize..=8))
            .map(|_| {
                *g.pick(&[
                    "a",
                    " ",
                    "\r\n",
                    "\n",
                    "\r",
                    "\r\n\t",
                    "X-Injected: 1",
                    ":",
                    "\"",
                    ";",
                    "ü",
                    "=?utf-8?q?",
                    "<https://x.test/u>",
                    "a-long-word-to-make-the-line-fold-somewhere-past-seventy-eight-chars",
                ])
            })
            .collect()
    }

    fn email(g: &mut ephyra::Source) -> Email {
        let name = g.bool_with(0.5).then(|| text(g));
        let to = Mailbox::new(name, "to@example.com".parse().unwrap());
        let mut builder = Email::builder(to)
            .subject(text(g))
            .body(g.pick(&["<p>hi</p>", "plain"]).to_string());
        if g.bool_with(0.5) {
            builder = builder.list_unsubscribe(text(g));
        }
        for _ in 0..g.int(0usize..=2) {
            let content_type = if g.bool_with(0.8) {
                "application/pdf".to_string()
            } else {
                text(g)
            };
            builder = builder.attachment(EmailAttachment {
                filename: text(g),
                content_type,
                data: vec![1, 2, 3],
            });
        }
        builder.build()
    }

    /// "a caller's text adds a header" never: whatever the subject, recipient
    /// name, unsubscribe value or attachment name holds, every line of the
    /// message that looks like a header was written by us.
    #[test]
    fn no_text_adds_a_header() {
        let config = ephyra::Config::default().name("smtp_headers").tests(20_000);
        ephyra::check(&config, email, |email: Email| {
            let Ok(message) = build_message(email.clone(), "Sender <from@example.com>") else {
                return;
            };
            let raw = String::from_utf8(message.formatted()).unwrap();
            for line in raw.split("\r\n") {
                assert!(
                    !line.contains('\r') && !line.contains('\n'),
                    "bare line break in {line:?}\n{raw}"
                );
                assert!(!line.starts_with("X-Injected"), "{email:?}\n{raw}");
            }
        })
        .assert_passed();
    }
}

/// Against a stand-in relay on localhost, for the answers a healthy one never
/// gives.
#[cfg(test)]
mod relay {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    use super::*;

    /// Shorter than the relay's [`LATE`], long enough for a busy machine.
    const LIMIT: Duration = Duration::from_millis(400);
    const LATE: Duration = Duration::from_millis(1200);

    /// What the relay saw: connections, and complete messages.
    #[derive(Default, Clone, Copy, Debug, PartialEq)]
    struct Seen {
        connections: u32,
        messages: u32,
    }

    #[derive(Clone, Copy)]
    struct Answers {
        mail: &'static str,
        rcpt: &'static str,
        data: &'static str,
        /// Comes [`LATE`]. `None`: hangs up instead.
        first_message: Option<&'static str>,
        next_messages: &'static str,
    }

    const HEALTHY: Answers = Answers {
        mail: "250 ok",
        rcpt: "250 ok",
        data: "354 go on",
        first_message: Some("250 queued"),
        next_messages: "250 queued",
    };

    /// `None`: accepts connections and never says a word.
    fn relay(answers: Option<Answers>) -> (SmtpConfig, Arc<Mutex<Seen>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let config = SmtpConfig {
            from: "Sender <from@example.com>".into(),
            host: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
            user: "".into(),
            password: "".into(),
            security: SmtpSecurity::None,
        };
        let seen = Arc::new(Mutex::new(Seen::default()));
        let record = seen.clone();
        std::thread::spawn(move || {
            for socket in listener.incoming() {
                let mut socket = socket.unwrap();
                record.lock().unwrap().connections += 1;
                let record = record.clone();
                std::thread::spawn(move || {
                    let mut lines = BufReader::new(socket.try_clone().unwrap()).lines();
                    let Some(answers) = answers else {
                        while let Some(Ok(_)) = lines.next() {}
                        return;
                    };
                    let mut say = |text: &str| write!(socket, "{text}\r\n").is_ok();
                    say("220 relay");
                    while let Some(Ok(line)) = lines.next() {
                        let answer = match line.get(..4) {
                            Some("MAIL") => answers.mail,
                            Some("RCPT") => answers.rcpt,
                            Some("DATA") if !answers.data.starts_with("354") => answers.data,
                            Some("DATA") => {
                                say(answers.data);
                                while lines.next().unwrap().unwrap() != "." {}
                                let first = {
                                    let mut seen = record.lock().unwrap();
                                    seen.messages += 1;
                                    seen.messages == 1
                                };
                                if first {
                                    let Some(receipt) = answers.first_message else {
                                        return;
                                    };
                                    std::thread::sleep(LATE);
                                    receipt
                                } else {
                                    answers.next_messages
                                }
                            }
                            _ => "250 ok",
                        };
                        if !say(answer) {
                            return;
                        }
                    }
                });
            }
        });
        (config, seen)
    }

    fn email() -> Email {
        Email::builder("to@example.com".parse().unwrap())
            .subject("Hi")
            .body("<p>hi</p>")
            .build()
    }

    fn async_client(config: SmtpConfig) -> AsyncSmtpClientImpl {
        AsyncSmtpClientImpl::with_timeout(config, LIMIT).unwrap()
    }

    /// 192.0.2.0/24 is reserved for documentation: nothing answers there.
    #[tokio::test]
    async fn dead_addresses_leave_time_for_the_one_that_answers() {
        let (config, _) = relay(Some(HEALTHY));
        let mut addresses: Vec<std::net::SocketAddr> =
            (1..8).map(|n| ([192, 0, 2, n], 25).into()).collect();
        addresses.push(([127, 0, 0, 1], config.port).into());
        let relay = Relay::new(config, Duration::from_secs(4)).unwrap();
        let connect = relay.connect_to(&addresses[..], addresses.len());
        tokio::time::timeout(relay.timeout, connect)
            .await
            .expect("the dead addresses took all the time")
            .unwrap();
    }

    #[tokio::test]
    async fn a_silent_relay_does_not_hold_a_send_forever() {
        let (config, _) = relay(None);
        let send = async {
            let err = send_once(&config, email(), LIMIT).await.unwrap_err();
            assert!(!err.is_permanent(), "{err}");
            assert!(!err.is_delivery_unknown(), "{err}");
            let client = async_client(config);
            assert!(client.send_email(email()).await.is_err());
        };
        tokio::time::timeout(Duration::from_secs(10), send)
            .await
            .expect("the send never ended");
    }

    /// The relay took the message and was slow to say so: a second attempt
    /// would be a second mail. The connection still owes a reply, so the next
    /// message must not go over it.
    #[tokio::test]
    async fn a_late_receipt_is_neither_resent_nor_read_by_the_next_send() {
        let (config, seen) = relay(Some(HEALTHY));
        let client = async_client(config);
        let err = client.send_email(email()).await.unwrap_err();
        assert!(err.is_delivery_unknown(), "{err}");
        assert_eq!(seen.lock().unwrap().messages, 1);
        tokio::time::sleep(LATE).await;
        client.send_email(email()).await.unwrap();
        let expected = Seen {
            connections: 2,
            messages: 2,
        };
        assert_eq!(*seen.lock().unwrap(), expected);
    }

    #[test]
    fn a_late_receipt_is_not_resent_by_the_blocking_client() {
        let (config, seen) = relay(Some(HEALTHY));
        let client = SmtpClientImpl::with_timeout(config, LIMIT).unwrap();
        let err = client.send_email(email()).unwrap_err();
        assert!(err.is_delivery_unknown(), "{err}");
        std::thread::sleep(LATE);
        assert_eq!(seen.lock().unwrap().messages, 1);
    }

    /// The caller gave up while the relay was busy with the message. The next
    /// message is refused, and must not take the first one's receipt.
    #[tokio::test]
    async fn a_cancelled_send_leaves_no_reply_for_the_next() {
        let (config, seen) = relay(Some(Answers {
            next_messages: "554 refused",
            ..HEALTHY
        }));
        let client = AsyncSmtpClientImpl::new(config).unwrap();
        tokio::time::timeout(LIMIT, client.send_email(email()))
            .await
            .unwrap_err();
        assert_eq!(seen.lock().unwrap().messages, 1);
        // Time for a connection pool to take the connection back.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(client.send_email(email()).await.is_err());
        assert_eq!(seen.lock().unwrap().connections, 2);
    }

    /// The relay had the whole message when the connection broke.
    #[tokio::test]
    async fn a_lost_receipt_is_not_resent() {
        let answers = Answers {
            first_message: None,
            ..HEALTHY
        };
        let (config, seen) = relay(Some(answers));
        let err = async_client(config).send_email(email()).await.unwrap_err();
        assert!(err.is_delivery_unknown(), "{err}");
        assert_eq!(seen.lock().unwrap().messages, 1);

        let (config, seen) = relay(Some(answers));
        let sent = tokio::task::spawn_blocking(move || {
            SmtpClientImpl::with_timeout(config, LIMIT)
                .unwrap()
                .send_email(email())
        });
        let err = sent.await.unwrap().unwrap_err();
        assert!(err.is_delivery_unknown(), "{err}");
        assert_eq!(seen.lock().unwrap().messages, 1);
    }

    #[tokio::test]
    async fn only_a_refused_recipient_is_permanent() {
        let sender = |mail| Answers { mail, ..HEALTHY };
        let recipient = |rcpt| Answers { rcpt, ..HEALTHY };
        let data = |data| Answers { data, ..HEALTHY };
        let message = |answer| Answers {
            first_message: Some(answer),
            next_messages: answer,
            ..HEALTHY
        };
        // Longer than the relay takes for the first message.
        let limit = LATE * 3;
        for (answers, permanent) in [
            (recipient("550 no such user"), true),
            (recipient("550 5.1.1 <to@example.com>: User unknown"), true),
            (recipient("450 try later"), false),
            (sender("550 sender not verified"), false),
            // Postfix answers `MAIL` with 250 and refuses the sender here.
            (
                recipient("553 5.7.1 <from@example.com>: Sender address rejected"),
                false,
            ),
            (
                recipient("550 5.1.8 <from@example.com>: Domain not found"),
                false,
            ),
            (recipient("550 5.4.5 Daily sending limit exceeded"), false),
            (message("554 Email address is not verified"), false),
            (message("552 5.3.4 Message too big"), false),
            (message("550 5.1.1 User unknown"), true),
            (message("550 5.2.1 Mailbox disabled"), true),
            (message("550 5.1.90 Daily recipient limit exceeded"), false),
            (data("550 Daily sending quota exceeded"), false),
            (sender("530 authentication required"), false),
            (sender("535 bad credentials"), false),
        ] {
            let answer = format!(
                "{} / {} / {} / {}",
                answers.mail, answers.rcpt, answers.data, answers.next_messages
            );
            let (config, _) = relay(Some(answers));
            let err = send_once(&config, email(), limit).await.unwrap_err();
            assert_eq!(err.is_permanent(), permanent, "{answer}");
            assert_eq!(err.is_refused(), !answer.contains("450"), "{answer}");
            assert!(!err.is_delivery_unknown(), "{answer}");

            let sent = tokio::task::spawn_blocking(move || {
                SmtpClientImpl::with_timeout(config, limit)
                    .unwrap()
                    .send_email(email())
            });
            let err = sent.await.unwrap().unwrap_err();
            assert_eq!(err.is_permanent(), permanent, "{answer}, blocking");
        }

        for answers in [
            recipient("550 no such user"),
            sender("550 sender not verified"),
        ] {
            let (config, seen) = relay(Some(answers));
            assert!(async_client(config).send_email(email()).await.is_err());
            assert_eq!(seen.lock().unwrap().connections, 1, "retried");
        }

        let (mut config, _) = relay(Some(HEALTHY));
        config.from = "Acme noreply".into();
        let err = async_client(config).send_email(email()).await.unwrap_err();
        assert!(!err.is_permanent(), "{err}");
    }
}
