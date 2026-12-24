use std::error::Error as _;
use std::future::Future;
use std::io;
use std::sync::Mutex;
use std::time::Duration;

use lettre::address::Envelope;
use lettre::message::header::{HeaderName, HeaderValue};
use lettre::message::{Attachment, Mailbox, MultiPart};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, SmtpTransport, Tokio1Executor, Transport,
};
use secrecy::ExposeSecret;

use crate::error::{Error, Result};
use crate::types::{Email, SmtpConfig, SmtpSecurity};

const MAX_RETRIES: u32 = 3;
const INITIAL_BACKOFF_MS: u64 = 1000;

/// Per-send transport timeout. A relay that hangs must not stall a shared email
/// job queue, so every connect+send is bounded.
const SEND_TIMEOUT: Duration = Duration::from_secs(20);
/// The slowest transfer, in bytes per second, a large message is still given
/// time for on top of [`SEND_TIMEOUT`].
const MIN_SEND_RATE: f64 = 128.0 * 1024.0;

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
/// timeout: the relay may have taken the message and be slow to say so, and a
/// second attempt would be a second mail.
fn is_retryable(err: &Error) -> bool {
    matches!(err, Error::SmtpTransportError(e) if !e.is_permanent() && !is_timeout(e))
}

/// lettre's own `is_timeout` misses the `WouldBlock` that a blocking socket's
/// timeout is on Unix.
fn is_timeout(err: &lettre::transport::smtp::Error) -> bool {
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

fn build_sync_transport(config: &SmtpConfig, timeout: Duration) -> Result<SmtpTransport> {
    let transport = match config.security {
        SmtpSecurity::None => {
            tracing::warn!(host = %config.host, "SMTP transport is plaintext (no TLS, no auth)");
            SmtpTransport::builder_dangerous(&config.host)
                .port(config.port)
                .timeout(Some(timeout))
                .build()
        }
        SmtpSecurity::Tls => SmtpTransport::relay(&config.host)?
            .port(config.port)
            .credentials(credentials(config))
            .timeout(Some(timeout))
            .build(),
        SmtpSecurity::StartTls => SmtpTransport::starttls_relay(&config.host)?
            .port(config.port)
            .credentials(credentials(config))
            .timeout(Some(timeout))
            .build(),
    };
    Ok(transport)
}

fn build_async_transport(
    config: &SmtpConfig,
    timeout: Duration,
) -> Result<AsyncSmtpTransport<Tokio1Executor>> {
    type T = AsyncSmtpTransport<Tokio1Executor>;
    let transport = match config.security {
        SmtpSecurity::None => {
            tracing::warn!(host = %config.host, "SMTP transport is plaintext (no TLS, no auth)");
            T::builder_dangerous(&config.host)
                .port(config.port)
                .timeout(Some(timeout))
                .build()
        }
        SmtpSecurity::Tls => T::relay(&config.host)?
            .port(config.port)
            .credentials(credentials(config))
            .timeout(Some(timeout))
            .build(),
        SmtpSecurity::StartTls => T::starttls_relay(&config.host)?
            .port(config.port)
            .credentials(credentials(config))
            .timeout(Some(timeout))
            .build(),
    };
    Ok(transport)
}

/// One attempt. lettre bounds only the connect of an async transport, so a
/// relay that goes quiet after it would hold the send forever. `None`: out of
/// time. Its connection may still owe a reply, so `transport` must not be used
/// again: the next message would read that reply as its own.
async fn send_bounded(
    transport: &AsyncSmtpTransport<Tokio1Executor>,
    envelope: &Envelope,
    raw: &[u8],
    timeout: Duration,
) -> Option<Result<()>> {
    let limit = timeout + Duration::from_secs_f64(raw.len() as f64 / MIN_SEND_RATE);
    let sent = tokio::time::timeout(limit, transport.send_raw(envelope, raw)).await;
    Some(sent.ok()?.map(|_| ()).map_err(Error::from))
}

fn timed_out() -> Error {
    let e = io::Error::new(
        io::ErrorKind::TimedOut,
        "the SMTP relay did not answer in time",
    );
    lettre::error::Error::Io(e).into()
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
/// The inner `SmtpTransport` is built once and pools connections, so a client
/// should be constructed once and shared rather than rebuilt per send.
pub struct SmtpClientImpl {
    transport: SmtpTransport,
    from: String,
}

impl SmtpClientImpl {
    /// Builds the pooled transport described by `config`.
    ///
    /// # Errors
    /// Returns an error if the relay hostname is unusable.
    pub fn new(config: SmtpConfig) -> Result<Self> {
        Self::with_timeout(config, SEND_TIMEOUT)
    }

    fn with_timeout(config: SmtpConfig, timeout: Duration) -> Result<Self> {
        let transport = build_sync_transport(&config, timeout)?;
        Ok(SmtpClientImpl {
            transport,
            from: config.from,
        })
    }
}

impl SmtpClient for SmtpClientImpl {
    fn send_email(&self, email: Email) -> Result<()> {
        let message = build_message(email, &self.from)?;

        let mut last_err = None;
        for attempt in 0..MAX_RETRIES {
            match self.transport.send(&message) {
                Ok(_) => return Ok(()),
                Err(e) => {
                    let err = Error::SmtpTransportError(e);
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
    fn send_email(&self, email: Email) -> impl Future<Output = Result<()>> + Send;
}

/// Asynchronous SMTP client implementation using lettre with Tokio.
///
/// The inner `AsyncSmtpTransport` is built once and pools connections, so a
/// client should be constructed once and shared rather than rebuilt per send.
pub struct AsyncSmtpClientImpl {
    /// Replaced, with its pool, after a send that ran out of time.
    transport: Mutex<AsyncSmtpTransport<Tokio1Executor>>,
    config: SmtpConfig,
    timeout: Duration,
}

impl AsyncSmtpClientImpl {
    /// Builds the pooled transport described by `config`.
    ///
    /// # Errors
    /// Returns an error if the relay hostname is unusable.
    pub fn new(config: SmtpConfig) -> Result<Self> {
        Self::with_timeout(config, SEND_TIMEOUT)
    }

    fn with_timeout(config: SmtpConfig, timeout: Duration) -> Result<Self> {
        let transport = build_async_transport(&config, timeout)?;
        Ok(AsyncSmtpClientImpl {
            transport: Mutex::new(transport),
            config,
            timeout,
        })
    }
}

impl AsyncSmtpClient for AsyncSmtpClientImpl {
    async fn send_email(&self, email: Email) -> Result<()> {
        let message = build_message(email, &self.config.from)?;
        let raw = message.formatted();

        let mut last_err = None;
        for attempt in 0..MAX_RETRIES {
            let transport = self.transport.lock().unwrap().clone();
            let sent = send_bounded(&transport, message.envelope(), &raw, self.timeout).await;
            let Some(sent) = sent else {
                *self.transport.lock().unwrap() =
                    build_async_transport(&self.config, self.timeout)?;
                return Err(timed_out());
            };
            match sent {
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
/// sender path, where the config differs per message and pooling would not help.
///
/// Builds a fresh transport per call and makes a **single** attempt bounded by
/// [`SEND_TIMEOUT`]; there is no retry, so a caller draining a shared queue
/// stays responsive and can apply its own backoff policy. Use
/// [`AsyncSmtpClientImpl`] instead when one config serves every message.
pub async fn send_email_with(config: &SmtpConfig, email: Email) -> Result<()> {
    send_once(config, email, SEND_TIMEOUT).await
}

async fn send_once(config: &SmtpConfig, email: Email, timeout: Duration) -> Result<()> {
    let message = build_message(email, &config.from)?;
    let transport = build_async_transport(config, timeout)?;
    send_bounded(
        &transport,
        message.envelope(),
        &message.formatted(),
        timeout,
    )
    .await
    .unwrap_or_else(|| Err(timed_out()))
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

    /// Answers `MAIL` with `mail`. `None`: accepts connections and never says
    /// a word. The first message's receipt comes [`LATE`].
    fn relay(mail: Option<&'static str>) -> (SmtpConfig, Arc<Mutex<Seen>>) {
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
                    let Some(mail) = mail else {
                        while let Some(Ok(_)) = lines.next() {}
                        return;
                    };
                    let mut say = |text: &str| write!(socket, "{text}\r\n").is_ok();
                    say("220 relay");
                    while let Some(Ok(line)) = lines.next() {
                        let answer = match line.get(..4) {
                            Some("MAIL") => mail,
                            Some("DATA") => {
                                say("354 go on");
                                while lines.next().unwrap().unwrap() != "." {}
                                let first = {
                                    let mut seen = record.lock().unwrap();
                                    seen.messages += 1;
                                    seen.messages == 1
                                };
                                if first {
                                    std::thread::sleep(LATE);
                                }
                                "250 queued"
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

    #[tokio::test]
    async fn a_silent_relay_does_not_hold_a_send_forever() {
        let (config, _) = relay(None);
        let send = async {
            let err = send_once(&config, email(), LIMIT).await.unwrap_err();
            assert!(!err.is_permanent(), "{err}");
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
        let (config, seen) = relay(Some("250 ok"));
        let client = async_client(config);
        assert!(client.send_email(email()).await.is_err());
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
        let (config, seen) = relay(Some("250 ok"));
        let client = SmtpClientImpl::with_timeout(config, LIMIT).unwrap();
        assert!(client.send_email(email()).is_err());
        std::thread::sleep(LATE);
        assert_eq!(seen.lock().unwrap().messages, 1);
    }

    #[tokio::test]
    async fn only_a_refused_recipient_is_permanent() {
        for (answer, permanent) in [
            ("550 no such user", true),
            ("530 authentication required", false),
            ("535 bad credentials", false),
        ] {
            let (config, seen) = relay(Some(answer));
            let err = async_client(config).send_email(email()).await.unwrap_err();
            assert_eq!(err.is_permanent(), permanent, "{answer}");
            assert_eq!(seen.lock().unwrap().connections, 1, "{answer} was retried");
        }

        let (mut config, _) = relay(Some("250 ok"));
        config.from = "Acme noreply".into();
        let err = async_client(config).send_email(email()).await.unwrap_err();
        assert!(!err.is_permanent(), "{err}");
    }
}
