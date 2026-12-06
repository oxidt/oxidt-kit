use std::future::Future;
use std::time::Duration;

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

    let from = from.parse()?;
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

/// Returns true if the error is a transport-level error worth retrying.
fn is_retryable(err: &Error) -> bool {
    matches!(err, Error::SmtpTransportError(_)) && !err.is_permanent()
}

fn credentials(config: &SmtpConfig) -> Credentials {
    Credentials::new(
        config.user.expose_secret().to_string(),
        config.password.expose_secret().to_string(),
    )
}

fn build_sync_transport(config: &SmtpConfig) -> Result<SmtpTransport> {
    let transport = match config.security {
        SmtpSecurity::None => {
            tracing::warn!(host = %config.host, "SMTP transport is plaintext (no TLS, no auth)");
            SmtpTransport::builder_dangerous(&config.host)
                .port(config.port)
                .timeout(Some(SEND_TIMEOUT))
                .build()
        }
        SmtpSecurity::Tls => SmtpTransport::relay(&config.host)?
            .port(config.port)
            .credentials(credentials(config))
            .timeout(Some(SEND_TIMEOUT))
            .build(),
        SmtpSecurity::StartTls => SmtpTransport::starttls_relay(&config.host)?
            .port(config.port)
            .credentials(credentials(config))
            .timeout(Some(SEND_TIMEOUT))
            .build(),
    };
    Ok(transport)
}

fn build_async_transport(config: &SmtpConfig) -> Result<AsyncSmtpTransport<Tokio1Executor>> {
    type T = AsyncSmtpTransport<Tokio1Executor>;
    let transport = match config.security {
        SmtpSecurity::None => {
            tracing::warn!(host = %config.host, "SMTP transport is plaintext (no TLS, no auth)");
            T::builder_dangerous(&config.host)
                .port(config.port)
                .timeout(Some(SEND_TIMEOUT))
                .build()
        }
        SmtpSecurity::Tls => T::relay(&config.host)?
            .port(config.port)
            .credentials(credentials(config))
            .timeout(Some(SEND_TIMEOUT))
            .build(),
        SmtpSecurity::StartTls => T::starttls_relay(&config.host)?
            .port(config.port)
            .credentials(credentials(config))
            .timeout(Some(SEND_TIMEOUT))
            .build(),
    };
    Ok(transport)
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
        let transport = build_sync_transport(&config)?;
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
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: String,
}

impl AsyncSmtpClientImpl {
    /// Builds the pooled transport described by `config`.
    ///
    /// # Errors
    /// Returns an error if the relay hostname is unusable.
    pub fn new(config: SmtpConfig) -> Result<Self> {
        let transport = build_async_transport(&config)?;
        Ok(AsyncSmtpClientImpl {
            transport,
            from: config.from,
        })
    }
}

impl AsyncSmtpClient for AsyncSmtpClientImpl {
    async fn send_email(&self, email: Email) -> Result<()> {
        let message = build_message(email, &self.from)?;

        let mut last_err = None;
        for attempt in 0..MAX_RETRIES {
            match self.transport.send(message.clone()).await {
                Ok(_) => return Ok(()),
                Err(e) => {
                    let err = Error::SmtpTransportError(e);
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
    let message = build_message(email, &config.from)?;
    let transport = build_async_transport(config)?;
    transport.send(message).await?;
    Ok(())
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
