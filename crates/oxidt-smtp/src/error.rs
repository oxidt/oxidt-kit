use std::error::Error as _;
use std::io;

use lettre::transport::smtp::Error as SmtpError;

pub type Result<T> = core::result::Result<T, Error>;

#[derive(thiserror::Error)]
pub enum Error {
    #[error("LettreError: {0}")]
    LettreError(#[from] lettre::error::Error),

    #[error("SmtpTransportError: {0}")]
    SmtpTransportError(#[from] lettre::transport::smtp::Error),

    #[error("SmtpAddressError: {0}")]
    SmtpAddressError(#[from] lettre::address::AddressError),

    #[error("LettreContentTypeError: {0}")]
    LettreContentTypeError(#[from] lettre::message::header::ContentTypeErr),
}

impl Error {
    /// Whether this send failure is permanent (a 5xx SMTP reply or an invalid
    /// recipient address) — i.e. retrying won't help and the recipient should be
    /// suppressed. Transient failures (4xx, connection/TLS, timeouts) return
    /// `false`, and so does a relay that refuses us, not the recipient: our
    /// credentials (530, 534, 535, 538), our sender address, a sending limit
    /// (5.4.5), the complete message, or anything by policy (5.7.x). An invalid sender address is not permanent either.
    pub fn is_permanent(&self) -> bool {
        match self {
            Error::SmtpTransportError(e) => e.is_permanent() && !refuses_us(e),
            Error::SmtpAddressError(_) => true,
            _ => false,
        }
    }

    /// Whether the relay answered with a 5xx, whoever is at fault. The same
    /// message meets the same answer until it or our settings change, so a queue
    /// must not hold others back for it. [`is_permanent`](Self::is_permanent)
    /// tells whether to drop the recipient too.
    pub fn is_refused(&self) -> bool {
        match self {
            Error::SmtpTransportError(e) => e.is_permanent(),
            Error::LettreError(lettre::error::Error::Io(e)) => e
                .get_ref()
                .and_then(|e| e.downcast_ref::<SmtpError>())
                .is_some_and(SmtpError::is_permanent),
            _ => false,
        }
    }

    /// Whether the relay may have accepted the message: the connection broke or
    /// timed out while the message went out or before the relay answered it.
    /// Sending it again can deliver it twice, so do not retry it automatically.
    pub fn is_delivery_unknown(&self) -> bool {
        matches!(self, Error::LettreError(lettre::error::Error::Io(e))
            if e.get_ref().is_some_and(|e| e.is::<DeliveryUnknown>()))
    }
}

/// Why the relay's answer to a complete message is missing.
#[derive(Debug, thiserror::Error)]
#[error("the SMTP relay may have accepted the message: {0}")]
pub(crate) struct DeliveryUnknown(Box<dyn std::error::Error + Send + Sync>);

impl DeliveryUnknown {
    /// Inside an existing variant: `Error` is not `#[non_exhaustive]`.
    pub(crate) fn error(cause: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Error {
        lettre::error::Error::Io(io::Error::other(DeliveryUnknown(cause.into()))).into()
    }
}

/// A relay may keep its verdict on the sender until `RCPT` (Postfix does); then
/// only the enhanced code (RFC 3463) that opens the reply text tells.
fn refuses_us(e: &SmtpError) -> bool {
    let code = enhanced_code(e);
    matches!(e.status().map(u16::from), Some(530 | 534 | 535 | 538))
        // The sender's mailbox and domain, and sending limits.
        || matches!(code.as_str(), "5.1.7" | "5.1.8" | "5.1.90" | "5.4.5")
        || code.starts_with("5.7.")
}

/// The first word of the reply text, where RFC 2034 puts the enhanced code.
pub(crate) fn enhanced_code(e: &SmtpError) -> String {
    let text = e.source().map(ToString::to_string).unwrap_or_default();
    text.split_whitespace().next().unwrap_or_default().into()
}

impl core::fmt::Debug for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self)
    }
}
