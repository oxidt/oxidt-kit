use std::error::Error as _;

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
    /// credentials (530, 534, 535, 538), our sender address, or anything by
    /// policy (5.7.x). An invalid sender address is not permanent either.
    pub fn is_permanent(&self) -> bool {
        match self {
            Error::SmtpTransportError(e) => e.is_permanent() && !refuses_us(e),
            Error::SmtpAddressError(_) => true,
            _ => false,
        }
    }
}

/// A relay may keep its verdict on the sender until `RCPT` (Postfix does); then
/// only the enhanced code (RFC 3463) that opens the reply text tells.
fn refuses_us(e: &SmtpError) -> bool {
    let text = e.source().map(ToString::to_string).unwrap_or_default();
    let code = text.split_whitespace().next().unwrap_or_default();
    matches!(e.status().map(u16::from), Some(530 | 534 | 535 | 538))
        || matches!(code, "5.1.7" | "5.1.8")
        || code.starts_with("5.7.")
}

impl core::fmt::Debug for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self)
    }
}
