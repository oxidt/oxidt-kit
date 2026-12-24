//! Webhook signature verification for Polar webhooks.
//!
//! Polar uses the Standard Webhooks protocol for webhook delivery.
//! How the secret becomes the HMAC key depends on when Polar generated it:
//! - Since 2026-09-08: a Standard Webhooks `whsec_<base64>` secret, used as-is.
//! - Before that, and for secrets the user chose: the bytes of the ENTIRE secret
//!   (including any prefix like `polar_whs_`), which the standardwebhooks library
//!   takes as base64 behind a `whsec_` prefix.
//!
//! See <https://polar.sh/docs/integrate/webhooks/delivery#custom-validation>.

use crate::error::{PolarError, PolarResult};
use base64::Engine;
use http::HeaderMap;

/// Normalize a Polar webhook secret for use with the standardwebhooks library.
///
/// Only for Polar's original signing scheme; [`verify_webhook`] handles both.
///
/// Polar SDK encodes the ENTIRE secret (including any prefix) as base64:
/// `Buffer.from(secret, "utf-8").toString("base64")`
///
/// Then standardwebhooks expects a `whsec_` prefix before the base64 payload.
///
/// # Example
///
/// ```
/// use oxidt_polar::normalize_polar_webhook_secret;
///
/// let secret = "polar_whs_abc123";
/// let normalized = normalize_polar_webhook_secret(secret);
/// assert!(normalized.starts_with("whsec_"));
/// ```
pub fn normalize_polar_webhook_secret(secret: &str) -> String {
    let base64_encoded = base64::engine::general_purpose::STANDARD.encode(secret.trim().as_bytes());
    format!("whsec_{}", base64_encoded)
}

/// Verify a Polar webhook signature using the Standard Webhooks protocol.
///
/// # Arguments
///
/// * `secret` - The raw webhook secret from Polar (will be normalized internally)
/// * `headers` - The HTTP headers from the webhook request
/// * `body` - The raw request body bytes
///
/// # Required Headers
///
/// * `webhook-id` - Unique identifier for the webhook event
/// * `webhook-timestamp` - Unix timestamp when the webhook was sent
/// * `webhook-signature` - The signature to verify
///
/// # Errors
///
/// Returns `PolarError::MissingWebhookHeaders` if required headers are missing.
/// Returns `PolarError::InvalidSignature` if signature verification fails.
///
/// # Example
///
/// ```rust,ignore
/// use oxidt_polar::verify_webhook;
/// use http::HeaderMap;
///
/// fn handle_webhook(headers: HeaderMap, body: &[u8], secret: &str) -> Result<(), PolarError> {
///     verify_webhook(secret, &headers, body)?;
///     // Process the webhook...
///     Ok(())
/// }
/// ```
pub fn verify_webhook(secret: &str, headers: &HeaderMap, body: &[u8]) -> PolarResult<()> {
    // A blank secret would become an empty HMAC key, which anyone can sign with.
    if secret.trim().is_empty() {
        tracing::error!("Polar webhook secret is empty; refusing to verify");
        return Err(PolarError::WebhookVerification(
            "webhook secret is empty".into(),
        ));
    }

    // Extract required headers
    let webhook_id = headers.get("webhook-id").and_then(|v| v.to_str().ok());
    let webhook_timestamp = headers
        .get("webhook-timestamp")
        .and_then(|v| v.to_str().ok());
    let webhook_signature = headers
        .get("webhook-signature")
        .and_then(|v| v.to_str().ok());

    tracing::debug!(
        "Webhook headers - id: {:?}, timestamp: {:?}, signature: {:?}",
        webhook_id,
        webhook_timestamp,
        webhook_signature.map(|s| if s.len() > 20 {
            format!("{}...", &s[..20])
        } else {
            s.to_string()
        })
    );

    // Check all required headers are present
    if webhook_id.is_none() || webhook_timestamp.is_none() || webhook_signature.is_none() {
        let missing = [
            ("webhook-id", webhook_id.is_none()),
            ("webhook-timestamp", webhook_timestamp.is_none()),
            ("webhook-signature", webhook_signature.is_none()),
        ]
        .iter()
        .filter(|(_, missing)| *missing)
        .map(|(name, _)| *name)
        .collect::<Vec<_>>()
        .join(", ");

        tracing::error!("Missing required webhook headers: {}", missing);
        return Err(PolarError::MissingWebhookHeaders(missing));
    }

    // The secret does not tell which scheme it belongs to, so try both keys.
    let secret = secret.trim();
    let normalized_secret = normalize_polar_webhook_secret(secret);
    let standard = secret
        .strip_prefix("whsec_")
        .filter(|key| !key.is_empty())
        .and_then(|_| standardwebhooks::Webhook::new(secret).ok());
    if standard.is_some_and(|wh| wh.verify(body, headers).is_ok()) {
        tracing::debug!("Webhook signature verified successfully");
        return Ok(());
    }

    tracing::debug!(
        "Original secret len: {}, Encoded len: {}",
        secret.len(),
        normalized_secret.len() - 6 // subtract "whsec_" prefix length
    );

    // Initialize webhook verifier
    let wh = standardwebhooks::Webhook::new(&normalized_secret).map_err(|e| {
        tracing::error!("Failed to initialize Webhook verification: {:?}", e);
        PolarError::WebhookVerification(format!("Failed to initialize verifier: {}", e))
    })?;

    // Verify the signature
    wh.verify(body, headers).map_err(|e| {
        tracing::error!(
            "Failed to verify webhook signature: {:?}. Ensure the webhook secret matches the secret in your Polar dashboard.",
            e
        );
        PolarError::InvalidSignature(format!("{}", e))
    })?;

    tracing::debug!("Webhook signature verified successfully");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_secret_with_prefix() {
        let secret = "polar_whs_test123";
        let normalized = normalize_polar_webhook_secret(secret);
        assert!(normalized.starts_with("whsec_"));

        // Decode to verify
        let encoded_part = &normalized[6..]; // Remove "whsec_" prefix
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(encoded_part)
            .unwrap();
        assert_eq!(String::from_utf8(decoded).unwrap(), "polar_whs_test123");
    }

    #[test]
    fn normalize_secret_without_prefix() {
        let secret = "mysecret";
        let normalized = normalize_polar_webhook_secret(secret);
        assert!(normalized.starts_with("whsec_"));

        let encoded_part = &normalized[6..];
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(encoded_part)
            .unwrap();
        assert_eq!(String::from_utf8(decoded).unwrap(), "mysecret");
    }

    #[test]
    fn normalize_secret_trims_whitespace() {
        let secret = "  mysecret  ";
        let normalized = normalize_polar_webhook_secret(secret);

        let encoded_part = &normalized[6..];
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(encoded_part)
            .unwrap();
        assert_eq!(String::from_utf8(decoded).unwrap(), "mysecret");
    }

    #[test]
    fn verify_rejects_blank_secret_even_with_matching_signature() {
        // A blank secret normalizes to an empty HMAC key, which anyone can sign with.
        let body = b"{}";
        let ts = chrono::Utc::now().timestamp();
        // HMAC pads keys with zeros, so one zero byte signs like the empty key.
        let sig = standardwebhooks::Webhook::new("whsec_AA==")
            .unwrap()
            .sign("msg_1", ts, body)
            .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("webhook-id", "msg_1".parse().unwrap());
        headers.insert("webhook-timestamp", ts.to_string().parse().unwrap());
        headers.insert("webhook-signature", sig.parse().unwrap());

        for secret in ["", "  \n"] {
            assert!(matches!(
                verify_webhook(secret, &headers, body),
                Err(PolarError::WebhookVerification(_))
            ));
        }
    }

    fn signed_headers(key: &str, body: &[u8]) -> HeaderMap {
        let ts = chrono::Utc::now().timestamp();
        let sig = standardwebhooks::Webhook::new(key)
            .unwrap()
            .sign("msg_1", ts, body)
            .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("webhook-id", "msg_1".parse().unwrap());
        headers.insert("webhook-timestamp", ts.to_string().parse().unwrap());
        headers.insert("webhook-signature", sig.parse().unwrap());
        headers
    }

    #[test]
    fn verify_accepts_both_polar_signing_schemes() {
        let body = b"{}";
        let secret = "whsec_C2FVsBQIhrscChlQIMV+b5sSYspob7oD";
        let standard = signed_headers(secret, body);
        let legacy = signed_headers(&normalize_polar_webhook_secret(secret), body);
        for headers in [&standard, &legacy] {
            assert!(verify_webhook(secret, headers, body).is_ok());
            assert!(verify_webhook(&format!(" {secret}\n"), headers, body).is_ok());
            assert!(verify_webhook(secret, headers, b"[]").is_err());
            assert!(verify_webhook("whsec_AAAA", headers, body).is_err());
        }

        // A user-provided legacy secret need not be base64 after the prefix.
        for secret in ["polar_whs_abc", "whsec_not base64!"] {
            let headers = signed_headers(&normalize_polar_webhook_secret(secret), body);
            assert!(verify_webhook(secret, &headers, body).is_ok());
        }
    }

    #[test]
    fn verify_never_uses_an_empty_standard_key() {
        let headers = signed_headers("whsec_AA==", b"{}");
        assert!(verify_webhook("whsec_", &headers, b"{}").is_err());
    }

    #[test]
    fn verify_missing_headers_returns_error() {
        let headers = HeaderMap::new();
        let result = verify_webhook("secret", &headers, b"body");

        assert!(matches!(result, Err(PolarError::MissingWebhookHeaders(_))));
        if let Err(PolarError::MissingWebhookHeaders(missing)) = result {
            assert!(missing.contains("webhook-id"));
            assert!(missing.contains("webhook-timestamp"));
            assert!(missing.contains("webhook-signature"));
        }
    }

    #[test]
    fn verify_partial_headers_returns_error() {
        let mut headers = HeaderMap::new();
        headers.insert("webhook-id", "test-id".parse().unwrap());
        // Missing webhook-timestamp and webhook-signature

        let result = verify_webhook("secret", &headers, b"body");

        assert!(matches!(result, Err(PolarError::MissingWebhookHeaders(_))));
        if let Err(PolarError::MissingWebhookHeaders(missing)) = result {
            assert!(!missing.contains("webhook-id"));
            assert!(missing.contains("webhook-timestamp"));
            assert!(missing.contains("webhook-signature"));
        }
    }
}
