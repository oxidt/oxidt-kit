//! Authentication crate.
//!
//! Drives a custom login UI against FerrisKey's REST API. Owns OIDC code
//! exchange, password / passkey verification, and our own email-OTP fallback.
//!
//! With the `local-login` feature the crate can also run without an identity
//! provider at all: email OTP plus passkeys verified by the app's own WebAuthn
//! Relying Party (`local_auth_router`, `LocalLoginPage`).
//!
//! The application provides trait implementations via `AuthUserStore`
//! and `AuthEmailSender` to bridge auth ↔ business logic.

mod config;
mod error;
pub mod types;

pub use config::AuthConfig;
#[cfg(feature = "axum")]
pub use config::SsoSettings;
pub use error::{AuthError, AuthResult};
pub use types::UserDataRefreshTrigger;

#[cfg(feature = "axum")]
pub mod traits;

#[cfg(feature = "axum")]
mod otp_guard;

#[cfg(feature = "axum")]
pub use otp_guard::OtpGuard;

#[cfg(feature = "axum")]
pub mod state;

#[cfg(feature = "axum")]
pub use state::AuthState;

#[cfg(feature = "axum")]
pub use traits::{AuthEmailSender, AuthRateLimitStore, AuthUserStore};

#[cfg(feature = "passkey-rp")]
pub use traits::{AuthPasskeyStore, NewPasskey, StoredPasskey};

#[cfg(feature = "axum")]
pub mod jwt;

#[cfg(feature = "axum")]
pub use jwt::{JwksCache, OidcEndpoints};

#[cfg(feature = "axum")]
pub mod ferriskey;

#[cfg(feature = "axum")]
pub mod session;

#[cfg(feature = "axum")]
pub mod handlers;

#[cfg(feature = "axum")]
pub mod csrf;

#[cfg(feature = "axum")]
pub mod rate_limit;

#[cfg(feature = "axum")]
pub mod action_proof;

/// WebAuthn Relying Party — ceremony options, and registration/assertion
/// verification against the app's own credential store.
///
/// Standalone by construction: this module imports nothing from the rest of the
/// crate, so it can be reasoned about (and tested) as pure protocol code.
#[cfg(feature = "passkey-rp")]
pub mod webauthn;
#[cfg(feature = "axum")]
pub use rate_limit::AUTH_REQUESTS_PER_MINUTE;

#[cfg(feature = "axum")]
mod router;

#[cfg(feature = "axum")]
pub use router::auth_router;

#[cfg(feature = "local-login")]
pub use router::local_auth_router;

#[cfg(feature = "axum")]
pub use session::{LoggedInData, UserSession, login, sso_session_guard};

#[cfg(feature = "topcoat")]
pub mod topcoat;

#[cfg(feature = "web")]
pub mod webauthn_helpers;

#[cfg(any(feature = "web", feature = "server"))]
mod hydration;

#[cfg(any(feature = "web", feature = "server"))]
pub use hydration::use_hydrated;

#[cfg(any(feature = "web", feature = "server"))]
mod login_page;

#[cfg(any(feature = "web", feature = "server"))]
pub use login_page::LoginPage;

/// The login page for the self-owned flow (`local-login`). Compiled for the
/// wasm client (`web`) and, for SSR, the server that mounts the local router.
#[cfg(any(feature = "web", all(feature = "local-login", feature = "server")))]
mod local_login_page;

#[cfg(any(feature = "web", all(feature = "local-login", feature = "server")))]
pub use local_login_page::LocalLoginPage;

pub mod locale;

#[cfg(all(test, feature = "axum"))]
mod tls_tests {
    /// Guards the `prefer-post-quantum` rustls feature in Cargo.toml: reqwest's
    /// clients (IdP discovery, JWKS, token, captcha) build on this provider.
    #[test]
    fn outbound_tls_offers_hybrid_post_quantum_key_share_first() {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        assert_eq!(
            provider.kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
    }
}
