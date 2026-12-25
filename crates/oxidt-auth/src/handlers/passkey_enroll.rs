//! Passkey enrollment for an already-authenticated user (profile page).
//!
//! SeggWat is its own WebAuthn Relying Party, so enrolling needs nothing but
//! the dashboard session — unlike FerrisKey's webauthn endpoints, which
//! require a FerrisKey user JWT that email-OTP accounts can never obtain.
//!
//! * `POST /auth/passkey/enroll/options` — mint a challenge (parked in the
//!   tower-session) and return `PublicKeyCredentialCreationOptions`.
//! * `POST /auth/passkey/enroll/verify` — verify the attestation response and
//!   persist the credential.

use axum::{Extension, Json};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::config::AuthConfig;
use crate::error::{AuthError, AuthResult};
use crate::session::UserSession;
use crate::state::AuthState;
use crate::traits::NewPasskey;
use crate::webauthn;

const ENROLL_CHALLENGE_KEY: &str = "passkey.enroll_challenge";

/// Hard cap per user — bounds sprawl, not a product limit anyone should hit.
const MAX_PASSKEYS_PER_USER: usize = 10;

#[derive(Serialize)]
pub struct EnrollOptionsResponse {
    pub options: serde_json::Value,
}

#[derive(Deserialize)]
pub struct EnrollVerifyRequest {
    pub credential: serde_json::Value,
    /// Optional user-facing label (defaults to empty; the UI shows a fallback).
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Serialize)]
pub struct EnrollVerifyResponse {
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

// ── POST /auth/passkey/enroll/options ────────────────────────────────

pub async fn passkey_enroll_options(
    Extension(auth_state): Extension<AuthState>,
    Extension(auth_config): Extension<AuthConfig>,
    user_session: UserSession,
    session: tower_sessions::Session,
) -> AuthResult<Json<EnrollOptionsResponse>> {
    let user = user_session.data()?;

    let existing = auth_state.passkey_store.list_passkeys(&user.id).await?;
    if existing.len() >= MAX_PASSKEYS_PER_USER {
        return Err(AuthError::BadRequest(
            "Maximum number of passkeys reached. Delete one first.".to_string(),
        ));
    }

    let rp = webauthn::RelyingParty::from_base_url(&auth_config.base_url)
        .map_err(|e| AuthError::ServerStateError(format!("BASE_URL invalid for WebAuthn: {e}")))?;
    let challenge =
        webauthn::generate_challenge().map_err(|e| AuthError::ServerStateError(e.to_string()))?;

    let exclude: Vec<String> = existing.into_iter().map(|p| p.credential_id).collect();
    let options = webauthn::registration_options(
        &rp,
        &challenge,
        user.id.as_bytes(),
        &user.email,
        &user.username,
        &exclude,
    );

    session.insert(ENROLL_CHALLENGE_KEY, &challenge).await?;

    Ok(Json(EnrollOptionsResponse { options }))
}

// ── POST /auth/passkey/enroll/verify ─────────────────────────────────

pub async fn passkey_enroll_verify(
    Extension(auth_state): Extension<AuthState>,
    Extension(auth_config): Extension<AuthConfig>,
    user_session: UserSession,
    session: tower_sessions::Session,
    Json(req): Json<EnrollVerifyRequest>,
) -> AuthResult<Json<EnrollVerifyResponse>> {
    let user = user_session.data()?;

    // Single-use: burn the challenge up front.
    let challenge = session
        .remove::<String>(ENROLL_CHALLENGE_KEY)
        .await?
        .ok_or_else(|| AuthError::BadRequest("No passkey enrollment in progress".to_string()))?;

    let rp = webauthn::RelyingParty::from_base_url(&auth_config.base_url)
        .map_err(|e| AuthError::ServerStateError(format!("BASE_URL invalid for WebAuthn: {e}")))?;

    let registered = match webauthn::verify_registration(&rp, &challenge, &req.credential) {
        Ok(r) => r,
        Err(e) => {
            warn!("Passkey enrollment verification failed: {:?}", e);
            return Ok(Json(EnrollVerifyResponse {
                success: false,
                error: Some("Passkey could not be verified. Please try again.".to_string()),
            }));
        }
    };

    // WebAuthn §7.1: a credential id belongs to one account. The attestation
    // is not verified, so the id here is whatever the client says, and an
    // account's ids are no secret (`/auth/session/start` lists them).
    if auth_state
        .passkey_store
        .find_passkey_by_credential_id(&registered.credential_id)
        .await?
        .is_some()
    {
        warn!(
            "User {} tried to enroll a passkey that is already registered",
            user.id
        );
        return Ok(Json(EnrollVerifyResponse {
            success: false,
            error: Some("This passkey is already registered.".to_string()),
        }));
    }

    let name = req
        .name
        .unwrap_or_default()
        .trim()
        .chars()
        .take(64)
        .collect::<String>();

    auth_state
        .passkey_store
        .insert_passkey(
            &user.id,
            NewPasskey {
                credential_id: registered.credential_id,
                public_key_cose: registered.public_key_cose,
                sign_count: registered.sign_count,
                transports: registered.transports,
                name,
                backed_up: registered.backed_up,
            },
        )
        .await?;

    info!("Passkey enrolled for user {}", user.id);
    Ok(Json(EnrollVerifyResponse {
        success: true,
        error: None,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::AuthResult;
    use crate::handlers::shared::tests::{OneUserStore, state, victim};
    use crate::session::LoggedInData;
    use crate::traits::{AuthPasskeyStore, StoredPasskey};
    use crate::webauthn::tests::{cose_ed25519, registration_credential};
    use std::sync::{Arc, Mutex};

    /// Holds the victim's passkey and, like a store without a unique index on
    /// the credential id, takes any other row.
    #[derive(Default)]
    struct TrustingStore(Mutex<Vec<(String, String)>>);

    #[async_trait::async_trait]
    impl AuthPasskeyStore for TrustingStore {
        async fn list_passkeys(&self, _: &str) -> AuthResult<Vec<StoredPasskey>> {
            Ok(Vec::new())
        }
        async fn find_passkey_by_credential_id(
            &self,
            credential_id: &str,
        ) -> AuthResult<Option<StoredPasskey>> {
            Ok((credential_id == "dmljdGlt").then(|| StoredPasskey {
                id: "pk".to_string(),
                user_id: "victim-id".to_string(),
                credential_id: credential_id.to_string(),
                public_key_cose: Vec::new(),
                sign_count: 0,
                transports: Vec::new(),
                name: String::new(),
            }))
        }
        async fn insert_passkey(&self, user_id: &str, passkey: NewPasskey) -> AuthResult<()> {
            self.0
                .lock()
                .unwrap()
                .push((user_id.to_string(), passkey.credential_id));
            Ok(())
        }
        async fn touch_passkey(&self, _: &str, _: i64, _: bool) -> AuthResult<()> {
            Ok(())
        }
        async fn delete_passkey(&self, _: &str, _: &str) -> AuthResult<bool> {
            Ok(false)
        }
    }

    /// Anyone who knows an address is told its credential ids by
    /// `/auth/session/start`, and an attestation is not checked, so a made-up
    /// one can name any id.
    #[tokio::test]
    async fn a_credential_id_that_is_already_registered_is_refused() {
        let store = Arc::new(TrustingStore::default());
        let mut state = state(Arc::new(OneUserStore::default()));
        state.passkey_store = store.clone();
        let session =
            tower_sessions::Session::new(None, Arc::<tower_sessions::MemoryStore>::default(), None);
        let data = LoggedInData {
            id: "attacker-id".to_string(),
            sub: "attacker".to_string(),
            email: victim().email,
            username: "attacker".to_string(),
            avatar_url: None,
            id_token: String::new(),
        };
        crate::session::login(&session, &data).await.unwrap();

        let mut results = Vec::new();
        for id in [b"victim".as_slice(), b"fresh".as_slice()] {
            session
                .insert(ENROLL_CHALLENGE_KEY, "challenge")
                .await
                .unwrap();
            let credential = registration_credential(
                "challenge",
                "http://localhost:8080",
                id,
                &cose_ed25519(&[7; 32]),
                0x05, // user present and verified
            );
            let resp = passkey_enroll_verify(
                Extension(state.clone()),
                Extension(AuthConfig::default()),
                UserSession::from_session(&session).await.unwrap(),
                session.clone(),
                Json(EnrollVerifyRequest {
                    credential,
                    name: None,
                }),
            )
            .await
            .unwrap();
            results.push(resp.0.success);
        }

        assert_eq!(results, [false, true]);
        assert_eq!(
            *store.0.lock().unwrap(),
            [("attacker-id".to_string(), "ZnJlc2g".to_string())]
        );
    }
}
