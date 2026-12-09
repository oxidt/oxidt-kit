//! `POST /auth/backchannel-logout`: the generic OIDC issuer tells the app
//! that one of its sessions ended (OpenID Connect Back-Channel Logout 1.0).
//!
//! The issuer posts `logout_token=<jwt>` server to server: no cookie, no
//! `Origin`. The token is validated
//! ([`crate::JwksCache::validate_logout_token`]) and its `sid` recorded
//! ([`crate::AuthUserStore::end_sso_session`]); [`crate::sso_session_guard`]
//! then signs out every browser whose login was made in that session.

use axum::extract::rejection::FormRejection;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Form, Json};
use serde::Deserialize;

use crate::error::AuthError;
use crate::jwt::JwtError;
use crate::state::AuthState;

pub(crate) const BACKCHANNEL_LOGOUT_PATH: &str = "/auth/backchannel-logout";

#[derive(Deserialize)]
pub struct BackchannelLogoutForm {
    pub logout_token: String,
}

/// `200` once the sid is recorded; `400 {"error":"invalid_request"}` for a
/// missing or invalid token; `501` when the app's store does not record
/// back-channel logouts; `503` when the issuer's keys cannot be fetched.
/// Every answer is `Cache-Control: no-store`.
pub async fn backchannel_logout(
    Extension(auth_state): Extension<AuthState>,
    form: Result<Form<BackchannelLogoutForm>, FormRejection>,
) -> Response {
    let no_store = || [(header::CACHE_CONTROL, "no-store")];
    let invalid = || {
        (
            StatusCode::BAD_REQUEST,
            no_store(),
            Json(serde_json::json!({ "error": "invalid_request" })),
        )
            .into_response()
    };
    let Ok(Form(form)) = form else {
        return invalid();
    };
    let claims = match auth_state
        .jwks_cache
        .validate_logout_token(&form.logout_token)
        .await
    {
        Ok(claims) => claims,
        Err(JwtError::JwksFetchFailed) => {
            tracing::warn!("back-channel logout: the issuer's keys are unreachable");
            return (StatusCode::SERVICE_UNAVAILABLE, no_store()).into_response();
        }
        Err(e) => {
            tracing::warn!("back-channel logout refused: {e}");
            return invalid();
        }
    };
    match auth_state.user_store.end_sso_session(&claims.sid).await {
        Ok(()) => {
            tracing::info!(jti = %claims.jti, "back-channel logout recorded");
            (StatusCode::OK, no_store()).into_response()
        }
        Err(e @ AuthError::NotImplemented(_)) => {
            tracing::warn!("back-channel logout received, but the app does not record them");
            (no_store(), e).into_response()
        }
        Err(e) => (no_store(), e).into_response(),
    }
}
