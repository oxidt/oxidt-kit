//! Sign a browser out once its identity provider session has ended.

use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::session::SSO_SID_SESSION_KEY;
use crate::state::AuthState;

/// Middleware that ends the app's session when the identity provider's
/// session it was opened in has ended (OIDC Back-Channel Logout, recorded by
/// [`crate::AuthUserStore::end_sso_session`]).
///
/// Add it to every route that reads the login, inside the session layer:
///
/// ```ignore
/// router
///     .layer(axum::middleware::from_fn_with_state(auth_state.clone(), oxidt_auth::sso_session_guard))
///     .layer(session_layer)
/// ```
///
/// Only sessions opened by a generic OIDC login that carried a `sid` are
/// checked, one [`crate::AuthUserStore::sso_session_ended`] call per request;
/// other sessions pass untouched. An ended session is flushed (deleted from
/// the store, cookie cleared) and the request goes on signed out.
///
/// It fails closed: when the store cannot answer, the session is flushed too
/// and the user signs in again, rather than keeping a session that may have
/// been ended; when the flush itself fails, the request is answered `503`.
pub async fn sso_session_guard(
    State(auth_state): State<AuthState>,
    session: tower_sessions::Session,
    request: Request,
    next: Next,
) -> Response {
    let sid = match session.get::<String>(SSO_SID_SESSION_KEY).await {
        Ok(sid) => sid,
        Err(e) => {
            // The login extractors fail on the same error; nothing to add.
            tracing::warn!("sso_session_guard: session not readable: {e}");
            None
        }
    };
    if let Some(sid) = sid {
        let ended = match auth_state.user_store.sso_session_ended(&sid).await {
            Ok(ended) => ended,
            Err(e) => {
                tracing::error!(
                    "sso_session_guard: cannot check the issuer session, signing out: {e}"
                );
                true
            }
        };
        if ended && let Err(e) = session.flush().await {
            // Still signed in: refuse rather than serve the ended session.
            tracing::error!("sso_session_guard: failed to end the session: {e}");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    }
    next.run(request).await
}
