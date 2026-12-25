//! Login helper: set session data.

use crate::error::AuthResult;
use crate::session::LoggedInData;

pub(crate) const TOS_PENDING_REDIRECT_KEY: &str = "tos.pending_redirect";
pub const LOGGED_IN_USER_SESSION_KEY: &str = "logged_in_data";
/// The identity provider's session (`sid`) a generic OIDC login was made in,
/// for [`crate::sso_session_guard`]. Set only by `POST /auth/sso/complete`.
pub(crate) const SSO_SID_SESSION_KEY: &str = "oxidt_auth.sso_sid";

/// Helper function to log the user in by setting the session data.
///
/// It does not rotate the session id. Call `session.cycle_id()` first, or a
/// session id planted in the browser before the login is signed in with it.
pub async fn login(session: &tower_sessions::Session, data: &LoggedInData) -> AuthResult<()> {
    login_with_pending_terms(session, data, None).await
}

pub(crate) async fn login_with_pending_terms(
    session: &tower_sessions::Session,
    data: &LoggedInData,
    pending_redirect: Option<&str>,
) -> AuthResult<()> {
    // Install the gate before exposing the new identity. A subsequent login
    // that needs no terms clears the previous identity's pending redirect.
    if let Some(redirect) = pending_redirect {
        session.insert(TOS_PENDING_REDIRECT_KEY, redirect).await?;
    }
    // Whatever this login was, it was not made in an earlier identity's
    // issuer session; an SSO login sets its own sid after this.
    session.remove::<String>(SSO_SID_SESSION_KEY).await?;
    session.insert(LOGGED_IN_USER_SESSION_KEY, data).await?;
    if pending_redirect.is_none() {
        session.remove::<String>(TOS_PENDING_REDIRECT_KEY).await?;
    }
    Ok(())
}
