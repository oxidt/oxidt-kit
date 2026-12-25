//! UserSession extractor and LoggedInData type.

use crate::error::AuthError;
use crate::session::login::{LOGGED_IN_USER_SESSION_KEY, TOS_PENDING_REDIRECT_KEY};

use axum::http::request::Parts;

/// Session data available to the backend when the user is logged in.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct LoggedInData {
    pub id: String,
    pub sub: String,
    pub email: String,
    pub username: String,
    pub avatar_url: Option<String>,
    pub id_token: String,
}

impl std::fmt::Debug for LoggedInData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoggedInData")
            .field("id", &self.id)
            .field("sub", &self.sub)
            .field("email", &self.email)
            .field("username", &self.username)
            .field("avatar_url", &self.avatar_url)
            .field("id_token", &"[redacted]")
            .finish()
    }
}

/// Used for extracting in the server functions.
/// Login data is available after any required terms have been accepted.
#[derive(Clone)]
pub struct UserSession {
    data: Option<LoggedInData>,
    terms_pending: bool,
}

impl UserSession {
    /// Get the [`LoggedInData`].
    ///
    /// Returns [`AuthError::UserNotLoggedIn`] for anonymous sessions and pending terms.
    pub fn data(self) -> Result<LoggedInData, AuthError> {
        if self.terms_pending {
            return Err(AuthError::UserNotLoggedIn);
        }
        self.data_for_terms()
    }

    /// Whether this is a signed-in session still held behind the terms step,
    /// so a page can reopen that step instead of the sign-in form.
    pub fn terms_pending(&self) -> bool {
        self.terms_pending && self.data.is_some()
    }

    /// Only the acceptance handler may use the identity while terms are pending.
    pub(crate) fn data_for_terms(self) -> Result<LoggedInData, AuthError> {
        self.data.ok_or(AuthError::UserNotLoggedIn)
    }

    /// Read the login state from a request's `tower_sessions::Session`.
    pub(crate) async fn from_session(session: &tower_sessions::Session) -> Result<Self, AuthError> {
        let data: Option<LoggedInData> = session
            .get::<LoggedInData>(LOGGED_IN_USER_SESSION_KEY)
            .await?;

        let terms_pending = session
            .get::<String>(TOS_PENDING_REDIRECT_KEY)
            .await?
            .is_some();
        Ok(Self {
            data,
            terms_pending,
        })
    }
}

impl<S> axum::extract::FromRequestParts<S> for UserSession
where
    S: std::marker::Sync + std::marker::Send,
{
    type Rejection = AuthError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, AuthError> {
        let session = parts
            .extensions
            .get::<tower_sessions::Session>()
            .cloned()
            .ok_or(AuthError::AuthSessionLayerNotFound(
                "Auth Session Layer not found".to_string(),
            ))?;

        Self::from_session(&session).await
    }
}
