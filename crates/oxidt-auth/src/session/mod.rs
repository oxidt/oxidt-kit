//! Session management: UserSession extractor, login/logout helpers.

mod extractor;
mod guard;
mod login;
mod logout;

pub use extractor::{LoggedInData, UserSession};
pub use guard::sso_session_guard;
pub use login::{LOGGED_IN_USER_SESSION_KEY, login};
pub(crate) use login::{SSO_SID_SESSION_KEY, TOS_PENDING_REDIRECT_KEY, login_with_pending_terms};
pub use logout::logout;
