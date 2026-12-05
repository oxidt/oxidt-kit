//! Session management: UserSession extractor, login/logout helpers.

mod extractor;
mod login;
mod logout;

pub use extractor::{LoggedInData, UserSession};
pub use login::{LOGGED_IN_USER_SESSION_KEY, login};
pub(crate) use login::{TOS_PENDING_REDIRECT_KEY, login_with_pending_terms};
pub use logout::logout;
