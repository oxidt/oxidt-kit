//! Shared helpers for OIDC and Session API login flows.

use crate::config::AuthConfig;
use crate::error::{AuthError, AuthResult};
use crate::state::AuthState;
use crate::types::{AuthUser, NewAuthUser};
use tracing::{info, warn};

/// Session key for storing the post-login redirect URL.
pub(crate) const LOGIN_REDIRECT_URL_SESSION_KEY: &str = "login.redirect.url";

/// User info supplied by the login flow.
#[derive(serde::Deserialize)]
#[allow(dead_code)]
pub struct AuthUserInfo {
    pub sub: String,
    pub nickname: Option<String>,
    pub name: Option<String>,
    pub email: String,
    /// Whether ownership of `email` has been proven — by our own OTP, or by
    /// the IdP's `email_verified` claim. Gates the by-email account migration
    /// (with [`AuthConfig::link_accounts_by_email`] on): an unverified address
    /// must not be able to claim an existing account.
    #[serde(default)]
    pub email_verified: bool,
    pub picture: Option<String>,
    pub preferred_username: Option<String>,
}

/// Validate redirect URL to prevent open redirect attacks.
/// Only allows relative paths starting with `/` (no protocol-relative `//`).
///
/// Browsers normalize `\` to `/` while parsing an authority, so `/\evil.com`
/// reaches the same off-site host that `//evil.com` would — reject both forms.
/// They also strip tab, CR and LF (and trim leading/trailing C0 controls and
/// space) before parsing, so `/\t/evil.com` becomes `//evil.com`. No legitimate
/// in-app path contains such bytes, so reject any control character or
/// whitespace outright rather than trying to mirror the browser's stripping.
pub(crate) fn is_safe_redirect_url(url: &str) -> bool {
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let mut chars = url.chars();
    chars.next() == Some('/') && !matches!(chars.next(), Some('/' | '\\'))
}

/// Quick email-format check. Returns `true` for plausibly-deliverable addresses.
///
/// Catches the common garbage we've seen hit downstream mailers: missing/multiple
/// `@`, empty or over-long parts, consecutive dots, leading/trailing dots, and
/// domains with no TLD. This is intentionally a shape check — not an RFC 5321
/// parser — just enough to reject input before we spend cycles on CAPTCHA, OTP
/// generation, and SMTP.
pub fn is_valid_email(email: &str) -> bool {
    if email.len() < 3 || email.len() > 320 {
        return false;
    }

    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };

    // Exactly one '@'
    if domain.contains('@') {
        return false;
    }

    if local.is_empty() || local.len() > 64 {
        return false;
    }
    if domain.is_empty() || domain.len() > 255 {
        return false;
    }

    if local.starts_with('.') || local.ends_with('.') || local.contains("..") {
        return false;
    }
    if domain.starts_with('.') || domain.ends_with('.') || domain.contains("..") {
        return false;
    }

    // Domain must have a TLD
    if !domain.contains('.') {
        return false;
    }

    // Rough character sanity — local part allows RFC-5322 atext + dot;
    // domain is limited to LDH (letters, digits, hyphen, dot).
    let local_ok = local
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b".!#$%&'*+/=?^_`{|}~-.".contains(&b));
    if !local_ok {
        return false;
    }

    let domain_ok = domain
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
    if !domain_ok {
        return false;
    }

    // No label may start/end with hyphen or be empty
    domain
        .split('.')
        .all(|label| !label.is_empty() && !label.starts_with('-') && !label.ends_with('-'))
}

/// Look up a user by sub, or create one. An existing account under the same
/// email is never re-keyed to this sub (the login is refused): the login
/// flows decide that through [`AuthConfig::link_accounts_by_email`].
pub async fn lookup_or_create_user(
    auth_state: &AuthState,
    info: &AuthUserInfo,
) -> AuthResult<AuthUser> {
    lookup_or_admit_user(auth_state, info, false, None).await
}

/// [`lookup_or_create_user`], where a new account must also pass
/// [`admit_new_oidc_account`] against `admit_with` when it is given. The
/// decision sits in the branch that creates the account, so no earlier
/// lookup can vouch for an account that is gone by the time it is created.
/// `link_by_email` is [`AuthConfig::link_accounts_by_email`].
pub(super) async fn lookup_or_admit_user(
    auth_state: &AuthState,
    info: &AuthUserInfo,
    link_by_email: bool,
    admit_with: Option<&AuthConfig>,
) -> AuthResult<AuthUser> {
    // First try by OIDC subject ID (already migrated users)
    let user_by_sub = auth_state
        .user_store
        .get_user_by_sub(&info.sub)
        .await
        .map_err(|e| {
            warn!("Error fetching user by OIDC sub: {:?}", e);
            AuthError::ServerStateError("Failed to fetch user".to_string())
        })?;

    if let Some(user) = user_by_sub {
        info!("Existing user logged in (matched by sub)");
        return Ok(user);
    }

    // Try to find by email when migrating between identity providers. The
    // identity provider's own spelling first: earlier releases stored it and
    // looked for nothing else, so where both rows exist it keeps its account.
    // Then lowercase, as the emailed-code login stores addresses. ASCII only:
    // `to_lowercase` also turns the Kelvin sign into `k`, another mailbox.
    let email = info.email.trim().to_ascii_lowercase();
    let mut user_by_email = None;
    for spelling in [info.email.as_str(), email.as_str()] {
        user_by_email = auth_state
            .user_store
            .get_user_by_email(spelling)
            .await
            .map_err(|e| {
                warn!("Error fetching user by email: {:?}", e);
                AuthError::ServerStateError("Failed to fetch user".to_string())
            })?;
        if user_by_email.is_some() || email == info.email {
            break;
        }
    }

    if let Some(existing_user) = user_by_email {
        // Matching by address hands this login the existing account, so the
        // address has to be proven. Refused outright rather than treated as a
        // new user: a second account under the same address would only
        // collide in the host's store.
        if !info.email_verified {
            warn!(
                "Refusing to migrate user {} to sub {}: email not verified by the IdP",
                existing_user.id, info.sub
            );
            return Err(AuthError::Unauthorized(
                "This email address has not been verified".to_string(),
            ));
        }
        if !link_by_email {
            warn!(
                "Refusing to link user {} to sub {}: account linking by email is off",
                existing_user.id, info.sub
            );
            return Err(AuthError::Unauthorized(
                "An account with this email address already exists under another sign-in. \
                 Ask an administrator to link it."
                    .to_string(),
            ));
        }

        info!(
            "Migrating user {} to the new identity provider (updating sub)",
            existing_user.id
        );

        auth_state
            .user_store
            .update_user_sub(&existing_user.id, &info.sub)
            .await
            .map_err(|e| {
                warn!("Error updating user sub: {:?}", e);
                AuthError::ServerStateError("Failed to migrate user".to_string())
            })?;

        info!("Successfully updated user sub for the new identity provider");

        return Ok(AuthUser {
            sub: info.sub.clone(),
            ..existing_user
        });
    }

    // Completely new user - create them
    if let Some(auth_config) = admit_with {
        admit_new_oidc_account(auth_state, auth_config, info).await?;
    }
    info!("User not found, creating new user...");

    let user = auth_state
        .user_store
        .create_user(NewAuthUser {
            sub: info.sub.clone(),
            email: email.clone(),
        })
        .await
        .map_err(|e| {
            warn!("Error creating user: {:?}", e);
            AuthError::ServerStateError("Failed to create user".to_string())
        })?;

    info!("New user created successfully");

    // Create a personal organization for the new user
    if let Err(e) = auth_state
        .user_store
        .create_personal_organization(&user.id, &email)
        .await
    {
        warn!("Failed to create personal organization: {:?}", e);
    } else {
        info!("Created personal organization for new user");
    }

    Ok(user)
}

/// A generic OIDC issuer proves who someone is, not that they may use this
/// app: it may serve other apps and people. A new account is the app's own
/// registration decision, the one the local flow makes, taken on the
/// issuer's word about the address only when it says the address is
/// verified.
///
/// FerrisKey mode does not come through here: its redirect login
/// (`sso_enabled`) creates any account the realm lets through, as before; its
/// custom login checks the policy itself.
async fn admit_new_oidc_account(
    auth_state: &AuthState,
    auth_config: &AuthConfig,
    info: &AuthUserInfo,
) -> AuthResult<()> {
    if !info.email_verified {
        warn!(
            "Refused a new account for sub {}: email not verified",
            info.sub
        );
        return Err(AuthError::Unauthorized(
            "Your identity provider has not verified your email address, so it cannot be used \
             to create an account here."
                .to_string(),
        ));
    }
    let email = info.email.trim().to_lowercase();
    if !registration_allowed(auth_state, auth_config, &email).await? {
        warn!("Refused a new account for '{email}': not permitted to register");
        return Err(AuthError::Unauthorized(
            "Your account is not permitted to use this app. Ask its administrator for access."
                .to_string(),
        ));
    }
    Ok(())
}

/// Check subscriptions and determine redirect URL after login.
/// Shared between OIDC callback and Session API login flows.
pub async fn determine_post_login_redirect(
    auth_state: &AuthState,
    auth_config: &AuthConfig,
    session: &tower_sessions::Session,
    user: &AuthUser,
) -> AuthResult<String> {
    // Check for a stored redirect URL in the session first
    let session_redirect = session
        .remove::<String>(LOGIN_REDIRECT_URL_SESSION_KEY)
        .await?
        .filter(|url| is_safe_redirect_url(url));

    // Delegate to the trait impl for org/subscription logic
    let redirect = auth_state
        .user_store
        .determine_post_login_redirect(&user.id, &auth_config.default_post_login_url)
        .await?;

    // Session redirect takes priority if the trait returned the default
    if redirect == auth_config.default_post_login_url
        && let Some(url) = session_redirect
    {
        return Ok(url);
    }

    Ok(redirect)
}

// ── Terms of service ────────────────────────────────────────────────

/// Whether `user` has to accept the terms before they may continue: the app
/// requires a version, and the store has not recorded that version as
/// accepted. With no version configured there is no step at all.
pub(super) fn needs_tos_acceptance(auth_config: &AuthConfig, user: &AuthUser) -> bool {
    match (&auth_config.tos_version, &user.tos_acceptance) {
        (None, _) => false,
        (Some(_), None) => true,
        (Some(required), Some(ta)) => ta.latest_version != *required || !ta.accepted,
    }
}

// ── Registration gate ───────────────────────────────────────────────

/// Whether a not-yet-registered `email` may create an account.
///
/// Registration is the one place an unauthenticated caller can cross into the
/// trust boundary, so it is closed by default. An operator opens it with an
/// allowlist of exact addresses and/or domains; when neither is configured,
/// registration is permitted only while no user exists yet (first-run
/// bootstrap) and refused afterwards, so a fresh deployment is usable without
/// configuration but does not stay open to the internet. A public product sets
/// `open_registration` instead, which admits every address, and an app that
/// invites people answers [`AuthUserStore::is_invited`] so an invitation is
/// enough on its own.
pub(super) async fn registration_allowed(
    auth_state: &AuthState,
    auth_config: &AuthConfig,
    email: &str,
) -> AuthResult<bool> {
    if auth_config.open_registration {
        return Ok(true);
    }
    if auth_state.user_store.is_invited(email).await? {
        return Ok(true);
    }

    let emails = &auth_config.allowed_registration_emails;
    let domains = &auth_config.allowed_registration_domains;

    // Only the no-allowlist bootstrap path needs to know whether users exist,
    // so avoid the query when an allowlist is configured.
    let has_users = if emails.is_empty() && domains.is_empty() {
        auth_state.user_store.has_any_users().await?
    } else {
        false
    };

    Ok(registration_permitted(emails, domains, email, has_users))
}

/// Pure allowlist decision, split out so it can be unit-tested without a store.
///
/// `email` is assumed already trimmed and lowercased (as `start_session` does).
/// `has_users` is consulted only when both allowlists are empty.
fn registration_permitted(
    emails: &[String],
    domains: &[String],
    email: &str,
    has_users: bool,
) -> bool {
    if emails.is_empty() && domains.is_empty() {
        // No allowlist configured: allow the very first account, then close.
        return !has_users;
    }

    if emails.iter().any(|allowed| allowed == email) {
        return true;
    }

    matches!(
        email.rsplit('@').next(),
        Some(domain) if domains.iter().any(|allowed| allowed == domain)
    )
}

#[cfg(test)]
pub(super) mod tests {
    use super::{
        AuthConfig, AuthUserInfo, is_safe_redirect_url, is_valid_email, lookup_or_admit_user,
        lookup_or_create_user, registration_allowed, registration_permitted,
    };
    use crate::error::{AuthError, AuthResult};
    use crate::state::AuthState;
    use crate::traits::{AuthEmailSender, AuthUserStore};
    use crate::types::{AuthTosAcceptance, AuthUser, NewAuthUser};
    use std::sync::{Arc, Mutex};

    /// A store holding one user, reachable by sub and/or by email, that records
    /// the writes the login path makes.
    #[derive(Default)]
    pub(in crate::handlers) struct OneUserStore {
        pub(in crate::handlers) by_sub: Option<AuthUser>,
        pub(in crate::handlers) by_email: Option<AuthUser>,
        /// More accounts to find by email.
        pub(in crate::handlers) also_by_email: Vec<AuthUser>,
        pub(in crate::handlers) sub_updates: Mutex<Vec<(String, String)>>,
        pub(in crate::handlers) created: Mutex<Vec<NewAuthUser>>,
        pub(in crate::handlers) invited: bool,
        pub(in crate::handlers) terms: Mutex<Option<(String, AuthTosAcceptance)>>,
        /// Found by sub on the first lookup only, as if deleted right after.
        pub(in crate::handlers) by_sub_once: Mutex<Option<AuthUser>>,
        /// Records back-channel logouts (else the trait's default, `501`).
        pub(in crate::handlers) backchannel: bool,
        /// The issuer sids recorded as ended.
        pub(in crate::handlers) ended_sids: Mutex<Vec<String>>,
        /// `sso_session_ended` fails, as with the database down.
        pub(in crate::handlers) ended_check_fails: bool,
    }

    #[async_trait::async_trait]
    impl AuthUserStore for OneUserStore {
        async fn get_user_by_sub(&self, _sub: &str) -> AuthResult<Option<AuthUser>> {
            Ok(self
                .by_sub
                .clone()
                .or_else(|| self.by_sub_once.lock().unwrap().take()))
        }
        async fn get_user_by_email(&self, email: &str) -> AuthResult<Option<AuthUser>> {
            let mut users = self.by_email.iter().chain(&self.also_by_email);
            Ok(users.find(|u| u.email == email).cloned())
        }
        #[cfg(feature = "local-login")]
        async fn get_user_by_id(&self, _id: &str) -> AuthResult<Option<AuthUser>> {
            Ok(None)
        }
        async fn create_user(&self, user: NewAuthUser) -> AuthResult<AuthUser> {
            self.created.lock().unwrap().push(user.clone());
            Ok(AuthUser {
                id: "new".to_string(),
                sub: user.sub,
                email: user.email,
                display_name: None,
                tos_acceptance: None,
            })
        }
        async fn update_user_sub(&self, user_id: &str, new_sub: &str) -> AuthResult<()> {
            self.sub_updates
                .lock()
                .unwrap()
                .push((user_id.to_string(), new_sub.to_string()));
            Ok(())
        }
        async fn create_personal_organization(&self, _: &str, _: &str) -> AuthResult<()> {
            Ok(())
        }
        async fn update_tos_acceptance(
            &self,
            id: &str,
            terms: AuthTosAcceptance,
        ) -> AuthResult<()> {
            *self.terms.lock().unwrap() = Some((id.to_owned(), terms));
            Ok(())
        }
        async fn determine_post_login_redirect(&self, _: &str, d: &str) -> AuthResult<String> {
            Ok(d.to_string())
        }
        async fn is_invited(&self, _: &str) -> AuthResult<bool> {
            Ok(self.invited)
        }
        async fn end_sso_session(&self, sid: &str) -> AuthResult<()> {
            if !self.backchannel {
                return Err(AuthError::NotImplemented("no".to_string()));
            }
            self.ended_sids.lock().unwrap().push(sid.to_string());
            Ok(())
        }
        async fn sso_session_ended(&self, sid: &str) -> AuthResult<bool> {
            if self.ended_check_fails {
                return Err(AuthError::ServerStateError("database down".to_string()));
            }
            Ok(self.ended_sids.lock().unwrap().iter().any(|s| s == sid))
        }
    }

    struct NoMail;

    #[async_trait::async_trait]
    impl AuthEmailSender for NoMail {
        async fn send_verification_code(&self, _: &str, _: &str, _: u32) -> AuthResult<()> {
            Ok(())
        }
    }

    #[cfg(feature = "passkey-rp")]
    struct NoPasskeys;

    #[cfg(feature = "passkey-rp")]
    #[async_trait::async_trait]
    impl crate::traits::AuthPasskeyStore for NoPasskeys {
        async fn list_passkeys(&self, _: &str) -> AuthResult<Vec<crate::traits::StoredPasskey>> {
            Ok(Vec::new())
        }
        async fn find_passkey_by_credential_id(
            &self,
            _: &str,
        ) -> AuthResult<Option<crate::traits::StoredPasskey>> {
            Ok(None)
        }
        async fn insert_passkey(&self, _: &str, _: crate::traits::NewPasskey) -> AuthResult<()> {
            Ok(())
        }
        async fn touch_passkey(&self, _: &str, _: i64, _: bool) -> AuthResult<()> {
            Ok(())
        }
        async fn delete_passkey(&self, _: &str, _: &str) -> AuthResult<bool> {
            Ok(false)
        }
    }

    pub(in crate::handlers) fn state(store: Arc<OneUserStore>) -> AuthState {
        AuthState {
            user_store: store,
            email_sender: Some(Arc::new(NoMail)),
            jwks_cache: Arc::new(crate::jwt::JwksCache::new(
                "http://localhost:3333",
                "http://localhost:3333",
                "realm",
                "client",
            )),
            rate_limit_store: None,
            otp: crate::OtpGuard::per_process(),
            #[cfg(feature = "passkey-rp")]
            passkey_store: Arc::new(NoPasskeys),
        }
    }

    pub(in crate::handlers) fn victim() -> AuthUser {
        AuthUser {
            id: "victim-id".to_string(),
            sub: "old-idp|victim".to_string(),
            email: "victim@example.com".to_string(),
            display_name: None,
            tos_acceptance: None,
        }
    }

    fn login_as(sub: &str, email_verified: bool) -> AuthUserInfo {
        AuthUserInfo {
            sub: sub.to_string(),
            nickname: None,
            name: None,
            email: "victim@example.com".to_string(),
            email_verified,
            picture: None,
            preferred_username: None,
        }
    }

    #[tokio::test]
    async fn unverified_email_cannot_claim_an_existing_account() {
        // An IdP identity whose email merely *matches* an existing account —
        // and which the IdP has not verified — must not become that account.
        let store = Arc::new(OneUserStore {
            by_email: Some(victim()),
            ..Default::default()
        });

        let result =
            lookup_or_create_user(&state(store.clone()), &login_as("attacker", false)).await;

        assert!(matches!(result, Err(AuthError::Unauthorized(_))));
        assert!(store.sub_updates.lock().unwrap().is_empty());
        assert!(store.created.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn verified_email_cannot_claim_an_existing_account_unless_linking_is_on() {
        // A reassigned address must not inherit the previous holder's account.
        let store = Arc::new(OneUserStore {
            by_email: Some(victim()),
            ..Default::default()
        });

        let result =
            lookup_or_create_user(&state(store.clone()), &login_as("new-holder", true)).await;

        assert!(matches!(result, Err(AuthError::Unauthorized(_))));
        assert!(store.sub_updates.lock().unwrap().is_empty());
        assert!(store.created.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_idp_address_matches_an_account_whatever_its_case() {
        // Stores compare exactly, and the emailed-code login stores lowercase.
        let store = Arc::new(OneUserStore {
            by_email: Some(victim()),
            ..Default::default()
        });
        let info = AuthUserInfo {
            email: "Victim@Example.com".to_string(),
            ..login_as("new-holder", true)
        };
        let result = lookup_or_create_user(&state(store.clone()), &info).await;
        assert!(matches!(result, Err(AuthError::Unauthorized(_))));
        assert!(store.created.lock().unwrap().is_empty());

        // A row an earlier release stored as the IdP spelled it is still found.
        let store = Arc::new(OneUserStore {
            by_email: Some(AuthUser {
                email: info.email.clone(),
                ..victim()
            }),
            ..Default::default()
        });
        let result = lookup_or_create_user(&state(store.clone()), &info).await;
        assert!(matches!(result, Err(AuthError::Unauthorized(_))));

        let store = Arc::new(OneUserStore::default());
        lookup_or_create_user(&state(store.clone()), &info)
            .await
            .unwrap();
        assert_eq!(store.created.lock().unwrap()[0].email, "victim@example.com");
    }

    #[tokio::test]
    async fn an_idp_address_prefers_the_account_with_its_exact_spelling() {
        let spelled = |id: &str, email: &str| AuthUser {
            id: id.to_string(),
            email: email.to_string(),
            ..victim()
        };
        for (address, expected) in [
            ("Victim@Example.com", "as-spelled"),
            ("victim@example.com", "lowercase"),
            // No row of its own, so the lowercase one.
            ("VICTIM@example.com", "lowercase"),
            // A Kelvin sign is not a `k`: a new account.
            ("\u{212a}@example.com", "new"),
        ] {
            let store = Arc::new(OneUserStore {
                by_email: Some(spelled("lowercase", "victim@example.com")),
                also_by_email: vec![
                    spelled("as-spelled", "Victim@Example.com"),
                    spelled("k", "k@example.com"),
                ],
                ..Default::default()
            });
            let info = AuthUserInfo {
                email: address.to_string(),
                ..login_as("fk|victim", true)
            };
            let user = lookup_or_admit_user(&state(store), &info, true, None)
                .await
                .unwrap();
            assert_eq!(user.id, expected, "{address}");
        }
    }

    #[tokio::test]
    async fn verified_email_migrates_the_existing_account() {
        let store = Arc::new(OneUserStore {
            by_email: Some(victim()),
            ..Default::default()
        });

        let user = lookup_or_admit_user(
            &state(store.clone()),
            &login_as("fk|victim", true),
            true,
            None,
        )
        .await
        .unwrap();

        assert_eq!(user.id, "victim-id");
        assert_eq!(user.sub, "fk|victim");
        assert_eq!(
            *store.sub_updates.lock().unwrap(),
            vec![("victim-id".to_string(), "fk|victim".to_string())]
        );
    }

    #[tokio::test]
    async fn sub_match_needs_no_email_verification() {
        // Once the account is keyed by this sub, the email claim is not consulted.
        let store = Arc::new(OneUserStore {
            by_sub: Some(victim()),
            ..Default::default()
        });

        let user = lookup_or_create_user(&state(store.clone()), &login_as("old-idp|victim", false))
            .await
            .unwrap();

        assert_eq!(user.id, "victim-id");
        assert!(store.sub_updates.lock().unwrap().is_empty());
    }

    #[test]
    fn accepts_normal_emails() {
        assert!(is_valid_email("user@example.com"));
        assert!(is_valid_email("a.b.c@sub.example.co.uk"));
        assert!(is_valid_email("user+tag@example.com"));
    }

    #[test]
    fn rejects_consecutive_dots() {
        // The real-world address that triggered this check.
        assert!(!is_valid_email("q.u.i.n.t.on..kellam@gmail.com"));
        assert!(!is_valid_email("a..b@example.com"));
        assert!(!is_valid_email("a@example..com"));
    }

    #[test]
    fn rejects_malformed() {
        assert!(!is_valid_email(""));
        assert!(!is_valid_email("no-at-sign"));
        assert!(!is_valid_email("two@at@signs.com"));
        assert!(!is_valid_email(".leading@example.com"));
        assert!(!is_valid_email("trailing.@example.com"));
        assert!(!is_valid_email("user@nodotdomain"));
        assert!(!is_valid_email("user@-bad.com"));
        assert!(!is_valid_email("user@bad-.com"));
    }

    #[test]
    fn redirect_url_allows_only_relative_paths() {
        assert!(is_safe_redirect_url("/"));
        assert!(is_safe_redirect_url("/dashboard"));
        assert!(is_safe_redirect_url("/demos/abc?tab=1"));

        assert!(!is_safe_redirect_url(""));
        assert!(!is_safe_redirect_url("//evil.com"));
        assert!(!is_safe_redirect_url("https://evil.com"));
        assert!(!is_safe_redirect_url("dashboard"));
        // Browsers read `\` as `/` in the authority, so these are off-site too.
        assert!(!is_safe_redirect_url("/\\evil.com"));
        assert!(!is_safe_redirect_url("/\\/evil.com"));
    }

    #[test]
    fn redirect_url_rejects_control_chars_and_whitespace() {
        // Browsers strip tab, CR and LF while parsing a URL, so `/\t/evil.com`
        // (sent as `/%09/evil.com`) resolves to `//evil.com`.
        assert!(!is_safe_redirect_url("/\t/evil.com"));
        assert!(!is_safe_redirect_url("/\n/evil.com"));
        assert!(!is_safe_redirect_url("/\r/evil.com"));
        assert!(!is_safe_redirect_url("/ /evil.com"));
        assert!(!is_safe_redirect_url("/dashboard\n"));
        assert!(!is_safe_redirect_url("/\u{7f}/evil.com"));

        assert!(is_safe_redirect_url("/dashboard"));
        assert!(is_safe_redirect_url("/w/x?y=1"));
    }

    fn v(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn no_allowlist_permits_only_the_first_account() {
        // Fresh deployment (no users yet): the first registration is allowed.
        assert!(registration_permitted(&[], &[], "first@example.com", false));
        // Once a user exists, registration closes.
        assert!(!registration_permitted(
            &[],
            &[],
            "second@example.com",
            true
        ));
    }

    #[test]
    fn email_allowlist_is_exact_match() {
        let emails = v(&["ops@example.com"]);
        assert!(registration_permitted(
            &emails,
            &[],
            "ops@example.com",
            true
        ));
        // A different address is refused even though a user already exists is irrelevant here.
        assert!(!registration_permitted(
            &emails,
            &[],
            "intruder@example.com",
            false
        ));
        // No substring or suffix matching.
        assert!(!registration_permitted(
            &emails,
            &[],
            "notops@example.com",
            false
        ));
    }

    #[test]
    fn domain_allowlist_matches_the_part_after_the_at() {
        let domains = v(&["example.com"]);
        assert!(registration_permitted(
            &[],
            &domains,
            "anyone@example.com",
            true
        ));
        assert!(!registration_permitted(
            &[],
            &domains,
            "anyone@evil.com",
            false
        ));
        // A domain that is only a suffix of the address's domain must not match.
        assert!(!registration_permitted(
            &[],
            &domains,
            "anyone@notexample.com",
            false
        ));
    }

    #[test]
    fn a_configured_allowlist_ignores_the_bootstrap_rule() {
        // With an allowlist set, has_users is not consulted: a non-listed address
        // is refused even on a brand-new instance with no users.
        let emails = v(&["ops@example.com"]);
        assert!(!registration_permitted(
            &emails,
            &[],
            "someone@example.com",
            false
        ));
    }

    #[test]
    fn terms_are_required_only_when_a_version_is_configured_and_not_yet_accepted() {
        use super::needs_tos_acceptance;
        use crate::types::AuthTosAcceptance;

        let accepted = |version: &str, accepted: bool| AuthUser {
            tos_acceptance: Some(AuthTosAcceptance {
                latest_version: version.to_string(),
                accepted,
            }),
            ..victim()
        };
        let mut config = AuthConfig::default();

        // No version configured: never a step, whatever is stored.
        assert!(!needs_tos_acceptance(&config, &victim()));

        config.tos_version = Some("2026-09".to_string());
        assert!(needs_tos_acceptance(&config, &victim()), "nothing stored");
        assert!(
            needs_tos_acceptance(&config, &accepted("1.0", true)),
            "older version"
        );
        assert!(
            needs_tos_acceptance(&config, &accepted("2026-09", false)),
            "withdrawn"
        );
        assert!(!needs_tos_acceptance(&config, &accepted("2026-09", true)));
    }

    #[tokio::test]
    async fn an_invited_address_may_register_while_registration_is_closed() {
        // No allowlist, users exist (the fail-safe default), registration not
        // open: refused. The same store answering "invited" admits it.
        let config = AuthConfig::default();
        let closed = Arc::new(OneUserStore::default());
        assert!(
            !registration_allowed(&state(closed), &config, "guest@example.com")
                .await
                .unwrap()
        );

        let invited = Arc::new(OneUserStore {
            invited: true,
            ..Default::default()
        });
        assert!(
            registration_allowed(&state(invited), &config, "guest@example.com")
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn open_registration_admits_every_address() {
        // `OneUserStore` keeps the trait's fail-safe `has_any_users` (true) and
        // no allowlist is set, so without the switch this address is refused.
        let store = Arc::new(OneUserStore::default());
        let mut config = AuthConfig::default();
        assert!(
            !registration_allowed(&state(store.clone()), &config, "anyone@example.com")
                .await
                .unwrap()
        );

        config.open_registration = true;
        assert!(
            registration_allowed(&state(store), &config, "anyone@example.com")
                .await
                .unwrap()
        );
    }

    #[test]
    fn email_and_domain_allowlists_combine() {
        let emails = v(&["contractor@other.com"]);
        let domains = v(&["example.com"]);
        assert!(registration_permitted(
            &emails,
            &domains,
            "staff@example.com",
            true
        ));
        assert!(registration_permitted(
            &emails,
            &domains,
            "contractor@other.com",
            true
        ));
        assert!(!registration_permitted(
            &emails,
            &domains,
            "stranger@other.com",
            true
        ));
    }
}
