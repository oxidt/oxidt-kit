//! Self-owned login flow. Every factor is owned here — there is no external
//! identity provider.
//!
//! * **Email OTP** — the universal baseline, for sign-in *and* sign-up. We mint
//!   the code, mail it, and hold it in the session (see `otp`). A verified code
//!   for an unknown address *creates* the account: registration is not a
//!   separate step, but it is gated by the registration allowlist and, when
//!   configured, the captcha.
//! * **Passkey** — this app is its own WebAuthn Relying Party (see
//!   `crate::webauthn`): credentials live in the app's store and ceremonies are
//!   verified here. `start_session` hands request options to a browser whose
//!   account has credentials; `verify_passkey_handler` checks the assertion and
//!   finalizes. Enrollment lives in `passkey_enroll`.
//!
//! * **Password** — opt-in (`AuthConfig::password_login`), and the app owns the
//!   hash: `AuthUserStore::verify_password` answers, and a `true` is
//!   authorization by itself. It exists so an instance can boot with nothing
//!   but an admin email and password — no identity provider, no SMTP — which
//!   is also why it is admitted whatever the registration policy says, and
//!   creates the account on first login like a verified OTP does.
//!
//! The flow is: email → passkey if the account has one → password if the
//! deployment offers one → OTP otherwise, with OTP always reachable as the
//! fallback when a passkey ceremony is cancelled or fails.

use axum::{Extension, Json};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::config::AuthConfig;
use crate::error::{AuthError, AuthResult};
use crate::handlers::otp::{
    CUSTOM_OTP_CODE_KEY, CUSTOM_OTP_LAST_SENT_AT_KEY, CUSTOM_OTP_PURPOSE_KEY,
    CUSTOM_OTP_RESEND_COUNT_KEY, MAX_RESEND_COUNT, RESEND_COOLDOWN_SECONDS, captcha_cfg,
    clear_otp_state, generate_and_send_otp, resend_count, verify_captcha_token, verify_otp_guarded,
};
use crate::handlers::session_auth::{
    PASSWORD_ATTEMPTS_KEY, TOO_MANY_PASSWORD_ATTEMPTS, reserve_password_attempt,
};
use crate::handlers::shared::{self, determine_post_login_redirect, registration_allowed};
use crate::session::LoggedInData;
use crate::state::AuthState;
use crate::types::{AuthUser, NewAuthUser};

// ── Session keys for temporary login state ──────────────────────────

const LOGIN_EMAIL_KEY: &str = "login.email";

/// Set when login starts for an address with no account. The account is created
/// only once an OTP verifies, so a bot cannot mint rows by POSTing addresses.
const DEFERRED_NEW_USER_KEY: &str = "login.deferred_new_user";

/// Kill-switch for the passkey *login* path. Enrollment
/// (`/auth/passkey/enroll/*`) stays available either way, so flipping this off
/// during an incident degrades to OTP rather than locking anyone out.
const PASSKEY_LOGIN_ENABLED: bool = true;

// Passkey login ceremony state.
const PASSKEY_CHALLENGE_KEY: &str = "passkey.challenge";
const PASSKEY_USER_ID_KEY: &str = "passkey.user_id";

// ── Per-account password lockout ────────────────────────────────────

/// Failed local-password attempts one account may take per window, whatever
/// session or IP they come from. The per-session cap alone resets with the
/// cookie, which leaves only the per-IP limiter between a botnet and one
/// account's password.
const MAX_ACCOUNT_PASSWORD_FAILURES: u32 = 10;
const ACCOUNT_LOCKOUT_WINDOW: std::time::Duration = std::time::Duration::from_secs(15 * 60);

static PASSWORD_FAILURES: std::sync::LazyLock<crate::otp_guard::AccountLimiter> =
    std::sync::LazyLock::new(|| {
        crate::otp_guard::AccountLimiter::new(MAX_ACCOUNT_PASSWORD_FAILURES, ACCOUNT_LOCKOUT_WINDOW)
    });

// ── Request / Response types ────────────────────────────────────────

#[derive(Deserialize)]
pub struct StartSessionRequest {
    pub email: String,
    #[serde(default)]
    pub redirect_url: Option<String>,
}

#[derive(Default, Deserialize)]
pub struct ConditionalOptionsRequest {
    #[serde(default)]
    pub redirect_url: Option<String>,
}

/// Deserialize as well as Serialize, and every added field defaults, so a
/// client built against an older shape still parses this one.
#[derive(Serialize, Deserialize)]
pub struct StartSessionResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_options: Option<serde_json::Value>,
    pub otp_sent: bool,
    /// Whether the email-OTP branch is available at all — false when the
    /// deployment has no email sender wired. Distinct from `otp_sent`, which
    /// says a code was just mailed.
    #[serde(default = "otp_available_by_default")]
    pub otp: bool,
    /// Whether this deployment offers the password step
    /// (`AuthConfig::password_login`). Global, never per-address: it is the
    /// same for every email, so the response cannot be used to find out which
    /// addresses have a password.
    #[serde(default)]
    pub password: bool,
    pub is_new_user: bool,
    pub has_passkeys: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub captcha_required: Option<bool>,
    /// Captcha server base URL + site key, returned only when a new-user
    /// registration needs the widget. Both values are public by design.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub captcha_server_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub captcha_site_key: Option<String>,
}

/// A response written before `otp` existed came from a deployment that had a
/// sender — that was the only way to answer at all.
fn otp_available_by_default() -> bool {
    true
}

impl StartSessionResponse {
    fn otp_sent(is_new_user: bool, has_passkeys: bool, password: bool) -> Self {
        Self {
            public_key_options: None,
            otp_sent: true,
            otp: true,
            password,
            is_new_user,
            has_passkeys,
            captcha_required: None,
            captcha_server_url: None,
            captcha_site_key: None,
        }
    }
}

#[derive(Deserialize)]
pub struct VerifyPasskeyRequest {
    pub credential_assertion_data: serde_json::Value,
}

#[derive(Deserialize)]
pub struct VerifyOtpRequest {
    pub code: String,
}

#[derive(Deserialize)]
pub struct VerifyPasswordRequest {
    pub email: String,
    pub password: String,
}

#[derive(Deserialize)]
pub struct VerifyCaptchaRequest {
    /// The bollwark widget's opaque token.
    #[serde(default)]
    pub captcha_token: Option<String>,
}

#[derive(Serialize)]
pub struct CaptchaVerifyResponse {
    pub success: bool,
    pub otp_sent: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Serialize)]
pub struct VerifyResponse {
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_seconds: Option<i64>,
    /// `Some(true)` after a successful login when the account has no passkeys
    /// yet — the client may show the one-time enrollment prompt.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offer_passkey: Option<bool>,
    /// `Some(true)` when the session is open but the user must accept the
    /// current terms before continuing: `redirect_url` is withheld until
    /// `POST /auth/session/accept-tos` returns it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub needs_tos_acceptance: Option<bool>,
}

impl VerifyResponse {
    fn failed(msg: impl Into<String>) -> Self {
        Self {
            success: false,
            redirect_url: None,
            error: Some(msg.into()),
            retry_after_seconds: None,
            offer_passkey: None,
            needs_tos_acceptance: None,
        }
    }

    fn logged_in(result: FinalizeResult) -> Self {
        Self {
            success: true,
            redirect_url: (!result.needs_tos).then_some(result.redirect_url),
            error: None,
            retry_after_seconds: None,
            offer_passkey: result.offer_passkey.then_some(true),
            needs_tos_acceptance: result.needs_tos.then_some(true),
        }
    }
}

// ── Helpers ─────────────────────────────────────────────────────────

/// The WebAuthn Relying Party identity, derived from this app's own `base_url`.
fn relying_party(auth_config: &AuthConfig) -> AuthResult<crate::webauthn::RelyingParty> {
    crate::webauthn::RelyingParty::from_base_url(&auth_config.base_url)
        .map_err(|e| AuthError::ServerStateError(format!("BASE_URL invalid for WebAuthn: {e}")))
}

/// The WebAuthn `user.id` (userHandle) for an account, as the browser returns
/// it: base64url of the bytes `passkey_enroll` registered (the user id's text).
///
/// The bytes here **must** match what enrollment registers, or the
/// conditional-UI cross-check below rejects every resident credential.
fn user_handle(user_id: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(user_id.as_bytes())
}

/// Drop credential state left over from an earlier attempt in this session.
/// Without it, an OTP, a `deferred_new_user` flag or a passkey challenge issued
/// for one address survive into a `/session/start` for a different one.
///
/// Deliberately keeps the resend throttle: it is an abuse control, and
/// restarting the flow must not reset it.
async fn reset_pending_login_state(session: &tower_sessions::Session) -> AuthResult<()> {
    clear_otp_state(session).await;
    session.remove::<bool>(DEFERRED_NEW_USER_KEY).await?;
    session.remove::<String>(PASSKEY_CHALLENGE_KEY).await?;
    session.remove::<String>(PASSKEY_USER_ID_KEY).await?;
    Ok(())
}

/// Shared resend guard: a hard cap plus a cooldown. Every endpoint that can
/// trigger an email must go through this, or it becomes an unauthenticated mail
/// cannon aimed at an arbitrary address — the per-IP governor on the auth router
/// is the only other bound, and it does not know about the recipient.
async fn resend_throttle_error(
    session: &tower_sessions::Session,
) -> AuthResult<Option<VerifyResponse>> {
    if resend_count(session).await? >= MAX_RESEND_COUNT {
        return Ok(Some(VerifyResponse::failed(
            "Maximum resend attempts reached. Please try again later.",
        )));
    }

    if let Some(last_sent_at) = session.get::<i64>(CUSTOM_OTP_LAST_SENT_AT_KEY).await? {
        let elapsed = chrono::Utc::now().timestamp() - last_sent_at;
        if elapsed < RESEND_COOLDOWN_SECONDS {
            let retry_after = RESEND_COOLDOWN_SECONDS - elapsed;
            return Ok(Some(VerifyResponse {
                retry_after_seconds: Some(retry_after),
                ..VerifyResponse::failed(format!(
                    "Please wait {retry_after} seconds before requesting a new code."
                ))
            }));
        }
    }

    Ok(None)
}

/// Resolve the account for an address whose ownership was just proven, creating
/// it on first sign-in.
///
/// **Email is the identity here.** There is no directory to reconcile against,
/// so the lookup is by address and `sub` is never rewritten after creation.
/// `shared::lookup_or_create_user` is deliberately not used: it keys on the
/// IdP's `sub` and migrates by email, which with a self-issued `sub` would
/// rewrite the column on every login.
pub(super) async fn resolve_or_create_account(
    auth_state: &AuthState,
    auth_config: &AuthConfig,
    email: &str,
) -> AuthResult<AuthUser> {
    if let Some(user) = auth_state.user_store.get_user_by_email(email).await? {
        return Ok(user);
    }

    // Re-check the allowlist at the point of creation, independent of the
    // start-of-flow check: this is the only step that provisions an account,
    // so it must not rely on an upstream gate.
    if !registration_allowed(auth_state, auth_config, email).await? {
        warn!("Blocked account creation for '{email}' (not permitted to register)");
        return Err(AuthError::Unauthorized(
            "Registration is not open for this address".to_string(),
        ));
    }

    create_account(auth_state, email).await
}

/// Provision the account: the one place rows are minted, shared by the OTP
/// path (through [`resolve_or_create_account`], which gates it on the
/// registration policy) and the password path (which does not — a password
/// the operator configured *is* the authorization).
async fn create_account(auth_state: &AuthState, email: &str) -> AuthResult<AuthUser> {
    // No identity provider to issue a subject, so mint one: opaque, unique,
    // and stable for the account's life.
    let sub = crypto::generate_url_safe_token(16)
        .map_err(|e| AuthError::ServerStateError(format!("Failed to generate subject: {e}")))?;
    let user = auth_state
        .user_store
        .create_user(NewAuthUser {
            sub,
            email: email.to_string(),
        })
        .await
        .map_err(|e| {
            warn!("Error creating user: {:?}", e);
            AuthError::ServerStateError("Failed to create user".to_string())
        })?;
    info!("Created account {} for a first sign-in", user.id);

    if let Err(e) = auth_state
        .user_store
        .create_personal_organization(&user.id, email)
        .await
    {
        warn!("Failed to create personal organization: {:?}", e);
    }

    Ok(user)
}

/// With [`AuthConfig::passkey_only_once_enrolled`], whether `email` belongs to
/// an account that has a passkey, and so may no longer sign in with an emailed
/// code or a password. A store error is an error, never "no passkeys": this
/// gate must not fail open.
async fn passkey_is_the_only_way_in(
    auth_state: &AuthState,
    auth_config: &AuthConfig,
    email: &str,
) -> AuthResult<bool> {
    if !auth_config.passkey_only_once_enrolled {
        return Ok(false);
    }
    let Some(user) = auth_state.user_store.get_user_by_email(email).await? else {
        return Ok(false);
    };
    let passkeys = auth_state.passkey_store.list_passkeys(&user.id).await?;
    Ok(!passkeys.is_empty())
}

/// [`passkey_is_the_only_way_in`] for an account already resolved: the gate
/// at sign-in runs against the exact account the session is opened for.
async fn has_passkey_only(
    auth_state: &AuthState,
    auth_config: &AuthConfig,
    user: &AuthUser,
) -> AuthResult<bool> {
    if !auth_config.passkey_only_once_enrolled {
        return Ok(false);
    }
    Ok(!auth_state
        .passkey_store
        .list_passkeys(&user.id)
        .await?
        .is_empty())
}

/// What the gate above answers with.
const PASSKEY_ONLY: &str = "This account signs in with its passkey.";

/// Whether a code may be mailed to `email`: an account whose passkey is not
/// its only way in, or an address permitted to register. Every send that
/// reads the address back from the session asks, because the session can
/// outlive the decision `start_session` made: a refused registration, or an
/// account that enrolled its first passkey since.
async fn ensure_code_recipient(
    auth_state: &AuthState,
    auth_config: &AuthConfig,
    email: &str,
) -> AuthResult<()> {
    if passkey_is_the_only_way_in(auth_state, auth_config, email).await? {
        return Err(AuthError::Unauthorized(PASSKEY_ONLY.to_string()));
    }
    if auth_state
        .user_store
        .get_user_by_email(email)
        .await?
        .is_none()
        && !registration_allowed(auth_state, auth_config, email).await?
    {
        warn!("Refused to mail a code to '{email}' (no account, not permitted to register)");
        return Err(AuthError::Unauthorized(
            "Registration is not open for this address".to_string(),
        ));
    }
    Ok(())
}

/// Send an email OTP and shape the start-session response around it.
async fn send_otp_session(
    auth_state: &AuthState,
    auth_config: &AuthConfig,
    session: &tower_sessions::Session,
    email: &str,
    is_new_user: bool,
) -> AuthResult<Json<StartSessionResponse>> {
    generate_and_send_otp(auth_state, session, email, "login").await?;
    Ok(Json(StartSessionResponse::otp_sent(
        is_new_user,
        false,
        auth_config.password_login,
    )))
}

/// Offer the password step, and **send no mail**: on a deployment that has a
/// password, the person is about to type it, so mailing a code every time
/// would be a message per login attempt for an address that may never want
/// one. `otp` still reports that the emailed branch exists, and the page asks
/// for a code through `/auth/session/passkey-fallback-otp` (which carries the
/// resend throttle) if the person wants one after all — one extra click, no
/// unsolicited mail.
///
/// With `password_login` off this is only reachable when there is no sender
/// either, and then there is nothing to offer at all — the operator's mistake,
/// not the caller's, so it is a 503 that says so.
///
/// Says nothing about the address: `is_new_user` stays false rather than
/// reporting whether the account exists.
fn password_step_response(
    auth_state: &AuthState,
    auth_config: &AuthConfig,
) -> AuthResult<Json<StartSessionResponse>> {
    if !auth_config.password_login {
        return Err(AuthError::ServiceUnavailable(
            "This deployment has no email sender and no password login configured, so there is \
             no way to sign in. Wire an AuthEmailSender or set AuthConfig::password_login."
                .to_string(),
        ));
    }

    Ok(Json(StartSessionResponse {
        public_key_options: None,
        otp_sent: false,
        otp: auth_state.email_sender.is_some(),
        password: true,
        is_new_user: false,
        has_passkeys: false,
        captcha_required: None,
        captcha_server_url: None,
        captcha_site_key: None,
    }))
}

// ── POST /auth/session/start ────────────────────────────────────────

pub async fn start_session(
    Extension(auth_state): Extension<AuthState>,
    Extension(auth_config): Extension<AuthConfig>,
    session: tower_sessions::Session,
    headers: axum::http::HeaderMap,
    Json(req): Json<StartSessionRequest>,
) -> AuthResult<Json<StartSessionResponse>> {
    session
        .insert("locale", crate::locale::Locale::from_headers(&headers))
        .await?;
    let email = req.email.trim().to_lowercase();

    if !shared::is_valid_email(&email) {
        return Err(AuthError::BadRequest("Invalid email address".to_string()));
    }

    if let Some(ref url) = req.redirect_url
        && shared::is_safe_redirect_url(url)
    {
        session
            .insert(shared::LOGIN_REDIRECT_URL_SESSION_KEY, url)
            .await?;
    }

    // A new attempt must not inherit the previous one's credentials.
    reset_pending_login_state(&session).await?;
    session.insert(LOGIN_EMAIL_KEY, &email).await?;

    let Some(user) = auth_state.user_store.get_user_by_email(&email).await? else {
        // ── Unknown address: this is a registration. ──

        // With no mailer there is no code to gate, and the password step
        // provisions the account on the store's word alone — so neither the
        // registration gate nor the captcha has anything to guard here.
        if auth_state.email_sender.is_none() {
            return password_step_response(&auth_state, &auth_config);
        }

        if !registration_allowed(&auth_state, &auth_config, &email).await? {
            // The password step admits an address whatever the policy says, so
            // the policy must not hide it. Every send path asks the policy
            // again (`ensure_code_recipient`), so none mails this address.
            if auth_config.password_login {
                return password_step_response(&auth_state, &auth_config);
            }
            info!("Registration refused for '{email}' (not permitted to register)");
            // Nothing later in this session may mail the refused address.
            session.remove::<String>(LOGIN_EMAIL_KEY).await?;
            return Err(AuthError::Unauthorized(
                "Registration is not open for this address".to_string(),
            ));
        }

        // Flag it so `passkey_fallback_to_otp` refuses to send a code (there
        // is no passkey to fall back from, and that endpoint bypasses the
        // captcha) and `verify_captcha_handler` knows there is one pending.
        session.insert(DEFERRED_NEW_USER_KEY, true).await?;

        return if let Some(cfg) = captcha_cfg() {
            // Gate registration behind the widget; the OTP is sent only once
            // the token verifies at /auth/session/captcha/verify.
            info!("No account for '{email}', requiring captcha before OTP");
            Ok(Json(StartSessionResponse {
                public_key_options: None,
                otp_sent: false,
                otp: true,
                password: auth_config.password_login,
                is_new_user: true,
                has_passkeys: false,
                captcha_required: Some(true),
                captcha_server_url: Some(cfg.server_url),
                captcha_site_key: Some(cfg.site_key),
            }))
        } else {
            // No captcha deployment: the registration gate is the whole gate.
            // The allowlist is closed by default and re-checked at account
            // creation; `open_registration` leaves nothing in front of it.
            if auth_config.open_registration {
                warn!(
                    "No captcha configured and registration is open; nothing gates account creation for '{email}'"
                );
            } else {
                warn!(
                    "No captcha configured; registration for '{email}' is gated by the allowlist alone"
                );
            }
            if auth_config.password_login {
                // Nothing is mailed until asked for; see `password_step_response`.
                return password_step_response(&auth_state, &auth_config);
            }
            send_otp_session(&auth_state, &auth_config, &session, &email, true).await
        };
    };

    let passkeys = match auth_state.passkey_store.list_passkeys(&user.id).await {
        Ok(passkeys) => passkeys,
        // Carrying on without them would mail the code this flag withholds.
        Err(e) if auth_config.passkey_only_once_enrolled => return Err(e),
        Err(e) => {
            warn!("list_passkeys failed for {}: {:?}", user.id, e);
            Vec::new()
        }
    };

    if PASSKEY_LOGIN_ENABLED && !passkeys.is_empty() {
        let rp = relying_party(&auth_config)?;
        let challenge = crate::webauthn::generate_challenge()
            .map_err(|e| AuthError::ServerStateError(e.to_string()))?;
        let allow: Vec<(String, Vec<String>)> = passkeys
            .iter()
            .map(|p| (p.credential_id.clone(), p.transports.clone()))
            .collect();
        let options = crate::webauthn::request_options(&rp, &challenge, &allow);

        session.insert(PASSKEY_CHALLENGE_KEY, &challenge).await?;
        session.insert(PASSKEY_USER_ID_KEY, &user.id).await?;

        info!("Passkey login challenge issued for user {}", user.id);
        return Ok(Json(StartSessionResponse {
            public_key_options: Some(options),
            otp_sent: false,
            otp: auth_state.email_sender.is_some() && !auth_config.passkey_only_once_enrolled,
            password: auth_config.password_login && !auth_config.passkey_only_once_enrolled,
            is_new_user: false,
            has_passkeys: true,
            captcha_required: None,
            captcha_server_url: None,
            captcha_site_key: None,
        }));
    }

    // Existing account with no passkey: the password step when this deployment
    // has one (nothing is mailed until asked for), the emailed code otherwise.
    // No captcha — it gates account *creation*, and this address already has one.
    if auth_state.email_sender.is_none() || auth_config.password_login {
        return password_step_response(&auth_state, &auth_config);
    }
    send_otp_session(&auth_state, &auth_config, &session, &email, false).await
}

// ── POST /auth/session/passkey/conditional/options ──────────────────

/// Discoverable-credential request options for the conditional-UI (autofill)
/// flow: no email is known yet, so `allowCredentials` is empty and the browser
/// offers whatever resident keys it holds for this RP. The challenge is parked
/// in the session **without** a user binding — `verify_passkey_handler`
/// resolves the account from the asserted credential instead.
///
/// The body is optional: `{ "redirect_url": "/…" }` parks the destination the
/// way `start_session` does, since this flow never reaches that endpoint.
pub async fn passkey_conditional_options(
    Extension(auth_config): Extension<AuthConfig>,
    session: tower_sessions::Session,
    body: axum::body::Bytes,
) -> AuthResult<Json<serde_json::Value>> {
    if !PASSKEY_LOGIN_ENABLED {
        return Err(AuthError::BadRequest(
            "Passkey login is disabled".to_string(),
        ));
    }
    let req: ConditionalOptionsRequest = if body.is_empty() {
        ConditionalOptionsRequest::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|e| AuthError::BadRequest(format!("Invalid request body: {e}")))?
    };
    if let Some(ref url) = req.redirect_url
        && shared::is_safe_redirect_url(url)
    {
        session
            .insert(shared::LOGIN_REDIRECT_URL_SESSION_KEY, url)
            .await?;
    }
    let rp = relying_party(&auth_config)?;
    let challenge = crate::webauthn::generate_challenge()
        .map_err(|e| AuthError::ServerStateError(e.to_string()))?;
    let options = crate::webauthn::request_options(&rp, &challenge, &[]);

    session.insert(PASSKEY_CHALLENGE_KEY, &challenge).await?;
    session.remove::<String>(PASSKEY_USER_ID_KEY).await?;

    Ok(Json(serde_json::json!({ "options": options })))
}

// ── POST /auth/session/passkey/verify ───────────────────────────────

pub async fn verify_passkey_handler(
    Extension(auth_state): Extension<AuthState>,
    Extension(auth_config): Extension<AuthConfig>,
    session: tower_sessions::Session,
    Json(req): Json<VerifyPasskeyRequest>,
) -> AuthResult<Json<VerifyResponse>> {
    const FAILED: &str = "Passkey verification failed. Please try again.";

    // Kill-switch parity: `start_session` / `conditional_options` won't hand out
    // a challenge when passkeys are disabled, but a session may already hold one
    // — so honour the flag here too, otherwise flipping it off mid-incident
    // still authenticates held challenges.
    if !PASSKEY_LOGIN_ENABLED {
        return Err(AuthError::BadRequest(
            "Passkey login is disabled".to_string(),
        ));
    }

    let challenge = session
        .get::<String>(PASSKEY_CHALLENGE_KEY)
        .await?
        .ok_or_else(|| AuthError::BadRequest("No passkey challenge in progress".to_string()))?;
    // Present on the email-bound flow; absent on the conditional-UI (autofill)
    // flow, where the credential itself names the account.
    let expected_user_id = session.get::<String>(PASSKEY_USER_ID_KEY).await?;

    // The assertion's rawId names the credential; on the email-bound flow it
    // must belong to the user whose email started this login.
    let raw_id = req
        .credential_assertion_data
        .get("rawId")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| AuthError::BadRequest("Malformed passkey assertion".to_string()))?;

    let Some(passkey) = auth_state
        .passkey_store
        .find_passkey_by_credential_id(raw_id)
        .await?
    else {
        warn!("Passkey assertion for unknown credential id");
        return Ok(Json(VerifyResponse::failed(FAILED)));
    };
    if let Some(expected) = &expected_user_id
        && passkey.user_id != *expected
    {
        warn!(
            "Passkey assertion user mismatch: credential belongs to {}, session expects {}",
            passkey.user_id, expected
        );
        return Ok(Json(VerifyResponse::failed(FAILED)));
    }
    // Conditional flow: the resident key carries our user id as its userHandle
    // (set at registration) — cross-check it against the store.
    if expected_user_id.is_none()
        && let Some(handle) = req
            .credential_assertion_data
            .get("response")
            .and_then(|r| r.get("userHandle"))
            .and_then(serde_json::Value::as_str)
        && handle != user_handle(&passkey.user_id)
    {
        warn!("Passkey userHandle does not match the credential's owner");
        return Ok(Json(VerifyResponse::failed(FAILED)));
    }

    let rp = relying_party(&auth_config)?;
    let outcome = match crate::webauthn::verify_authentication(
        &rp,
        &challenge,
        &req.credential_assertion_data,
        &passkey.public_key_cose,
        passkey.sign_count,
    ) {
        Ok(outcome) => outcome,
        Err(e) => {
            // Keep the challenge so the user can retry the same ceremony; it is
            // burned on success below and superseded by any new
            // /auth/session/start.
            warn!("Passkey verification failed: {:?}", e);
            return Ok(Json(VerifyResponse::failed(FAILED)));
        }
    };

    // Burn the challenge and record the authentication.
    session.remove::<String>(PASSKEY_CHALLENGE_KEY).await?;
    session.remove::<String>(PASSKEY_USER_ID_KEY).await?;
    if let Err(e) = auth_state
        .passkey_store
        .touch_passkey(
            &passkey.credential_id,
            outcome.sign_count,
            outcome.backed_up,
        )
        .await
    {
        warn!("touch_passkey failed: {:?}", e);
    }

    // The verified credential names its owner; on the email-bound flow that
    // owner was already checked against the session's binding above.
    let user = auth_state
        .user_store
        .get_user_by_id(&passkey.user_id)
        .await?
        .ok_or_else(|| AuthError::ServerStateError("Passkey owner no longer exists".to_string()))?;

    let result = finalize_login(&auth_state, &auth_config, &session, &user).await?;
    Ok(Json(VerifyResponse::logged_in(result)))
}

// ── POST /auth/session/otp/verify ───────────────────────────────────

pub async fn verify_otp_handler(
    Extension(auth_state): Extension<AuthState>,
    Extension(auth_config): Extension<AuthConfig>,
    session: tower_sessions::Session,
    Json(req): Json<VerifyOtpRequest>,
) -> AuthResult<Json<VerifyResponse>> {
    let code = req.code.trim().to_string();
    if code.is_empty() {
        return Err(AuthError::BadRequest(
            "Verification code is required".to_string(),
        ));
    }

    match verify_otp_guarded(&auth_state.otp, &session, &code).await? {
        // `email` is the address the code was mailed to, not `login.email` —
        // the latter is rewritten by every /session/start and proves nothing.
        // A verified code is proof of address ownership, which is the whole
        // basis for an account here, so this creates the user if the address
        // has none.
        Ok(email) => {
            let user = resolve_or_create_account(&auth_state, &auth_config, &email).await?;
            // The gate of record: however the code came to be sent, it does
            // not open an account that has a passkey. Checked on the account
            // resolved once, the one the session is opened for.
            if has_passkey_only(&auth_state, &auth_config, &user).await? {
                return Err(AuthError::Unauthorized(PASSKEY_ONLY.to_string()));
            }
            let result = finalize_login(&auth_state, &auth_config, &session, &user).await?;
            Ok(Json(VerifyResponse::logged_in(result)))
        }
        Err(msg) => {
            warn!("OTP verification failed: {}", msg);
            Ok(Json(VerifyResponse::failed(msg)))
        }
    }
}

// ── POST /auth/session/password/verify ──────────────────────────────

/// Verify an email + password against [`crate::AuthUserStore::verify_password`].
///
/// The FerrisKey router mounts this same path for the identity provider's own
/// password flow (`session_auth::verify_password_handler`). The two routers own
/// the same `/auth/session/*` namespace and are mounted *instead of* each
/// other, so the path means "verify a password" on whichever one is live.
pub async fn verify_password_handler(
    Extension(auth_state): Extension<AuthState>,
    Extension(auth_config): Extension<AuthConfig>,
    session: tower_sessions::Session,
    Json(req): Json<VerifyPasswordRequest>,
) -> AuthResult<Json<VerifyResponse>> {
    /// One message for a wrong password and for an address that has none:
    /// which addresses exist is not something a login form should answer.
    const REJECTED: &str = "Wrong email or password.";

    if !auth_config.password_login {
        return Err(AuthError::BadRequest(
            "Password login is not enabled for this deployment".to_string(),
        ));
    }

    let email = req.email.trim().to_lowercase();
    if !shared::is_valid_email(&email) {
        return Err(AuthError::Unauthorized(REJECTED.to_string()));
    }
    let password = req.password.trim().to_string();
    if password.is_empty() {
        return Err(AuthError::BadRequest("Password is required".to_string()));
    }

    // The same counter the FerrisKey password step keeps.
    if !reserve_password_attempt(&session).await? {
        return Err(AuthError::Unauthorized(
            TOO_MANY_PASSWORD_ATTEMPTS.to_string(),
        ));
    }

    // The same cap per account, so a fresh cookie does not buy fresh guesses.
    if !PASSWORD_FAILURES.reserve(&email) {
        warn!("Password attempts for '{email}' locked out");
        return Err(AuthError::Unauthorized(
            TOO_MANY_PASSWORD_ATTEMPTS.to_string(),
        ));
    }

    if !auth_state
        .user_store
        .verify_password(&email, &password)
        .await?
    {
        warn!("Password rejected for '{email}'");
        return Err(AuthError::Unauthorized(REJECTED.to_string()));
    }

    // A password the store accepts is the operator's own say-so, so it admits
    // the address whatever the registration policy says — and provisions the
    // account on first login, exactly as a verified OTP does.
    let user = match auth_state.user_store.get_user_by_email(&email).await? {
        Some(user) => user,
        None => {
            info!("Password login for '{email}' with no account yet; creating one");
            create_account(&auth_state, &email).await?
        }
    };

    // A password is no way into an account that has a passkey, so a right
    // one gets the same answer as a wrong one (the start response already
    // pointed at the passkey) and stays counted: this endpoint must not
    // confirm a password that no longer signs anyone in.
    if has_passkey_only(&auth_state, &auth_config, &user).await? {
        warn!("Password for '{email}' refused: the account signs in with its passkey");
        return Err(AuthError::Unauthorized(REJECTED.to_string()));
    }

    session.remove::<u32>(PASSWORD_ATTEMPTS_KEY).await?;
    PASSWORD_FAILURES.clear(&email);

    let result = finalize_login(&auth_state, &auth_config, &session, &user).await?;
    Ok(Json(VerifyResponse::logged_in(result)))
}

// ── POST /auth/session/otp/resend ───────────────────────────────────

pub async fn resend_otp_handler(
    Extension(auth_state): Extension<AuthState>,
    Extension(auth_config): Extension<AuthConfig>,
    session: tower_sessions::Session,
) -> AuthResult<Json<VerifyResponse>> {
    let email = session
        .get::<String>(LOGIN_EMAIL_KEY)
        .await?
        .ok_or_else(|| AuthError::BadRequest("No login session in progress".to_string()))?;

    // Resending means re-sending something already issued. Without this guard the
    // new-user path — which deliberately withholds the OTP until the registration
    // challenge is solved — is skippable by calling resend instead.
    if session.get::<String>(CUSTOM_OTP_CODE_KEY).await?.is_none() {
        return Err(AuthError::BadRequest(
            "No verification code in progress".to_string(),
        ));
    }

    if let Some(err) = resend_throttle_error(&session).await? {
        warn!(email = %email, "OTP resend throttled");
        return Ok(Json(err));
    }

    let purpose = session
        .get::<String>(CUSTOM_OTP_PURPOSE_KEY)
        .await?
        .unwrap_or_else(|| "login".to_string());

    ensure_code_recipient(&auth_state, &auth_config, &email).await?;
    generate_and_send_otp(&auth_state, &session, &email, &purpose).await?;

    Ok(Json(VerifyResponse {
        success: true,
        redirect_url: None,
        error: None,
        retry_after_seconds: Some(RESEND_COOLDOWN_SECONDS),
        offer_passkey: None,
        needs_tos_acceptance: None,
    }))
}

// ── POST /auth/session/passkey-fallback-otp ──────────────────────────

/// When the client-side passkey ceremony fails (cancelled, wrong device, no
/// credential on this machine) the client asks us to switch to email OTP.
///
/// Also the "email me a code instead" path off the password step, which is why
/// `start_session` can leave the mail unsent: this is the endpoint that has
/// the resend throttle on it.
pub async fn passkey_fallback_to_otp(
    Extension(auth_state): Extension<AuthState>,
    Extension(auth_config): Extension<AuthConfig>,
    session: tower_sessions::Session,
) -> AuthResult<Json<StartSessionResponse>> {
    let email = session
        .get::<String>(LOGIN_EMAIL_KEY)
        .await?
        .ok_or_else(|| AuthError::BadRequest("No login session in progress".to_string()))?;

    ensure_code_recipient(&auth_state, &auth_config, &email).await?;

    // A new-user session's OTP is gated behind the registration captcha
    // (`/captcha/verify` is the only sanctioned OTP send for new users).
    // Refuse here so this endpoint cannot be used to mint an account-creating
    // OTP without solving the captcha — but only where there is a captcha to
    // solve: with none configured, `start_session` sends that same OTP itself,
    // so refusing would just leave a password-step visitor with no way to ask
    // for a code.
    if captcha_cfg().is_some()
        && session
            .get::<bool>(DEFERRED_NEW_USER_KEY)
            .await?
            .unwrap_or(false)
    {
        return Err(AuthError::BadRequest(
            "Please complete verification to receive a code.".to_string(),
        ));
    }

    // This endpoint calls `generate_and_send_otp` directly, so it needs the same
    // throttle as `/otp/resend`.
    if let Some(err) = resend_throttle_error(&session).await? {
        return Err(AuthError::BadRequest(err.error.unwrap_or_else(|| {
            "Please wait before requesting a code.".to_string()
        })));
    }

    info!("Passkey fallback to OTP for {}", email);

    session.remove::<String>(PASSKEY_CHALLENGE_KEY).await?;
    session.remove::<String>(PASSKEY_USER_ID_KEY).await?;

    generate_and_send_otp(&auth_state, &session, &email, "login").await?;

    Ok(Json(StartSessionResponse::otp_sent(
        false,
        true,
        auth_config.password_login,
    )))
}

// ── POST /auth/session/captcha/verify ────────────────────────────────

pub async fn verify_captcha_handler(
    Extension(auth_state): Extension<AuthState>,
    Extension(auth_config): Extension<AuthConfig>,
    session: tower_sessions::Session,
    Json(req): Json<VerifyCaptchaRequest>,
) -> AuthResult<Json<CaptchaVerifyResponse>> {
    let is_deferred = session
        .get::<bool>(DEFERRED_NEW_USER_KEY)
        .await?
        .unwrap_or(false);
    if !is_deferred {
        return Err(AuthError::BadRequest(
            "No pending registration session".to_string(),
        ));
    }

    // The proof is the widget token, verified server-to-server. Fail-closed —
    // a missing token, a rejection, and an unreachable captcha server all
    // block registration. Only reached when start_session asked for a captcha,
    // so an unconfigured captcha here means the page is out of step.
    let Some(cfg) = captcha_cfg() else {
        return Err(AuthError::BadRequest(
            "No captcha is configured for this deployment".to_string(),
        ));
    };

    let rejected = |msg: &str| {
        Ok(Json(CaptchaVerifyResponse {
            success: false,
            otp_sent: false,
            error: Some(msg.to_string()),
        }))
    };
    let Some(token) = req.captcha_token.as_deref().filter(|t| !t.is_empty()) else {
        return rejected("Verification token missing. Please try again.");
    };
    match verify_captcha_token(&cfg, token).await {
        Ok(true) => {}
        Ok(false) => return rejected("Verification failed. Please try again."),
        Err(_) => return rejected("Verification unavailable. Please try again in a moment."),
    }

    let email = session
        .get::<String>(LOGIN_EMAIL_KEY)
        .await?
        .ok_or_else(|| AuthError::ServerStateError("Missing login email".to_string()))?;

    ensure_code_recipient(&auth_state, &auth_config, &email).await?;
    generate_and_send_otp(&auth_state, &session, &email, "login").await?;

    info!("Captcha verified, OTP sent to new user: {}", email);

    Ok(Json(CaptchaVerifyResponse {
        success: true,
        otp_sent: true,
        error: None,
    }))
}

// ── Finalize login ──────────────────────────────────────────────────

struct FinalizeResult {
    redirect_url: String,
    /// Account has no passkeys — the client may show the enrollment prompt.
    offer_passkey: bool,
    /// The terms step comes first; `redirect_url` is parked in the session
    /// for `accept_tos_handler` to hand back.
    needs_tos: bool,
}

async fn finalize_login(
    auth_state: &AuthState,
    auth_config: &AuthConfig,
    session: &tower_sessions::Session,
    user: &AuthUser,
) -> AuthResult<FinalizeResult> {
    info!("Login successful for user {}", user.id);

    let username = user
        .display_name
        .as_ref()
        .filter(|n| !n.is_empty())
        .cloned()
        .unwrap_or_else(|| user.email.split('@').next().unwrap_or("user").to_string());

    // New session id at the privilege boundary: a pre-login session id that an
    // attacker planted must not become an authenticated one.
    session.cycle_id().await?;

    let data = LoggedInData {
        id: user.id.clone(),
        sub: user.sub.clone(),
        email: user.email.clone(),
        username,
        avatar_url: None,
        id_token: "local_login".to_string(),
    };

    if let Err(e) = auth_state.user_store.record_login(&data.id).await {
        warn!(user_id = %data.id, "Failed to record last login: {e:?}");
    }

    // Clean up temporary login state, throttle counters included: the login
    // succeeded, so the next attempt from this session starts fresh.
    session.remove::<String>(LOGIN_EMAIL_KEY).await?;
    reset_pending_login_state(session).await?;
    session.remove::<i64>(CUSTOM_OTP_LAST_SENT_AT_KEY).await?;
    session.remove::<u32>(CUSTOM_OTP_RESEND_COUNT_KEY).await?;

    let redirect_url =
        determine_post_login_redirect(auth_state, auth_config, session, user).await?;
    let offer_passkey = PASSKEY_LOGIN_ENABLED
        && auth_state
            .passkey_store
            .list_passkeys(&user.id)
            .await
            .map(|list| list.is_empty())
            .unwrap_or(false);

    let needs_tos = shared::needs_tos_acceptance(auth_config, user);
    crate::session::login_with_pending_terms(
        session,
        &data,
        needs_tos.then_some(redirect_url.as_str()),
    )
    .await?;

    Ok(FinalizeResult {
        redirect_url,
        offer_passkey,
        needs_tos,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_ACCOUNT_PASSWORD_FAILURES, StartSessionRequest, StartSessionResponse, VerifyOtpRequest,
        VerifyPasswordRequest, VerifyResponse, passkey_conditional_options,
        passkey_fallback_to_otp, resolve_or_create_account, start_session, verify_otp_handler,
        verify_password_handler,
    };
    use axum::{Extension, Json};
    use tower_sessions::{MemoryStore, Session};

    use crate::config::AuthConfig;
    use crate::error::{AuthError, AuthResult};
    use crate::state::AuthState;
    use crate::traits::{
        AuthEmailSender, AuthPasskeyStore, AuthUserStore, NewPasskey, StoredPasskey,
    };
    use crate::types::{AuthTosAcceptance, AuthUser, NewAuthUser};
    use std::sync::atomic::AtomicUsize;
    use std::sync::{Arc, Mutex};

    /// A store holding at most one user, that records the rows it is asked to
    /// create.
    #[derive(Default)]
    struct OneUserStore {
        user: Option<AuthUser>,
        created: Mutex<Vec<NewAuthUser>>,
        /// The one (email, password) this store accepts, as an app with an
        /// env-configured admin credential would.
        password: Option<(String, String)>,
    }

    #[async_trait::async_trait]
    impl AuthUserStore for OneUserStore {
        async fn get_user_by_sub(&self, sub: &str) -> AuthResult<Option<AuthUser>> {
            Ok(self.user.clone().filter(|u| u.sub == sub))
        }
        async fn get_user_by_email(&self, email: &str) -> AuthResult<Option<AuthUser>> {
            Ok(self.user.clone().filter(|u| u.email == email))
        }
        async fn get_user_by_id(&self, id: &str) -> AuthResult<Option<AuthUser>> {
            Ok(self.user.clone().filter(|u| u.id == id))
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
        async fn update_user_sub(&self, _: &str, _: &str) -> AuthResult<()> {
            panic!("the self-owned flow must never rewrite a sub");
        }
        async fn create_personal_organization(&self, _: &str, _: &str) -> AuthResult<()> {
            Ok(())
        }
        async fn update_tos_acceptance(&self, _: &str, _: AuthTosAcceptance) -> AuthResult<()> {
            Ok(())
        }
        async fn determine_post_login_redirect(&self, _: &str, d: &str) -> AuthResult<String> {
            Ok(d.to_string())
        }
        async fn has_any_users(&self) -> AuthResult<bool> {
            Ok(self.user.is_some())
        }
        async fn verify_password(&self, email: &str, password: &str) -> AuthResult<bool> {
            Ok(self
                .password
                .as_ref()
                .is_some_and(|(e, p)| e == email && p == password))
        }
    }

    /// Delivers nothing, but counts what it was asked to deliver — the
    /// difference between "offered the code" and "mailed one unasked".
    #[derive(Default)]
    struct NoMail(Arc<std::sync::atomic::AtomicUsize>);

    #[async_trait::async_trait]
    impl AuthEmailSender for NoMail {
        async fn send_verification_code(&self, _: &str, _: &str, _: u32) -> AuthResult<()> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
    }

    struct NoPasskeys;

    #[async_trait::async_trait]
    impl AuthPasskeyStore for NoPasskeys {
        async fn list_passkeys(&self, _: &str) -> AuthResult<Vec<StoredPasskey>> {
            Ok(Vec::new())
        }
        async fn find_passkey_by_credential_id(
            &self,
            _: &str,
        ) -> AuthResult<Option<StoredPasskey>> {
            Ok(None)
        }
        async fn insert_passkey(&self, _: &str, _: NewPasskey) -> AuthResult<()> {
            Ok(())
        }
        async fn touch_passkey(&self, _: &str, _: i64, _: bool) -> AuthResult<()> {
            Ok(())
        }
        async fn delete_passkey(&self, _: &str, _: &str) -> AuthResult<bool> {
            Ok(false)
        }
    }

    fn state(store: Arc<OneUserStore>) -> AuthState {
        AuthState::local(store, Arc::new(NoMail::default()), Arc::new(NoPasskeys))
    }

    /// State with a mailer, plus the counter of what it sent.
    fn state_with_email(store: Arc<OneUserStore>) -> (AuthState, Arc<AtomicUsize>) {
        let sender = Arc::new(NoMail::default());
        let sent = sender.0.clone();
        (AuthState::local(store, sender, Arc::new(NoPasskeys)), sent)
    }

    #[tokio::test]
    async fn local_login_with_pending_terms_withholds_the_session() {
        let state = state(Arc::default());
        let session = session();
        let config = AuthConfig {
            tos_version: Some("v2".into()),
            ..Default::default()
        };
        let mut user = existing();
        let login = super::finalize_login(&state, &config, &session, &user)
            .await
            .unwrap();
        assert!(login.needs_tos);
        assert!(matches!(
            crate::UserSession::from_session(&session)
                .await
                .unwrap()
                .data(),
            Err(AuthError::UserNotLoggedIn)
        ));

        user.tos_acceptance = Some(AuthTosAcceptance {
            latest_version: "v2".into(),
            accepted: true,
        });
        let login = super::finalize_login(&state, &config, &session, &user)
            .await
            .unwrap();
        assert!(!login.needs_tos);
        assert_eq!(
            crate::UserSession::from_session(&session)
                .await
                .unwrap()
                .data()
                .unwrap()
                .id,
            user.id
        );
    }

    /// The deployment this feature exists for: an admin credential and no SMTP.
    fn state_without_email(store: Arc<OneUserStore>) -> AuthState {
        AuthState::local_without_email(store, Arc::new(NoPasskeys))
    }

    fn session() -> Session {
        Session::new(None, Arc::new(MemoryStore::default()), None)
    }

    /// Registration is shut: an allowlist that names someone else, and an
    /// account already exists so the first-run bootstrap does not apply.
    fn closed_registration() -> AuthConfig {
        AuthConfig {
            password_login: true,
            allowed_registration_emails: vec!["someone-else@example.com".to_string()],
            ..Default::default()
        }
    }

    fn existing() -> AuthUser {
        AuthUser {
            id: "existing-id".to_string(),
            sub: "existing-sub".to_string(),
            email: "me@example.com".to_string(),
            display_name: None,
            tos_acceptance: None,
        }
    }

    #[tokio::test]
    async fn an_existing_account_keeps_its_sub() {
        let store = Arc::new(OneUserStore {
            user: Some(existing()),
            ..Default::default()
        });

        let user = resolve_or_create_account(
            &state(store.clone()),
            &AuthConfig::default(),
            "me@example.com",
        )
        .await
        .unwrap();

        assert_eq!(user.id, "existing-id");
        assert_eq!(user.sub, "existing-sub");
        assert!(store.created.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_first_sign_in_creates_the_account_with_a_minted_sub() {
        // No users yet and no allowlist: the bootstrap rule admits the first one.
        let store = Arc::new(OneUserStore::default());

        let user = resolve_or_create_account(
            &state(store.clone()),
            &AuthConfig::default(),
            "first@example.com",
        )
        .await
        .unwrap();

        assert_eq!(user.email, "first@example.com");
        assert!(
            !user.sub.is_empty(),
            "sub must be issued, not left for the store"
        );
        let created = store.created.lock().unwrap();
        assert_eq!(created.len(), 1);
        assert_eq!(created[0].sub, user.sub);
    }

    #[tokio::test]
    async fn registration_is_refused_outside_the_allowlist() {
        let store = Arc::new(OneUserStore {
            user: Some(existing()),
            ..Default::default()
        });
        let config = AuthConfig {
            allowed_registration_emails: vec!["ops@example.com".to_string()],
            ..Default::default()
        };

        let result =
            resolve_or_create_account(&state(store.clone()), &config, "stranger@example.com").await;

        assert!(matches!(result, Err(AuthError::Unauthorized(_))));
        assert!(store.created.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_verified_password_signs_in_and_creates_the_account() {
        // The operator configured this credential, so it is admitted even
        // though the allowlist names someone else and users already exist.
        let store = Arc::new(OneUserStore {
            user: Some(existing()),
            password: Some(("admin@example.com".to_string(), "hunter2".to_string())),
            ..Default::default()
        });

        let resp = verify_password_handler(
            Extension(state_without_email(store.clone())),
            Extension(closed_registration()),
            session(),
            Json(VerifyPasswordRequest {
                email: "  Admin@example.com ".to_string(),
                password: "hunter2".to_string(),
            }),
        )
        .await
        .expect("a configured credential must be admitted")
        .0;

        assert!(resp.success);
        assert_eq!(resp.redirect_url.as_deref(), Some("/dashboard"));
        let created = store.created.lock().unwrap();
        assert_eq!(
            created.len(),
            1,
            "first password login provisions the account"
        );
        assert_eq!(created[0].email, "admin@example.com");
    }

    #[tokio::test]
    async fn a_wrong_password_is_401_and_creates_nothing() {
        let store = Arc::new(OneUserStore {
            user: Some(existing()),
            password: Some(("admin@example.com".to_string(), "hunter2".to_string())),
            ..Default::default()
        });

        let result = verify_password_handler(
            Extension(state_without_email(store.clone())),
            Extension(closed_registration()),
            session(),
            Json(VerifyPasswordRequest {
                email: "admin@example.com".to_string(),
                password: "wrong".to_string(),
            }),
        )
        .await;

        match result {
            Err(AuthError::Unauthorized(msg)) => assert_eq!(msg, "Wrong email or password."),
            other => panic!("expected 401, got {:?}", other.map(|r| r.0.success)),
        }
        assert!(store.created.lock().unwrap().is_empty());
    }

    /// One password attempt for `email`, each from a fresh session — a client
    /// that drops its cookie between tries.
    async fn try_password(
        store: &Arc<OneUserStore>,
        email: &str,
        password: &str,
    ) -> AuthResult<bool> {
        verify_password_handler(
            Extension(state_without_email(store.clone())),
            Extension(closed_registration()),
            session(),
            Json(VerifyPasswordRequest {
                email: email.to_string(),
                password: password.to_string(),
            }),
        )
        .await
        .map(|resp| resp.0.success)
    }

    fn is_locked_out(result: &AuthResult<bool>) -> bool {
        matches!(result, Err(AuthError::Unauthorized(msg)) if msg.contains("for this account"))
    }

    #[tokio::test]
    async fn failures_lock_the_account_across_sessions() {
        // Addresses unique to this test: the lockout is process-wide.
        let store = Arc::new(OneUserStore {
            password: Some(("locked@example.com".to_string(), "hunter2".to_string())),
            ..Default::default()
        });
        for _ in 0..MAX_ACCOUNT_PASSWORD_FAILURES {
            let result = try_password(&store, "locked@example.com", "wrong").await;
            assert!(!is_locked_out(&result) && result.is_err());
        }

        // A fresh session does not reset it — not even for the right password.
        let result = try_password(&store, "Locked@example.com", "hunter2").await;
        assert!(
            is_locked_out(&result),
            "fresh session must still be refused"
        );

        // Another account is unaffected.
        let result = try_password(&store, "bystander@example.com", "wrong").await;
        assert!(!is_locked_out(&result) && result.is_err());
    }

    #[tokio::test]
    async fn a_successful_password_does_not_lock_and_clears_failures() {
        let store = Arc::new(OneUserStore {
            password: Some(("cleared@example.com".to_string(), "hunter2".to_string())),
            ..Default::default()
        });
        for _ in 0..MAX_ACCOUNT_PASSWORD_FAILURES - 1 {
            assert!(
                try_password(&store, "cleared@example.com", "wrong")
                    .await
                    .is_err()
            );
        }
        for _ in 0..MAX_ACCOUNT_PASSWORD_FAILURES + 1 {
            assert!(
                try_password(&store, "cleared@example.com", "hunter2")
                    .await
                    .unwrap()
            );
        }
        // The earlier failures were cleared, so a full run is available again.
        for _ in 0..MAX_ACCOUNT_PASSWORD_FAILURES {
            let result = try_password(&store, "cleared@example.com", "wrong").await;
            assert!(!is_locked_out(&result) && result.is_err());
        }
    }

    #[tokio::test]
    async fn a_session_out_of_password_attempts_gets_them_back() {
        use crate::handlers::session_auth::MAX_PASSWORD_ATTEMPTS;
        let email = "typo@example.com";
        let store = Arc::new(OneUserStore {
            password: Some((email.to_string(), "hunter2".to_string())),
            ..Default::default()
        });
        let session = session();
        let attempt = |password: &str| {
            verify_password_handler(
                Extension(state_without_email(store.clone())),
                Extension(closed_registration()),
                session.clone(),
                Json(VerifyPasswordRequest {
                    email: email.to_string(),
                    password: password.to_string(),
                }),
            )
        };

        for _ in 0..MAX_PASSWORD_ATTEMPTS {
            assert!(attempt("wrong").await.is_err());
        }
        assert!(attempt("hunter2").await.is_err(), "the session cap holds");

        // The first of them was a quarter of an hour ago.
        let since = chrono::Utc::now().timestamp() - 15 * 60;
        session
            .insert("password.attempts_since", since)
            .await
            .unwrap();
        assert!(attempt("hunter2").await.unwrap().0.success);
    }

    #[tokio::test]
    async fn an_unknown_address_is_rejected_with_the_same_message() {
        let store = Arc::new(OneUserStore {
            user: Some(existing()),
            password: Some(("admin@example.com".to_string(), "hunter2".to_string())),
            ..Default::default()
        });

        let result = verify_password_handler(
            Extension(state_without_email(store.clone())),
            Extension(closed_registration()),
            session(),
            Json(VerifyPasswordRequest {
                email: "stranger@example.com".to_string(),
                password: "hunter2".to_string(),
            }),
        )
        .await;

        match result {
            Err(AuthError::Unauthorized(msg)) => assert_eq!(msg, "Wrong email or password."),
            other => panic!("expected 401, got {:?}", other.map(|r| r.0.success)),
        }
        assert!(store.created.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn no_email_sender_and_no_password_login_is_503() {
        let store = Arc::new(OneUserStore {
            user: Some(existing()),
            ..Default::default()
        });

        let result = start_session(
            Extension(state_without_email(store)),
            Extension(AuthConfig::default()),
            session(),
            axum::http::HeaderMap::new(),
            Json(StartSessionRequest {
                email: "me@example.com".to_string(),
                redirect_url: None,
            }),
        )
        .await;

        assert!(
            matches!(result, Err(AuthError::ServiceUnavailable(_))),
            "a deployment with neither must say so, not fail obscurely"
        );
    }

    #[tokio::test]
    async fn no_email_sender_offers_the_password_step_only() {
        let store = Arc::new(OneUserStore {
            user: Some(existing()),
            ..Default::default()
        });

        let resp = start_session(
            Extension(state_without_email(store)),
            Extension(closed_registration()),
            session(),
            axum::http::HeaderMap::new(),
            Json(StartSessionRequest {
                email: "me@example.com".to_string(),
                redirect_url: None,
            }),
        )
        .await
        .expect("password login is configured")
        .0;

        assert!(resp.password);
        assert!(!resp.otp, "no sender, so no emailed code");
        assert!(!resp.otp_sent);
        // Says nothing about the address: the same answer for every email.
        assert!(!resp.is_new_user);
    }

    #[tokio::test]
    async fn password_login_mails_nothing_at_session_start() {
        let store = Arc::new(OneUserStore {
            user: Some(existing()),
            ..Default::default()
        });
        let (state, sent) = state_with_email(store);

        let resp = start_session(
            Extension(state),
            Extension(closed_registration()),
            session(),
            axum::http::HeaderMap::new(),
            Json(StartSessionRequest {
                email: "me@example.com".to_string(),
                redirect_url: None,
            }),
        )
        .await
        .expect("password login is configured")
        .0;

        assert!(resp.password);
        assert!(resp.otp, "the emailed branch still exists, on request");
        assert!(!resp.otp_sent);
        assert_eq!(
            sent.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "someone about to type a password must not be mailed a code"
        );
    }

    #[tokio::test]
    async fn asking_for_the_code_instead_sends_it() {
        let store = Arc::new(OneUserStore {
            user: Some(existing()),
            ..Default::default()
        });
        let (state, sent) = state_with_email(store);
        let config = closed_registration();
        // One session across both calls, as the browser has.
        let session = session();

        let offered = start_session(
            Extension(state.clone()),
            Extension(config.clone()),
            session.clone(),
            axum::http::HeaderMap::new(),
            Json(StartSessionRequest {
                email: "me@example.com".to_string(),
                redirect_url: None,
            }),
        )
        .await
        .expect("the password step is offered")
        .0;
        assert!(!offered.otp_sent);

        let resp = passkey_fallback_to_otp(Extension(state), Extension(config), session)
            .await
            .expect("the password step's way out")
            .0;

        assert!(resp.otp_sent);
        assert_eq!(sent.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn autofill_options_park_the_page_redirect() {
        let config = AuthConfig {
            base_url: "https://app.example.com".to_string(),
            ..Default::default()
        };
        let parked = session();

        let _ = passkey_conditional_options(
            Extension(config.clone()),
            parked.clone(),
            r#"{"redirect_url":"/billing"}"#.into(),
        )
        .await
        .expect("options are issued");
        assert_eq!(
            parked
                .get::<String>(crate::handlers::shared::LOGIN_REDIRECT_URL_SESSION_KEY)
                .await
                .unwrap()
                .as_deref(),
            Some("/billing"),
        );

        // The Dioxus page posts no body; an off-site target is never parked.
        for body in ["", r#"{"redirect_url":"//evil.example"}"#] {
            let session = session();
            let _ = passkey_conditional_options(
                Extension(config.clone()),
                session.clone(),
                body.into(),
            )
            .await
            .expect("options are issued");
            assert!(
                session
                    .get::<String>(crate::handlers::shared::LOGIN_REDIRECT_URL_SESSION_KEY)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
    }

    #[test]
    fn the_start_response_still_reads_from_the_old_shape() {
        let old = r#"{"otp_sent":true,"is_new_user":false,"has_passkeys":false}"#;
        let resp: StartSessionResponse = serde_json::from_str(old).unwrap();

        assert!(resp.otp_sent);
        assert!(resp.otp, "a server without the field had a sender");
        assert!(!resp.password);
    }

    // ── passkey_only_once_enrolled ──────────────────────────────────

    /// A store where the account has one passkey, or that fails to answer.
    struct OnePasskey {
        fails: bool,
    }

    #[async_trait::async_trait]
    impl AuthPasskeyStore for OnePasskey {
        async fn list_passkeys(&self, user_id: &str) -> AuthResult<Vec<StoredPasskey>> {
            if self.fails {
                return Err(AuthError::ServerStateError("store down".to_string()));
            }
            Ok(vec![StoredPasskey {
                id: "pk".to_string(),
                user_id: user_id.to_string(),
                credential_id: "Y3JlZA".to_string(),
                public_key_cose: Vec::new(),
                sign_count: 0,
                transports: Vec::new(),
                name: "key".to_string(),
            }])
        }
        async fn find_passkey_by_credential_id(
            &self,
            _: &str,
        ) -> AuthResult<Option<StoredPasskey>> {
            Ok(None)
        }
        async fn insert_passkey(&self, _: &str, _: NewPasskey) -> AuthResult<()> {
            Ok(())
        }
        async fn touch_passkey(&self, _: &str, _: i64, _: bool) -> AuthResult<()> {
            Ok(())
        }
        async fn delete_passkey(&self, _: &str, _: &str) -> AuthResult<bool> {
            Ok(false)
        }
    }

    /// An existing account with a passkey, a mailer, and the sent counter.
    fn state_with_passkey(fails: bool) -> (AuthState, Arc<AtomicUsize>) {
        let store = Arc::new(OneUserStore {
            user: Some(existing()),
            password: Some(("me@example.com".to_string(), "hunter2".to_string())),
            ..Default::default()
        });
        let sender = Arc::new(NoMail::default());
        let sent = sender.0.clone();
        let state = AuthState::local(store, sender, Arc::new(OnePasskey { fails }));
        (state, sent)
    }

    fn passkey_only(on: bool) -> AuthConfig {
        AuthConfig {
            base_url: "https://app.example.com".to_string(),
            passkey_only_once_enrolled: on,
            ..Default::default()
        }
    }

    async fn start(
        state: &AuthState,
        config: &AuthConfig,
        session: &Session,
    ) -> AuthResult<StartSessionResponse> {
        start_session(
            Extension(state.clone()),
            Extension(config.clone()),
            session.clone(),
            axum::http::HeaderMap::new(),
            Json(StartSessionRequest {
                email: "me@example.com".to_string(),
                redirect_url: None,
            }),
        )
        .await
        .map(|r| r.0)
    }

    /// A code that would verify, as if one had been mailed to the account.
    async fn plant_code(state: &AuthState, session: &Session) {
        use super::super::otp::{
            CUSTOM_OTP_ATTEMPTS_KEY, CUSTOM_OTP_CODE_KEY, CUSTOM_OTP_EMAIL_KEY,
            CUSTOM_OTP_EXPIRES_AT_KEY,
        };
        let expires_at = chrono::Utc::now().timestamp() + 600;
        let stored = state.otp.digest("me@example.com", expires_at, "123456");
        session.insert(CUSTOM_OTP_CODE_KEY, stored).await.unwrap();
        session
            .insert(CUSTOM_OTP_EMAIL_KEY, "me@example.com")
            .await
            .unwrap();
        session
            .insert(CUSTOM_OTP_EXPIRES_AT_KEY, expires_at)
            .await
            .unwrap();
        session.insert(CUSTOM_OTP_ATTEMPTS_KEY, 0u32).await.unwrap();
    }

    async fn submit_code(
        state: &AuthState,
        config: &AuthConfig,
        session: &Session,
    ) -> AuthResult<Json<VerifyResponse>> {
        verify_otp_handler(
            Extension(state.clone()),
            Extension(config.clone()),
            session.clone(),
            Json(VerifyOtpRequest {
                code: "123456".to_string(),
            }),
        )
        .await
    }

    #[tokio::test]
    async fn a_fresh_session_buys_neither_guesses_nor_codes() {
        use super::super::otp::CUSTOM_OTP_CODE_KEY;
        use crate::otp_guard::{MAX_CODES_SENT, MAX_WRONG_CODES};
        let store = Arc::new(OneUserStore {
            user: Some(existing()),
            ..Default::default()
        });
        let (state, sent) = state_with_email(store);
        let config = AuthConfig::default();
        let guess = async |session: Session, code: &str| {
            verify_otp_handler(
                Extension(state.clone()),
                Extension(config.clone()),
                session,
                Json(VerifyOtpRequest {
                    code: code.to_string(),
                }),
            )
            .await
            .unwrap()
            .0
        };

        let first = session();
        assert!(start(&state, &config, &first).await.unwrap().otp_sent);
        let stored: String = first.get(CUSTOM_OTP_CODE_KEY).await.unwrap().unwrap();
        assert!(stored.len() > 40, "only a keyed hash is stored: {stored}");

        // Every guess against its own code, as a client without cookies would.
        for _ in 0..MAX_WRONG_CODES {
            let session = session();
            plant_code(&state, &session).await;
            assert!(!guess(session, "000000").await.success);
        }
        let locked = session();
        plant_code(&state, &locked).await;
        let refused = guess(locked, "123456").await;
        assert!(!refused.success, "the right code is refused too");
        assert!(refused.error.unwrap().contains("for this address"));

        for _ in 1..MAX_CODES_SENT {
            start(&state, &config, &session()).await.unwrap();
        }
        let refused = start(&state, &config, &session()).await;
        assert!(matches!(refused, Err(AuthError::Unauthorized(_))));
        assert_eq!(
            sent.load(std::sync::atomic::Ordering::SeqCst),
            MAX_CODES_SENT as usize
        );
    }

    #[tokio::test]
    async fn a_spent_or_expired_code_can_be_replaced_by_resend() {
        use super::super::otp::{
            CUSTOM_OTP_ATTEMPTS_KEY, CUSTOM_OTP_EXPIRES_AT_KEY, MAX_OTP_ATTEMPTS,
        };
        let store = Arc::new(OneUserStore {
            user: Some(existing()),
            ..Default::default()
        });
        let config = AuthConfig::default();

        for expired in [true, false] {
            let (state, sent) = state_with_email(store.clone());
            let session = session();
            plant_code(&state, &session).await;
            session
                .insert(super::LOGIN_EMAIL_KEY, "me@example.com")
                .await
                .unwrap();
            if expired {
                session.insert(CUSTOM_OTP_EXPIRES_AT_KEY, 1i64).await
            } else {
                session
                    .insert(CUSTOM_OTP_ATTEMPTS_KEY, MAX_OTP_ATTEMPTS)
                    .await
            }
            .unwrap();

            // Refused however often it is tried, and told to request a new code.
            for _ in 0..2 {
                let refused = submit_code(&state, &config, &session).await.unwrap().0;
                assert!(refused.error.unwrap().contains("request a new"));
            }
            let resent = super::resend_otp_handler(
                Extension(state),
                Extension(config.clone()),
                session.clone(),
            )
            .await
            .expect("the refusal sends the person here")
            .0;
            assert!(resent.success);
            assert_eq!(sent.load(std::sync::atomic::Ordering::SeqCst), 1);
        }
    }

    #[tokio::test]
    async fn a_session_out_of_codes_gets_them_back_an_hour_after_the_last() {
        use super::{CUSTOM_OTP_LAST_SENT_AT_KEY, CUSTOM_OTP_RESEND_COUNT_KEY, MAX_RESEND_COUNT};
        let (state, sent) = state_with_email(Arc::new(OneUserStore {
            user: Some(existing()),
            ..Default::default()
        }));
        let session = session();
        let config = AuthConfig {
            password_login: true,
            ..Default::default()
        };
        // Starting over mails nothing here, so this is the only way to a code.
        let ask_for_code = async |minutes_since_last: i64| {
            let last = chrono::Utc::now().timestamp() - minutes_since_last * 60;
            session
                .insert(CUSTOM_OTP_LAST_SENT_AT_KEY, last)
                .await
                .unwrap();
            start(&state, &config, &session).await.unwrap();
            passkey_fallback_to_otp(
                Extension(state.clone()),
                Extension(config.clone()),
                session.clone(),
            )
            .await
        };
        session
            .insert(CUSTOM_OTP_RESEND_COUNT_KEY, MAX_RESEND_COUNT)
            .await
            .unwrap();

        assert!(ask_for_code(59).await.is_err(), "the session cap holds");
        assert!(ask_for_code(60).await.is_ok());
        assert_eq!(sent.load(std::sync::atomic::Ordering::SeqCst), 1);
        let count = session.get::<u32>(CUSTOM_OTP_RESEND_COUNT_KEY).await;
        assert_eq!(count.unwrap(), Some(1), "counting starts over");
    }

    #[tokio::test]
    async fn closed_registration_still_reaches_the_password_step() {
        // The operator's credential, for an address with no account yet that
        // the allowlist does not name, on a deployment that also has SMTP.
        let store = Arc::new(OneUserStore {
            user: Some(existing()),
            password: Some(("admin@example.com".to_string(), "hunter2".to_string())),
            ..Default::default()
        });
        let (state, sent) = state_with_email(store);
        let session = session();

        let resp = start_session(
            Extension(state.clone()),
            Extension(closed_registration()),
            session.clone(),
            axum::http::HeaderMap::new(),
            Json(StartSessionRequest {
                email: "admin@example.com".to_string(),
                redirect_url: None,
            }),
        )
        .await
        .expect("the password step admits it whatever the policy says")
        .0;
        assert!(resp.password && !resp.otp_sent && !resp.is_new_user);

        // The emailed code stays refused for it.
        let fallback =
            passkey_fallback_to_otp(Extension(state), Extension(closed_registration()), session)
                .await;
        assert!(matches!(fallback, Err(AuthError::Unauthorized(_))));
        assert_eq!(sent.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn passkey_only_offers_no_code_and_refuses_to_send_one() {
        let (state, sent) = state_with_passkey(false);
        let config = passkey_only(true);
        let session = session();

        let resp = start(&state, &config, &session).await.unwrap();
        assert!(resp.has_passkeys);
        assert!(resp.public_key_options.is_some());
        assert!(!resp.otp, "the page must not offer the code");
        assert!(!resp.otp_sent);

        let fallback = passkey_fallback_to_otp(Extension(state), Extension(config), session).await;
        assert!(matches!(fallback, Err(AuthError::Unauthorized(_))));
        assert_eq!(sent.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn passkey_only_refuses_a_valid_code_and_a_right_password() {
        let (state, _) = state_with_passkey(false);
        let config = AuthConfig {
            password_login: true,
            ..passkey_only(true)
        };
        let session = session();
        plant_code(&state, &session).await;

        let code = submit_code(&state, &config, &session).await;
        assert!(matches!(code, Err(AuthError::Unauthorized(_))));

        let password = verify_password_handler(
            Extension(state),
            Extension(config),
            session,
            Json(VerifyPasswordRequest {
                email: "me@example.com".to_string(),
                password: "hunter2".to_string(),
            }),
        )
        .await;
        assert!(matches!(password, Err(AuthError::Unauthorized(_))));
    }

    #[tokio::test]
    async fn passkey_only_fails_closed_when_the_passkey_store_is_down() {
        let (state, sent) = state_with_passkey(true);
        let config = passkey_only(true);
        let session = session();

        assert!(start(&state, &config, &session).await.is_err());
        plant_code(&state, &session).await;
        assert!(submit_code(&state, &config, &session).await.is_err());
        assert_eq!(sent.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn passkey_only_still_lets_an_account_without_a_passkey_use_the_code() {
        let store = Arc::new(OneUserStore {
            user: Some(existing()),
            ..Default::default()
        });
        let (state, sent) = state_with_email(store);
        let config = passkey_only(true);
        let session = session();

        let resp = start(&state, &config, &session).await.unwrap();
        assert!(resp.otp_sent);
        assert_eq!(sent.load(std::sync::atomic::Ordering::SeqCst), 1);

        plant_code(&state, &session).await;
        let verified = submit_code(&state, &config, &session).await.unwrap().0;
        assert!(verified.success);
    }

    #[tokio::test]
    async fn without_the_flag_a_passkey_account_keeps_the_code() {
        let (state, sent) = state_with_passkey(false);
        let config = passkey_only(false);
        let session = session();

        let resp = start(&state, &config, &session).await.unwrap();
        assert!(resp.has_passkeys);
        assert!(resp.otp);

        let fallback = passkey_fallback_to_otp(
            Extension(state.clone()),
            Extension(config.clone()),
            session.clone(),
        )
        .await
        .unwrap()
        .0;
        assert!(fallback.otp_sent);
        assert_eq!(sent.load(std::sync::atomic::Ordering::SeqCst), 1);

        plant_code(&state, &session).await;
        let verified = submit_code(&state, &config, &session).await.unwrap().0;
        assert!(verified.success);
    }

    #[tokio::test]
    async fn passkey_only_counts_a_wrong_password_as_a_wrong_password() {
        // Its own address: the per-account counter is process-wide.
        let email = "pk-wrong-password@example.com";
        let store = Arc::new(OneUserStore {
            user: Some(AuthUser {
                email: email.to_string(),
                ..existing()
            }),
            password: Some((email.to_string(), "hunter2".to_string())),
            ..Default::default()
        });
        let state = AuthState::local(
            store,
            Arc::new(NoMail::default()),
            Arc::new(OnePasskey { fails: false }),
        );
        let config = AuthConfig {
            password_login: true,
            ..passkey_only(true)
        };
        let session = session();
        let attempt = |password: &str| {
            verify_password_handler(
                Extension(state.clone()),
                Extension(config.clone()),
                session.clone(),
                Json(VerifyPasswordRequest {
                    email: email.to_string(),
                    password: password.to_string(),
                }),
            )
        };

        match attempt("wrong").await {
            Err(AuthError::Unauthorized(msg)) => assert_eq!(msg, "Wrong email or password."),
            other => panic!(
                "expected the generic 401, got {:?}",
                other.map(|r| r.0.success)
            ),
        }
        let attempts = session
            .get::<u32>(crate::handlers::session_auth::PASSWORD_ATTEMPTS_KEY)
            .await
            .unwrap();
        assert_eq!(attempts, Some(1), "a wrong password is an attempt");

        match attempt("hunter2").await {
            Err(AuthError::Unauthorized(msg)) => {
                assert_eq!(
                    msg, "Wrong email or password.",
                    "a right password is not confirmed"
                )
            }
            other => panic!(
                "a right password must not sign in, got {:?}",
                other.map(|r| r.0.success)
            ),
        }
        let attempts = session
            .get::<u32>(crate::handlers::session_auth::PASSWORD_ATTEMPTS_KEY)
            .await
            .unwrap();
        assert_eq!(attempts, Some(2), "and it still counts");
        assert!(
            session
                .get::<crate::session::LoggedInData>(crate::session::LOGGED_IN_USER_SESSION_KEY)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn passkey_only_resend_mails_no_code() {
        // A login session that was mailed a code before the first passkey.
        let (state, sent) = state_with_passkey(false);
        let config = passkey_only(true);
        let session = session();
        plant_code(&state, &session).await;
        session
            .insert(super::LOGIN_EMAIL_KEY, "me@example.com")
            .await
            .unwrap();

        let resend = super::resend_otp_handler(Extension(state), Extension(config), session).await;
        assert!(matches!(resend, Err(AuthError::Unauthorized(_))));
        assert_eq!(sent.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// Registration shut to `stranger@example.com`, with a mailer.
    fn closed_with_mail() -> (AuthState, Arc<AtomicUsize>, AuthConfig) {
        let store = Arc::new(OneUserStore {
            user: Some(existing()),
            ..Default::default()
        });
        let (state, sent) = state_with_email(store);
        let config = AuthConfig {
            allowed_registration_emails: vec!["ops@example.com".to_string()],
            ..passkey_only(false)
        };
        (state, sent, config)
    }

    #[tokio::test]
    async fn a_refused_registration_leaves_no_address_to_mail() {
        let (state, sent, config) = closed_with_mail();
        let session = session();

        let refused = start_session(
            Extension(state.clone()),
            Extension(config.clone()),
            session.clone(),
            axum::http::HeaderMap::new(),
            Json(StartSessionRequest {
                email: "stranger@example.com".to_string(),
                redirect_url: None,
            }),
        )
        .await;
        assert!(matches!(refused, Err(AuthError::Unauthorized(_))));

        let fallback = passkey_fallback_to_otp(Extension(state), Extension(config), session).await;
        assert!(fallback.is_err());
        assert_eq!(sent.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn no_send_path_mails_an_address_that_may_not_register() {
        // However the session came to name it.
        let (state, sent, config) = closed_with_mail();
        let session = session();
        session
            .insert(super::LOGIN_EMAIL_KEY, "stranger@example.com")
            .await
            .unwrap();

        let fallback = passkey_fallback_to_otp(
            Extension(state.clone()),
            Extension(config.clone()),
            session.clone(),
        )
        .await;
        assert!(matches!(fallback, Err(AuthError::Unauthorized(_))));

        plant_code(&state, &session).await;
        let resend = super::resend_otp_handler(Extension(state), Extension(config), session).await;
        assert!(matches!(resend, Err(AuthError::Unauthorized(_))));
        assert_eq!(sent.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// The address names account A on the first read and account B (which
    /// has a passkey) on every read after, as if reassigned in between.
    #[derive(Default)]
    struct ReassignedStore {
        reads: AtomicUsize,
    }

    fn account(id: &str) -> AuthUser {
        AuthUser {
            id: id.to_string(),
            ..existing()
        }
    }

    #[async_trait::async_trait]
    impl AuthUserStore for ReassignedStore {
        async fn get_user_by_sub(&self, _: &str) -> AuthResult<Option<AuthUser>> {
            Ok(None)
        }
        async fn get_user_by_email(&self, _: &str) -> AuthResult<Option<AuthUser>> {
            let first = self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
            Ok(Some(account(if first { "a" } else { "b" })))
        }
        async fn get_user_by_id(&self, id: &str) -> AuthResult<Option<AuthUser>> {
            Ok(Some(account(id)))
        }
        async fn create_user(&self, _: NewAuthUser) -> AuthResult<AuthUser> {
            panic!("both accounts exist")
        }
        async fn update_user_sub(&self, _: &str, _: &str) -> AuthResult<()> {
            Ok(())
        }
        async fn create_personal_organization(&self, _: &str, _: &str) -> AuthResult<()> {
            Ok(())
        }
        async fn update_tos_acceptance(&self, _: &str, _: AuthTosAcceptance) -> AuthResult<()> {
            Ok(())
        }
        async fn determine_post_login_redirect(&self, _: &str, d: &str) -> AuthResult<String> {
            Ok(d.to_string())
        }
        async fn verify_password(&self, _: &str, password: &str) -> AuthResult<bool> {
            Ok(password == "hunter2")
        }
    }

    /// Account `b` has a passkey, nobody else does.
    struct PasskeyForB;

    #[async_trait::async_trait]
    impl AuthPasskeyStore for PasskeyForB {
        async fn list_passkeys(&self, user_id: &str) -> AuthResult<Vec<StoredPasskey>> {
            if user_id != "b" {
                return Ok(Vec::new());
            }
            OnePasskey { fails: false }.list_passkeys(user_id).await
        }
        async fn find_passkey_by_credential_id(
            &self,
            _: &str,
        ) -> AuthResult<Option<StoredPasskey>> {
            Ok(None)
        }
        async fn insert_passkey(&self, _: &str, _: NewPasskey) -> AuthResult<()> {
            Ok(())
        }
        async fn touch_passkey(&self, _: &str, _: i64, _: bool) -> AuthResult<()> {
            Ok(())
        }
        async fn delete_passkey(&self, _: &str, _: &str) -> AuthResult<bool> {
            Ok(false)
        }
    }

    async fn signed_in_as(session: &Session) -> Option<String> {
        session
            .get::<crate::session::LoggedInData>(crate::session::LOGGED_IN_USER_SESSION_KEY)
            .await
            .unwrap()
            .map(|d| d.id)
    }

    #[tokio::test]
    async fn passkey_only_checks_the_account_it_signs_in() {
        let config = AuthConfig {
            password_login: true,
            ..passkey_only(true)
        };
        let fresh_state = || {
            AuthState::local(
                Arc::new(ReassignedStore::default()),
                Arc::new(NoMail::default()),
                Arc::new(PasskeyForB),
            )
        };

        let by_code = session();
        let state = fresh_state();
        plant_code(&state, &by_code).await;
        let _ = submit_code(&state, &config, &by_code).await;
        assert_ne!(
            signed_in_as(&by_code).await.as_deref(),
            Some("b"),
            "emailed code"
        );

        let by_password = session();
        let _ = verify_password_handler(
            Extension(fresh_state()),
            Extension(config.clone()),
            by_password.clone(),
            Json(VerifyPasswordRequest {
                email: "reassigned@example.com".to_string(),
                password: "hunter2".to_string(),
            }),
        )
        .await;
        assert_ne!(
            signed_in_as(&by_password).await.as_deref(),
            Some("b"),
            "password"
        );
    }
}
