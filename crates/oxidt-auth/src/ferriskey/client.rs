//! FerrisKey REST client functions.
//!
//! All endpoints are realm-scoped under `{base}/realms/{realm}/...`. The
//! login-actions flow is driven by an opaque server-side session whose code
//! lives in the `FERRISKEY_SESSION` cookie that FerrisKey itself sets via
//! `/protocol/openid-connect/auth`. Most calls in this module take a
//! `session_code` directly and forward it as `Cookie:` themselves so callers
//! can stay uninvolved with cookie plumbing.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use reqwest::{Client, StatusCode};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tracing::{info, warn};

use crate::error::{AuthError, AuthResult};
use crate::ferriskey::types::*;

const SESSION_COOKIE: &str = "FERRISKEY_SESSION";
const STATE_PARAM: &str = "state";
const REDIRECT_URI_PLACEHOLDER: &str = "/auth/callback";

// ── Helpers ──────────────────────────────────────────────────────────

fn http() -> Client {
    // reqwest::Client is internally Arc-wrapped; cheap to construct per call.
    // Sharing a process-wide instance would let connection pools live longer
    // — worth doing later, but not while the surface is still moving.
    Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        // reqwest has none by default: a hung FerrisKey would hold every login.
        .timeout(crate::jwt::OIDC_HTTP_TIMEOUT)
        .build()
        .expect("reqwest::Client builder should not fail with default config")
}

fn realm_url(base: &str, realm: &str, path: &str) -> String {
    format!(
        "{base}/realms/{realm}{path}",
        base = base.trim_end_matches('/')
    )
}

/// `id` as one path segment. FerrisKey's ids are UUIDs; anything else (`..`, a
/// slash, a query) would aim the service account's call at another resource.
fn path_id(id: &str) -> AuthResult<&str> {
    if !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        Ok(id)
    } else {
        Err(AuthError::BadRequest("Invalid id".to_string()))
    }
}

fn user_url(base: &str, realm: &str, user_id: &str) -> AuthResult<String> {
    Ok(realm_url(
        base,
        realm,
        &format!("/users/{}", path_id(user_id)?),
    ))
}

/// Decode a successful (2xx) JSON response or convert a non-2xx into a typed
/// `FerrisKeyError`. Use this instead of `.error_for_status()?.json()` because
/// we want the response body in the error for tracing.
async fn json_or_error<T>(resp: reqwest::Response, ctx: &str) -> AuthResult<T>
where
    T: serde::de::DeserializeOwned,
{
    let status = resp.status();
    if status.is_success() {
        resp.json::<T>().await.map_err(AuthError::ReqwestError)
    } else {
        let body = resp.text().await.unwrap_or_default();
        warn!("{} failed: {} — {}", ctx, status, body);
        Err(AuthError::FerrisKeyError { status, body })
    }
}

async fn empty_or_error(resp: reqwest::Response, ctx: &str) -> AuthResult<()> {
    let status = resp.status();
    if status.is_success() {
        Ok(())
    } else {
        let body = resp.text().await.unwrap_or_default();
        warn!("{} failed: {} — {}", ctx, status, body);
        Err(AuthError::FerrisKeyError { status, body })
    }
}

/// Pull the `FERRISKEY_SESSION` cookie value out of a `Set-Cookie` header
/// list (FerrisKey returns more than one when it also clears the identity
/// cookie). Returns the cookie's *value* (the session UUID), not the full
/// cookie string.
fn extract_session_cookie(resp: &reqwest::Response) -> Option<String> {
    for header in resp.headers().get_all(reqwest::header::SET_COOKIE).iter() {
        let raw = header.to_str().ok()?;
        for piece in raw.split(';') {
            let piece = piece.trim();
            if let Some(value) = piece.strip_prefix(&format!("{SESSION_COOKIE}="))
                && !value.is_empty()
            {
                return Some(value.to_string());
            }
        }
    }
    None
}

// ── Auth flow ────────────────────────────────────────────────────────

/// Bootstrap a FerrisKey auth-flow session.
///
/// Calls `GET /realms/{realm}/protocol/openid-connect/auth` with OIDC params
/// and captures the `FERRISKEY_SESSION` cookie that FerrisKey sets in its
/// 302 response. We discard the `Location:` header — it points at FerrisKey's
/// own login UI which we are replacing.
///
/// Returns a flow struct ready to be parked in the session and threaded into
/// every step-up call.
pub async fn start_auth_flow(
    base: &str,
    realm: &str,
    client_id: &str,
    base_url: &str,
) -> AuthResult<FerrisKeyFlow> {
    let flow = new_flow();
    let url = authorize_url(base, realm, client_id, base_url, &flow)?;
    let resp = http().get(&url).send().await?;

    let status = resp.status();
    if !status.is_redirection() && !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(AuthError::FerrisKeyError { status, body });
    }

    let session_code = match extract_session_cookie(&resp) {
        Some(c) => c,
        None => {
            // FerrisKey 302s to a login error page (with `?login_error=…`) when
            // it rejects the request — typically `InvalidRedirectUri`,
            // `ClientNotFound`, or `InvalidRealm` from `CoreError`. Surface
            // the Location header so the operator can see which one.
            let location = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("<no Location header>");
            return Err(AuthError::ServerStateError(format!(
                "FerrisKey /auth rejected the request (status={status}); Location={location}. \
                Check that client_id={client_id:?}, realm={realm:?}, and redirect_uri are all \
                registered in the FerrisKey console."
            )));
        }
    };

    info!("Started FerrisKey flow");

    Ok(FerrisKeyFlow {
        session_code,
        ..flow
    })
}

/// Submit username + password to the realm's `login-actions/authenticate`
/// endpoint within an existing flow. Returns the response status enum so the
/// caller can branch on Success / RequiresOtpChallenge / etc.
///
/// The `client_id` query param is read by FerrisKey <=0.9; from 0.10 the
/// client comes from the auth session and the param is ignored. Drop it once
/// every deployment runs 0.10+.
pub async fn authenticate_password(
    base: &str,
    realm: &str,
    client_id: &str,
    flow: &FerrisKeyFlow,
    username: &str,
    password: &str,
) -> AuthResult<AuthenticateResponse> {
    let url = realm_url(base, realm, "/login-actions/authenticate");
    let resp = http()
        .post(&url)
        .query(&[("client_id", client_id)])
        .header(
            reqwest::header::COOKIE,
            format!("{SESSION_COOKIE}={}", flow.session_code),
        )
        .json(&json!({ "username": username, "password": password }))
        .send()
        .await?;

    json_or_error(resp, "authenticate_password").await
}

/// Submit a TOTP code as a step-up after `RequiresOtpChallenge`. The temp
/// token from the previous step is required as Bearer.
pub async fn challenge_otp(
    base: &str,
    realm: &str,
    flow: &FerrisKeyFlow,
    code: &str,
) -> AuthResult<AuthenticateResponse> {
    let token = flow.temp_token.as_deref().ok_or_else(|| {
        AuthError::ServerStateError("challenge_otp called without a temp_token".to_string())
    })?;

    let url = realm_url(base, realm, "/login-actions/challenge-otp");
    let resp = http()
        .post(&url)
        .header(
            reqwest::header::COOKIE,
            format!("{SESSION_COOKIE}={}", flow.session_code),
        )
        .bearer_auth(token)
        .json(&json!({ "code": code }))
        .send()
        .await?;

    json_or_error(resp, "challenge_otp").await
}

/// Fetch WebAuthn request options for a passkey login attempt. Public
/// endpoint — no Bearer needed. Returns the raw JSON to forward to
/// `navigator.credentials.get({ publicKey })` in the browser.
pub async fn passkey_request_options(
    base: &str,
    realm: &str,
    flow: &FerrisKeyFlow,
    email: &str,
) -> AuthResult<Value> {
    let url = realm_url(base, realm, "/login-actions/passkey-request-options");
    let resp = http()
        .post(&url)
        .header(
            reqwest::header::COOKIE,
            format!("{SESSION_COOKIE}={}", flow.session_code),
        )
        .json(&json!({ "username": email }))
        .send()
        .await?;

    json_or_error(resp, "passkey_request_options").await
}

/// Submit a WebAuthn assertion against `passkey-authenticate`. Public.
pub async fn passkey_authenticate(
    base: &str,
    realm: &str,
    flow: &FerrisKeyFlow,
    assertion: &Value,
) -> AuthResult<AuthenticateResponse> {
    let url = realm_url(base, realm, "/login-actions/passkey-authenticate");
    let resp = http()
        .post(&url)
        .header(
            reqwest::header::COOKIE,
            format!("{SESSION_COOKIE}={}", flow.session_code),
        )
        .json(assertion)
        .send()
        .await?;

    json_or_error(resp, "passkey_authenticate").await
}

// ── Token endpoint ───────────────────────────────────────────────────

/// Exchange a Successful authorization code for an OIDC token bundle.
///
/// `code_verifier` is the PKCE secret originally minted in `start_auth_flow`
/// — FerrisKey re-derives the SHA-256 challenge and rejects mismatches. We
/// keep it required (rather than `Option`) so a caller dropping the verifier
/// turns into a compile error, not a silent downgrade to plain auth-code.
pub async fn exchange_code(
    base: &str,
    realm: &str,
    client_id: &str,
    client_secret: &str,
    code: &str,
    code_verifier: &str,
    base_url: &str,
) -> AuthResult<OidcTokenResponse> {
    let redirect_uri = redirect_uri(base_url);
    let form: Vec<(&str, &str)> = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("client_id", client_id),
        ("client_secret", client_secret),
        ("redirect_uri", redirect_uri.as_str()),
        ("code_verifier", code_verifier),
    ];
    let resp = http()
        .post(token_url(base, realm))
        .form(&form)
        .send()
        .await?;
    json_or_error(resp, "exchange_code").await
}

/// Run a `client_credentials` grant to get a service-account access token
/// for user-management calls.
pub async fn service_account_token(
    base: &str,
    realm: &str,
    client_id: &str,
    client_secret: &str,
) -> AuthResult<OidcTokenResponse> {
    let form: Vec<(&str, &str)> = vec![
        ("grant_type", "client_credentials"),
        ("client_id", client_id),
        ("client_secret", client_secret),
    ];
    let url = realm_url(base, realm, "/protocol/openid-connect/token");
    let resp = http().post(&url).form(&form).send().await?;
    json_or_error(resp, "service_account_token").await
}

// ── User-management API (Bearer = service-account access_token) ─────

/// Look up a realm user by exact (case-insensitive) email.
///
/// FerrisKey >=0.10 paginates `/users` (20 per page by default) and filters
/// `email` as a case-insensitive *contains* match, so we ask for that filter
/// with the maximum page size and keep the exact match client-side. Older
/// versions ignore both params and return every user.
pub async fn find_user_by_email(
    base: &str,
    realm: &str,
    service_token: &str,
    email: &str,
) -> AuthResult<Option<FerrisKeyUser>> {
    let url = realm_url(base, realm, "/users");
    let resp = http()
        .get(&url)
        .query(&[("email", email), ("limit", "100")])
        .bearer_auth(service_token)
        .send()
        .await?;
    let users: UsersResponse = json_or_error(resp, "find_user_by_email").await?;

    let needle = email.to_lowercase();
    Ok(users
        .data
        .into_iter()
        .find(|u| u.email.to_lowercase() == needle))
}

/// Create a user with the given email. `firstname` / `lastname` are required
/// strings on FerrisKey's side — we synthesise sensible placeholders that
/// the user can later edit in their profile.
///
/// Callers must only invoke this *after* email ownership has been proven
/// (e.g. successful OTP) — we mark the user verified up front rather than
/// creating unverified and patching, which avoided a silent-failure surface
/// where the follow-up update could fail without anyone noticing.
pub async fn create_user(
    base: &str,
    realm: &str,
    service_token: &str,
    email: &str,
) -> AuthResult<FerrisKeyUser> {
    info!("Creating FerrisKey user for '{}'", email);

    let local_part = email.split('@').next().unwrap_or("user");
    #[derive(Serialize)]
    struct Body<'a> {
        email: &'a str,
        username: &'a str,
        firstname: &'a str,
        lastname: &'a str,
        email_verified: bool,
    }

    let url = realm_url(base, realm, "/users");
    let resp = http()
        .post(&url)
        .bearer_auth(service_token)
        .json(&Body {
            email,
            username: email,
            firstname: local_part,
            lastname: "-",
            email_verified: true,
        })
        .send()
        .await?;

    if resp.status() == StatusCode::CONFLICT {
        info!("FerrisKey user '{}' already exists, looking it up", email);
        return find_user_by_email(base, realm, service_token, email)
            .await?
            .ok_or_else(|| {
                AuthError::ServerStateError(format!(
                    "Race: user {email} reported existing but lookup returned none"
                ))
            });
    }

    let body: UserResponse = json_or_error(resp, "create_user").await?;
    Ok(body.data)
}

async fn get_user(
    base: &str,
    realm: &str,
    service_token: &str,
    user_id: &str,
) -> AuthResult<FerrisKeyUser> {
    let url = user_url(base, realm, user_id)?;
    let resp = http().get(&url).bearer_auth(service_token).send().await?;
    let body: UserResponse = json_or_error(resp, "get_user").await?;
    Ok(body.data)
}

/// `PUT /users/{id}` with the user's complete record.
///
/// FerrisKey replaces the record instead of merging into it: a field left out
/// of the body is reset (`email` and names to null, `email_verified` to false,
/// `enabled` to true). So every update reads the user first and sends all of
/// it back; a partial body would drop the address or re-enable a disabled
/// account.
async fn put_user(
    base: &str,
    realm: &str,
    service_token: &str,
    user: &FerrisKeyUser,
    ctx: &str,
) -> AuthResult<()> {
    let or_null = |s: &str| (!s.is_empty()).then(|| s.to_string());
    let url = user_url(base, realm, &user.id)?;
    let resp = http()
        .put(&url)
        .bearer_auth(service_token)
        .json(&json!({
            "email": or_null(&user.email),
            "email_verified": user.email_verified,
            "enabled": user.enabled,
            "firstname": or_null(&user.firstname),
            "lastname": or_null(&user.lastname),
        }))
        .send()
        .await?;
    empty_or_error(resp, ctx).await
}

/// Mark a user's email as verified after a successful OTP / passkey check.
pub async fn set_email_verified(
    base: &str,
    realm: &str,
    service_token: &str,
    user_id: &str,
    email: &str,
) -> AuthResult<()> {
    let user = FerrisKeyUser {
        email: email.to_string(),
        email_verified: true,
        ..get_user(base, realm, service_token, user_id).await?
    };
    put_user(base, realm, service_token, &user, "set_email_verified").await
}

/// Update a user's display name. FerrisKey splits this across `firstname` /
/// `lastname` — we store the whole display name in `firstname` to round-trip
/// cleanly on subsequent reads.
pub async fn update_display_name(
    base: &str,
    realm: &str,
    service_token: &str,
    user_id: &str,
    display_name: &str,
) -> AuthResult<()> {
    let user = FerrisKeyUser {
        firstname: display_name.to_string(),
        lastname: "-".to_string(),
        ..get_user(base, realm, service_token, user_id).await?
    };
    put_user(base, realm, service_token, &user, "update_display_name").await
}

/// List a user's credentials, classified by `credential_type`.
pub async fn list_user_credentials(
    base: &str,
    realm: &str,
    service_token: &str,
    user_id: &str,
) -> AuthResult<Vec<UserCredential>> {
    let url = format!("{}/credentials", user_url(base, realm, user_id)?);
    let resp = http().get(&url).bearer_auth(service_token).send().await?;
    let body: UserCredentialsResponse = json_or_error(resp, "list_user_credentials").await?;
    Ok(body.data)
}

/// True if any of the user's credentials looks like a passkey (FerrisKey
/// labels them `"webauthn"` and/or `"passkey"`).
pub fn has_passkey(credentials: &[UserCredential]) -> bool {
    credentials.iter().any(|c| {
        let t = c.credential_type.to_lowercase();
        t == "webauthn" || t == "passkey"
    })
}

/// True if the user has a password credential set.
pub fn has_password(credentials: &[UserCredential]) -> bool {
    credentials
        .iter()
        .any(|c| c.credential_type.eq_ignore_ascii_case("password"))
}

/// Filter the credential list down to passkey entries, projected to the
/// shape the profile page expects.
pub fn passkeys(credentials: Vec<UserCredential>) -> Vec<PasskeyInfo> {
    credentials
        .into_iter()
        .filter(|c| {
            let t = c.credential_type.to_lowercase();
            t == "webauthn" || t == "passkey"
        })
        .map(|c| PasskeyInfo {
            id: c.id,
            name: c.user_label.unwrap_or_default(),
        })
        .collect()
}

/// Delete a credential by id (used for "remove passkey" on the profile page).
pub async fn delete_user_credential(
    base: &str,
    realm: &str,
    service_token: &str,
    user_id: &str,
    credential_id: &str,
) -> AuthResult<()> {
    let url = format!(
        "{}/credentials/{}",
        user_url(base, realm, user_id)?,
        path_id(credential_id)?
    );
    let resp = http()
        .delete(&url)
        .bearer_auth(service_token)
        .send()
        .await?;
    empty_or_error(resp, "delete_user_credential").await
}

/// Delete a user from the realm: `DELETE /realms/{realm}/users/{user_id}`.
/// FerrisKey removes the user's credentials (passwords, passkeys) with it.
///
/// Returns `Ok(true)` when the user was deleted and `Ok(false)` when FerrisKey
/// answered 404, i.e. the user was already gone, so a retried deletion is not
/// an error. Any other non-2xx is a `FerrisKeyError`. The service account needs
/// the `manage_users` (or `manage_realm`) permission in the realm; without it
/// FerrisKey answers 403.
pub async fn delete_user(
    base: &str,
    realm: &str,
    service_token: &str,
    user_id: &str,
) -> AuthResult<bool> {
    let url = user_url(base, realm, user_id)?;
    let resp = http()
        .delete(&url)
        .bearer_auth(service_token)
        .send()
        .await?;
    if resp.status() == StatusCode::NOT_FOUND {
        info!("FerrisKey user {} already deleted", user_id);
        return Ok(false);
    }
    empty_or_error(resp, "delete_user").await?;
    Ok(true)
}

// ── Passkey registration (login-actions, Bearer = temp_token) ───────

/// Fetch WebAuthn creation options for registering a new passkey on the
/// currently-authenticated flow. `temp_token` must be the JWT from a prior
/// authenticate step.
pub async fn passkey_create_options(
    base: &str,
    realm: &str,
    flow: &FerrisKeyFlow,
) -> AuthResult<Value> {
    let token = flow.temp_token.as_deref().ok_or_else(|| {
        AuthError::ServerStateError(
            "passkey_create_options called without a temp_token".to_string(),
        )
    })?;
    let url = realm_url(
        base,
        realm,
        "/login-actions/webauthn-public-key-create-options",
    );
    let resp = http()
        .post(&url)
        .header(
            reqwest::header::COOKIE,
            format!("{SESSION_COOKIE}={}", flow.session_code),
        )
        .bearer_auth(token)
        .send()
        .await?;
    json_or_error(resp, "passkey_create_options").await
}

/// Submit a WebAuthn attestation to finish passkey registration.
pub async fn passkey_create(
    base: &str,
    realm: &str,
    flow: &FerrisKeyFlow,
    attestation: &Value,
) -> AuthResult<()> {
    let token = flow.temp_token.as_deref().ok_or_else(|| {
        AuthError::ServerStateError("passkey_create called without a temp_token".to_string())
    })?;
    let url = realm_url(base, realm, "/login-actions/webauthn-public-key-create");
    let resp = http()
        .post(&url)
        .header(
            reqwest::header::COOKIE,
            format!("{SESSION_COOKIE}={}", flow.session_code),
        )
        .bearer_auth(token)
        .json(attestation)
        .send()
        .await?;
    empty_or_error(resp, "passkey_create").await
}

// ── State / PKCE generation ──────────────────────────────────────────

fn generate_state() -> String {
    // OIDC `state` is opaque; 16 url-safe chars is plenty for CSRF binding.
    crypto::generate_url_safe_token(16).expect("secure random generation failed")
}

/// OIDC `nonce` is opaque; 32 url-safe chars (~192 bits) is well past the
/// recommended floor and binds the issued id_token to this specific request.
fn generate_nonce() -> String {
    crypto::generate_url_safe_token(32).expect("secure random generation failed")
}

/// RFC 7636 §4.1: 43–128 chars from `[A-Za-z0-9-._~]`. `generate_url_safe_token`
/// emits a base64url-no-pad string from N random bytes — 64 bytes → 86 chars,
/// well inside the legal range with ~512 bits of entropy.
fn generate_pkce_verifier() -> String {
    crypto::generate_url_safe_token(64).expect("secure random generation failed")
}

/// RFC 7636 §4.2: `code_challenge = base64url-no-pad(sha256(verifier))`.
fn pkce_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

// ── Authorization request / end-session URLs ─────────────────────────

/// A fresh authorization flow with `state`, `nonce` and a PKCE verifier.
pub(crate) fn new_flow() -> FerrisKeyFlow {
    FerrisKeyFlow {
        session_code: String::new(),
        state: generate_state(),
        temp_token: None,
        code_verifier: Some(generate_pkce_verifier()),
        nonce: Some(generate_nonce()),
    }
}

/// `{base_url}/auth/callback` — the redirect URI registered on the client.
pub(crate) fn redirect_uri(base_url: &str) -> String {
    format!(
        "{}{}",
        base_url.trim_end_matches('/'),
        REDIRECT_URI_PLACEHOLDER
    )
}

/// The realm's token endpoint.
pub(crate) fn token_url(base: &str, realm: &str) -> String {
    realm_url(base, realm, "/protocol/openid-connect/token")
}

fn absolute(url: String) -> AuthResult<url::Url> {
    url::Url::parse(&url).map_err(|e| {
        AuthError::ServerStateError(format!("Invalid identity provider URL {url:?}: {e}"))
    })
}

/// The authorization request for `flow`: what `start_auth_flow` fetches
/// server-side, and where SSO mode sends the browser.
pub(crate) fn authorize_url(
    base: &str,
    realm: &str,
    client_id: &str,
    base_url: &str,
    flow: &FerrisKeyFlow,
) -> AuthResult<String> {
    authorize_url_at(
        &realm_url(base, realm, "/protocol/openid-connect/auth"),
        client_id,
        base_url,
        flow,
    )
}

/// The same request against any issuer's `authorization_endpoint`.
pub(crate) fn authorize_url_at(
    authorization_endpoint: &str,
    client_id: &str,
    base_url: &str,
    flow: &FerrisKeyFlow,
) -> AuthResult<String> {
    let nonce = flow
        .nonce
        .as_deref()
        .ok_or_else(|| AuthError::ServerStateError("Login flow missing nonce".to_string()))?;
    let code_verifier = flow.code_verifier.as_deref().ok_or_else(|| {
        AuthError::ServerStateError("Login flow missing PKCE verifier".to_string())
    })?;
    let mut url = absolute(authorization_endpoint.to_string())?;
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", &redirect_uri(base_url))
        .append_pair("scope", "openid email profile")
        .append_pair(STATE_PARAM, &flow.state)
        .append_pair("nonce", nonce)
        .append_pair("code_challenge", &pkce_challenge(code_verifier))
        .append_pair("code_challenge_method", "S256");
    Ok(url.into())
}

/// FerrisKey's end-session endpoint: clears its `FERRISKEY_SESSION` and
/// `FERRISKEY_IDENTITY` cookies and 307s to `post_logout_redirect_uri`, which
/// must be registered on the client (exact match).
pub(crate) fn logout_url(
    base: &str,
    realm: &str,
    client_id: &str,
    post_logout_redirect_uri: &str,
) -> AuthResult<String> {
    logout_url_at(
        &realm_url(base, realm, "/protocol/openid-connect/logout"),
        client_id,
        post_logout_redirect_uri,
    )
}

/// RP-initiated logout against any issuer's `end_session_endpoint`.
pub(crate) fn logout_url_at(
    end_session_endpoint: &str,
    client_id: &str,
    post_logout_redirect_uri: &str,
) -> AuthResult<String> {
    let mut url = absolute(end_session_endpoint.to_string())?;
    url.query_pairs_mut()
        .append_pair("client_id", client_id)
        .append_pair("post_logout_redirect_uri", post_logout_redirect_uri);
    Ok(url.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn pkce_challenge_matches_the_rfc_7636_vector() {
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn authorize_url_carries_the_whole_code_flow_request() {
        let flow = new_flow();
        let url = authorize_url(
            "https://idp.example/api/",
            "oxidt",
            "dx-seo",
            "https://app.example/",
            &flow,
        )
        .unwrap();
        let parsed = url::Url::parse(&url).unwrap();
        assert_eq!(
            parsed.path(),
            "/api/realms/oxidt/protocol/openid-connect/auth"
        );
        let q: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
        assert_eq!(q["response_type"], "code");
        assert_eq!(q["client_id"], "dx-seo");
        assert_eq!(q["redirect_uri"], "https://app.example/auth/callback");
        assert_eq!(q["scope"], "openid email profile");
        assert_eq!(q["state"], flow.state);
        assert_eq!(q["nonce"], flow.nonce.clone().unwrap());
        assert_eq!(
            q["code_challenge"],
            pkce_challenge(flow.code_verifier.as_deref().unwrap())
        );
        assert_eq!(q["code_challenge_method"], "S256");
    }

    /// Serve one canned response on a localhost socket and hand back the
    /// request head it received.
    fn one_shot_server(status: &'static str) -> (String, std::sync::mpsc::Receiver<String>) {
        one_shot_server_with(status, r#"{"count":1}"#)
    }

    fn one_shot_server_with(
        status: &'static str,
        body: &'static str,
    ) -> (String, std::sync::mpsc::Receiver<String>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap() == 1 {
                head.push(byte[0]);
            }
            write!(
                stream,
                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
            tx.send(String::from_utf8(head).unwrap()).unwrap();
        });
        (base, rx)
    }

    #[tokio::test]
    async fn delete_user_sends_an_authenticated_delete_for_the_user() {
        let (base, rx) = one_shot_server("200 OK");
        assert!(
            delete_user(&base, "oxidt", "svc-token", "u-1")
                .await
                .unwrap()
        );
        let head = rx.recv().unwrap().to_lowercase();
        assert!(head.starts_with("delete /realms/oxidt/users/u-1 http/1.1\r\n"));
        assert!(head.contains("authorization: bearer svc-token\r\n"));
    }

    #[tokio::test]
    async fn delete_user_treats_not_found_as_already_gone() {
        let (base, _rx) = one_shot_server("404 Not Found");
        assert!(
            !delete_user(&base, "oxidt", "svc-token", "u-1")
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn delete_user_surfaces_any_other_failure() {
        let (base, _rx) = one_shot_server("403 Forbidden");
        let err = delete_user(&base, "oxidt", "svc-token", "u-1")
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            AuthError::FerrisKeyError { status, .. } if status == StatusCode::FORBIDDEN
        ));
    }

    #[tokio::test]
    async fn find_user_by_email_filters_server_side_and_matches_exactly() {
        let user = |id: &str, email: &str| {
            format!(r#"{{"id":"{id}","username":"{id}","email":"{email}","email_verified":true}}"#)
        };
        let body = format!(
            r#"{{"data":[{},{}],"metadata":{{"page":1}}}}"#,
            user("u-1", "xann@example.com"),
            user("u-2", "Ann@Example.com"),
        );
        let (base, rx) = one_shot_server_with("200 OK", body.leak());
        let found = find_user_by_email(&base, "oxidt", "svc-token", "ann@example.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(found.id, "u-2");
        let head = rx.recv().unwrap().to_lowercase();
        assert!(
            head.starts_with(
                "get /realms/oxidt/users?email=ann%40example.com&limit=100 http/1.1\r\n"
            )
        );
        assert!(head.contains("authorization: bearer svc-token\r\n"));
    }

    /// FerrisKey's `/users/{id}`, starting out as `user`: PUT replaces the
    /// fields of its body, and records that body.
    async fn user_endpoint(user: Value) -> (String, std::sync::Arc<std::sync::Mutex<Vec<Value>>>) {
        let puts = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = puts.clone();
        let stored = std::sync::Arc::new(std::sync::Mutex::new(user));
        let current = stored.clone();
        let router = axum::Router::new().route(
            "/realms/oxidt/users/u-1",
            axum::routing::get(move || async move {
                axum::Json(json!({ "data": *current.lock().unwrap() }))
            })
            .put(move |axum::Json(body): axum::Json<Value>| async move {
                for (field, value) in body.as_object().unwrap() {
                    stored.lock().unwrap()[field] = value.clone();
                }
                recorded.lock().unwrap().push(body);
                axum::Json(json!({}))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        (base, puts)
    }

    #[tokio::test]
    async fn a_user_update_sends_back_every_field_it_does_not_change() {
        let (base, puts) = user_endpoint(json!({
            "id": "u-1", "username": "ann@example.com", "email": "ann@example.com",
            "email_verified": false, "enabled": false, "firstname": "Ann", "lastname": null,
        }))
        .await;
        set_email_verified(&base, "oxidt", "svc-token", "u-1", "ann@example.com")
            .await
            .unwrap();
        update_display_name(&base, "oxidt", "svc-token", "u-1", "Ann B")
            .await
            .unwrap();
        let expected = |firstname: &str, lastname: Value| {
            json!({
                "email": "ann@example.com", "email_verified": true, "enabled": false,
                "firstname": firstname, "lastname": lastname,
            })
        };
        assert_eq!(
            *puts.lock().unwrap(),
            [expected("Ann", Value::Null), expected("Ann B", json!("-"))]
        );
    }

    #[tokio::test]
    async fn an_id_that_is_not_one_path_segment_is_refused() {
        // Unchecked, `..` would turn "remove this credential" into a DELETE
        // of another user's record.
        for id in [
            "../../u-2",
            "..",
            "u-2?x=",
            "u-2/credentials/c",
            "%2e%2e",
            "",
        ] {
            let (base, rx) = one_shot_server("200 OK");
            let refused = |r: AuthResult<()>| matches!(r, Err(AuthError::BadRequest(_)));
            assert!(
                refused(delete_user_credential(&base, "oxidt", "t", "u-1", id).await),
                "{id:?}"
            );
            assert!(refused(
                delete_user(&base, "oxidt", "t", id).await.map(drop)
            ));
            assert!(refused(
                list_user_credentials(&base, "oxidt", "t", id)
                    .await
                    .map(drop)
            ));
            assert!(rx.try_recv().is_err(), "{id:?} was sent");
        }
    }

    #[test]
    fn logout_url_encodes_the_return_address() {
        let url = logout_url(
            "http://localhost:3333",
            "oxidt",
            "dx-seo",
            "http://localhost:8080/login",
        )
        .unwrap();
        assert_eq!(
            url,
            "http://localhost:3333/realms/oxidt/protocol/openid-connect/logout\
             ?client_id=dx-seo&post_logout_redirect_uri=http%3A%2F%2Flocalhost%3A8080%2Flogin"
        );
    }
}
