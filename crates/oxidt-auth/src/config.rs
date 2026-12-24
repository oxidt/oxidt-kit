/// Configuration for auth routes, redirects, and FerrisKey integration.
///
/// Replaces all reads from `AppState.config.*` and `AppState.secrets.*`
/// that the auth crate previously needed.
#[derive(Clone)]
pub struct AuthConfig {
    /// URL for the login page (e.g. "/login")
    pub login_page_url: String,
    /// Default redirect after login (e.g. "/org/redirect" or "/dashboard")
    pub default_post_login_url: String,
    /// Dev login page URL (e.g. "/dev/login")
    pub dev_login_url: String,

    // ── FerrisKey configuration ─────────────────────────────────────
    /// FerrisKey base API URL (e.g. "http://localhost:3333")
    pub ferriskey_url: String,
    /// FerrisKey public issuer base URL. If unset, derived from
    /// `ferriskey_url` by stripping a trailing `/api`.
    pub ferriskey_issuer_url: Option<String>,
    /// FerrisKey realm name (e.g. "myapp")
    pub ferriskey_realm: String,
    /// FerrisKey OIDC client ID (e.g. "myapp-dashboard")
    pub ferriskey_client_id: String,
    /// FerrisKey OIDC client secret. Required for authorization-code
    /// exchange and the client-credentials grant used for service-account
    /// calls (user lookup/create).
    pub ferriskey_client_secret: Option<String>,

    // ── Application URLs ───────────────────────────────────────────
    /// Base URL where the dashboard is deployed (e.g. "https://example.com")
    pub base_url: String,
    /// Whether auth rate limiting may trust X-Forwarded-For, X-Real-IP, and
    /// Forwarded headers from an upstream reverse proxy.
    /// `X-Forwarded-For` is read first, so the proxy must append to it or
    /// overwrite it: one that sets only `X-Real-IP` and passes the client's
    /// `X-Forwarded-For` through lets the client choose its rate-limit key.
    pub trust_proxy_headers: bool,

    // ── SSO (browser-redirect login) ──────────────────────────────
    /// Mount the browser-redirect login routes (`GET /auth/sso/start`,
    /// `GET /auth/callback`, `POST /auth/sso/complete`) and end the FerrisKey
    /// session on logout. The browser is sent to FerrisKey's hosted login page
    /// and completes the code exchange itself, which is what puts FerrisKey's
    /// `FERRISKEY_IDENTITY` cookie in the browser: the next app in the same
    /// realm then logs in without a prompt.
    ///
    /// Requires `ferriskey_client_id` to be a **public** FerrisKey client (no
    /// secret is used), `ferriskey_url` to be reachable from the browser, and
    /// on the client: `{base_url}/auth/callback` as a redirect URI, web origin
    /// `+`, and `{base_url}{login_page_url}` as a post-logout redirect URI.
    pub sso_enabled: bool,

    // ── Registration allowlist ─────────────────────────────────────
    /// Exact, lowercased email addresses permitted to self-register.
    /// Empty means no address allowlist (see [`crate::AuthConfig`] docs on the
    /// bootstrap behaviour when both allowlists are empty).
    pub allowed_registration_emails: Vec<String>,
    /// Lowercased email domains (the part after `@`) permitted to self-register.
    /// Empty means no domain allowlist.
    pub allowed_registration_domains: Vec<String>,
    /// Open self-registration to every address, for a public product where
    /// anyone may sign up. Overrides both allowlists and the first-run
    /// bootstrap rule. Pair it with a captcha (`CAPTCHA_URL` and friends):
    /// with that unset, nothing stands in front of account creation.
    pub open_registration: bool,
    /// Let an identity-provider login whose verified email matches an existing
    /// account take that account over, re-keying it to the new `sub`. Needed
    /// while moving users to a new identity provider; off otherwise, since it
    /// also hands a reassigned address (a former employee's mailbox) the
    /// previous holder's account. Off, such a login is refused.
    pub link_accounts_by_email: bool,

    // ── Password login (local mode) ───────────────────────────────
    /// Offer a password step on the self-owned login flow
    /// (`local_auth_router`): `POST /auth/session/password/verify`, and
    /// `password: true` in the start-session response so the page shows the
    /// field. Set it when the app has any password to verify — i.e. when it
    /// overrides [`crate::AuthUserStore::verify_password`]; leaving it off
    /// with an implementation that answers `true` means the page never asks
    /// for one.
    ///
    /// The flag is global, never per-address: the start-session response
    /// mirrors it as-is, so it cannot be used to enumerate which addresses
    /// have a password. It is what makes an instance with only an admin
    /// email + password — no identity provider and no SMTP — able to log
    /// anyone in at all (see [`crate::AuthState::local_without_email`]).
    pub password_login: bool,

    /// Once an account has a passkey, that passkey is its only way in on the
    /// self-owned login flow (`local_auth_router`): the emailed code and the
    /// password step are refused for it. The code still creates the account
    /// and signs in an account that has not enrolled a passkey yet. For a
    /// deployment whose inbox must not be a way around the passkey, such as
    /// an identity provider; the app then needs its own recovery path
    /// (deleting the account's passkeys reopens the emailed code).
    pub passkey_only_once_enrolled: bool,

    // ── Terms of service ──────────────────────────────────────────
    /// The terms version a user must have accepted to log in, or `None` for
    /// no acceptance step at all. Compared to what the store returns in
    /// `AuthUser::tos_acceptance`; a mismatch (or nothing stored) sends them
    /// through the acceptance step on both login flows, so bumping this
    /// re-prompts everyone. Any string works: a date, a semver, a hash. The
    /// step links to `/legal/terms` and `/legal/privacy`, which the app serves.
    pub tos_version: Option<String>,
}

/// Without the client secret, so a config logged at boot does not carry it.
impl std::fmt::Debug for AuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Every field by name, so a new one cannot be forgotten here.
        let Self {
            login_page_url,
            default_post_login_url,
            dev_login_url,
            ferriskey_url,
            ferriskey_issuer_url,
            ferriskey_realm,
            ferriskey_client_id,
            ferriskey_client_secret,
            base_url,
            trust_proxy_headers,
            sso_enabled,
            allowed_registration_emails,
            allowed_registration_domains,
            open_registration,
            link_accounts_by_email,
            password_login,
            passkey_only_once_enrolled,
            tos_version,
        } = self;
        f.debug_struct("AuthConfig")
            .field("login_page_url", login_page_url)
            .field("default_post_login_url", default_post_login_url)
            .field("dev_login_url", dev_login_url)
            .field("ferriskey_url", ferriskey_url)
            .field("ferriskey_issuer_url", ferriskey_issuer_url)
            .field("ferriskey_realm", ferriskey_realm)
            .field("ferriskey_client_id", ferriskey_client_id)
            .field(
                "ferriskey_client_secret",
                &ferriskey_client_secret.as_ref().map(|_| "[redacted]"),
            )
            .field("base_url", base_url)
            .field("trust_proxy_headers", trust_proxy_headers)
            .field("sso_enabled", sso_enabled)
            .field("allowed_registration_emails", allowed_registration_emails)
            .field("allowed_registration_domains", allowed_registration_domains)
            .field("open_registration", open_registration)
            .field("link_accounts_by_email", link_accounts_by_email)
            .field("password_login", password_login)
            .field("passkey_only_once_enrolled", passkey_only_once_enrolled)
            .field("tos_version", tos_version)
            .finish()
    }
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            login_page_url: "/login".to_string(),
            default_post_login_url: "/dashboard".to_string(),
            dev_login_url: "/dev/login".to_string(),
            ferriskey_url: String::new(),
            ferriskey_issuer_url: None,
            ferriskey_realm: String::new(),
            ferriskey_client_id: String::new(),
            ferriskey_client_secret: None,
            base_url: "http://localhost:8080".to_string(),
            trust_proxy_headers: false,
            sso_enabled: false,
            allowed_registration_emails: Vec::new(),
            allowed_registration_domains: Vec::new(),
            open_registration: false,
            link_accounts_by_email: false,
            password_login: false,
            passkey_only_once_enrolled: false,
            tos_version: None,
        }
    }
}

/// `SSO_ISSUER_URL` and `SSO_CLIENT_ID`: the generic OIDC issuer an app logs
/// in against when its operator selects SSO (each app owns that switch, e.g.
/// `AUTH_MODE=sso`). Shared names, so every app is configured the same way.
#[cfg(feature = "axum")]
#[derive(Debug, Clone)]
pub struct SsoSettings {
    /// The issuer URL, exactly as it appears in the id_token's `iss`.
    pub issuer_url: String,
    /// The public client registered for this app at the issuer.
    pub client_id: String,
}

#[cfg(feature = "axum")]
impl SsoSettings {
    pub const ISSUER_URL_VAR: &'static str = "SSO_ISSUER_URL";
    pub const CLIENT_ID_VAR: &'static str = "SSO_CLIENT_ID";

    /// Read both variables; an `Err` names the one that is missing, not an
    /// absolute URL, or not https (plain http is accepted for a loopback
    /// host: `localhost`, `*.localhost`, 127.0.0.1, ::1), for the app to fail
    /// at boot with.
    pub fn from_env() -> crate::AuthResult<Self> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    fn from_lookup(get: impl Fn(&str) -> Option<String>) -> crate::AuthResult<Self> {
        let required = |key: &str| {
            get(key)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .ok_or_else(|| {
                    crate::AuthError::ServerStateError(format!("SSO login needs {key} to be set"))
                })
        };
        let issuer_url = required(Self::ISSUER_URL_VAR)?;
        url::Url::parse(&issuer_url).map_err(|e| {
            crate::AuthError::ServerStateError(format!(
                "{} is not an absolute URL ({issuer_url:?}): {e}",
                Self::ISSUER_URL_VAR
            ))
        })?;
        if !crate::jwt::is_secure_issuer_url(&issuer_url) {
            return Err(crate::AuthError::ServerStateError(format!(
                "{} must be an https URL ({issuer_url:?}); plain http only for a loopback host",
                Self::ISSUER_URL_VAR
            )));
        }
        Ok(Self {
            issuer_url,
            client_id: required(Self::CLIENT_ID_VAR)?,
        })
    }

    /// The JWKS cache for [`crate::AuthState::jwks_cache`]; it is what switches
    /// `auth_router` to this issuer.
    pub fn jwks_cache(&self) -> crate::JwksCache {
        crate::JwksCache::oidc(&self.issuer_url, &self.client_id)
    }
}

#[cfg(all(test, feature = "axum"))]
mod tests {
    use super::{AuthConfig, SsoSettings};

    #[test]
    fn debug_output_hides_the_client_secret() {
        let config = AuthConfig {
            ferriskey_client_secret: Some("s3cret".to_string()),
            ..Default::default()
        };
        let text = format!("{config:?}");
        assert!(!text.contains("s3cret"), "{text}");
        assert!(text.contains(r#"ferriskey_client_secret: Some("[redacted]")"#));
        assert!(text.contains(r#"login_page_url: "/login""#));
    }

    fn settings(vars: &[(&str, &str)]) -> crate::AuthResult<SsoSettings> {
        SsoSettings::from_lookup(|key| {
            vars.iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| v.to_string())
        })
    }

    #[test]
    fn sso_settings_name_the_missing_variable() {
        let err = settings(&[("SSO_CLIENT_ID", "app")]).unwrap_err();
        assert!(err.to_string().contains("SSO_ISSUER_URL"));
        let err = settings(&[("SSO_ISSUER_URL", "https://sso.example")]).unwrap_err();
        assert!(err.to_string().contains("SSO_CLIENT_ID"));
        let err =
            settings(&[("SSO_ISSUER_URL", "sso.example"), ("SSO_CLIENT_ID", "app")]).unwrap_err();
        assert!(err.to_string().contains("not an absolute URL"));
    }

    #[test]
    fn sso_settings_want_https_except_on_loopback() {
        for insecure in ["http://sso.example", "http://10.0.0.1", "ftp://sso.example"] {
            let err =
                settings(&[("SSO_ISSUER_URL", insecure), ("SSO_CLIENT_ID", "app")]).unwrap_err();
            assert!(err.to_string().contains("https"), "{insecure}: {err}");
        }
        for ok in [
            "https://sso.example",
            "http://localhost:8080",
            "http://sso.localhost",
            "http://127.0.0.1:9000",
            "http://[::1]:9000",
        ] {
            assert!(
                settings(&[("SSO_ISSUER_URL", ok), ("SSO_CLIENT_ID", "app")]).is_ok(),
                "{ok}"
            );
        }
    }

    #[test]
    fn sso_settings_read_both_variables() {
        let s = settings(&[
            ("SSO_ISSUER_URL", " https://sso.example "),
            ("SSO_CLIENT_ID", "app"),
        ])
        .unwrap();
        assert_eq!(s.issuer_url, "https://sso.example");
        assert_eq!(s.client_id, "app");
        assert!(s.jwks_cache().is_oidc());
    }
}
