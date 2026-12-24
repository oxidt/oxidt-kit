//! Accept Workload Authorization Grants at the token endpoint (feature
//! `wag`): an agent posts a JWT its platform signed and gets an access token
//! for the MCP server, with no client registration and no refresh token.
//! **Experimental**: follows draft-carleton-workload-authz-grant-02 through
//! [`oxidt_wag`], and will change with it.
//!
//! - Discovery: pass the authorization server document through
//!   [`advertise`].
//! - Token endpoint: when `grant_type` is
//!   [`oxidt_wag::GRANT_TYPE_JWT_BEARER`], deserialize the form into
//!   [`Request`] (unknown fields are ignored, so the same body also reads
//!   as [`crate::token::Request`]) and call [`exchange`]. On success issue
//!   the app's own access token for [`Accepted::resource`] and answer
//!   `access_token`, `token_type: "Bearer"`, `expires_in` (always; agents
//!   renew by it) and `scope`, and no `refresh_token`. Keep the token no
//!   longer-lived than the app's normal access tokens.
//!
//! The app keeps: its [`oxidt_wag::IssuerRegistration`]s and their fetched
//! key sets, the [`oxidt_wag::ReplayGuard`] store, and the policy for which
//! agents of a trusted issuer get what (by `iss` + `sub`, `tenant`, or the
//! issuer's own claims; never `nickname`). An agent is `iss` + `sub`, plus
//! `tenant` when one issuer serves many organizations (Claude Tag).

use serde::Deserialize;
use serde_json::{Value, json};

use crate::{OAuthError, Scopes};
pub use oxidt_wag;
use oxidt_wag::{
    GRANT_PROFILE, GRANT_TYPE_JWT_BEARER, IssuerRegistration, ReplayGuard, VerifiedGrant,
    VerifyOptions,
};

/// Add the `jwt-bearer` grant type and the WAG grant profile (draft §8) to
/// a [`crate::metadata::authorization_server`] document. Profiles it
/// already lists stay.
pub fn advertise(doc: &mut Value) {
    if let Some(grants) = doc["grant_types_supported"].as_array_mut()
        && !grants.iter().any(|g| g == GRANT_TYPE_JWT_BEARER)
    {
        grants.push(json!(GRANT_TYPE_JWT_BEARER));
    }
    let profiles = &mut doc["authorization_grant_profiles_supported"];
    match profiles.as_array_mut() {
        Some(list) if list.iter().any(|p| p == GRANT_PROFILE) => {}
        Some(list) => list.push(json!(GRANT_PROFILE)),
        None => *profiles = json!([GRANT_PROFILE]),
    }
}

/// The token request form for this grant. Missing values deserialize as
/// empty. `Debug` leaves out the assertion: it is a bearer credential.
#[derive(Clone, Default, Deserialize)]
pub struct Request {
    #[serde(default)]
    pub grant_type: String,
    #[serde(default)]
    pub assertion: String,
    #[serde(default)]
    pub resource: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
}

impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Request")
            .field("grant_type", &self.grant_type)
            .field("assertion", &"[redacted]")
            .field("resource", &self.resource)
            .field("scope", &self.scope)
            .finish()
    }
}

/// An accepted grant: what the app issues its access token for.
#[derive(Debug, Clone, PartialEq)]
pub struct Accepted {
    /// The agent (`claims.iss` + `claims.sub`, plus `claims.tenant` when
    /// the issuer is shared), the issuer's own claims, and which
    /// registration it matched.
    pub grant: VerifiedGrant,
    /// The MCP server the access token is for: restrict its audience to it.
    pub resource: String,
    /// The scopes to grant, validated against the server's [`Scopes`].
    pub scope: Vec<String>,
}

/// Why [`exchange`] refused. Answer with its [`OAuthError`] (`From`), but
/// look first for `Refused::Grant(oxidt_wag::Error::UnknownKey { registration })`:
/// the issuer may have rotated its keys. Refetch that registration's JWKS
/// and call [`exchange`] once more with the same request; nothing was
/// recorded for it. Anyone can cause this error (it comes before the
/// signature check), so refetch at most every few seconds per issuer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    #[error(transparent)]
    Request(#[from] OAuthError),
    #[error(transparent)]
    Grant(#[from] oxidt_wag::Error),
}

impl From<Refused> for OAuthError {
    fn from(refused: Refused) -> Self {
        match refused {
            Refused::Request(error) => error,
            Refused::Grant(error) => OAuthError {
                error: error.oauth_error(),
                description: error.to_string(),
            },
        }
    }
}

/// Check a `jwt-bearer` token request.
///
/// - `resources` are this server's canonical MCP resource URIs. A `resource`
///   parameter must equal one of them, else `invalid_target`. A missing
///   `resource` is accepted only when there is exactly one, and means that
///   one: Claude Tag sends `resource` only if its admin configured it.
/// - The scope requested is the `scope` parameter, else the grant's `scope`
///   claim, else the server's required scopes. When the grant carries a
///   `scope` claim, the parameter may not go beyond it (the issuer asserted
///   only those). Then [`Scopes::validate_scope`]; a refusal is
///   `invalid_scope`.
/// - The grant itself is [`oxidt_wag::verify`]; its refusals are
///   `invalid_grant`. Its `jti` is recorded in `replay` only once the
///   whole request is accepted, so a refused `scope` leaves the assertion
///   usable for a corrected retry.
/// - An empty `resource` or `scope` counts as absent (RFC 6749 §3.1); an
///   empty `grant_type` is `invalid_request`.
pub async fn exchange(
    req: &Request,
    resources: &[&str],
    scopes: &Scopes,
    registrations: &[IssuerRegistration],
    opts: &VerifyOptions,
    replay: &impl ReplayGuard,
) -> Result<Accepted, Refused> {
    if req.grant_type.is_empty() {
        return Err(OAuthError::invalid_request("grant_type is required").into());
    }
    if req.grant_type != GRANT_TYPE_JWT_BEARER {
        return Err(OAuthError::unsupported_grant_type("grant_type is not supported").into());
    }
    if req.assertion.is_empty() {
        return Err(OAuthError::invalid_request("assertion is required").into());
    }
    let asked_scope = req.scope.as_deref().filter(|s| !s.is_empty());
    let asked_resource = req.resource.as_deref().filter(|r| !r.is_empty());
    let resource = match (asked_resource, resources) {
        (Some(asked), _) if resources.contains(&asked) => asked,
        (None, [only]) => only,
        (None, _) => {
            return Err(OAuthError::invalid_target("resource is required").into());
        }
        (Some(_), _) => return Err(OAuthError::invalid_target("unknown resource").into()),
    };
    let grant = oxidt_wag::verify(&req.assertion, registrations, opts, &RecordLater).await?;
    let asserted = grant.claims.scope.as_deref();
    let requested = asked_scope.or(asserted);
    if let (Some(asked), Some(asserted)) = (asked_scope, asserted)
        && let Some(extra) = asked
            .split_whitespace()
            .find(|s| !asserted.split_whitespace().any(|a| a == *s))
    {
        return Err(
            OAuthError::invalid_scope(format!("scope `{extra}` is not in the grant")).into(),
        );
    }
    let scope = scopes
        .validate_scope(&requested.map_or_else(|| scopes.default_scope(), str::to_owned))
        .map_err(|e| OAuthError::invalid_scope(e.to_string()))?;
    // `verify` records last, so this is the record it would have made.
    let claims = &grant.claims;
    let keep_until = claims.exp.saturating_add(opts.leeway);
    if !replay
        .check_and_store(&claims.iss, &claims.jti, keep_until)
        .await?
    {
        return Err(oxidt_wag::Error::Replayed.into());
    }
    Ok(Accepted {
        grant,
        resource: resource.to_owned(),
        scope,
    })
}

/// Lets [`oxidt_wag::verify`] pass a grant without recording it, so
/// [`exchange`] records it only after its own checks.
struct RecordLater;

impl ReplayGuard for RecordLater {
    fn check_and_store(
        &self,
        _issuer: &str,
        _jti: &str,
        _keep_until: i64,
    ) -> impl Future<Output = Result<bool, oxidt_wag::Error>> + Send {
        std::future::ready(Ok(true))
    }
}

#[cfg(test)]
mod tests {
    use std::task::{Context, Poll, Waker};

    use oxidt_wag::{
        DEFAULT_LEEWAY, DEFAULT_MAX_LIFETIME, MemoryReplayGuard, MintParams, SigningKey, jwks, mint,
    };

    use super::*;
    use crate::metadata::{Paths, ServerMetadata, authorization_server};

    const AS: &str = "https://as.example.com";
    const MCP: &str = "https://as.example.com/mcp";
    const ISSUER: &str = "https://platform.example.com/agents";
    const NOW: i64 = 1_796_745_600;

    fn block_on<F: Future>(future: F) -> F::Output {
        match std::pin::pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(output) => output,
            Poll::Pending => panic!("the replay guard never waits"),
        }
    }

    struct Setup {
        key: SigningKey,
        registrations: Vec<IssuerRegistration>,
        scopes: Scopes,
    }

    fn setup() -> Setup {
        let key = SigningKey::generate().unwrap();
        let registrations = vec![IssuerRegistration {
            issuer: ISSUER.into(),
            keys: jwks(&[key.public_jwk()]),
            tenant: None,
            require_typ: true,
        }];
        let scopes = Scopes {
            required: vec!["mcp".into()],
            optional: vec!["tickets:read".into()],
        };
        Setup {
            key,
            registrations,
            scopes,
        }
    }

    impl Setup {
        fn assertion(&self, scope: Option<&str>) -> String {
            let params = MintParams {
                iss: ISSUER.into(),
                sub: "agent-1".into(),
                aud: AS.into(),
                now: NOW,
                ttl: 45,
                scope: scope.map(Into::into),
                ..Default::default()
            };
            mint(&self.key, params).unwrap()
        }

        fn run(&self, req: &Request, resources: &[&str]) -> Result<Accepted, OAuthError> {
            self.run_with(req, resources, &MemoryReplayGuard::default())
        }

        fn run_with(
            &self,
            req: &Request,
            resources: &[&str],
            guard: &MemoryReplayGuard,
        ) -> Result<Accepted, OAuthError> {
            let opts = VerifyOptions {
                expected_aud: AS.into(),
                now: NOW,
                leeway: DEFAULT_LEEWAY,
                max_lifetime: DEFAULT_MAX_LIFETIME,
            };
            block_on(exchange(
                req,
                resources,
                &self.scopes,
                &self.registrations,
                &opts,
                guard,
            ))
            .map_err(OAuthError::from)
        }
    }

    fn request(assertion: String, resource: Option<&str>, scope: Option<&str>) -> Request {
        Request {
            grant_type: GRANT_TYPE_JWT_BEARER.into(),
            assertion,
            resource: resource.map(Into::into),
            scope: scope.map(Into::into),
        }
    }

    #[test]
    fn advertising_adds_the_grant_and_profile_only_when_asked() {
        let opts = ServerMetadata {
            scopes: vec!["mcp".into()],
            refresh_tokens: false,
            revocation: false,
            iss_parameter: false,
            paths: Paths::default(),
        };
        let plain = authorization_server(AS, &opts);
        assert!(
            plain
                .get("authorization_grant_profiles_supported")
                .is_none()
        );
        let mut doc = plain.clone();
        advertise(&mut doc);
        advertise(&mut doc);
        assert_eq!(
            doc["grant_types_supported"],
            json!(["authorization_code", GRANT_TYPE_JWT_BEARER])
        );
        assert_eq!(
            doc["authorization_grant_profiles_supported"],
            json!(["urn:ietf:params:oauth:grant-profile:wag"])
        );
        // Nothing else changes.
        doc.as_object_mut()
            .unwrap()
            .remove("authorization_grant_profiles_supported");
        doc["grant_types_supported"] = json!(["authorization_code"]);
        assert_eq!(doc, plain);

        // A profile the app already lists stays.
        let mut doc = plain.clone();
        doc["authorization_grant_profiles_supported"] = json!(["urn:example:other"]);
        advertise(&mut doc);
        advertise(&mut doc);
        assert_eq!(
            doc["authorization_grant_profiles_supported"],
            json!(["urn:example:other", GRANT_PROFILE])
        );
    }

    #[test]
    fn a_valid_grant_is_accepted_for_its_resource() {
        let s = setup();
        let req = request(s.assertion(None), Some(MCP), None);
        let accepted = s.run(&req, &[MCP]).unwrap();
        assert_eq!(accepted.resource, MCP);
        assert_eq!(accepted.scope, ["mcp"]);
        assert_eq!(accepted.grant.claims.sub, "agent-1");
        assert_eq!(accepted.grant.claims.iss, ISSUER);
    }

    #[test]
    fn the_form_parses_and_other_grant_types_are_refused() {
        let body = format!(
            "grant_type={}&assertion=a.b.c&resource={}&client_id=ignored",
            "urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer",
            "https%3A%2F%2Fas.example.com%2Fmcp"
        );
        let req: Request = serde_json::from_value(json!(
            url::form_urlencoded::parse(body.as_bytes())
                .into_owned()
                .collect::<std::collections::HashMap<String, String>>()
        ))
        .unwrap();
        assert_eq!(req.grant_type, GRANT_TYPE_JWT_BEARER);
        assert_eq!(req.resource.as_deref(), Some(MCP));

        let s = setup();
        let mut other = request(s.assertion(None), Some(MCP), None);
        other.grant_type = "authorization_code".into();
        assert_eq!(
            s.run(&other, &[MCP]).unwrap_err().error,
            "unsupported_grant_type"
        );
        let empty = request(String::new(), Some(MCP), None);
        assert_eq!(s.run(&empty, &[MCP]).unwrap_err().error, "invalid_request");
        let mut no_grant_type = request(s.assertion(None), Some(MCP), None);
        no_grant_type.grant_type.clear();
        assert_eq!(
            s.run(&no_grant_type, &[MCP]).unwrap_err().error,
            "invalid_request"
        );
    }

    #[test]
    fn empty_resource_and_scope_count_as_absent() {
        let s = setup();
        let req = request(s.assertion(Some("mcp tickets:read")), Some(""), Some(""));
        let accepted = s.run(&req, &[MCP]).unwrap();
        assert_eq!(accepted.resource, MCP);
        assert_eq!(accepted.scope, ["mcp", "tickets:read"]);
    }

    #[test]
    fn a_refused_scope_leaves_the_grant_for_a_corrected_retry() {
        let s = setup();
        let guard = MemoryReplayGuard::default();
        let assertion = s.assertion(Some("mcp"));
        let wider = request(assertion.clone(), Some(MCP), Some("mcp tickets:read"));
        assert_eq!(
            s.run_with(&wider, &[MCP], &guard).unwrap_err().error,
            "invalid_scope"
        );
        let fixed = request(assertion, Some(MCP), Some("mcp"));
        assert!(s.run_with(&fixed, &[MCP], &guard).is_ok());
        // Accepted once: now it is recorded.
        assert_eq!(
            s.run_with(&fixed, &[MCP], &guard).unwrap_err().error,
            "invalid_grant"
        );
    }

    /// Notes how long it was told to keep the record.
    #[derive(Default)]
    struct KeepUntil(std::sync::Mutex<Option<i64>>);

    impl ReplayGuard for KeepUntil {
        fn check_and_store(
            &self,
            _issuer: &str,
            _jti: &str,
            keep_until: i64,
        ) -> impl Future<Output = Result<bool, oxidt_wag::Error>> + Send {
            *self.0.lock().unwrap() = Some(keep_until);
            std::future::ready(Ok(true))
        }
    }

    /// A store drops the record at `keep_until`: a grant still accepted then
    /// could be used twice.
    #[test]
    fn a_used_grant_is_remembered_until_it_can_no_longer_be_accepted() {
        let s = setup();
        let req = request(s.assertion(None), Some(MCP), None);
        let guard = KeepUntil::default();
        let run = |now: i64| {
            let opts = VerifyOptions {
                expected_aud: AS.into(),
                now,
                leeway: DEFAULT_LEEWAY,
                max_lifetime: DEFAULT_MAX_LIFETIME,
            };
            block_on(exchange(
                &req,
                &[MCP],
                &s.scopes,
                &s.registrations,
                &opts,
                &guard,
            ))
        };
        run(NOW).unwrap();
        let keep_until = guard.0.lock().unwrap().unwrap();
        assert!(run(keep_until - 1).is_ok());
        assert_eq!(
            run(keep_until).unwrap_err(),
            Refused::Grant(oxidt_wag::Error::Expired)
        );
    }

    #[test]
    fn debug_leaves_out_the_assertion() {
        let printed = format!("{:?}", request("a.b.c".into(), Some(MCP), Some("mcp")));
        assert!(!printed.contains("a.b.c"), "{printed}");
        assert!(printed.contains(MCP) && printed.contains("[redacted]"));
    }

    #[test]
    fn resource_must_name_one_of_ours() {
        let s = setup();
        let other = "https://other.example.com/mcp";
        let two = [MCP, "https://as.example.com/mcp2"];
        // Wrong resource.
        let req = request(s.assertion(None), Some(other), None);
        assert_eq!(s.run(&req, &[MCP]).unwrap_err().error, "invalid_target");
        // Missing, with more than one to choose from.
        let req = request(s.assertion(None), None, None);
        assert_eq!(s.run(&req, &two).unwrap_err().error, "invalid_target");
        // Missing, with exactly one: that one.
        let req = request(s.assertion(None), None, None);
        assert_eq!(s.run(&req, &[MCP]).unwrap().resource, MCP);
        // Present, among several.
        let req = request(s.assertion(None), Some(two[1]), None);
        assert_eq!(s.run(&req, &two).unwrap().resource, two[1]);
    }

    #[test]
    fn scope_comes_from_the_request_then_the_grant_then_the_default() {
        let s = setup();
        let both = request(
            s.assertion(Some("mcp tickets:read")),
            Some(MCP),
            Some("mcp"),
        );
        assert_eq!(s.run(&both, &[MCP]).unwrap().scope, ["mcp"]);
        let claim = request(s.assertion(Some("mcp tickets:read")), Some(MCP), None);
        assert_eq!(
            s.run(&claim, &[MCP]).unwrap().scope,
            ["mcp", "tickets:read"]
        );
        // Beyond what the issuer asserted.
        let wider = request(
            s.assertion(Some("mcp")),
            Some(MCP),
            Some("mcp tickets:read"),
        );
        assert_eq!(s.run(&wider, &[MCP]).unwrap_err().error, "invalid_scope");
        // Unknown to this server, or missing a required one.
        let unknown = request(s.assertion(None), Some(MCP), Some("mcp admin"));
        assert_eq!(s.run(&unknown, &[MCP]).unwrap_err().error, "invalid_scope");
        let missing = request(s.assertion(Some("tickets:read")), Some(MCP), None);
        assert_eq!(s.run(&missing, &[MCP]).unwrap_err().error, "invalid_scope");
    }

    #[test]
    fn a_bad_grant_is_invalid_grant() {
        let s = setup();
        let other = SigningKey::generate().unwrap();
        let params = MintParams {
            iss: ISSUER.into(),
            sub: "agent-1".into(),
            aud: "https://someone-else.example.com".into(),
            now: NOW,
            ttl: 45,
            ..Default::default()
        };
        for assertion in [
            "not-a-jwt".to_owned(),
            mint(
                &other,
                MintParams {
                    aud: AS.into(),
                    ..params.clone()
                },
            )
            .unwrap(),
            mint(&s.key, params).unwrap(),
        ] {
            let err = s
                .run(&request(assertion, Some(MCP), None), &[MCP])
                .unwrap_err();
            assert_eq!(err.error, "invalid_grant");
            assert!(!err.description.is_empty());
        }
    }

    #[test]
    fn an_unknown_kid_is_told_apart_so_the_app_can_refetch() {
        let s = setup();
        let rotated = SigningKey::generate().unwrap();
        let params = MintParams {
            iss: ISSUER.into(),
            sub: "agent-1".into(),
            aud: AS.into(),
            now: NOW,
            ttl: 45,
            ..Default::default()
        };
        let req = request(mint(&rotated, params).unwrap(), Some(MCP), None);
        let opts = VerifyOptions {
            expected_aud: AS.into(),
            now: NOW,
            leeway: DEFAULT_LEEWAY,
            max_lifetime: DEFAULT_MAX_LIFETIME,
        };
        let guard = MemoryReplayGuard::default();
        let refused = block_on(exchange(
            &req,
            &[MCP],
            &s.scopes,
            &s.registrations,
            &opts,
            &guard,
        ));
        assert_eq!(
            refused.unwrap_err(),
            Refused::Grant(oxidt_wag::Error::UnknownKey { registration: 0 })
        );
        let mut registrations = s.registrations.clone();
        registrations[0].keys = jwks(&[s.key.public_jwk(), rotated.public_jwk()]);
        let accepted = block_on(exchange(
            &req,
            &[MCP],
            &s.scopes,
            &registrations,
            &opts,
            &guard,
        ));
        assert!(accepted.is_ok());
    }
}
