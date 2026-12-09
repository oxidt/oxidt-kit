//! The verifier side: which issuers are trusted, and the checks on a grant.

use jsonwebtoken::{
    Algorithm, DecodingKey, Validation,
    errors::ErrorKind,
    jwk::{AlgorithmParameters, EllipticCurve, JwkSet, KeyAlgorithm, KeyOperations, PublicKeyUse},
};
use serde::Deserialize;

use crate::{Claims, Error, JWT_TYPE};

/// An issuer this authorization server trusts (draft §6, "workload identity
/// provider registration").
#[derive(Debug, Clone)]
pub struct IssuerRegistration {
    /// Matched to `iss` by exact string comparison.
    pub issuer: String,
    /// The issuer's public keys. Fetch them from its `jwks_uri` (after
    /// checking its discovery document names exactly `issuer`), and refetch
    /// on [`Error::UnknownKey`].
    pub keys: JwkSet,
    /// The `tenant` claim a grant must carry to match, compared exactly:
    /// `Some(t)` matches only grants whose `tenant` is `t`, and `None` only
    /// grants without a `tenant`. There is no wildcard, so a registration
    /// can never cover tenants nobody registered. Issuers that always send a
    /// tenant (Claude Tag, Claude Managed Agents) need it set.
    pub tenant: Option<String>,
    /// Reject a grant whose `typ` is not `oauth-wag+jwt`, as the draft
    /// requires. Claude Tag documents no `typ`: set `false` for it. `false`
    /// also accepts the generic `JWT`, but still refuses any other `typ`, so
    /// another kind of token from the same keys is not taken for a grant.
    pub require_typ: bool,
}

impl IssuerRegistration {
    fn matches(&self, iss: &str, tenant: Option<&str>) -> bool {
        self.issuer == iss && self.tenant.as_deref() == tenant
    }
}

/// The verifier's settings for one grant. Times are Unix seconds.
#[derive(Debug, Clone)]
pub struct VerifyOptions {
    /// This authorization server's issuer identifier.
    pub expected_aud: String,
    pub now: i64,
    /// Clock skew allowed on `exp`, `nbf` and `iat`; see
    /// [`crate::DEFAULT_LEEWAY`].
    pub leeway: i64,
    /// The longest `exp - iat` accepted; see
    /// [`crate::DEFAULT_MAX_LIFETIME`].
    pub max_lifetime: i64,
}

/// Remembers which grants were used, so each is accepted once.
pub trait ReplayGuard {
    /// Record `(issuer, jti)`. `Ok(true)` when it was not seen before,
    /// `Ok(false)` when it was. Keep the record until `keep_until` (the
    /// grant's `exp` plus leeway); after that the grant is refused as
    /// expired anyway. Return [`Error::ReplayStore`] when the store fails.
    fn check_and_store(
        &self,
        issuer: &str,
        jti: &str,
        keep_until: i64,
    ) -> impl Future<Output = Result<bool, Error>> + Send;
}

/// A [`ReplayGuard`] in this process's memory. It forgets nothing and is not
/// shared between instances: for tests and single-process development.
#[cfg(any(test, feature = "memory"))]
#[derive(Debug, Default)]
pub struct MemoryReplayGuard(std::sync::Mutex<std::collections::HashSet<(String, String)>>);

#[cfg(any(test, feature = "memory"))]
impl ReplayGuard for MemoryReplayGuard {
    fn check_and_store(
        &self,
        issuer: &str,
        jti: &str,
        _keep_until: i64,
    ) -> impl Future<Output = Result<bool, Error>> + Send {
        let fresh = self
            .0
            .lock()
            .map(|mut seen| seen.insert((issuer.to_owned(), jti.to_owned())))
            .map_err(|_| Error::ReplayStore);
        std::future::ready(fresh)
    }
}

/// An accepted grant.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedGrant {
    /// Index of the registration it matched, in the slice given to
    /// [`verify`].
    pub registration: usize,
    pub claims: Claims,
}

/// What is read before the signature is checked, to pick the registration
/// whose keys check it.
#[derive(Deserialize)]
struct Unverified {
    iss: String,
    #[serde(default)]
    tenant: Option<String>,
}

/// Verify a grant (draft §6.1). In order: exactly one registration matches
/// `iss` and `tenant`; `typ` (see [`IssuerRegistration::require_typ`]); no
/// `crit` header, as no extension is supported; ES256; the `kid` names a
/// P-256 key of that registration, usable to verify; the signature; `aud`;
/// `exp`, `nbf` and `iat` with leeway; `exp - iat` within `max_lifetime`;
/// and last, so a refused grant uses up nothing, the `jti` with `replay`.
pub async fn verify(
    assertion: &str,
    registrations: &[IssuerRegistration],
    opts: &VerifyOptions,
    replay: &impl ReplayGuard,
) -> Result<VerifiedGrant, Error> {
    let peek = jsonwebtoken::dangerous::insecure_decode::<Unverified>(assertion)
        .map_err(|_| Error::Malformed)?;
    let (iss, tenant) = (&peek.claims.iss, peek.claims.tenant.as_deref());
    let mut matching = registrations
        .iter()
        .enumerate()
        .filter(|(_, r)| r.matches(iss, tenant));
    let (index, registration) = matching.next().ok_or(Error::UntrustedIssuer)?;
    if matching.next().is_some() {
        return Err(Error::AmbiguousRegistration);
    }

    let header = peek.header;
    let typ_ok = match header.typ.as_deref() {
        Some(typ) => is_type(typ, JWT_TYPE) || (!registration.require_typ && is_type(typ, "JWT")),
        None => !registration.require_typ,
    };
    if !typ_ok {
        return Err(Error::WrongType);
    }
    // RFC 7515 §4.1.11: an extension this verifier does not understand.
    if header.crit.as_ref().is_some_and(|crit| !crit.is_empty()) {
        return Err(Error::Malformed);
    }
    if header.alg != Algorithm::ES256 {
        return Err(Error::UnsupportedAlgorithm);
    }
    let kid = header.kid.as_deref().ok_or(Error::Malformed)?;
    let jwk = registration.keys.find(kid).ok_or(Error::UnknownKey {
        registration: index,
    })?;
    let p256 = matches!(&jwk.algorithm, AlgorithmParameters::EllipticCurve(ec) if ec.curve == EllipticCurve::P256);
    let es256 = jwk
        .common
        .key_algorithm
        .is_none_or(|alg| alg == KeyAlgorithm::ES256);
    let signs = jwk
        .common
        .public_key_use
        .as_ref()
        .is_none_or(|u| *u == PublicKeyUse::Signature);
    let verifies = jwk
        .common
        .key_operations
        .as_ref()
        .is_none_or(|ops| ops.contains(&KeyOperations::Verify));
    if !(p256 && es256 && signs && verifies) {
        return Err(Error::UnusableKey);
    }
    let key = DecodingKey::from_jwk(jwk).map_err(|_| Error::UnusableKey)?;

    // Signature and algorithm only: the time checks use `opts.now`, not the
    // system clock, and `aud` may come as a one-element array.
    let mut validation = Validation::new(Algorithm::ES256);
    validation.validate_exp = false;
    validation.validate_nbf = false;
    validation.validate_aud = false;
    validation.required_spec_claims.clear();
    let claims = jsonwebtoken::decode::<Claims>(assertion, &key, &validation)
        .map_err(|e| match e.kind() {
            ErrorKind::InvalidSignature => Error::BadSignature,
            _ => Error::Malformed,
        })?
        .claims;

    // The same bytes as the peek, now signed.
    if claims.iss != registration.issuer
        || !registration.matches(&claims.iss, claims.tenant.as_deref())
    {
        return Err(Error::UntrustedIssuer);
    }
    if claims.sub.is_empty() || claims.jti.is_empty() {
        return Err(Error::Malformed);
    }
    if claims.aud != opts.expected_aud {
        return Err(Error::WrongAudience);
    }
    if opts.now >= claims.exp.saturating_add(opts.leeway) {
        return Err(Error::Expired);
    }
    if claims.nbf.is_some_and(|nbf| opts.now + opts.leeway < nbf)
        || opts.now + opts.leeway < claims.iat
    {
        return Err(Error::NotYetValid);
    }
    let lifetime = claims.exp.saturating_sub(claims.iat);
    if lifetime <= 0 || lifetime > opts.max_lifetime {
        return Err(Error::Lifetime);
    }
    if !replay
        .check_and_store(
            &claims.iss,
            &claims.jti,
            claims.exp.saturating_add(opts.leeway),
        )
        .await?
    {
        return Err(Error::Replayed);
    }
    Ok(VerifiedGrant {
        registration: index,
        claims,
    })
}

/// RFC 7515 §4.1.9: compared without regard to case, and `application/`
/// may be left out.
fn is_type(typ: &str, expected: &str) -> bool {
    let bare = match typ.get(..12) {
        Some(prefix) if prefix.eq_ignore_ascii_case("application/") => &typ[12..],
        _ => typ,
    };
    bare.eq_ignore_ascii_case(expected)
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
