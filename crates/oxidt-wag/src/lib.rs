//! Workload Authorization Grants (WAG): a short-lived JWT in which an agent
//! platform says which agent is asking, which the agent posts to an OAuth
//! authorization server's token endpoint (RFC 7523 `jwt-bearer`) to get an
//! access token for an MCP server. No client registration, no refresh token.
//!
//! **Experimental.** Implements draft-carleton-workload-authz-grant-02,
//! checked against what Claude Managed Agents and Claude Tag actually send.
//! The draft will change, and so may this crate.
//!
//! Two sides, one crate:
//!
//! - **Issuer** (the agent platform): [`SigningKey`] makes and loads the
//!   P-256 key, [`mint`] signs a grant, [`jwks`] and
//!   [`openid_configuration`] are the documents to publish under the issuer
//!   URL. The app seals and stores the key's PKCS#8 bytes; this crate does
//!   not.
//! - **Verifier** (the authorization server): [`verify`] checks a grant
//!   against the app's [`IssuerRegistration`]s and records its `jti` through
//!   a [`ReplayGuard`]. Fetching an issuer's JWKS, and refetching it on
//!   [`Error::UnknownKey`], is the app's job.
//!
//! No HTTP, no storage, no clock: times are Unix seconds the caller passes.
//!
//! # Issuers it accepts
//!
//! - **Claude Managed Agents**: one issuer per customer,
//!   `https://identity.anthropic.com/issuers/<id>`, `typ` `oauth-wag+jwt`,
//!   45 s lifetime, `aud` as a one-element array.
//! - **Claude Tag**: one issuer, [`CLAUDE_TAG_ISSUER`], for **every**
//!   Anthropic organization. Its tokens carry no documented `typ` and live
//!   600 s. Register it with `require_typ: false` and `tenant: Some(<your
//!   org_… id>)`: tenants match exactly, so a registration without one
//!   accepts no Claude Tag grant at all.

mod mint;
mod verify;

use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use serde_json::{Map, Value};

pub use jsonwebtoken::jwk::{Jwk, JwkSet};
pub use mint::{MintParams, SigningKey, jwks, mint, openid_configuration};
#[cfg(feature = "memory")]
pub use verify::MemoryReplayGuard;
pub use verify::{IssuerRegistration, ReplayGuard, VerifiedGrant, VerifyOptions, verify};

/// The `typ` header of a grant (draft §5.1).
pub const JWT_TYPE: &str = "oauth-wag+jwt";
/// The `grant_type` of the token request, and the value an authorization
/// server lists in `grant_types_supported`.
pub const GRANT_TYPE_JWT_BEARER: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
/// Listed in `authorization_grant_profiles_supported` (draft §8).
pub const GRANT_PROFILE: &str = "urn:ietf:params:oauth:grant-profile:wag";
/// The token type URI, for RFC 8693 token exchange (draft §5).
pub const TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:wag";

/// The one issuer behind every Claude Tag organization.
pub const CLAUDE_TAG_ISSUER: &str = "https://identity.anthropic.com/agents";
/// Claude Tag's signing keys.
pub const CLAUDE_TAG_JWKS_URI: &str = "https://identity.anthropic.com/agents/jwks.json";
/// Every Claude Managed Agents customer issuer starts with this.
pub const MANAGED_AGENTS_ISSUER_PREFIX: &str = "https://identity.anthropic.com/issuers/";

/// The longest grant [`mint`] signs, in seconds: what Managed Agents uses.
pub const MAX_MINT_TTL: i64 = 45;
/// Clock skew allowed on `exp`, `nbf` and `iat`, in seconds. Claude Tag asks
/// verifiers to allow up to 60.
pub const DEFAULT_LEEWAY: i64 = 60;
/// The longest `exp - iat` accepted by default, in seconds. Claude Tag's
/// grants live 600.
pub const DEFAULT_MAX_LIFETIME: i64 = 900;
/// `nickname` is cut to this many characters when minting.
pub const MAX_NICKNAME: usize = 64;

/// A grant's claims. Claims not named here land in `extra`; an issuer's
/// own claims (`agent_id`, `workspace`, `slack_channel_id`, …) are read from
/// there, and are only meaningful for that issuer (draft §6.2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Claims {
    /// The issuer URL, compared to a registration by exact string match.
    pub iss: String,
    /// The agent: opaque and never reassigned. Identify an agent by `iss`
    /// and `sub` together.
    pub sub: String,
    /// The authorization server's issuer identifier. Read from a string or a
    /// one-element array; written as a string (draft §5.1).
    #[serde(deserialize_with = "one_audience")]
    pub aud: String,
    pub exp: i64,
    pub iat: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nbf: Option<i64>,
    pub jti: String,
    /// Space-separated scopes the issuer asserts for this request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// For display only. Never use it to authorize or to identify.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nickname: Option<String>,
    /// Which organization under a shared issuer (draft §6.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// `aud` as one string, or an array holding exactly one.
fn one_audience<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Audience {
        One(String),
        Many(Vec<String>),
    }
    match Audience::deserialize(deserializer)? {
        Audience::One(aud) => Ok(aud),
        Audience::Many(mut list) if list.len() == 1 => Ok(list.remove(0)),
        Audience::Many(_) => Err(D::Error::custom("aud must name exactly one audience")),
    }
}

/// Why a grant was not minted or not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("the assertion is not a well-formed workload authorization grant")]
    Malformed,
    #[error("no trusted issuer registration matches the assertion's issuer and tenant")]
    UntrustedIssuer,
    #[error("more than one issuer registration matches the assertion; fix the configuration")]
    AmbiguousRegistration,
    #[error("the assertion's typ header is not oauth-wag+jwt")]
    WrongType,
    #[error("the assertion is not signed with ES256")]
    UnsupportedAlgorithm,
    /// The key set of the registration at this index (in the slice given to
    /// [`verify`]) has no key with the assertion's `kid`. Refetch that
    /// issuer's JWKS once and verify again before giving up: issuers rotate
    /// keys. Nothing was recorded, so the same assertion can be retried.
    /// This fires before the signature is checked, so anyone can cause it:
    /// refetch at most every few seconds per issuer.
    #[error("the issuer has no key with the assertion's kid")]
    UnknownKey { registration: usize },
    #[error("the issuer's key is not a P-256 signing key for ES256")]
    UnusableKey,
    #[error("the assertion's signature does not verify")]
    BadSignature,
    #[error("the assertion is for another audience")]
    WrongAudience,
    #[error("the assertion has expired")]
    Expired,
    #[error("the assertion is not valid yet")]
    NotYetValid,
    #[error("the assertion's lifetime is out of bounds")]
    Lifetime,
    #[error("the assertion was already used")]
    Replayed,
    /// Returned by a [`ReplayGuard`] whose store could not be reached.
    #[error("the replay store could not be checked")]
    ReplayStore,
    #[error("the signing key could not be made, read or used")]
    Key,
}

impl Error {
    /// The OAuth error code for the token response: `invalid_grant` for a
    /// grant that is not accepted (RFC 7523 §3.1, draft §7),
    /// `temporarily_unavailable` when the replay store is down, and
    /// `server_error` for a key problem.
    pub fn oauth_error(&self) -> &'static str {
        match self {
            Self::ReplayStore => "temporarily_unavailable",
            Self::Key => "server_error",
            _ => "invalid_grant",
        }
    }
}
