//! The issuer side: the signing key, minting, and the documents to publish.

use aws_lc_rs::{
    rand,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{
    Algorithm, EncodingKey, Header,
    jwk::{
        AlgorithmParameters, EllipticCurve, Jwk, JwkSet, KeyAlgorithm, PublicKeyUse, ThumbprintHash,
    },
};
use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::{Claims, Error, JWT_TYPE, MAX_MINT_TTL, MAX_NICKNAME};

/// An issuer's P-256 signing key. Its `kid` is the RFC 7638 thumbprint of
/// the public key, so it is the same every time the key is loaded.
pub struct SigningKey {
    /// Holds the only copy of the PKCS#8 bytes, zeroized on drop.
    key: EncodingKey,
    jwk: Jwk,
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKey")
            .field("kid", &self.kid())
            .finish_non_exhaustive()
    }
}

impl SigningKey {
    /// A new random key.
    pub fn generate() -> Result<Self, Error> {
        let pair =
            EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).map_err(|_| Error::Key)?;
        Self::from_pkcs8(pair.to_pkcs8v1().map_err(|_| Error::Key)?.as_ref())
    }

    /// Load a key from the bytes [`SigningKey::to_pkcs8`] gave.
    pub fn from_pkcs8(der: &[u8]) -> Result<Self, Error> {
        let key = EncodingKey::from_ec_der(der);
        let mut jwk = Jwk::from_encoding_key(&key, Algorithm::ES256).map_err(|_| Error::Key)?;
        if !matches!(&jwk.algorithm, AlgorithmParameters::EllipticCurve(ec) if ec.curve == EllipticCurve::P256)
        {
            return Err(Error::Key);
        }
        let kid = jwk
            .thumbprint(ThumbprintHash::SHA256)
            .map_err(|_| Error::Key)?;
        jwk.common.key_id = Some(kid);
        jwk.common.public_key_use = Some(PublicKeyUse::Signature);
        jwk.common.key_algorithm = Some(KeyAlgorithm::ES256);
        Ok(Self { key, jwk })
    }

    /// The private key as PKCS#8 DER. Seal it before storing it.
    pub fn to_pkcs8(&self) -> &[u8] {
        self.key.as_bytes()
    }

    pub fn kid(&self) -> &str {
        self.jwk.common.key_id.as_deref().unwrap_or_default()
    }

    /// The public key with `kid`, `alg` and `use`, for [`jwks`].
    pub fn public_jwk(&self) -> &Jwk {
        &self.jwk
    }
}

/// What to put in a grant. Times are Unix seconds.
#[derive(Debug, Clone, Default)]
pub struct MintParams {
    /// The issuer URL: https, no query or fragment.
    pub iss: String,
    /// The agent's opaque, never reassigned identifier.
    pub sub: String,
    /// The authorization server's issuer identifier, from its metadata.
    pub aud: String,
    pub now: i64,
    /// Seconds until `exp`: 1 to [`MAX_MINT_TTL`].
    pub ttl: i64,
    pub scope: Option<String>,
    /// Cut to [`MAX_NICKNAME`] characters.
    pub nickname: Option<String>,
    pub tenant: Option<String>,
    /// Further claims about the agent. A key that names one of the claims
    /// above is dropped: those are set from the fields.
    pub extra: Map<String, Value>,
}

/// Sign a grant with a fresh random `jti`. [`Error::Malformed`] when `iss`
/// is not an https URL without query or fragment, or `sub` or `aud` is
/// empty: a verifier would refuse it.
pub fn mint(key: &SigningKey, params: MintParams) -> Result<String, Error> {
    if !(1..=MAX_MINT_TTL).contains(&params.ttl) {
        return Err(Error::Lifetime);
    }
    // The parser forgives `https:host` and `https:///host`, and drops
    // whitespace and control characters; these checks do not. The claim
    // stays the string as given.
    let https = params.iss.starts_with("https://")
        && !params.iss["https://".len()..].starts_with('/')
        && !params
            .iss
            .contains(|c: char| c.is_whitespace() || c.is_control())
        && url::Url::parse(&params.iss).is_ok_and(|url| {
            url.scheme() == "https"
                && url.host_str().is_some_and(|host| !host.is_empty())
                && url.query().is_none()
                && url.fragment().is_none()
        });
    if !https || params.sub.is_empty() || params.aud.is_empty() {
        return Err(Error::Malformed);
    }
    let mut jti = [0u8; 16];
    rand::fill(&mut jti).map_err(|_| Error::Key)?;
    let mut extra = params.extra;
    for name in [
        "iss", "sub", "aud", "exp", "iat", "nbf", "jti", "scope", "nickname", "tenant",
    ] {
        extra.remove(name);
    }
    let claims = Claims {
        iss: params.iss,
        sub: params.sub,
        aud: params.aud,
        exp: params.now + params.ttl,
        iat: params.now,
        nbf: None,
        jti: URL_SAFE_NO_PAD.encode(jti),
        scope: params.scope,
        nickname: params
            .nickname
            .map(|name| name.chars().take(MAX_NICKNAME).collect()),
        tenant: params.tenant,
        extra,
    };
    let mut header = Header::new(Algorithm::ES256);
    header.typ = Some(JWT_TYPE.into());
    header.kid = Some(key.kid().into());
    sign(key, &header, &claims)
}

pub(crate) fn sign(
    key: &SigningKey,
    header: &Header,
    claims: &impl Serialize,
) -> Result<String, Error> {
    jsonwebtoken::encode(header, claims, &key.key).map_err(|_| Error::Key)
}

/// The JWK Set to serve at the issuer's `jwks_uri`. List the previous key
/// too while grants signed with it can still be alive.
pub fn jwks(keys: &[&Jwk]) -> JwkSet {
    JwkSet {
        keys: keys.iter().map(|&jwk| jwk.clone()).collect(),
    }
}

/// The discovery document to serve at
/// `{iss}/.well-known/openid-configuration`. A verifier uses it only when
/// its `issuer` is exactly `iss` (draft §6.1).
pub fn openid_configuration(iss: &str, jwks_uri: &str) -> Value {
    json!({
        "issuer": iss,
        "jwks_uri": jwks_uri,
        "id_token_signing_alg_values_supported": ["ES256"],
    })
}
