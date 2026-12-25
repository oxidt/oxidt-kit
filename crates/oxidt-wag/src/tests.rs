use std::task::{Context, Poll, Waker};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{EncodingKey, Header, jwk::KeyOperations};
use serde_json::{Value, json};

use super::*;
use crate::{
    CLAUDE_TAG_ISSUER, DEFAULT_LEEWAY, DEFAULT_MAX_LIFETIME, MintParams, SigningKey, jwks, mint,
    mint::sign, openid_configuration,
};

const AS: &str = "https://as.example.com";
const NOW: i64 = 1_796_745_600;
const ISSUER: &str = "https://platform.example.com/agents";

/// The memory guard is always ready: no runtime needed.
fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("the replay guard never waits"),
    }
}

fn opts() -> VerifyOptions {
    VerifyOptions {
        expected_aud: AS.into(),
        now: NOW,
        leeway: DEFAULT_LEEWAY,
        max_lifetime: DEFAULT_MAX_LIFETIME,
    }
}

fn registration(
    key: &SigningKey,
    issuer: &str,
    tenant: Option<&str>,
    require_typ: bool,
) -> IssuerRegistration {
    IssuerRegistration {
        issuer: issuer.into(),
        keys: jwks(&[key.public_jwk()]),
        tenant: tenant.map(Into::into),
        require_typ,
    }
}

fn params() -> MintParams {
    MintParams {
        iss: ISSUER.into(),
        sub: "agent-1".into(),
        aud: AS.into(),
        now: NOW,
        ttl: 45,
        scope: Some("tickets:read".into()),
        nickname: Some("Ticket triage".into()),
        tenant: Some("acme".into()),
        extra: json!({"workspace": "wrk_1"}).as_object().unwrap().clone(),
    }
}

fn check(assertion: &str, registrations: &[IssuerRegistration]) -> Result<VerifiedGrant, Error> {
    block_on(verify(
        assertion,
        registrations,
        &opts(),
        &MemoryReplayGuard::default(),
    ))
}

/// A grant signed with `key` but with any header and claims.
fn signed(key: &SigningKey, typ: Option<&str>, claims: Value) -> String {
    let mut header = Header::new(Algorithm::ES256);
    header.typ = typ.map(Into::into);
    header.kid = Some(key.kid().into());
    sign(key, &header, &claims).unwrap()
}

fn claims(iss: &str) -> Value {
    json!({"iss": iss, "sub": "agent-1", "aud": AS, "iat": NOW, "exp": NOW + 45, "jti": "j-1"})
}

#[test]
fn mint_then_verify() {
    let key = SigningKey::generate().unwrap();
    let grant = mint(&key, params()).unwrap();
    let header = jsonwebtoken::decode_header(&grant).unwrap();
    assert_eq!(header.typ.as_deref(), Some("oauth-wag+jwt"));
    assert_eq!(header.alg, Algorithm::ES256);
    assert_eq!(header.kid.as_deref(), Some(key.kid()));

    let verified = check(&grant, &[registration(&key, ISSUER, Some("acme"), true)]).unwrap();
    assert_eq!(verified.registration, 0);
    let c = verified.claims;
    assert_eq!(
        (c.iss.as_str(), c.sub.as_str(), c.aud.as_str()),
        (ISSUER, "agent-1", AS)
    );
    assert_eq!((c.iat, c.exp, c.nbf), (NOW, NOW + 45, None));
    assert_eq!(c.scope.as_deref(), Some("tickets:read"));
    assert_eq!(c.tenant.as_deref(), Some("acme"));
    assert_eq!(c.extra["workspace"], "wrk_1");
    assert_eq!(c.jti.len(), 22);
    // Each grant gets its own jti.
    assert_ne!(mint(&key, params()).unwrap(), grant);
}

#[test]
fn mint_bounds_ttl_and_nickname_and_keeps_typed_claims() {
    let key = SigningKey::generate().unwrap();
    for ttl in [0, 46, -1] {
        let p = MintParams { ttl, ..params() };
        assert_eq!(mint(&key, p).unwrap_err(), Error::Lifetime);
    }
    let mut p = params();
    p.nickname = Some("é".repeat(100));
    p.extra.insert("sub".into(), json!("someone-else"));
    let grant = mint(&key, p).unwrap();
    let c = check(&grant, &[registration(&key, ISSUER, Some("acme"), true)])
        .unwrap()
        .claims;
    assert_eq!(c.nickname.unwrap().chars().count(), 64);
    assert_eq!(c.sub, "agent-1");
}

#[test]
fn mint_refuses_a_grant_without_its_identity() {
    let key = SigningKey::generate().unwrap();
    for p in [
        MintParams {
            iss: String::new(),
            ..params()
        },
        MintParams {
            sub: String::new(),
            ..params()
        },
        MintParams {
            aud: String::new(),
            ..params()
        },
        MintParams {
            iss: "http://platform.example.com".into(),
            ..params()
        },
        MintParams {
            iss: "https://".into(),
            ..params()
        },
        MintParams {
            iss: "https://platform.example.com/a?b=c".into(),
            ..params()
        },
        MintParams {
            iss: "https://platform.example.com/a#b".into(),
            ..params()
        },
    ]
    .into_iter()
    .chain(
        [
            "https://not a host/agents",
            "https://:443",
            "https://platform.example.com/?",
            "https://platform.example.com/#",
            "https:platform.example.com",
            "https:///platform.example.com",
            "https:\\\\platform.example.com",
            "HTTPS://platform.example.com",
            // The URL parser drops these; the claim would keep them.
            "https://platform.example.com/ ",
            "https://platform.example.com/\tagents",
            "https://platform.\nexample.com",
        ]
        .map(|iss| MintParams {
            iss: iss.into(),
            ..params()
        }),
    ) {
        assert_eq!(mint(&key, p).unwrap_err(), Error::Malformed);
    }
}

#[test]
fn typ_is_required_unless_the_registration_waives_it() {
    let key = SigningKey::generate().unwrap();
    let strict = [registration(&key, ISSUER, None, true)];
    for typ in [None, Some("JWT"), Some("oauth-id-jag+jwt")] {
        assert_eq!(
            check(&signed(&key, typ, claims(ISSUER)), &strict).unwrap_err(),
            Error::WrongType
        );
    }
    // RFC 7515 §4.1.9 comparison.
    for typ in ["OAUTH-WAG+JWT", "application/oauth-wag+jwt"] {
        assert!(
            check(&signed(&key, Some(typ), claims(ISSUER)), &strict).is_ok(),
            "{typ}"
        );
    }
    let lax = [registration(&key, ISSUER, None, false)];
    for typ in [
        None,
        Some("JWT"),
        Some("jwt"),
        Some("application/JWT"),
        Some("oauth-wag+jwt"),
    ] {
        assert!(
            check(&signed(&key, typ, claims(ISSUER)), &lax).is_ok(),
            "{typ:?}"
        );
    }
    // Waived means absent or generic, not another profile's token.
    for typ in ["at+jwt", "oauth-id-jag+jwt", "application/at+jwt"] {
        assert_eq!(
            check(&signed(&key, Some(typ), claims(ISSUER)), &lax).unwrap_err(),
            Error::WrongType,
            "{typ}"
        );
    }
}

#[test]
fn critical_header_extensions_are_refused() {
    let key = SigningKey::generate().unwrap();
    let regs = [registration(&key, ISSUER, None, true)];
    let mut header = Header::new(Algorithm::ES256);
    header.typ = Some("oauth-wag+jwt".into());
    header.kid = Some(key.kid().into());
    header.crit = Some(vec!["exp".into()]);
    let critical = sign(&key, &header, &claims(ISSUER)).unwrap();
    assert_eq!(check(&critical, &regs).unwrap_err(), Error::Malformed);
}

#[test]
fn a_key_restricted_to_other_operations_is_unusable() {
    let key = SigningKey::generate().unwrap();
    let grant = mint(&key, params()).unwrap();
    let mut reg = registration(&key, ISSUER, Some("acme"), true);
    reg.keys.keys[0].common.public_key_use = None;
    reg.keys.keys[0].common.key_operations = Some(vec![KeyOperations::Encrypt]);
    assert_eq!(
        check(&grant, std::slice::from_ref(&reg)).unwrap_err(),
        Error::UnusableKey
    );
    reg.keys.keys[0].common.key_operations = Some(vec![KeyOperations::Verify]);
    assert!(check(&grant, &[reg]).is_ok());
}

#[test]
fn only_es256_is_accepted() {
    let key = SigningKey::generate().unwrap();
    let regs = [registration(&key, ISSUER, None, true)];
    let mut header = Header::new(Algorithm::HS256);
    header.typ = Some("oauth-wag+jwt".into());
    header.kid = Some(key.kid().into());
    let hs256 = jsonwebtoken::encode(
        &header,
        &claims(ISSUER),
        &EncodingKey::from_secret(b"secret"),
    )
    .unwrap();
    assert_eq!(
        check(&hs256, &regs).unwrap_err(),
        Error::UnsupportedAlgorithm
    );

    let part = |v: Value| URL_SAFE_NO_PAD.encode(v.to_string());
    let none = format!(
        "{}.{}.",
        part(json!({"alg": "none", "typ": "oauth-wag+jwt", "kid": key.kid()})),
        part(claims(ISSUER))
    );
    assert_eq!(check(&none, &regs).unwrap_err(), Error::Malformed);
}

#[test]
fn unknown_issuer_is_untrusted() {
    let key = SigningKey::generate().unwrap();
    let grant = mint(&key, params()).unwrap();
    // Exact comparison: no trailing slash, no prefix match.
    for issuer in [
        "https://other.example.com",
        "https://platform.example.com/agents/",
        "https://platform.example.com",
    ] {
        let regs = [registration(&key, issuer, None, true)];
        assert_eq!(
            check(&grant, &regs).unwrap_err(),
            Error::UntrustedIssuer,
            "{issuer}"
        );
    }
    assert_eq!(check(&grant, &[]).unwrap_err(), Error::UntrustedIssuer);
}

#[test]
fn a_shared_issuer_is_told_apart_by_tenant() {
    let key = SigningKey::generate().unwrap();
    let grant = mint(&key, params()).unwrap(); // tenant "acme"

    // Two registrations that both match are a configuration error.
    let regs = [
        registration(&key, ISSUER, Some("acme"), true),
        registration(&key, ISSUER, Some("acme"), true),
    ];
    assert_eq!(
        check(&grant, &regs).unwrap_err(),
        Error::AmbiguousRegistration
    );

    let regs = [
        registration(&key, ISSUER, Some("globex"), true),
        registration(&key, ISSUER, Some("acme"), true),
    ];
    assert_eq!(check(&grant, &regs).unwrap().registration, 1);

    // A registration without a tenant is not a wildcard: it neither takes
    // a tenant's grant nor makes the tenant's own registration ambiguous.
    let platform = registration(&key, ISSUER, None, true);
    assert_eq!(
        check(&grant, std::slice::from_ref(&platform)).unwrap_err(),
        Error::UntrustedIssuer
    );
    let regs = [
        platform.clone(),
        registration(&key, ISSUER, Some("acme"), true),
    ];
    assert_eq!(check(&grant, &regs).unwrap().registration, 1);
    let untenanted = signed(&key, Some("oauth-wag+jwt"), claims(ISSUER));
    assert_eq!(check(&untenanted, &regs).unwrap().registration, 0);
    let both = [platform.clone(), platform];
    assert_eq!(
        check(&untenanted, &both).unwrap_err(),
        Error::AmbiguousRegistration
    );

    // Tenant mismatch, and a grant without the claim.
    let globex = [registration(&key, ISSUER, Some("globex"), true)];
    assert_eq!(check(&grant, &globex).unwrap_err(), Error::UntrustedIssuer);
    assert_eq!(
        check(&untenanted, &globex).unwrap_err(),
        Error::UntrustedIssuer
    );
}

#[test]
fn aud_is_one_string_or_a_one_element_array() {
    let key = SigningKey::generate().unwrap();
    let regs = [registration(&key, ISSUER, None, true)];
    let with_aud = |aud: Value| {
        let mut c = claims(ISSUER);
        c["aud"] = aud;
        signed(&key, Some("oauth-wag+jwt"), c)
    };
    assert!(check(&with_aud(json!(AS)), &regs).is_ok());
    assert!(check(&with_aud(json!([AS])), &regs).is_ok());
    assert_eq!(
        check(&with_aud(json!("https://evil.example.com")), &regs).unwrap_err(),
        Error::WrongAudience
    );
    assert_eq!(
        check(&with_aud(json!([AS, "https://evil.example.com"])), &regs).unwrap_err(),
        Error::Malformed
    );
    assert_eq!(
        check(&with_aud(json!([])), &regs).unwrap_err(),
        Error::Malformed
    );
}

#[test]
fn time_checks_use_the_given_clock_with_leeway() {
    let key = SigningKey::generate().unwrap();
    let regs = [registration(&key, ISSUER, None, true)];
    let at = |iat: i64, nbf: Option<i64>, exp: i64| {
        let mut c = claims(ISSUER);
        c["iat"] = json!(iat);
        c["exp"] = json!(exp);
        if let Some(nbf) = nbf {
            c["nbf"] = json!(nbf);
        }
        check(&signed(&key, Some("oauth-wag+jwt"), c), &regs).map(|_| ())
    };
    // Expired, but within leeway; then past it.
    assert_eq!(at(NOW - 100, None, NOW - 59), Ok(()));
    assert_eq!(at(NOW - 100, None, NOW - 60), Err(Error::Expired));
    // nbf and iat in the future.
    assert_eq!(at(NOW, Some(NOW + 61), NOW + 120), Err(Error::NotYetValid));
    assert_eq!(at(NOW + 61, None, NOW + 120), Err(Error::NotYetValid));
    assert_eq!(at(NOW, Some(NOW + 60), NOW + 120), Ok(()));
    // Lifetime cap, and nonsense lifetimes.
    assert_eq!(at(NOW, None, NOW + 900), Ok(()));
    assert_eq!(at(NOW, None, NOW + 901), Err(Error::Lifetime));
    assert_eq!(at(NOW, None, NOW), Err(Error::Lifetime));
}

#[test]
fn a_jti_is_accepted_once_per_issuer() {
    let key = SigningKey::generate().unwrap();
    let regs = [registration(&key, ISSUER, Some("acme"), true)];
    let grant = mint(&key, params()).unwrap();
    let guard = MemoryReplayGuard::default();
    assert!(block_on(verify(&grant, &regs, &opts(), &guard)).is_ok());
    assert_eq!(
        block_on(verify(&grant, &regs, &opts(), &guard)).unwrap_err(),
        Error::Replayed
    );

    // A refused grant uses up nothing.
    let mut late = opts();
    late.now += 3600;
    let fresh = mint(&key, params()).unwrap();
    assert_eq!(
        block_on(verify(&fresh, &regs, &late, &guard)).unwrap_err(),
        Error::Expired
    );
    assert!(block_on(verify(&fresh, &regs, &opts(), &guard)).is_ok());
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
    ) -> impl Future<Output = Result<bool, Error>> + Send {
        *self.0.lock().unwrap() = Some(keep_until);
        std::future::ready(Ok(true))
    }
}

/// A store drops the record at `keep_until`: a grant still accepted then
/// could be used twice.
#[test]
fn a_used_grant_is_remembered_until_it_can_no_longer_be_accepted() {
    let key = SigningKey::generate().unwrap();
    let regs = [registration(&key, ISSUER, Some("acme"), true)];
    let grant = mint(&key, params()).unwrap();
    let guard = KeepUntil::default();
    let mut opts = opts();
    block_on(verify(&grant, &regs, &opts, &guard)).unwrap();
    let keep_until = guard.0.lock().unwrap().unwrap();
    opts.now = keep_until - 1;
    assert!(block_on(verify(&grant, &regs, &opts, &guard)).is_ok());
    opts.now = keep_until;
    assert_eq!(
        block_on(verify(&grant, &regs, &opts, &guard)).unwrap_err(),
        Error::Expired
    );
}

#[test]
fn keys_come_only_from_the_matched_registration() {
    let key = SigningKey::generate().unwrap();
    let other = SigningKey::generate().unwrap();
    let grant = mint(&key, params()).unwrap();
    // Another issuer holds the key: it is not used for this one.
    let regs = [
        registration(&key, "https://other.example.com", None, true),
        registration(&other, ISSUER, Some("acme"), true),
    ];
    assert_eq!(
        check(&grant, &regs).unwrap_err(),
        Error::UnknownKey { registration: 1 }
    );
    // Same kid, different key: the signature fails.
    let mut swapped = registration(&other, ISSUER, Some("acme"), true);
    swapped.keys.keys[0].common.key_id = Some(key.kid().into());
    assert_eq!(check(&grant, &[swapped]).unwrap_err(), Error::BadSignature);
    // No kid in the header: nothing to refetch for.
    let mut header = Header::new(Algorithm::ES256);
    header.typ = Some("oauth-wag+jwt".into());
    let kidless = sign(&key, &header, &claims(ISSUER)).unwrap();
    assert_eq!(
        check(&kidless, &[registration(&key, ISSUER, None, true)]).unwrap_err(),
        Error::Malformed
    );
}

#[test]
fn an_unknown_kid_verifies_after_refetching_the_rotated_keys() {
    let old = SigningKey::generate().unwrap();
    let new = SigningKey::generate().unwrap();
    let mut regs = [registration(&old, ISSUER, Some("acme"), true)];
    let grant = mint(&new, params()).unwrap();
    let guard = MemoryReplayGuard::default();
    let Err(Error::UnknownKey { registration }) = block_on(verify(&grant, &regs, &opts(), &guard))
    else {
        panic!("expected UnknownKey");
    };
    // The app refetches that issuer's JWKS, now listing both keys.
    regs[registration].keys = jwks(&[old.public_jwk(), new.public_jwk()]);
    assert!(block_on(verify(&grant, &regs, &opts(), &guard)).is_ok());
}

#[test]
fn verifying_can_run_on_a_multithreaded_runtime() {
    fn send<T: Send>(_: T) {}
    let regs = [];
    send(verify("", &regs, &opts(), &MemoryReplayGuard::default()));
}

/// Shaped like the Claude Tag token reference: the one shared issuer, no
/// `typ`, 600 s with `nbf` 15 s early, `aud` as an array, a `wimse://`
/// subject and Slack claims.
#[test]
fn claude_tag_shaped_grant() {
    let key = SigningKey::generate().unwrap();
    let org = "org_01Hx7rQkPzT9sN3mVbJw2eYd";
    let grant = signed(
        &key,
        None,
        json!({
            "iss": CLAUDE_TAG_ISSUER,
            "sub": format!("wimse://identity.anthropic.com/org/{org}/agent/cagt_01Mz4kVnXr8TqWb2pLsJ7hYe"),
            "aud": [AS],
            "iat": NOW, "nbf": NOW - 15, "exp": NOW + 600,
            "jti": "MX4KT2R7WBH5QZ3NDJ6PVA25FC",
            "tenant": org,
            "agent_id": "cagt_01Mz4kVnXr8TqWb2pLsJ7hYe",
            "profile_id": "capp_01Qw9tHnKj5Rz3mXb7PvL2cY",
            "platform": "slack",
            "slack_workspace_id": "T01HX7RQKPZT",
            "slack_channel_id": "C01MZ4KVNXRT",
            "some_future_claim": {"ignored": true}
        }),
    );
    let ours = [registration(&key, CLAUDE_TAG_ISSUER, Some(org), false)];
    let c = check(&grant, &ours).unwrap().claims;
    assert_eq!(c.tenant.as_deref(), Some(org));
    assert_eq!(c.aud, AS);
    assert_eq!(c.extra["slack_channel_id"], "C01MZ4KVNXRT");
    assert_eq!(c.scope, None);

    // Another organization's registration does not match it.
    let theirs = [registration(
        &key,
        CLAUDE_TAG_ISSUER,
        Some("org_other"),
        false,
    )];
    assert_eq!(check(&grant, &theirs).unwrap_err(), Error::UntrustedIssuer);
    // The draft's typ rule would refuse it.
    let strict = [registration(&key, CLAUDE_TAG_ISSUER, Some(org), true)];
    assert_eq!(check(&grant, &strict).unwrap_err(), Error::WrongType);
    // A 600 s grant needs a max lifetime of at least 600.
    let mut short = opts();
    short.max_lifetime = 300;
    let refused = block_on(verify(&grant, &ours, &short, &MemoryReplayGuard::default()));
    assert_eq!(refused.unwrap_err(), Error::Lifetime);
}

/// Shaped like the Claude Managed Agents example grant.
#[test]
fn managed_agents_shaped_grant() {
    let key = SigningKey::generate().unwrap();
    let iss = "https://identity.anthropic.com/issuers/iss_abcdefghijklmnopqrstuv";
    let grant = signed(
        &key,
        Some("oauth-wag+jwt"),
        json!({
            "iss": iss,
            "sub": "wimse://identity.anthropic.com/issuers/iss_abcdefghijklmnopqrstuv/agent/agent_011CYm1BLqPXpQRk5khsSXrs",
            "aud": [AS],
            "iat": NOW, "nbf": NOW - 15, "exp": NOW + 45,
            "jti": "K7QZ3M2XVBN4WJ5RT6YHCD2PLE",
            "tenant": "iss_abcdefghijklmnopqrstuv",
            "workspace": "wrkspc_01JwQvzr7rXLA5AGx3HKfFUJ",
            "agent_id": "agent_011CYm1BLqPXpQRk5khsSXrs",
            "nickname": "Ticket triage",
            "platform": "managed_agents",
            "scope": "tickets:read",
            "aud_tenant": "acme-prod"
        }),
    );
    let c = check(
        &grant,
        &[registration(
            &key,
            iss,
            Some("iss_abcdefghijklmnopqrstuv"),
            true,
        )],
    )
    .unwrap()
    .claims;
    assert_eq!(c.scope.as_deref(), Some("tickets:read"));
    assert_eq!(c.nickname.as_deref(), Some("Ticket triage"));
    assert_eq!(c.extra["aud_tenant"], "acme-prod");
    assert_eq!(c.extra["platform"], "managed_agents");
}

#[test]
fn a_key_survives_pkcs8_and_keeps_its_kid() {
    let key = SigningKey::generate().unwrap();
    let loaded = SigningKey::from_pkcs8(key.to_pkcs8()).unwrap();
    assert_eq!(loaded.kid(), key.kid());
    assert_eq!(loaded.public_jwk(), key.public_jwk());
    // Signed by the loaded key, verified with the original's JWK.
    let grant = mint(&loaded, params()).unwrap();
    assert!(check(&grant, &[registration(&key, ISSUER, Some("acme"), true)]).is_ok());
    assert_eq!(
        SigningKey::from_pkcs8(b"not a key").unwrap_err(),
        Error::Key
    );
    assert!(!format!("{key:?}").contains(&URL_SAFE_NO_PAD.encode(key.to_pkcs8())));
}

#[test]
fn published_documents_have_the_expected_shape() {
    let key = SigningKey::generate().unwrap();
    let set = serde_json::to_value(jwks(&[key.public_jwk()])).unwrap();
    let jwk = &set["keys"][0];
    let fields: Vec<&str> = jwk
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    let mut fields = fields;
    fields.sort_unstable();
    assert_eq!(fields, ["alg", "crv", "kid", "kty", "use", "x", "y"]);
    assert_eq!(
        (&jwk["kty"], &jwk["crv"], &jwk["alg"], &jwk["use"]),
        (
            &json!("EC"),
            &json!("P-256"),
            &json!("ES256"),
            &json!("sig")
        )
    );
    assert_eq!(jwk["kid"], key.kid());
    assert_eq!(
        URL_SAFE_NO_PAD
            .decode(jwk["x"].as_str().unwrap())
            .unwrap()
            .len(),
        32
    );
    // A published set parses back into a registration's keys.
    let parsed: JwkSet = serde_json::from_value(set).unwrap();
    assert!(parsed.find(key.kid()).is_some());

    assert_eq!(
        openid_configuration(ISSUER, &format!("{ISSUER}/jwks.json")),
        json!({"issuer": ISSUER, "jwks_uri": format!("{ISSUER}/jwks.json"),
            "id_token_signing_alg_values_supported": ["ES256"]})
    );
}

#[test]
fn every_refusal_is_invalid_grant_except_infrastructure() {
    assert_eq!(Error::Replayed.oauth_error(), "invalid_grant");
    assert_eq!(Error::UntrustedIssuer.oauth_error(), "invalid_grant");
    assert_eq!(Error::ReplayStore.oauth_error(), "temporarily_unavailable");
    assert_eq!(Error::Key.oauth_error(), "server_error");
}
