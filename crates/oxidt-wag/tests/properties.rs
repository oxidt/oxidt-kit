//! Properties of the grant: a minted grant changed in any one place is
//! refused; `verify` accepts exactly what a small model of draft §6.1
//! accepts, returns the claims as signed, and accepts each grant once; junk
//! never panics it; every valid `MintParams` mints a grant that verifies,
//! every invalid one is refused, and a key survives its PKCS#8 bytes.

use std::collections::HashSet;
use std::sync::{Mutex, OnceLock};
use std::task::{Context, Poll, Waker};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ephyra::prelude::*;
use ephyra::{Config, check};
use oxidt_wag::{
    Claims, Error, IssuerRegistration, Jwk, MAX_MINT_TTL, MAX_NICKNAME, MintParams, ReplayGuard,
    SigningKey, VerifiedGrant, VerifyOptions, jwks, mint, verify,
};
use serde_json::{Map, Value, json};

const AS: &str = "https://as.example.com";
const NOW: i64 = 1_796_745_600;
const ISS_A: &str = "https://platform.example.com/agents";
const ISS_B: &str = "https://identity.example.com/issuers/x";
/// The claim names `mint` sets itself and drops from `extra`.
const RESERVED: [&str; 10] = [
    "iss", "sub", "aud", "exp", "iat", "nbf", "jti", "scope", "nickname", "tenant",
];

fn config(name: &str) -> Config {
    Config::default().name(name)
}

/// The guard below is always ready: no runtime needed.
fn block_on<F: Future>(future: F) -> F::Output {
    match std::pin::pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("the replay guard never waits"),
    }
}

/// Remembers every `(issuer, jti)`; a fresh one per case.
#[derive(Default)]
struct Seen(Mutex<HashSet<(String, String)>>);

impl ReplayGuard for Seen {
    fn check_and_store(
        &self,
        issuer: &str,
        jti: &str,
        _keep_until: i64,
    ) -> impl Future<Output = Result<bool, Error>> + Send {
        let fresh = self
            .0
            .lock()
            .unwrap()
            .insert((issuer.to_owned(), jti.to_owned()));
        std::future::ready(Ok(fresh))
    }
}

fn run(
    assertion: &str,
    registrations: &[IssuerRegistration],
    opts: &VerifyOptions,
    seen: &Seen,
) -> Result<VerifiedGrant, Error> {
    block_on(verify(assertion, registrations, opts, seen))
}

fn opts(aud: &str, now: i64, leeway: i64, max_lifetime: i64) -> VerifyOptions {
    VerifyOptions {
        expected_aud: aud.into(),
        now,
        leeway,
        max_lifetime,
    }
}

/// The registered key and a foreign one, made once.
fn keys() -> &'static [SigningKey; 2] {
    static KEYS: OnceLock<[SigningKey; 2]> = OnceLock::new();
    KEYS.get_or_init(|| {
        [
            SigningKey::generate().unwrap(),
            SigningKey::generate().unwrap(),
        ]
    })
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// A grant with any header and payload, signed with `key` as ES256.
fn sign(key: &SigningKey, header: &Value, payload: &Value) -> String {
    let input = format!(
        "{}.{}",
        b64(&serde_json::to_vec(header).unwrap()),
        b64(&serde_json::to_vec(payload).unwrap())
    );
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, key.to_pkcs8()).unwrap();
    let signature = pair.sign(&SystemRandom::new(), input.as_bytes()).unwrap();
    format!("{input}.{}", b64(signature.as_ref()))
}

fn text(g: &mut Source, min: usize, max: usize) -> String {
    (0..g.int(min..=max))
        .map(|_| *g.pick(&['a', 'Z', '0', '-', '_', ' ', '.', ':', 'é', '🙂', '"', '\\']))
        .collect()
}

/// A JSON value of any kind, nested at most `depth` deep.
fn json_value(g: &mut Source, depth: u8) -> Value {
    let kind = if depth == 0 {
        g.int(0u8..=4)
    } else {
        g.int(0u8..=6)
    };
    match kind {
        0 => Value::Null,
        1 => json!(g.bool()),
        2 => match g.int(0u8..=5) {
            0 => json!(i64::MIN),
            1 => json!(i64::MAX),
            2 => json!(u64::MAX),
            3 => json!(NOW),
            _ => json!(g.int(-100i64..=100)),
        },
        3 => json!(*g.pick(&[1.5, -0.0, 1e300, -1e-300])),
        4 => json!(*g.pick(&["", "x", AS, ISS_A, "agent-1", "ES256", "oauth-wag+jwt"])),
        5 => Value::Array(
            (0..g.int(0usize..=3))
                .map(|_| json_value(g, depth - 1))
                .collect(),
        ),
        _ => Value::Object(
            (0..g.int(0usize..=4))
                .map(|_| {
                    let name = *g.pick(&[
                        "alg", "typ", "kid", "crit", "iss", "sub", "aud", "exp", "iat", "nbf",
                        "jti", "tenant", "x",
                    ]);
                    (name.to_owned(), json_value(g, depth - 1))
                })
                .collect(),
        ),
    }
}

/// Valid mint input: an https issuer without query or fragment, non-empty
/// `sub` and `aud`, a ttl of 1 to 45 seconds, `now` from 1970 to 2100
/// (`mint` and `verify` add to it unchecked); the rest anything.
fn valid_params(g: &mut Source) -> MintParams {
    let host = *g.pick(&[
        "platform.example.com",
        "identity.anthropic.com",
        "Platform.Example.COM",
        "xn--bcher-kva.example",
        "127.0.0.1",
        "[::1]",
        "a",
    ]);
    let port = *g.pick(&["", "", ":443", ":8443"]);
    let path = *g.pick(&["", "", "/", "/agents", "/issuers/abc-1", "/a/b/", "/%41"]);
    let extra: Map<String, Value> = (0..g.int(0usize..=3))
        .map(|_| {
            let name = if g.bool() {
                *g.pick(&RESERVED)
            } else {
                *g.pick(&["agent_id", "workspace", "slack_channel_id"])
            };
            (name.to_owned(), json_value(g, 2))
        })
        .collect();
    MintParams {
        iss: format!("https://{host}{port}{path}"),
        sub: text(g, 1, 20),
        aud: if g.bool() { AS.into() } else { text(g, 1, 20) },
        now: g.int(0i64..=4_102_444_800),
        ttl: g.int(1..=MAX_MINT_TTL),
        scope: g.bool().then(|| text(g, 0, 20)),
        nickname: g.bool().then(|| text(g, 0, 100)),
        tenant: g.bool().then(|| text(g, 0, 10)),
        extra,
    }
}

/// A registration for exactly `params`' issuer and tenant, with its key.
fn registration_for(params: &MintParams, key: &SigningKey) -> IssuerRegistration {
    IssuerRegistration {
        issuer: params.iss.clone(),
        keys: jwks(&[key.public_jwk()]),
        tenant: params.tenant.clone(),
        require_typ: true,
    }
}

fn opts_for(params: &MintParams) -> VerifyOptions {
    opts(&params.aud, params.now, 60, 900)
}

#[derive(Clone, Debug)]
enum Change {
    /// Flip one bit of the decoded header, payload or signature.
    Flip { segment: usize, at: usize, bit: u8 },
    /// Set one claim to another value, keeping the signature.
    Replace { claim: &'static str, value: Value },
}

/// "Any single change is refused": a flipped bit anywhere, or a claim set
/// to another value without re-signing. Re-serialising the payload may
/// change its bytes even for the same value, so the oracle is the token:
/// accepted exactly when it is unchanged. A refusal uses nothing up.
#[test]
fn a_changed_grant_is_refused() {
    let cases = |g: &mut Source| {
        let change = if g.bool() {
            Change::Flip {
                segment: g.int(0usize..=2),
                at: g.int(0usize..=10_000),
                bit: g.int(0u8..=7),
            }
        } else {
            Change::Replace {
                claim: g.pick(&[
                    "iss", "sub", "aud", "exp", "iat", "nbf", "jti", "scope", "nickname", "tenant",
                    "agent_id",
                ]),
                value: json_value(g, 2),
            }
        };
        (valid_params(g), change)
    };
    check(
        &config("tamper"),
        cases,
        |(params, change): (MintParams, Change)| {
            let key = &keys()[0];
            let registrations = [registration_for(&params, key)];
            let opts = opts_for(&params);
            let grant = mint(key, params).unwrap();
            let mut segments: Vec<Vec<u8>> = grant
                .split('.')
                .map(|s| URL_SAFE_NO_PAD.decode(s).unwrap())
                .collect();
            match &change {
                Change::Flip { segment, at, bit } => {
                    let bytes = &mut segments[*segment];
                    let at = at % bytes.len();
                    bytes[at] ^= 1 << bit;
                }
                Change::Replace { claim, value } => {
                    let mut payload: Map<String, Value> =
                        serde_json::from_slice(&segments[1]).unwrap();
                    payload.insert((*claim).into(), value.clone());
                    segments[1] = serde_json::to_vec(&payload).unwrap();
                }
            }
            let tampered = segments
                .iter()
                .map(|s| b64(s))
                .collect::<Vec<_>>()
                .join(".");
            let seen = Seen::default();
            let result = run(&tampered, &registrations, &opts, &seen);
            assert_eq!(result.is_ok(), tampered == grant, "{change:?}: {result:?}");
            if tampered != grant {
                assert!(run(&grant, &registrations, &opts, &seen).is_ok());
            }
        },
    )
    .assert_passed();
}

/// One trusted-issuer registration, as the model sees it.
#[derive(Clone, Debug)]
struct Reg {
    issuer: &'static str,
    tenant: Option<&'static str>,
    require_typ: bool,
    /// `key_ops`, `use` and `alg` of the registered key's JWK.
    ops: Option<Vec<&'static str>>,
    usage: Option<&'static str>,
    alg: Option<&'static str>,
    /// The foreign key is listed too.
    foreign: bool,
}

impl Reg {
    fn build(&self) -> IssuerRegistration {
        let [key, foreign] = keys();
        let mut jwk = serde_json::to_value(key.public_jwk()).unwrap();
        let fields = jwk.as_object_mut().unwrap();
        for (name, value) in [
            ("key_ops", self.ops.as_ref().map(|ops| json!(ops))),
            ("use", self.usage.map(|u| json!(u))),
            ("alg", self.alg.map(|a| json!(a))),
        ] {
            match value {
                Some(value) => fields.insert(name.into(), value),
                None => fields.remove(name),
            };
        }
        let jwk: Jwk = serde_json::from_value(jwk).unwrap();
        let mut listed = vec![&jwk];
        if self.foreign {
            listed.push(foreign.public_jwk());
        }
        IssuerRegistration {
            issuer: self.issuer.into(),
            keys: jwks(&listed),
            tenant: self.tenant.map(Into::into),
            require_typ: self.require_typ,
        }
    }
}

/// A signed grant, as the model sees it.
#[derive(Clone, Debug)]
struct Grant {
    alg: &'static str,
    typ: Option<&'static str>,
    crit: Option<Vec<&'static str>>,
    kid: Option<String>,
    by_foreign: bool,
    iss: &'static str,
    tenant: Option<&'static str>,
    sub: &'static str,
    jti: String,
    aud: Value,
    exp: i64,
    iat: i64,
    nbf: Option<i64>,
    scope: Option<&'static str>,
    nickname: Option<&'static str>,
    extra: Option<(&'static str, Value)>,
}

impl Grant {
    fn sign(&self) -> String {
        let mut header = json!({"alg": self.alg});
        if let Some(typ) = self.typ {
            header["typ"] = json!(typ);
        }
        if let Some(crit) = &self.crit {
            header["crit"] = json!(crit);
        }
        if let Some(kid) = &self.kid {
            header["kid"] = json!(kid);
        }
        let mut payload = json!({
            "iss": self.iss, "sub": self.sub, "aud": self.aud, "exp": self.exp,
            "iat": self.iat, "jti": self.jti,
        });
        for (name, value) in [
            ("nbf", self.nbf.map(|v| json!(v))),
            ("scope", self.scope.map(|v| json!(v))),
            ("nickname", self.nickname.map(|v| json!(v))),
            ("tenant", self.tenant.map(|v| json!(v))),
        ] {
            if let Some(value) = value {
                payload[name] = value;
            }
        }
        if let Some((name, value)) = &self.extra {
            payload[*name] = value.clone();
        }
        sign(&keys()[usize::from(self.by_foreign)], &header, &payload)
    }

    /// The claims `verify` should hand back.
    fn claims(&self) -> Claims {
        Claims {
            iss: self.iss.into(),
            sub: self.sub.into(),
            aud: AS.into(),
            exp: self.exp,
            iat: self.iat,
            nbf: self.nbf,
            jti: self.jti.clone(),
            scope: self.scope.map(Into::into),
            nickname: self.nickname.map(Into::into),
            tenant: self.tenant.map(Into::into),
            extra: self
                .extra
                .iter()
                .map(|(name, value)| ((*name).to_owned(), value.clone()))
                .collect(),
        }
    }
}

#[derive(Clone, Debug)]
struct Model {
    registrations: Vec<Reg>,
    grant: Grant,
    leeway: i64,
    max_lifetime: i64,
}

/// The reference: which registration a grant is accepted under, if any.
/// Written from the draft and the docs, not from `verify`'s code.
fn accepted_by(m: &Model) -> Option<usize> {
    let g = &m.grant;
    let matching: Vec<usize> = (0..m.registrations.len())
        .filter(|&i| {
            let r = &m.registrations[i];
            r.issuer == g.iss && r.tenant.is_none_or(|t| Some(t) == g.tenant)
        })
        .collect();
    let [index] = matching[..] else {
        return None;
    };
    let r = &m.registrations[index];
    // RFC 7515 §4.1.9: case-insensitive, `application/` optional.
    let typ_ok = match g.typ.map(str::to_ascii_lowercase) {
        None => !r.require_typ,
        Some(typ) => {
            let bare = typ.strip_prefix("application/").unwrap_or(&typ);
            bare == "oauth-wag+jwt" || (bare == "jwt" && !r.require_typ)
        }
    };
    // An empty `crit` asks for no extension: nothing to refuse.
    let crit_ok = g.crit.as_ref().is_none_or(Vec::is_empty);
    let [key, foreign] = keys();
    let usable = r.ops.as_ref().is_none_or(|ops| ops.contains(&"verify"))
        && r.usage.is_none_or(|u| u == "sig")
        && r.alg.is_none_or(|a| a == "ES256");
    let key_ok = match g.kid.as_deref() {
        Some(kid) if kid == key.kid() => usable && !g.by_foreign,
        Some(kid) if kid == foreign.kid() => r.foreign && g.by_foreign,
        _ => false,
    };
    let aud_ok = match &g.aud {
        Value::String(aud) => aud == AS,
        Value::Array(list) => list.len() == 1 && list[0] == AS,
        _ => false,
    };
    let (now, leeway) = (i128::from(NOW), i128::from(m.leeway));
    let (exp, iat) = (i128::from(g.exp), i128::from(g.iat));
    let times = now < exp + leeway
        && g.nbf.is_none_or(|nbf| i128::from(nbf) <= now + leeway)
        && iat <= now + leeway
        && (1..=i128::from(m.max_lifetime)).contains(&(exp - iat));
    (typ_ok
        && crit_ok
        && g.alg == "ES256"
        && key_ok
        && !g.sub.is_empty()
        && !g.jti.is_empty()
        && aud_ok
        && times)
        .then_some(index)
}

fn weighted<T: Clone>(g: &mut Source, items: &[(u32, T)]) -> T {
    g.weighted(items).clone()
}

/// Each dimension is mostly valid, so a good share of grants is accepted
/// and every reason to refuse still comes up.
fn model(g: &mut Source) -> Model {
    let leeway = match g.int(0u8..=5) {
        0 => 0,
        1 => g.int(0..=120),
        _ => 60,
    };
    let max_lifetime = match g.int(0u8..=5) {
        0 => 45,
        1 => g.int(1..=1000),
        _ => 900,
    };
    let extreme = |g: &mut Source| *g.pick(&[i64::MIN, i64::MIN + 1, i64::MAX - 1, i64::MAX]);
    let mut iat = match g.int(0u8..=39) {
        0 => extreme(g),
        1 | 2 => NOW + leeway,
        3 | 4 => NOW + leeway + 1,
        5 => NOW + g.int(-2000..=2000),
        6..=12 => NOW - g.int(1..=30),
        _ => NOW,
    };
    let exp = match g.int(0u8..=39) {
        0 => extreme(g),
        // On the expiry boundary, with a lifetime that passes, so the
        // boundary alone decides.
        1..=3 => {
            let exp = NOW - leeway + g.int(-1..=1);
            iat = exp - g.int(1..=max_lifetime.min(45));
            exp
        }
        4 => iat.saturating_add(max_lifetime),
        5 | 6 => iat.saturating_add(max_lifetime + 1),
        7 => iat.saturating_add(g.int(-1..=0)),
        8 => iat.saturating_add(g.int(-100..=1000)),
        _ => iat.saturating_add(max_lifetime.min(45)),
    };
    let nbf = match g.int(0u8..=19) {
        0 => Some(NOW + leeway),
        1 => Some(NOW + leeway + 1),
        2 => Some(NOW - 10),
        3 => Some(extreme(g)),
        _ => None,
    };
    let by_foreign = g.bool_with(0.2);
    let kid = if g.bool_with(0.92) {
        Some(keys()[usize::from(by_foreign)].kid().to_owned())
    } else {
        weighted(
            g,
            &[
                (1, Some(keys()[usize::from(!by_foreign)].kid().to_owned())),
                (1, None),
                (1, Some("unknown".to_owned())),
            ],
        )
    };
    let aud = weighted(g, &[(20, AS), (1, "https://other.example.com"), (1, "")]);
    let aud = match g.int(0u8..=19) {
        0 => json!([]),
        1 => json!([aud, AS]),
        2 => json!([AS, aud]),
        3..=7 => json!([aud]),
        _ => json!(aud),
    };
    let grant = Grant {
        alg: weighted(
            g,
            &[
                (60, "ES256"),
                (1, "ES384"),
                (1, "HS256"),
                (1, "none"),
                (1, "RS256"),
            ],
        ),
        typ: weighted(
            g,
            &[
                (40, Some("oauth-wag+jwt")),
                (2, Some("application/oauth-wag+jwt")),
                (2, Some("OAuth-WAG+JWT")),
                (6, None),
                (3, Some("JWT")),
                (1, Some("jwt")),
                (1, Some("application/JWT")),
                (1, Some("WAG")),
                (1, Some("at+jwt")),
                (1, Some("application/")),
                (1, Some("")),
            ],
        ),
        crit: weighted(
            g,
            &[
                (30, None),
                (1, Some(vec![])),
                (1, Some(vec!["exp"])),
                (1, Some(vec!["b64"])),
            ],
        ),
        kid,
        by_foreign,
        iss: weighted(
            g,
            &[(10, ISS_A), (10, ISS_B), (1, "https://unknown.example.com")],
        ),
        tenant: weighted(g, &[(4, None), (3, Some("org_1")), (2, Some("org_2"))]),
        sub: weighted(g, &[(30, "agent-1"), (1, "")]),
        jti: if g.bool_with(0.97) {
            format!("j-{}", g.int(0u32..=u32::MAX))
        } else {
            String::new()
        },
        aud,
        exp,
        iat,
        nbf,
        scope: weighted(
            g,
            &[(1, None), (1, Some("mcp tickets:read")), (1, Some(""))],
        ),
        nickname: weighted(g, &[(1, None), (1, Some("Ticket triage"))]),
        extra: weighted(
            g,
            &[
                (2, None),
                (1, Some(("workspace", json!("wrk_1")))),
                (1, Some(("agent_id", json!({"a": [1, null, 2.5]})))),
            ],
        ),
    };
    // Mostly one registration for the grant's issuer and tenant, sometimes
    // none, a mismatch or a second match beside it.
    let registrations = (0..weighted(g, &[(1, 0usize), (12, 1), (3, 2), (1, 3)]))
        .map(|i| Reg {
            issuer: if g.bool_with(if i == 0 { 0.95 } else { 0.3 }) {
                grant.iss
            } else {
                g.pick(&[ISS_A, ISS_B])
            },
            tenant: if i == 0 && g.bool_with(0.95) {
                *g.pick(&[None, grant.tenant])
            } else {
                *g.pick(&[None, Some("org_1"), Some("org_2")])
            },
            require_typ: g.bool(),
            ops: weighted(
                g,
                &[
                    (10, None),
                    (3, Some(vec!["verify"])),
                    (1, Some(vec!["sign"])),
                    (1, Some(vec!["sign", "verify"])),
                ],
            ),
            usage: weighted(g, &[(3, None), (10, Some("sig")), (1, Some("enc"))]),
            alg: weighted(g, &[(3, None), (10, Some("ES256")), (1, Some("ES384"))]),
            foreign: g.bool_with(0.7),
        })
        .collect();
    Model {
        registrations,
        grant,
        leeway,
        max_lifetime,
    }
}

/// `verify` accepts exactly what the reference accepts, under the same
/// registration, hands back the claims as signed, and refuses the same
/// grant a second time as `Replayed`.
#[test]
fn verify_accepts_exactly_what_the_model_accepts() {
    check(&config("model"), model, |m: Model| {
        let registrations: Vec<IssuerRegistration> =
            m.registrations.iter().map(Reg::build).collect();
        let opts = opts(AS, NOW, m.leeway, m.max_lifetime);
        let assertion = m.grant.sign();
        let seen = Seen::default();
        let result = run(&assertion, &registrations, &opts, &seen);
        label(match &result {
            Ok(_) => "accepted".to_owned(),
            Err(e) => format!("{e:?}"),
        });
        match (result, accepted_by(&m)) {
            (Ok(grant), Some(index)) => {
                assert_eq!(grant.registration, index);
                assert_eq!(grant.claims, m.grant.claims());
                assert_eq!(
                    run(&assertion, &registrations, &opts, &seen),
                    Err(Error::Replayed)
                );
            }
            (Err(_), None) => {}
            (result, expected) => panic!("verify gave {result:?}, the model {expected:?}"),
        }
    })
    .assert_passed();
}

#[derive(Clone, Debug)]
enum Junk {
    Text(String),
    /// Three base64url segments of any JSON and bytes.
    Shaped(Value, Value, Vec<u8>),
    /// Any payload under a header that gets as far as the signature check,
    /// signed with the registered key.
    Signed(Option<&'static str>, Value),
}

/// Arbitrary strings and JWT-shaped junk never panic `verify`.
#[test]
fn junk_never_panics() {
    let cases = |g: &mut Source| match g.int(0u8..=3) {
        0 => Junk::Text(g.draw(&ephyra::gens::string())),
        1 => Junk::Text(
            (0..g.int(0usize..=60))
                .map(|_| *g.pick(&['.', 'e', 'y', 'J', 'a', '-', '_', '=', '+', '/', 'ü', ' ']))
                .collect(),
        ),
        2 => Junk::Shaped(
            json_value(g, 3),
            json_value(g, 3),
            (0..g.int(0usize..=70)).map(|_| g.int(0u8..=255)).collect(),
        ),
        _ => {
            let mut payload = json_value(g, 3);
            if let Some(fields) = payload.as_object_mut()
                && g.bool_with(0.8)
            {
                fields.insert("iss".into(), json!(ISS_A));
            }
            Junk::Signed(
                *g.pick(&[None, Some("oauth-wag+jwt"), Some("JWT")]),
                payload,
            )
        }
    };
    let key = &keys()[0];
    let registrations = [IssuerRegistration {
        issuer: ISS_A.into(),
        keys: jwks(&[key.public_jwk()]),
        tenant: None,
        require_typ: false,
    }];
    check(&config("no_panic"), cases, |junk: Junk| {
        let assertion = match junk {
            Junk::Text(text) => text,
            Junk::Shaped(header, payload, signature) => format!(
                "{}.{}.{}",
                b64(&serde_json::to_vec(&header).unwrap()),
                b64(&serde_json::to_vec(&payload).unwrap()),
                b64(&signature)
            ),
            Junk::Signed(typ, payload) => {
                let mut header = json!({"alg": "ES256", "kid": key.kid()});
                if let Some(typ) = typ {
                    header["typ"] = json!(typ);
                }
                sign(key, &header, &payload)
            }
        };
        let _ = run(
            &assertion,
            &registrations,
            &opts(AS, NOW, 60, 900),
            &Seen::default(),
        );
    })
    .assert_passed();
}

/// Every valid `MintParams` mints a grant that verifies with matching
/// options and gives back what was minted: `nickname` cut to 64 characters,
/// reserved names dropped from `extra`.
#[test]
fn a_valid_mint_verifies() {
    check(&config("round_trip"), valid_params, |params: MintParams| {
        let key = &keys()[0];
        let registrations = [registration_for(&params, key)];
        let opts = opts_for(&params);
        let grant = mint(key, params.clone()).unwrap();
        let verified = run(&grant, &registrations, &opts, &Seen::default()).unwrap();
        assert_eq!(verified.registration, 0);
        let claims = verified.claims;
        assert!(!claims.jti.is_empty());
        let mut extra = params.extra.clone();
        extra.retain(|name, _| !RESERVED.contains(&name.as_str()));
        let expected = Claims {
            iss: params.iss,
            sub: params.sub,
            aud: params.aud,
            exp: params.now + params.ttl,
            iat: params.now,
            nbf: None,
            jti: claims.jti.clone(),
            scope: params.scope,
            nickname: params
                .nickname
                .map(|n| n.chars().take(MAX_NICKNAME).collect()),
            tenant: params.tenant,
            extra,
        };
        assert_eq!(claims, expected);
    })
    .assert_passed();
}

/// Every invalid `iss`, `sub`, `aud` or `ttl` is refused by `mint`.
#[test]
fn an_invalid_mint_is_refused() {
    let cases = |g: &mut Source| {
        let mut params = valid_params(g);
        match g.int(0u8..=3) {
            0 => {
                params.iss = (*g.pick(&[
                    "",
                    "http://platform.example.com",
                    "HTTP://platform.example.com",
                    "HTTPS://platform.example.com",
                    "https:\\\\platform.example.com",
                    "ftp://platform.example.com",
                    "platform.example.com",
                    "https://",
                    "https:///platform.example.com",
                    "https:platform.example.com",
                    "https:/platform.example.com",
                    "https://platform.example.com?x=1",
                    "https://platform.example.com/agents?",
                    "https://platform.example.com#",
                    "https://platform.example.com/a#f",
                    "https://platform.example.com:99999",
                    "https://plat form.example.com",
                    " https://platform.example.com",
                    "https://platform.example.com/ ",
                    "https://platform.example.com/\tagents",
                    "https://platform.example.com/\nagents",
                    "https://platform.\rexample.com",
                ]))
                .to_owned();
            }
            1 => params.sub = String::new(),
            2 => params.aud = String::new(),
            _ => {
                let (long, short) = (g.int(MAX_MINT_TTL + 1..=i64::MAX), g.int(i64::MIN..=0));
                params.ttl = *g.pick(&[0, -1, MAX_MINT_TTL + 1, i64::MIN, i64::MAX, long, short])
            }
        }
        params
    };
    check(&config("mint_refuses"), cases, |params: MintParams| {
        let minted = mint(&keys()[0], params.clone());
        assert!(minted.is_err(), "{params:?} minted");
    })
    .assert_passed();
}

/// A key loaded from its PKCS#8 bytes has the same `kid`, and grants signed
/// by either copy verify against the other's public key.
#[test]
fn a_key_survives_pkcs8() {
    check(&config("pkcs8"), valid_params, |params: MintParams| {
        let key = SigningKey::generate().unwrap();
        let loaded = SigningKey::from_pkcs8(key.to_pkcs8()).unwrap();
        assert_eq!(loaded.kid(), key.kid());
        assert_eq!(loaded.public_jwk(), key.public_jwk());
        let opts = opts_for(&params);
        for (signer, checker) in [(&key, &loaded), (&loaded, &key)] {
            let registrations = [registration_for(&params, checker)];
            let grant = mint(signer, params.clone()).unwrap();
            assert!(run(&grant, &registrations, &opts, &Seen::default()).is_ok());
        }
    })
    .assert_passed();
}
