//! Properties of the OAuth boundary: an authorization code only ever goes to
//! a callback on the allowlist, comes back to it with its parameters intact,
//! a real client's PKCE challenge is never refused and only its verifier
//! redeems the code, and scopes are granted
//! exactly as asked. With `wag`, a grant's access token is for one of the
//! server's resources and never for more scope than the grant and the
//! server allow.

use ephyra::prelude::*;
use ephyra::{Config, check};
use oxidt_crypto::pkce_s256_challenge;
use oxidt_mcp_oauth::authorize::{self, redirect_url};
use oxidt_mcp_oauth::token::{AuthorizationCodeGrant, StoredCode, verify_code_exchange};
use oxidt_mcp_oauth::{Allowlist, LoopbackHttp, Scopes, Url};

const CLAUDE_AI: &str = "https://claude.ai/api/mcp/auth_callback";
const NATIVE: &str = "com.oxidt.smiet://oauth/callback";

fn allowlist(g: &mut Source) -> Allowlist {
    let loopback = match g.int(0u8..=2) {
        0 => LoopbackHttp::Never,
        1 => LoopbackHttp::AnyPath,
        _ => LoopbackHttp::Path("/callback".into()),
    };
    let list = Allowlist::claude()
        .with_exact(NATIVE)
        .with_loopback_http(loopback);
    if g.bool() { list.with_chatgpt() } else { list }
}

/// Callbacks and their lookalikes: other hosts that start or end like an
/// allowed one, userinfo, other spellings of loopback, ports, dot segments.
fn uri(g: &mut Source) -> String {
    let scheme = *g.pick(&[
        "http://",
        "https://",
        "HTTP://",
        "com.oxidt.smiet://",
        "javascript:",
    ]);
    let userinfo = *g.pick(&["", "", "", "evil.com@", "localhost@", "a:b@"]);
    let host = *g.pick(&[
        "localhost",
        "127.0.0.1",
        "[::1]",
        "LOCALHOST",
        "localhost.",
        "localhost.evil.com",
        "127.0.0.1.nip.io",
        "127.1",
        "0x7f.0.0.1",
        "[::ffff:127.0.0.1]",
        "chatgpt.com",
        "chatgpt.com.evil.com",
        "evilchatgpt.com",
        "claude.ai",
        "oauth",
        "evil.com",
    ]);
    let port = *g.pick(&["", "", ":4151", ":443", ":80", ":"]);
    let path = *g.pick(&[
        "",
        "/",
        "/callback",
        "/callback/",
        "/api/mcp/auth_callback",
        "/connector/oauth/abc-1",
        "/connector/oauth/",
        "/connector/oauth/a/../../evil",
        "/connector/oauth/a%2F..",
        "/connector_platform_oauth_redirect",
        "/x/../callback",
        "/%63allback",
    ]);
    let tail = *g.pick(&["", "", "", "?x=1", "#f", "#@evil.com", "\\@evil.com"]);
    if g.bool_with(0.15) {
        return (*g.pick(&[
            CLAUDE_AI,
            NATIVE,
            "https://chatgpt.com/connector_platform_oauth_redirect",
        ]))
        .to_string();
    }
    format!("{scheme}{userinfo}{host}{port}{path}{tail}")
}

fn config(name: &str) -> Config {
    Config::default().name(name).tests(20_000)
}

/// The host a browser sent to `uri` would reach.
fn host(uri: &str) -> Option<String> {
    Url::parse(uri).ok()?.host_str().map(str::to_owned)
}

/// "an authorization code is only ever delivered to a callback on it": an
/// allowed callback is a verbatim entry, ChatGPT's https callback, or http
/// on a loopback host, and the code's redirect goes to that same host.
#[test]
fn a_code_goes_only_to_an_allowed_host() {
    let cases = |g: &mut Source| (allowlist(g), uri(g));
    check(
        &config("allowed"),
        cases,
        |(list, uri): (Allowlist, String)| {
            if !list.redirect_uri_allowed(&uri) {
                return;
            }
            let url = Url::parse(&uri).unwrap();
            let verbatim = list.exact.contains(&uri);
            let reached = (url.scheme(), url.host_str());
            assert!(
                verbatim
                    || matches!(reached, ("https", Some("chatgpt.com"))) && list.chatgpt
                    || matches!(reached, ("http", Some("localhost" | "127.0.0.1" | "[::1]")))
                        && list.loopback_http != LoopbackHttp::Never,
                "{uri} reaches {reached:?}"
            );
            assert!(
                url.username().is_empty() && url.password().is_none(),
                "{uri}"
            );
            let back = redirect_url(&uri, &[("code", "c"), ("state", "s")]).unwrap();
            assert_eq!(back.host_str().map(str::to_owned), host(&uri), "{uri}");
            assert_eq!(back.scheme(), url.scheme());
            assert_eq!(back.fragment(), None, "{uri} -> {back}");
        },
    )
    .assert_passed();
}

fn state(g: &mut Source) -> String {
    (0..g.int(0usize..=20))
        .map(|_| *g.pick(&['a', '&', '=', '#', '?', '+', '%', ' ', 'ü', '/']))
        .collect()
}

/// The code and state come back to the callback as sent, whatever the state
/// holds.
#[test]
fn the_state_comes_back_as_sent() {
    let cases = |g: &mut Source| {
        (
            *g.pick(&[CLAUDE_AI, NATIVE, "http://127.0.0.1:4151/callback"]),
            state(g),
        )
    };
    check(&config("state"), cases, |(uri, sent): (&str, String)| {
        let back = redirect_url(uri, &[("code", "c1"), ("state", &sent)]).unwrap();
        let pairs: Vec<(String, String)> = back.query_pairs().into_owned().collect();
        assert_eq!(
            pairs,
            [("code".into(), "c1".into()), ("state".into(), sent.clone())]
        );
        assert_eq!(back.fragment(), None);
    })
    .assert_passed();
}

/// An RFC 7636 verifier: 43 to 128 unreserved characters.
fn verifier(g: &mut Source) -> String {
    const UNRESERVED: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";
    (0..g.int(43usize..=128))
        .map(|_| *g.pick(UNRESERVED) as char)
        .collect()
}

/// A client's S256 challenge of any valid verifier is never refused at
/// authorize, and that verifier — and only it — redeems the code.
#[test]
fn a_real_challenge_is_never_refused() {
    let cases = |g: &mut Source| (verifier(g), g.int(0usize..=127));
    check(
        &config("challenge"),
        cases,
        |(verifier, at): (String, usize)| {
            let request = authorize::Request {
                response_type: "code".into(),
                client_id: "c".into(),
                redirect_uri: CLAUDE_AI.into(),
                code_challenge: pkce_s256_challenge(&verifier),
                code_challenge_method: "S256".into(),
                ..Default::default()
            };
            let scopes = Scopes {
                required: vec!["mcp".into()],
                optional: vec![],
            };
            let validated = authorize::validate(
                &request,
                &[CLAUDE_AI.into()],
                &Allowlist::claude(),
                &scopes,
                None,
            );
            let validated = validated.unwrap_or_else(|e| panic!("{e:?}"));

            let stored = StoredCode {
                client_id: validated.client_id,
                redirect_uri: validated.redirect_uri,
                code_challenge: validated.code_challenge,
                resource: validated.resource,
                expires_at: 1,
            };
            let exchange = |code_verifier: String| {
                let grant = AuthorizationCodeGrant {
                    code: "code".into(),
                    redirect_uri: CLAUDE_AI.into(),
                    client_id: "c".into(),
                    code_verifier,
                    resource: None,
                };
                verify_code_exchange(&grant, &stored, 0)
            };
            assert_eq!(exchange(verifier.clone()), Ok(()));

            // Any one character changed: the code is refused.
            let mut other = verifier.into_bytes();
            let i = at % other.len();
            other[i] = if other[i] == b'A' { b'B' } else { b'A' };
            let other = String::from_utf8(other).unwrap();
            assert_eq!(exchange(other).unwrap_err().error, "invalid_grant");
        },
    )
    .assert_passed();
}

/// "Returns its scopes in request order, duplicates removed"; every
/// required scope present, nothing unsupported.
#[test]
fn scopes_are_granted_exactly_as_asked() {
    const KNOWN: [&str; 5] = ["tasks:write", "offline_access", "admin", "Tasks:write", ""];
    let cases = |g: &mut Source| {
        let words: Vec<&str> = (0..g.int(0usize..=5)).map(|_| *g.pick(&KNOWN)).collect();
        let gap = *g.pick(&[" ", "  ", "\t", "\n"]);
        words.join(gap)
    };
    let scopes = Scopes {
        required: vec!["tasks:write".into()],
        optional: vec!["offline_access".into()],
    };
    check(&config("scopes"), cases, |asked: String| {
        let words: Vec<&str> = asked.split_whitespace().collect();
        let mut expected: Vec<String> = Vec::new();
        for w in &words {
            if !expected.iter().any(|e| e == w) {
                expected.push((*w).into());
            }
        }
        let valid = words
            .iter()
            .all(|w| ["tasks:write", "offline_access"].contains(w))
            && words.contains(&"tasks:write");
        match scopes.validate_scope(&asked) {
            Ok(granted) => {
                assert!(valid, "{asked:?}");
                assert_eq!(granted, expected);
            }
            Err(_) => assert!(!valid, "{asked:?}"),
        }
    })
    .assert_passed();
}

#[cfg(feature = "wag")]
mod wag {
    use std::sync::OnceLock;
    use std::task::{Context, Poll, Waker};

    use ephyra::prelude::*;
    use ephyra::{Config, check};
    use oxidt_mcp_oauth::Scopes;
    use oxidt_mcp_oauth::wag::{Refused, Request, exchange};
    use oxidt_wag::{
        DEFAULT_LEEWAY, DEFAULT_MAX_LIFETIME, GRANT_TYPE_JWT_BEARER, IssuerRegistration,
        MemoryReplayGuard, MintParams, SigningKey, VerifyOptions, jwks, mint,
    };

    const AS: &str = "https://as.example.com";
    const ISSUER: &str = "https://platform.example.com/agents";
    const NOW: i64 = 1_796_745_600;
    const RESOURCES: [&str; 4] = [
        "https://as.example.com/mcp",
        "https://as.example.com/mcp2",
        "https://as.example.com/other",
        "https://evil.example.com/mcp",
    ];

    /// The memory guard is always ready: no runtime needed.
    fn block_on<F: Future>(future: F) -> F::Output {
        match std::pin::pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(output) => output,
            Poll::Pending => panic!("the replay guard never waits"),
        }
    }

    fn key() -> &'static SigningKey {
        static KEY: OnceLock<SigningKey> = OnceLock::new();
        KEY.get_or_init(|| SigningKey::generate().unwrap())
    }

    /// A few words from a small pool, so they often line up.
    fn words(g: &mut Source) -> String {
        let words: Vec<&str> = (0..g.int(0usize..=3))
            .map(|_| *g.pick(&["mcp", "tickets:read", "admin"]))
            .collect();
        words.join(g.pick(&[" ", "  "]))
    }

    fn some_of(g: &mut Source, pool: &[&str]) -> Vec<String> {
        pool.iter()
            .filter(|_| g.bool())
            .map(|s| (*s).to_owned())
            .collect()
    }

    #[derive(Clone, Debug)]
    struct Case {
        claim_scope: Option<String>,
        request: Request,
        scopes: Scopes,
        resources: Vec<&'static str>,
    }

    fn case(g: &mut Source) -> Case {
        let n = *g.weighted(&[(1, 0usize), (6, 1), (3, 2), (1, 3)]);
        let resources: Vec<&str> = RESOURCES[..3]
            .iter()
            .copied()
            .skip(g.int(0..=3 - n))
            .take(n)
            .collect();
        let resource = match g.int(0u8..=9) {
            0..=2 => None,
            3 => Some(*g.pick(&RESOURCES)),
            _ if resources.is_empty() => Some(*g.pick(&RESOURCES)),
            _ => Some(*g.pick(&resources)),
        };
        let claim_scope = g.bool_with(0.6).then(|| words(g));
        let request = Request {
            grant_type: GRANT_TYPE_JWT_BEARER.into(),
            assertion: String::new(),
            resource: resource.map(Into::into),
            scope: g.bool_with(0.5).then(|| words(g)),
        };
        let scopes = Scopes {
            required: if g.bool_with(0.8) {
                vec!["mcp".into()]
            } else {
                some_of(g, &["mcp", "tickets:read"])
            },
            optional: some_of(g, &["tickets:read", "admin"]),
        };
        Case {
            claim_scope,
            request,
            scopes,
            resources,
        }
    }

    /// A request `resource` not among the server's is `invalid_target`, as
    /// is a missing one unless there is exactly one, which it then means.
    /// On success the scope granted is within the grant's `scope` claim
    /// (when it has one) and within the server's scopes.
    #[test]
    fn a_wag_token_stays_within_its_resource_and_scopes() {
        let registrations = [IssuerRegistration {
            issuer: ISSUER.into(),
            keys: jwks(&[key().public_jwk()]),
            tenant: None,
            require_typ: true,
        }];
        let opts = VerifyOptions {
            expected_aud: AS.into(),
            now: NOW,
            leeway: DEFAULT_LEEWAY,
            max_lifetime: DEFAULT_MAX_LIFETIME,
        };
        check(&Config::default().name("wag_exchange"), case, |c: Case| {
            let params = MintParams {
                iss: ISSUER.into(),
                sub: "agent-1".into(),
                aud: AS.into(),
                now: NOW,
                ttl: 45,
                scope: c.claim_scope.clone(),
                ..Default::default()
            };
            let mut request = c.request.clone();
            request.assertion = mint(key(), params).unwrap();
            let result = block_on(exchange(
                &request,
                &c.resources,
                &c.scopes,
                &registrations,
                &opts,
                &MemoryReplayGuard::default(),
            ));
            label(match &result {
                Ok(_) => "accepted",
                Err(Refused::Request(e)) => e.error,
                Err(Refused::Grant(_)) => "grant",
            });
            let target = match request.resource.as_deref() {
                Some(asked) => c.resources.contains(&asked).then_some(asked),
                None => match c.resources[..] {
                    [only] => Some(only),
                    _ => None,
                },
            };
            let Some(target) = target else {
                assert!(
                    matches!(&result, Err(Refused::Request(e)) if e.error == "invalid_target"),
                    "{result:?}"
                );
                return;
            };
            let Ok(accepted) = result else {
                return;
            };
            assert_eq!(accepted.resource, target);
            let allowed: Vec<&String> =
                c.scopes.required.iter().chain(&c.scopes.optional).collect();
            for granted in &accepted.scope {
                assert!(allowed.contains(&granted), "{granted} is not the server's");
                if let Some(claim) = &c.claim_scope {
                    assert!(
                        claim.split_whitespace().any(|s| s == granted),
                        "{granted} is not in the grant's {claim:?}"
                    );
                }
            }
        })
        .assert_passed();
    }
}
