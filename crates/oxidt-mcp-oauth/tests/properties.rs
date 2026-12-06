//! Properties of the OAuth boundary: an authorization code only ever goes to
//! a callback on the allowlist, comes back to it with its parameters intact,
//! a real client's PKCE challenge is never refused, and scopes are granted
//! exactly as asked.

use ephyra::prelude::*;
use ephyra::{Config, check};
use oxidt_crypto::pkce_s256_challenge;
use oxidt_mcp_oauth::authorize::{self, redirect_url};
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

/// A client's S256 challenge of any verifier is never refused.
#[test]
fn a_real_challenge_is_never_refused() {
    let cases = |g: &mut Source| state(g);
    check(&config("challenge"), cases, |verifier: String| {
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
        assert!(validated.is_ok(), "{validated:?}");
    })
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
