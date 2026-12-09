//! Properties of the `WWW-Authenticate` parser (feature `wag`): it returns
//! the `resource_metadata` of the `Bearer` challenge exactly as sent,
//! whatever other challenges, whitespace, quoting and decoys surround it,
//! and nothing when the Bearer challenge has none. It never panics.

#![cfg(feature = "wag")]

use ephyra::prelude::*;
use ephyra::{Config, check};
use oxidt_mcp_client::wag::resource_metadata;

fn config(name: &str) -> Config {
    Config::default().name(name)
}

/// Optional whitespace (RFC 9110 OWS and BWS).
fn ows(g: &mut Source) -> &'static str {
    g.pick(&["", "", " ", "  ", "\t", " \t"])
}

/// `value` as an RFC 9110 quoted-string: `"` and `\` escaped, any other
/// character sometimes escaped too (a quoted-pair may escape anything).
fn quote(g: &mut Source, value: &str) -> String {
    let mut quoted = String::from('"');
    for c in value.chars() {
        if c == '"' || c == '\\' || g.bool_with(0.1) {
            quoted.push('\\');
        }
        quoted.push(c);
    }
    quoted.push('"');
    quoted
}

/// A value that may also go unquoted: no comma, whitespace, quote or
/// backslash. Servers send URLs that way.
fn bare(value: &str) -> bool {
    !value.contains([',', ' ', '\t', '"', '\\'])
}

fn value(g: &mut Source, value: &str) -> String {
    if bare(value) && !value.is_empty() && g.bool() {
        value.to_owned()
    } else {
        quote(g, value)
    }
}

/// `name = value`, with optional whitespace around the `=`.
fn param(g: &mut Source, name: &str, val: &str) -> String {
    let (before, after) = (ows(g), ows(g));
    format!("{name}{before}={after}{}", value(g, val))
}

/// Elements joined by a comma with optional whitespace around it, and now
/// and then an empty list element (RFC 9110 §5.6.1).
fn list(g: &mut Source, items: Vec<String>) -> String {
    let mut out = String::new();
    for (i, item) in items.into_iter().enumerate() {
        if i > 0 {
            out.push_str(ows(g));
            out.push(',');
            if g.bool_with(0.1) {
                out.push_str(ows(g));
                out.push(',');
            }
            out.push_str(ows(g));
        }
        out.push_str(&item);
    }
    out
}

/// What a decoy may say: the real parameter's text inside another value.
const DECOY_VALUES: [&str; 7] = [
    r#"resource_metadata="https://evil.example.com""#,
    "a, resource_metadata=https://evil.example.com",
    "resource_metadata=https://evil.example.com",
    "mcp tickets:read",
    "invalid_token",
    r#"\"#,
    "",
];

/// A challenge other than Bearer: no credentials, a token68, or
/// parameters, any of which may be named `resource_metadata`.
fn other(g: &mut Source) -> String {
    let scheme = *g.pick(&["Basic", "Negotiate", "DPoP", "Digest", "NewAuth", "Bearerx"]);
    match g.int(0u8..=2) {
        0 => scheme.to_owned(),
        1 => {
            let mut token68: String = (0..g.int(1usize..=12))
                .map(|_| *g.pick(&['a', 'Z', '0', '-', '.', '_', '~', '+', '/']))
                .collect();
            if token68.eq_ignore_ascii_case("bearer") {
                token68.push('0');
            }
            token68.push_str(&"=".repeat(g.int(0usize..=2)));
            format!("{scheme} {token68}")
        }
        _ => {
            let params = (0..g.int(1usize..=3))
                .map(|_| {
                    let name =
                        *g.pick(&["realm", "charset", "resource_metadata", "Resource_Metadata"]);
                    let val = *g.pick(&DECOY_VALUES);
                    param(g, name, val)
                })
                .collect();
            format!("{scheme}{}{}", *g.pick(&[" ", "  "]), list(g, params))
        }
    }
}

/// Where the metadata is: URLs that can go bare, and ones that must be
/// quoted.
fn url(g: &mut Source) -> String {
    let tail = *g.pick(&[
        "", "", "/mcp", "?x=1", "/a,b", "/a b", r#"/"q""#, r"/\x", "/=", "/é",
    ]);
    format!("https://as.example.com/.well-known/oauth-protected-resource{tail}")
}

/// A `WWW-Authenticate` value and the `resource_metadata` it carries.
fn header(g: &mut Source) -> (String, Option<String>) {
    let mut challenges: Vec<String> = (0..g.int(0usize..=3)).map(|_| other(g)).collect();
    let mut expected = None;
    if g.bool_with(0.85) {
        let mut params: Vec<String> = (0..g.int(0usize..=3))
            .map(|_| {
                let name = *g.pick(&[
                    "realm",
                    "scope",
                    "error",
                    "error_description",
                    "xresource_metadata",
                    "resource_metadata_x",
                    "resource-metadata",
                ]);
                let val = *g.pick(&DECOY_VALUES);
                param(g, name, val)
            })
            .collect();
        if g.bool_with(0.8) {
            let real = url(g);
            let name = *g.pick(&[
                "resource_metadata",
                "Resource_Metadata",
                "RESOURCE_METADATA",
            ]);
            let at = g.int(0..=params.len());
            params.insert(at, param(g, name, &real));
            expected = Some(real);
        }
        let scheme = *g.pick(&["Bearer", "bearer", "BEARER"]);
        challenges.push(if params.is_empty() {
            scheme.to_owned()
        } else {
            format!("{scheme}{}{}", *g.pick(&[" ", "  "]), list(g, params))
        });
    }
    for _ in 0..g.int(0usize..=2) {
        challenges.push(other(g));
    }
    let header = format!("{}{}{}", ows(g), list(g, challenges), ows(g));
    (header, expected)
}

/// The Bearer challenge's `resource_metadata`, exactly as sent, or `None`
/// when it has none: never a decoy's.
#[test]
fn the_bearer_resource_metadata_is_found_exactly() {
    check(
        &config("challenge"),
        header,
        |(header, expected): (String, Option<String>)| {
            assert_eq!(resource_metadata(&header), expected, "{header}");
        },
    )
    .assert_passed();
}

/// Any string, and any mix of the characters the parser cares about, never
/// panics it.
#[test]
fn the_parser_never_panics() {
    let cases = |g: &mut Source| {
        if g.bool() {
            g.draw(&ephyra::gens::string())
        } else {
            (0..g.int(0usize..=60))
                .map(|_| {
                    *g.pick(&[
                        "Bearer",
                        "resource_metadata",
                        "=",
                        "\"",
                        "\\",
                        ",",
                        " ",
                        "\t",
                        "a",
                        "é",
                        "/",
                    ])
                })
                .collect()
        }
    };
    check(&config("no_panic"), cases, |header: String| {
        let _ = resource_metadata(&header);
    })
    .assert_passed();
}
