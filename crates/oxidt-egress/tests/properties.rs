//! Properties of the SSRF guard: every address its docs list is refused and
//! no other, however the URL writes it, and only https without userinfo is
//! ever let through.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ephyra::prelude::*;
use ephyra::{Config, check};
use oxidt_egress::{UrlPolicy, check_url, guard_host, is_forbidden, next_hop};
use url::Url;

/// The IPv4 networks `is_forbidden`'s docs name, as (first address, prefix).
const V4: [([u8; 4], u8); 14] = [
    ([0, 0, 0, 0], 8),
    ([10, 0, 0, 0], 8),
    ([100, 64, 0, 0], 10),
    ([127, 0, 0, 0], 8),
    ([169, 254, 0, 0], 16),
    ([172, 16, 0, 0], 12),
    ([192, 0, 0, 0], 24),
    ([192, 0, 2, 0], 24),
    ([192, 88, 99, 0], 24),
    ([192, 168, 0, 0], 16),
    ([198, 18, 0, 0], 15),
    ([198, 51, 100, 0], 24),
    ([203, 0, 113, 0], 24),
    ([224, 0, 0, 0], 3),
];

/// The IPv6 networks inside global unicast `2000::/3` the docs still refuse.
const V6: [(u128, u8); 4] = [
    (0x2001 << 112, 23),
    (0x2001_0db8 << 96, 32),
    (0x3fff << 112, 20),
    (0x2002 << 112, 16),
];

fn within(ip: u128, first: u128, prefix: u8, bits: u8) -> bool {
    let shift = bits - prefix;
    (ip >> shift) == (first >> shift)
}

/// The docs, read as a table: an IPv4 address in a listed network; an IPv6
/// one outside `2000::/3` or in a listed network; IPv4-mapped and NAT64
/// `64:ff9b::/96` judged as the IPv4 address they carry.
fn model(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let ip = u32::from(v4) as u128;
            V4.iter()
                .any(|(first, prefix)| within(ip, u32::from_be_bytes(*first) as u128, *prefix, 32))
        }
        IpAddr::V6(v6) => {
            let ip = u128::from(v6);
            let carried = Ipv4Addr::from(ip as u32);
            if within(ip, 0xffff << 32, 96, 128) || within(ip, 0x64_ff9b << 96, 96, 128) {
                return model(carried.into());
            }
            !within(ip, 1 << 125, 3, 128)
                || V6
                    .iter()
                    .any(|(first, prefix)| within(ip, *first, *prefix, 128))
        }
    }
}

/// An address at or next to an edge of a listed network, or anywhere.
fn v4(g: &mut Source) -> Ipv4Addr {
    let base = if g.bool_with(0.8) {
        let (first, prefix) = *g.pick(&V4);
        let first = u32::from_be_bytes(first);
        let last = first | (u32::MAX >> prefix);
        match g.int(0u8..=4) {
            0 => first.wrapping_sub(1),
            1 => first,
            2 => last,
            3 => last.wrapping_add(1),
            _ => first | (g.int(0u32..=u32::MAX) & (u32::MAX >> prefix)),
        }
    } else {
        g.int(0u32..=u32::MAX)
    };
    Ipv4Addr::from(base)
}

fn v6(g: &mut Source) -> Ipv6Addr {
    let carried = u32::from(v4(g)) as u128;
    let ip = match g.int(0u8..=6) {
        0 => (0xffff << 32) | carried,
        1 => (0x64_ff9b << 96) | carried,
        2 => (0x2002 << 112) | (carried << 80) | g.int(0u64..=u64::MAX) as u128,
        3 => carried,
        4 => {
            let (first, prefix) = *g.pick(&V6);
            let last = first | (u128::MAX >> prefix);
            *g.pick(&[first.wrapping_sub(1), first, last, last.wrapping_add(1)])
        }
        5 => *g.pick(&[(1 << 125) - 1, 1 << 125, (2 << 125) - 1, 2 << 125]),
        _ => ((g.int(0u64..=u64::MAX) as u128) << 64) | g.int(0u64..=u64::MAX) as u128,
    };
    Ipv6Addr::from(ip)
}

fn ip(g: &mut Source) -> IpAddr {
    if g.bool() { v4(g).into() } else { v6(g).into() }
}

fn config(name: &str) -> Config {
    Config::default().name(name).tests(20_000)
}

#[test]
fn an_address_is_forbidden_exactly_when_its_docs_say_so() {
    check(&config("forbidden"), ip, |ip: IpAddr| {
        assert_eq!(is_forbidden(ip), model(ip), "{ip}");
    })
    .assert_passed();
}

/// How a URL may write an IPv4 host: dotted, one number, hex or octal
/// parts, the short forms, a trailing dot.
fn written(g: &mut Source, ip: Ipv4Addr) -> String {
    let n = u32::from(ip);
    let [a, b, c, d] = ip.octets();
    match g.int(0u8..=6) {
        0 => ip.to_string(),
        1 => n.to_string(),
        2 => format!("0x{n:x}"),
        3 => format!("0x{a:x}.0x{b:x}.0x{c:x}.0x{d:x}"),
        4 => format!("0{a:o}.0{b:o}.0{c:o}.0{d:o}"),
        5 => format!("{a}.{}", n & 0x00ff_ffff),
        _ => format!("{ip}."),
    }
}

/// However the host is written, the guard decides as for the address.
#[test]
fn a_literal_host_is_judged_as_its_address_however_it_is_written() {
    let cases = |g: &mut Source| {
        let ip = ip(g);
        let host = match ip {
            IpAddr::V4(v4) => written(g, v4),
            IpAddr::V6(v6) => format!("[{v6}]"),
        };
        (ip, host)
    };
    check(&config("literal"), cases, |(ip, host): (IpAddr, String)| {
        let url = check_url(&format!("https://{host}/x"), &UrlPolicy::default());
        let url = url.unwrap_or_else(|e| panic!("{host}: {e}"));
        assert_eq!(
            guard_host(&url).is_err(),
            is_forbidden(ip),
            "{host} as {url}"
        );
    })
    .assert_passed();
}

/// Pieces of a URL the user might paste, tricks included.
fn pasted(g: &mut Source) -> String {
    let scheme = *g.pick(&[
        "https://",
        "http://",
        "HTTPS://",
        "https:",
        "https:/",
        "//",
        "\\\\",
        "ftp://",
        " https://",
    ]);
    let userinfo = *g.pick(&["", "", "user@", "user:pw@", ":@", "a%40b@", "@"]);
    let host = *g.pick(&[
        "example.com",
        "exa\tmple.com",
        "127.0.0.1",
        "[::1]",
        "example.com:8443",
        "",
        "%65xample.com",
    ]);
    let path = *g.pick(&["", "/", "/mcp", "/a?b=c", "/a#f", "?q", "#f", "/a\n"]);
    format!("{scheme}{userinfo}{host}{path}")
}

/// `check_url`: "https only, a host, never a username or password, and
/// query/fragment/length as the policy says".
#[test]
fn an_accepted_url_is_https_with_a_host_and_no_userinfo() {
    let cases = |g: &mut Source| (pasted(g), g.bool(), g.bool());
    check(
        &config("check_url"),
        cases,
        |(input, query, fragment): (String, bool, bool)| {
            let policy = UrlPolicy {
                allow_query: query,
                allow_fragment: fragment,
                ..UrlPolicy::default()
            };
            if let Ok(url) = check_url(&input, &policy) {
                assert_eq!(url.scheme(), "https", "{input:?}");
                assert!(url.host_str().is_some_and(|h| !h.is_empty()), "{input:?}");
                assert!(
                    url.username().is_empty() && url.password().is_none(),
                    "{input:?}"
                );
                assert!(query || url.query().is_none(), "{input:?}");
                assert!(fragment || url.fragment().is_none(), "{input:?}");
            }
        },
    )
    .assert_passed();
}

/// `next_hop`: "Only https without userinfo is followed".
#[test]
fn a_redirect_is_followed_only_to_https_without_userinfo() {
    let from = Url::parse("https://calendar.example.com/feeds/a.ics").unwrap();
    check(&config("next_hop"), pasted, |location: String| {
        if let Ok(next) = next_hop(&from, &location) {
            assert_eq!(next.scheme(), "https", "{location:?}");
            assert!(
                next.username().is_empty() && next.password().is_none(),
                "{location:?}"
            );
        }
    })
    .assert_passed();
}
