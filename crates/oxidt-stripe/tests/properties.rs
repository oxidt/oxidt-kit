//! Properties of Stripe's webhook check: a signed event within five minutes
//! verifies, with any of several v1 signatures; anything changed, late or
//! early does not; and no header panics.

use ephyra::prelude::*;
use ephyra::{Config, check};
use hmac::{Hmac, Mac};
use oxidt_stripe::verify_event;
use sha2::Sha256;

fn sign(secret: &str, timestamp: i64, body: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(format!("{timestamp}.").as_bytes());
    mac.update(body);
    hex::encode(mac.finalize().into_bytes())
}

fn text(g: &mut Source) -> String {
    (0..g.int(0usize..=12))
        .map(|_| *g.pick(&['a', '1', ',', '=', ' ', 't', 'v', 'ü']))
        .collect()
}

fn body(g: &mut Source) -> Vec<u8> {
    let id = if g.bool_with(0.9) { "evt_1" } else { "" };
    format!(
        r#"{{"id":"{id}","type":"invoice.paid","data":{{"object":{{"note":"{}"}}}}}}"#,
        text(g).replace('"', "")
    )
    .into_bytes()
}

/// A delivery: the secret, when it was signed, now, the body, and the header
/// with the right signature among others in any order.
#[derive(Clone, Debug)]
struct Delivery {
    secret: String,
    signed: i64,
    now: i64,
    body: Vec<u8>,
    header: String,
}

fn delivery(g: &mut Source) -> Delivery {
    let secret = format!("whsec_{}", text(g));
    let signed = *g.pick(&[0, 1_700_000_000, i64::MAX, i64::MIN, -1]);
    let skew = *g.pick(&[
        0,
        299,
        300,
        301,
        -299,
        -300,
        -301,
        86_400,
        i64::MAX,
        i64::MIN,
    ]);
    let now = signed.saturating_add(skew);
    let body = body(g);
    let mut parts = vec![
        format!("t={signed}"),
        format!("v1={}", sign(&secret, signed, &body)),
    ];
    for _ in 0..g.int(0usize..=2) {
        parts.push(format!("v1={}", sign("whsec_old", signed, &body)));
    }
    if g.bool_with(0.2) {
        parts.push(format!("v0={}", text(g).replace(',', "")));
    }
    let at = g.index(parts.len());
    let first = parts.remove(at);
    parts.insert(0, first);
    let space = if g.bool() { ", " } else { "," };
    Delivery {
        secret,
        signed,
        now,
        body,
        header: parts.join(space),
    }
}

fn config(name: &str) -> Config {
    Config::default().name(name).tests(5_000)
}

/// "Tolerance is five minutes in either direction"; "Multiple v1 signatures
/// support rotation".
#[test]
fn a_signed_event_verifies_exactly_within_five_minutes() {
    check(&config("signed"), delivery, |d: Delivery| {
        let verified = verify_event(&d.secret, &d.header, &d.body, d.now);
        let fresh = d.now.abs_diff(d.signed) <= 300;
        let has_id = !d.body.starts_with(br#"{"id":"""#);
        assert_eq!(verified.is_ok(), fresh && has_id, "{verified:?}");
    })
    .assert_passed();
}

/// Another secret, another byte in the body, or another timestamp: refused.
#[test]
fn anything_changed_is_refused() {
    let cases = |g: &mut Source| {
        (
            delivery(g),
            g.int(0u8..=2),
            g.int(0usize..=10_000),
            g.int(1u8..=255),
        )
    };
    check(
        &config("tamper"),
        cases,
        |(d, what, at, flip): (Delivery, u8, usize, u8)| {
            let d = Delivery { now: d.signed, ..d };
            let verified = match what {
                0 => verify_event(&format!("{}x", d.secret), &d.header, &d.body, d.now),
                1 => {
                    let mut body = d.body.clone();
                    let at = at % body.len();
                    body[at] ^= flip;
                    verify_event(&d.secret, &d.header, &body, d.now)
                }
                _ => {
                    let other = d.signed.wrapping_add(1);
                    let header = d
                        .header
                        .replace(&format!("t={}", d.signed), &format!("t={other}"));
                    verify_event(&d.secret, &header, &d.body, other)
                }
            };
            assert!(verified.is_err());
        },
    )
    .assert_passed();
}

/// Whatever the header says, a refusal, never a panic, and never a pass
/// without the signature.
#[test]
fn a_made_up_header_never_verifies() {
    let cases = |g: &mut Source| (text(g), *g.pick(&[0i64, i64::MAX, i64::MIN]));
    check(&config("made_up"), cases, |(header, now): (String, i64)| {
        assert!(
            verify_event(
                "whsec_x",
                &header,
                br#"{"id":"evt_1","type":"x","data":{"object":{}}}"#,
                now
            )
            .is_err()
        );
        // Signed with an empty secret, which anyone can do.
        let body = br#"{"id":"evt_1","type":"x","data":{"object":{}}}"#;
        let empty = format!("t=0,v1={}", sign("", 0, body));
        assert!(verify_event("", &empty, body, 0).is_err());
    })
    .assert_passed();
}
