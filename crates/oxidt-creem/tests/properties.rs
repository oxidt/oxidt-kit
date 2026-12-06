//! Properties of Creem's webhook check: the HMAC of the exact body verifies,
//! anything else does not, and no signature string panics.

use ephyra::prelude::*;
use ephyra::{Config, check};
use hmac::{Hmac, Mac};
use oxidt_creem::verify_webhook;
use sha2::Sha256;

fn sign(secret: &str, body: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(body);
    hex::encode(mac.finalize().into_bytes())
}

fn text(g: &mut Source) -> String {
    (0..g.int(0usize..=12))
        .map(|_| *g.pick(&['a', 'F', '0', ' ', 'ü', 'g']))
        .collect()
}

fn body(note: &str) -> Vec<u8> {
    format!(r#"{{"id":"evt_1","eventType":"checkout.completed","object":{{"note":"{note}"}}}}"#)
        .into_bytes()
}

fn config(name: &str) -> Config {
    Config::default().name(name).tests(5_000)
}

#[test]
fn the_exact_body_verifies_and_nothing_else() {
    let cases = |g: &mut Source| {
        (
            text(g),
            text(g),
            g.int(0usize..=10_000),
            g.int(1u8..=255),
            g.int(0u8..=2),
        )
    };
    check(
        &config("signed"),
        cases,
        |(secret, note, at, flip, what): (String, String, usize, u8, u8)| {
            let secret = format!("whsec_{secret}");
            let body = body(&note);
            let signature = sign(&secret, &body);
            assert!(verify_webhook(&secret, &signature, &body).is_ok());
            let refused = match what {
                0 => {
                    let mut body = body.clone();
                    let at = at % body.len();
                    body[at] ^= flip;
                    verify_webhook(&secret, &signature, &body)
                }
                1 => verify_webhook(&format!("{secret}x"), &signature, &body),
                _ => verify_webhook(&secret, &signature[..at % signature.len()], &body),
            };
            assert!(refused.is_err());
        },
    )
    .assert_passed();
}

#[test]
fn a_made_up_signature_never_verifies() {
    check(&config("made_up"), text, |signature: String| {
        assert!(verify_webhook("whsec_x", &signature, &body("")).is_err());
        assert!(verify_webhook("", &sign("", &body("")), &body("")).is_err());
    })
    .assert_passed();
}
