//! Properties of the secrets and tokens: what is sealed opens with the same
//! key and context and with nothing else, garbage never panics, and a lookup
//! prefix is always a prefix of its key.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ephyra::prelude::*;
use ephyra::{Config, check};
use oxidt_crypto::encryption::{KEY_LENGTH, decrypt_secret_with_aad, encrypt_secret_with_aad};
use oxidt_crypto::{
    API_KEY_PREFIX_RANDOM_CHARS, generate_prefixed_api_key, hash_secret, pkce_s256_challenge,
    prefixed_api_key_prefix, verify_pkce_s256, verify_secret,
};

fn text(g: &mut Source) -> String {
    let n = g.int(0usize..=40);
    (0..n)
        .map(|_| *g.pick(&['a', 'Z', '0', ' ', 'ü', '🙂', '\0', '_', '-', '=']))
        .collect()
}

fn key(g: &mut Source) -> [u8; KEY_LENGTH] {
    std::array::from_fn(|_| g.int(0u8..=255))
}

fn bytes(g: &mut Source) -> Vec<u8> {
    (0..g.int(0usize..=16)).map(|_| g.int(0u8..=255)).collect()
}

fn config(name: &str) -> Config {
    Config::default().name(name).tests(5_000)
}

#[test]
fn a_sealed_secret_opens_with_its_key_and_context() {
    let cases = |g: &mut Source| (text(g), key(g), bytes(g));
    check(
        &config("round_trip"),
        cases,
        |(plain, key, aad): (String, [u8; 32], Vec<u8>)| {
            let sealed = encrypt_secret_with_aad(&plain, &key, &aad).unwrap();
            assert_eq!(decrypt_secret_with_aad(&sealed, &key, &aad).unwrap(), plain);
        },
    )
    .assert_passed();
}

/// "wrong key or tampered data": any changed byte, another key or another
/// context, and the secret does not open.
#[test]
fn a_changed_secret_key_or_context_does_not_open() {
    let cases = |g: &mut Source| {
        (
            text(g),
            key(g),
            bytes(g),
            g.int(0u8..=2),
            g.int(0usize..=10_000),
            g.int(1u8..=255),
        )
    };
    check(
        &config("tamper"),
        cases,
        |(plain, key, aad, what, at, flip): (String, [u8; 32], Vec<u8>, u8, usize, u8)| {
            let sealed = encrypt_secret_with_aad(&plain, &key, &aad).unwrap();
            let opened = match what {
                0 => {
                    let mut raw = STANDARD.decode(&sealed).unwrap();
                    let at = at % raw.len();
                    raw[at] ^= flip;
                    decrypt_secret_with_aad(&STANDARD.encode(raw), &key, &aad)
                }
                1 => {
                    let mut other = key;
                    other[at % KEY_LENGTH] ^= flip;
                    decrypt_secret_with_aad(&sealed, &other, &aad)
                }
                _ => {
                    let mut other = aad.clone();
                    if other.is_empty() || at % 2 == 0 {
                        other.push(flip);
                    } else {
                        let at = at % other.len();
                        other[at] ^= flip;
                    }
                    decrypt_secret_with_aad(&sealed, &key, &other)
                }
            };
            assert!(opened.is_err());
        },
    )
    .assert_passed();
}

/// Whatever is stored in the column, opening it fails or succeeds, never
/// panics: short, empty, not base64, base64 of anything.
#[test]
fn opening_anything_never_panics() {
    let cases = |g: &mut Source| {
        let raw: Vec<u8> = (0..g.int(0usize..=60)).map(|_| g.int(0u8..=255)).collect();
        if g.bool() {
            STANDARD.encode(raw)
        } else {
            text(g)
        }
    };
    check(&config("garbage"), cases, |stored: String| {
        let _ = decrypt_secret_with_aad(&stored, &[7; KEY_LENGTH], b"");
    })
    .assert_passed();
}

/// A key's lookup prefix is its own first characters, and a token that is
/// not one of its prefix's keys has none: never a panic, whatever the token.
#[test]
fn a_lookup_prefix_is_the_start_of_its_key() {
    const PREFIXES: [&str; 5] = ["oat_", "ipk_", "x", "", "ü_"];
    let cases = |g: &mut Source| (*g.pick(&PREFIXES), *g.pick(&PREFIXES), text(g), g.bool());
    check(
        &config("prefix"),
        cases,
        |(prefix, written, tail, minted): (&str, &str, String, bool)| {
            let token = if minted {
                generate_prefixed_api_key(prefix).unwrap()
            } else {
                format!("{written}{tail}")
            };
            match prefixed_api_key_prefix(&token, prefix) {
                Some(lookup) => {
                    assert!(token.starts_with(&lookup) && lookup.starts_with(prefix));
                    assert_eq!(lookup.len(), prefix.len() + API_KEY_PREFIX_RANDOM_CHARS);
                }
                None => assert!(!minted, "{token}"),
            }
        },
    )
    .assert_passed();
}

#[test]
fn a_verifier_matches_its_challenge_and_no_other() {
    let cases = |g: &mut Source| (text(g), text(g));
    check(
        &config("pkce"),
        cases,
        |(verifier, other): (String, String)| {
            let challenge = pkce_s256_challenge(&verifier);
            assert!(verify_pkce_s256(&verifier, &challenge));
            assert_eq!(verify_pkce_s256(&other, &challenge), other == verifier);
            // Part of it, more of it, or nothing is not the challenge.
            assert!(!verify_pkce_s256(&verifier, &challenge[1..]));
            assert!(!verify_pkce_s256(
                &verifier,
                &challenge[..challenge.len() - 1]
            ));
            assert!(!verify_pkce_s256(&verifier, &format!("{challenge}A")));
            assert!(!verify_pkce_s256(&verifier, ""));
        },
    )
    .assert_passed();
}

#[test]
fn a_hashed_secret_verifies_only_itself() {
    let cases = |g: &mut Source| (text(g), text(g));
    check(
        &Config::default().name("hash").tests(30),
        cases,
        |(secret, other): (String, String)| {
            let hash = hash_secret(&secret).unwrap();
            assert!(verify_secret(&hash, &secret));
            assert_eq!(verify_secret(&hash, &other), other == secret);
            assert!(!verify_secret(&secret, &secret) || secret.is_empty());
        },
    )
    .assert_passed();
}
