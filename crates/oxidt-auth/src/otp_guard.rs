//! What keeps an emailed login code from being read or guessed.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use hmac::{Hmac, Mac};

/// Wrong codes one address may take per window and replica, whatever session
/// or IP they come from. The cap on a single code resets with every new code, which
/// leaves only the per-IP limiter between a botnet and one account.
pub(crate) const MAX_WRONG_CODES: u32 = 10;
/// Codes mailed to one address per window and replica.
pub(crate) const MAX_CODES_SENT: u32 = 10;
const CODE_WINDOW: Duration = Duration::from_secs(60 * 60);

/// Bound on tracked addresses. Past this, expired entries are swept, then
/// every address that still has attempts left. Locked ones stay, so flooding
/// the map with other addresses neither unlocks one nor lets the next go
/// uncounted. Only with this many locked at once do new addresses go untracked
/// (fail open), rather than nobody being able to sign in.
const MAX_TRACKED_ACCOUNTS: usize = 100_000;

/// Counts attempts per account in a fixed window.
///
/// In-process, not [`crate::AuthRateLimitStore`]: that store only offers
/// check-and-increment against a host-defined request quota, with no way to
/// clear the count on success. N replicas therefore allow N× the cap.
pub(crate) struct AccountLimiter {
    max: u32,
    window: Duration,
    attempts: Mutex<HashMap<String, (u32, Instant)>>,
}

impl AccountLimiter {
    pub(crate) fn new(max: u32, window: Duration) -> Self {
        Self {
            max,
            window,
            attempts: Mutex::default(),
        }
    }

    /// Count an attempt against `key` before it is made, so parallel requests
    /// each take a slot. `false` when the account has none left.
    pub(crate) fn reserve(&self, key: &str) -> bool {
        let mut attempts = self.attempts.lock().unwrap_or_else(|e| e.into_inner());
        if attempts.len() >= MAX_TRACKED_ACCOUNTS {
            attempts.retain(|_, (_, since)| since.elapsed() < self.window);
        }
        if attempts.len() >= MAX_TRACKED_ACCOUNTS && !attempts.contains_key(key) {
            attempts.retain(|_, (count, _)| *count >= self.max);
        }
        if attempts.len() >= MAX_TRACKED_ACCOUNTS && !attempts.contains_key(key) {
            return true;
        }
        let (count, since) = attempts
            .entry(key.to_string())
            .or_insert((0, Instant::now()));
        if since.elapsed() >= self.window {
            *count = 0;
            *since = Instant::now();
        }
        if *count >= self.max {
            return false;
        }
        *count += 1;
        true
    }

    /// Success ends the run of failures, including the slot this attempt
    /// reserved.
    pub(crate) fn clear(&self, key: &str) {
        self.attempts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(key);
    }
}

/// Protects the emailed login codes; shared by every clone of
/// [`crate::AuthState`].
///
/// Only a keyed hash of a code reaches the session store. A plain hash would
/// not do: six digits are a million tries, so whoever can read the sessions
/// would have the code either way. The key must therefore not live in the same
/// database.
#[derive(Clone)]
pub struct OtpGuard(Arc<Inner>);

struct Inner {
    key: Vec<u8>,
    sent: AccountLimiter,
    wrong: AccountLimiter,
}

impl OtpGuard {
    /// Use `key` (at least 32 random bytes from the app's secrets, such as a
    /// hash of its session secret). Every replica needs the same one: a code
    /// is often checked by another replica than the one that mailed it.
    ///
    /// # Panics
    /// When `key` is shorter than 32 bytes.
    pub fn new(key: &[u8]) -> Self {
        assert!(key.len() >= 32, "the OTP key needs at least 32 bytes");
        Self(Arc::new(Inner {
            key: key.to_vec(),
            sent: AccountLimiter::new(MAX_CODES_SENT, CODE_WINDOW),
            wrong: AccountLimiter::new(MAX_WRONG_CODES, CODE_WINDOW),
        }))
    }

    /// A key that lives as long as this process. Right for an app with one
    /// replica; a code mailed before a restart has to be requested again.
    pub fn per_process() -> Self {
        Self::new(&crypto::generate_random_bytes(32).expect("OS entropy is available"))
    }

    fn mac(&self, email: &str, expires_at: i64, code: &str) -> Hmac<sha2::Sha256> {
        let mut mac = <Hmac<sha2::Sha256> as Mac>::new_from_slice(&self.0.key)
            .expect("HMAC takes a key of any length");
        mac.update(format!("oxidt-auth otp\0{email}\0{expires_at}\0{code}").as_bytes());
        mac
    }

    /// What to store in place of `code`.
    pub(crate) fn digest(&self, email: &str, expires_at: i64, code: &str) -> String {
        let mac = self.mac(email, expires_at, code);
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(mac.finalize().into_bytes())
    }

    /// Compare in constant time.
    pub(crate) fn matches(&self, stored: &str, email: &str, expires_at: i64, code: &str) -> bool {
        base64::engine::general_purpose::STANDARD_NO_PAD
            .decode(stored)
            .is_ok_and(|stored| {
                self.mac(email, expires_at, code)
                    .verify_slice(&stored)
                    .is_ok()
            })
    }

    pub(crate) fn may_send(&self, email: &str) -> bool {
        self.0.sent.reserve(email)
    }

    pub(crate) fn may_guess(&self, email: &str) -> bool {
        self.0.wrong.reserve(email)
    }

    /// A correct code proves the address: forget both counts.
    pub(crate) fn succeeded(&self, email: &str) {
        self.0.sent.clear(email);
        self.0.wrong.clear(email);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_stored_digest_needs_the_key_address_and_expiry() {
        let guard = OtpGuard::new(&[1; 32]);
        let stored = guard.digest("a@example.com", 100, "123456");
        assert!(!stored.contains("123456"));
        assert!(guard.matches(&stored, "a@example.com", 100, "123456"));

        assert!(!guard.matches(&stored, "a@example.com", 100, "123457"));
        assert!(!guard.matches(&stored, "b@example.com", 100, "123456"));
        assert!(!guard.matches(&stored, "a@example.com", 101, "123456"));
        assert!(!guard.matches("123456", "a@example.com", 100, "123456"));
        assert!(!OtpGuard::new(&[2; 32]).matches(&stored, "a@example.com", 100, "123456"));
    }

    #[test]
    #[should_panic(expected = "at least 32 bytes")]
    fn a_short_key_is_refused() {
        OtpGuard::new(b"short");
    }

    #[test]
    fn a_limiter_counts_per_account_until_cleared_or_the_window_ends() {
        let limiter = AccountLimiter::new(2, Duration::from_millis(50));
        assert!(limiter.reserve("a") && limiter.reserve("a"));
        assert!(!limiter.reserve("a"));
        assert!(limiter.reserve("b"), "another account is unaffected");
        limiter.clear("a");
        assert!(limiter.reserve("a") && limiter.reserve("a") && !limiter.reserve("a"));
        std::thread::sleep(Duration::from_millis(60));
        assert!(limiter.reserve("a"));
    }

    #[test]
    fn a_flood_of_addresses_neither_unlocks_one_nor_stops_the_counting() {
        let limiter = AccountLimiter::new(2, Duration::from_secs(3600));
        for _ in 0..2 {
            assert!(limiter.reserve("locked"));
        }
        for i in 0..MAX_TRACKED_ACCOUNTS {
            assert!(limiter.reserve(&format!("filler-{i}")));
        }
        assert!(!limiter.reserve("locked"));
        assert!(limiter.reserve("next") && limiter.reserve("next"));
        assert!(!limiter.reserve("next"));
    }
}
