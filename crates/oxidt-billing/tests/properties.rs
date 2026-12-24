//! Properties of entitlements: only an active, trialing or cancelling (but
//! still paid for) subscription on a known plan unlocks anything, spelled exactly; everyone else gets one seat;
//! and a stored record reads back as it was.

use ephyra::prelude::*;
use ephyra::{Config, check};
use oxidt_billing::{Plan, Provider, Subscription, seat_limit};

const STATUSES: [&str; 12] = [
    "active",
    "trialing",
    "Active",
    " active",
    "active ",
    "TRIALING",
    "past_due",
    "unpaid",
    "canceled",
    "paused",
    "scheduled_cancel",
    "",
];
const TIERS: [&str; 8] = [
    "pro",
    "business",
    "enterprise",
    "Pro",
    "pro ",
    "free",
    "",
    "enterprise\n",
];

fn subscription(g: &mut Source) -> Subscription {
    Subscription {
        provider: *g.pick(&[Provider::Polar, Provider::Stripe, Provider::Creem]),
        subscription_id: g.pick(&["sub_1", "", "ü"]).to_string(),
        customer_id: g.pick(&["cus_1", ""]).to_string(),
        status: g.pick(&STATUSES).to_string(),
        tier: g.bool_with(0.85).then(|| g.pick(&TIERS).to_string()),
        current_period_end: g
            .bool_with(0.5)
            .then(|| *g.pick(&[0, -1, i64::MAX, i64::MIN, 1_700_000_000_000])),
        updated_at: g
            .pick(&["2026-09-06T00:00:00Z", "", "not a time"])
            .to_string(),
    }
}

/// "an unpaid or unknown subscription unlocks something" never: access and
/// seats come from the plan exactly when the status is `active`, `trialing`
/// or Creem's `scheduled_cancel` and the tier is a plan key, both spelled exactly; any other
/// subscription, or none, gets one seat and no access.
#[test]
fn only_a_paying_known_plan_unlocks_anything() {
    let config = Config::default().name("entitlements").tests(5_000);
    check(&config, subscription, |s: Subscription| {
        let paying = ["active", "trialing"].contains(&s.status.as_str())
            || (s.status == "scheduled_cancel" && s.provider == Provider::Creem);
        let plan = match s.tier.as_deref() {
            Some("pro") => Some((Plan::Pro, Some(5))),
            Some("business") => Some((Plan::Business, Some(25))),
            Some("enterprise") => Some((Plan::Enterprise, None)),
            _ => None,
        };
        assert_eq!(s.is_active(), paying);
        assert_eq!(s.grants_access(), paying && plan.is_some());
        let seats = match plan {
            Some((_, seats)) if paying => seats,
            _ => Some(1),
        };
        assert_eq!(seat_limit(Some(&s)), seats);
        assert_eq!(seat_limit(None), Some(1));
    })
    .assert_passed();
}

/// A plan's key reads back as the plan, and is the name it is stored under.
#[test]
fn a_plan_is_stored_under_its_key() {
    for plan in [Plan::Pro, Plan::Business, Plan::Enterprise] {
        assert_eq!(Plan::from_key(plan.key()), Some(plan));
        assert_eq!(serde_json::to_value(plan).unwrap(), plan.key());
        assert!(plan.seats().is_none_or(|seats| seats > 1));
    }
}

/// A stored subscription reads back as it was.
#[test]
fn a_subscription_reads_back_as_stored() {
    let config = Config::default().name("subscription_json").tests(2_000);
    check(&config, subscription, |s: Subscription| {
        let read: Subscription = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
        assert_eq!(read, s);
    })
    .assert_passed();
}
