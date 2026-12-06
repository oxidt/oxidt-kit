//! Properties of the access model: a call runs only for a principal with
//! every identity part and the capability's permission, and never where
//! approval is required; anything that may run is also visible.

use std::collections::BTreeSet;

use ephyra::prelude::*;
use ephyra::{Config, check};
use oxidt_agent_core::{AccessError, Approval, Capability, Effect, Principal};

const PERMISSIONS: [&str; 5] = ["notes:read", "notes:write", "notes:read ", "Notes:read", ""];

fn id(g: &mut Source) -> String {
    g.pick(&["", "u", " ", "0"]).to_string()
}

fn principal(g: &mut Source) -> Principal {
    Principal {
        user_id: id(g),
        tenant_id: id(g),
        client_id: id(g),
        grant_id: id(g),
        permissions: PERMISSIONS
            .iter()
            .filter(|_| g.bool_with(0.4))
            .map(|p| p.to_string())
            .collect::<BTreeSet<_>>(),
    }
}

fn capability(g: &mut Source) -> Capability {
    let effect = *g.pick(&[Effect::Read, Effect::Write, Effect::External]);
    let capability = Capability::new("tool", "a tool", g.pick(&PERMISSIONS), effect);
    let capability = if g.bool_with(0.3) {
        capability.with_allowances()
    } else {
        capability
    };
    match g.int(0u8..=2) {
        0 => capability,
        1 => capability.with_approval(Approval::NotRequired),
        _ => capability.with_approval(Approval::Required),
    }
}

/// Only a read starts without approval, none starts with allowances on, and
/// an app's choice of approval is the one kept.
#[test]
fn only_a_read_starts_without_approval() {
    let config = Config::default().name("new_capability").tests(1_000);
    check(
        &config,
        |g: &mut Source| {
            (
                *g.pick(&[Effect::Read, Effect::Write, Effect::External]),
                g.pick(&PERMISSIONS).to_string(),
            )
        },
        |(effect, permission): (Effect, String)| {
            let capability = Capability::new("tool", "a tool", &permission, effect);
            assert_eq!(
                capability.approval == Approval::NotRequired,
                effect == Effect::Read
            );
            assert!(!capability.allowances);
            for approval in [Approval::NotRequired, Approval::Required] {
                assert_eq!(
                    capability.clone().with_approval(approval).approval,
                    approval
                );
            }
        },
    )
    .assert_passed();
}

/// "a call runs for someone it should not" never: `authorize` lets a call
/// through exactly when every identity part is set, the exact permission is
/// held and no approval is required; it says Forbidden before it asks for
/// approval; and whatever it lets through is visible.
#[test]
fn a_call_runs_only_with_identity_permission_and_no_approval() {
    let config = Config::default().name("authorize").tests(20_000);
    check(
        &config,
        |g: &mut Source| (principal(g), capability(g)),
        |(principal, capability): (Principal, Capability)| {
            let identified = [
                &principal.user_id,
                &principal.tenant_id,
                &principal.client_id,
                &principal.grant_id,
            ]
            .iter()
            .all(|part| !part.is_empty());
            let permitted = identified && principal.permissions.contains(&capability.permission);
            let expected = if !permitted {
                Err(AccessError::Forbidden)
            } else if capability.approval == Approval::Required {
                Err(AccessError::ApprovalRequired)
            } else {
                Ok(())
            };
            assert_eq!(capability.authorize(&principal), expected);
            assert_eq!(capability.visible_to(&principal), permitted);
        },
    )
    .assert_passed();
}
