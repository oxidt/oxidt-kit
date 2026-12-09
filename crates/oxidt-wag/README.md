# oxidt-wag

Workload Authorization Grants: a short-lived JWT in which an agent platform
says which agent is asking. The agent posts it to an OAuth authorization
server's token endpoint (RFC 7523 `jwt-bearer`) and gets an access token for
an MCP server. No client registration, no refresh token.

**Experimental.** Implements
[draft-carleton-workload-authz-grant-02](https://datatracker.ietf.org/doc/draft-carleton-workload-authz-grant/),
checked against what Claude Managed Agents and Claude Tag send. The draft will
change, and so may this crate.

```toml
[dependencies]
oxidt-wag = { git = "https://github.com/oxidt/oxidt-kit.git", tag = "oxidt-wag-v0.2.0" }
```

No HTTP, no storage, no clock: times are Unix seconds you pass in.

## Issuer (the agent platform)

```rust,ignore
let key = oxidt_wag::SigningKey::generate()?;
store_sealed(key.to_pkcs8());                 // the app seals and stores it
let grant = oxidt_wag::mint(&key, oxidt_wag::MintParams {
    iss: "https://platform.example.com/agents".into(),
    sub: "agent-7f3c".into(),                 // opaque, never reassigned
    aud: as_issuer.into(),                    // from the AS metadata
    now, ttl: 45, ..Default::default()
})?;
```

Serve `openid_configuration(iss, jwks_uri)` at
`{iss}/.well-known/openid-configuration` and `jwks(&[key.public_jwk()])` at
`jwks_uri`.

## Verifier (the authorization server)

```rust,ignore
let registrations = [IssuerRegistration {
    issuer: oxidt_wag::CLAUDE_TAG_ISSUER.into(),
    keys: fetched_jwks,                       // fetching it is the app's job
    tenant: Some("org_…".into()),             // shared issuer: pin your org
    require_typ: false,                       // Claude Tag sends no documented typ
}];
let opts = VerifyOptions { expected_aud: our_issuer.into(), now,
    leeway: DEFAULT_LEEWAY, max_lifetime: DEFAULT_MAX_LIFETIME };
match oxidt_wag::verify(assertion, &registrations, &opts, &replay_store).await {
    Err(Error::UnknownKey { registration }) => { /* refetch that JWKS, verify once more */ }
    other => other?,
}
```

The checks, in order: exactly one registration matches `iss` (exact string)
and exactly its `tenant` (none for a registration without one); `typ` is `oauth-wag+jwt` when the
registration requires it, else absent, `JWT` or `oauth-wag+jwt`; no `crit`
header; ES256 only; the `kid` names a P-256 key of *that* registration whose
`use` and `key_ops`, when present, allow verifying; the signature; `aud` is a string or one-element array equal to
`expected_aud`; `exp`, `nbf`, `iat` against `now` with leeway; `exp - iat`
≤ `max_lifetime`; and last, `jti` through the app's `ReplayGuard`.

**Tenants match exactly.** A registration with `tenant` takes only that
tenant's grants; one without takes only grants that carry no `tenant`. There is
no wildcard, so one registration can never let in organizations that never
registered. Claude Tag and Claude Managed Agents always send a tenant: set it.

## Where the issuers differ from the draft

| | draft-02 | Managed Agents | Claude Tag |
|---|---|---|---|
| `iss` | per WIP | per customer | one for all orgs |
| `typ` | MUST `oauth-wag+jwt` | `oauth-wag+jwt` | not documented |
| `aud` | single value | one-element array | one-element array |
| lifetime | short | 45 s | 600 s, `nbf` 15 s early |

So: `require_typ` per registration, `aud` from a string or a one-element
array, and a default `max_lifetime` of 900 s.

## License

MIT — see [LICENSE](../../LICENSE).
