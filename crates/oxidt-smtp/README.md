# oxidt-smtp

SMTP email transport over [lettre]. Sync and async clients with retry,
backoff and timeouts, plus a one-shot sender for per-tenant relay credentials.

```toml
[dependencies]
oxidt-smtp = { git = "https://github.com/oxidt/oxidt-kit.git", tag = "oxidt-smtp-v0.1.0" }
```

Optional `serde` feature derives `Serialize`/`Deserialize` on `SmtpSecurity` so
it can be persisted in per-tenant settings.

## Two ways to send

**The app's own sender** — build once, share it. The client retries
transient failures up to 3 attempts, backing off 1s then 2s. It does not
retry a timeout, nor a message the relay may already have taken.

```rust
use oxidt_smtp::{AsyncSmtpClient, AsyncSmtpClientImpl, Email, SmtpConfig, SmtpSecurity};
use secrecy::SecretString;

let client = AsyncSmtpClientImpl::new(SmtpConfig {
    from: "Acme <noreply@acme.test>".to_string(),
    host: "smtp.acme.test".to_string(),
    port: 587,
    user: SecretString::from("apikey"),
    password: SecretString::from(std::env::var("SMTP_PASSWORD")?),
    security: SmtpSecurity::StartTls,
})?;

client
    .send_email(
        Email::builder("user@example.com".parse()?)
            .subject("Welcome")
            .body("<p>Hello</p>")
            .build(),
    )
    .await?;
```

`SmtpClientImpl` is the blocking equivalent. Both take the config by value and
return `Result<Self>` — a hostname the relay builder can't use fails at
construction, not on the first send.

**A relay you were handed at request time** — `send_email_with(&config, email)`
makes one bounded attempt and does not retry. That is deliberate: one customer's
hung relay must not stall a shared queue.

Every message gets a connection of its own. On a reused one, the reply that a
timeout or a cancelled send left unread would be taken for the next message's.

## Transport security

`SmtpSecurity` is explicit, never inferred from the hostname:

| variant | conventional port | |
|---|---|---|
| `Tls` (default) | 465 | implicit TLS / SMTPS |
| `StartTls` | 587 | plaintext connection upgraded via STARTTLS |
| `None` | 1025 | no encryption, no auth — local dev relays like Mailpit only |

Picking plaintext by matching `host == "localhost"` is the bug this replaces: a
production relay reachable under that name would silently drop TLS. The
configured port is always passed through to the relay builder rather than
falling back to lettre's default.

Built on rustls with `webpki-roots`, so there's no OpenSSL in the build.

## Bulk mail and failure handling

`Email::builder(..).list_unsubscribe("<https://acme.test/u/abc>")` emits the
`List-Unsubscribe` and one-click `List-Unsubscribe-Post` headers required by the
Gmail/Yahoo bulk-sender rules. Leave it unset for transactional 1:1 mail.

`Error::is_permanent()` separates a 5xx reply or an invalid recipient address
(suppress the recipient) from a 4xx or a connection/TLS failure (try again
later). A relay that refuses your credentials (530, 534, 535, 538), your sender
address, the complete message (spam, size, quota) or the mail by policy (5.7.x),
or an invalid `from`, is not permanent: no recipient is at fault.
`Error::is_refused()` is true for any 5xx. A message it is true for will be
refused again: do not let a queue wait for it.

`Error::is_delivery_unknown()` is true when the relay got the message but its
answer never came. It may have been delivered: do not send it again
automatically. The same goes for an async send you cancel.

Every async attempt is bounded
by 20s plus the message's size at 128 KiB/s, and each address of the relay by 5s
to connect, less from the fourth address on; the blocking client applies the 20s
to each read and write.

## Tests

The unit tests need nothing. The integration suite in `tests/` is `#[ignore]`d
and expects a [Mailpit] instance on `localhost:1025`:

```
docker run -p 1025:1025 -p 8025:8025 axllent/mailpit
cargo test -p oxidt-smtp -- --ignored
```

[lettre]: https://docs.rs/lettre
[Mailpit]: https://mailpit.axllent.org

## License

MIT — see [LICENSE](../../LICENSE).
