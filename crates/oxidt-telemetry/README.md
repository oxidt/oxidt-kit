# oxidt-telemetry

Create one `Exporter::from_env("service-name")` inside Tokio and reuse it.
Unset `OXIDT_OTLP_TRACES_URL` disables export. Use a full OTLP/HTTP JSON URL
such as `http://127.0.0.1:4318/v1/traces`. Use HTTPS outside loopback.
`OXIDT_OTLP_TOKEN` is an optional bearer token. Redirects are disabled.

Send `TraceContext::root().to_string()` as the W3C `traceparent` header
on a trusted request. Pass the same root context to the sending span.
Validate the header with `parse::<TraceContext>()` before storing it with
a job. For each attempt, parse that stored parent and call `.child()`.
Use only allowlisted metadata. Never use these IDs for authorization.

Export is best effort. A full queue drops spans, and pending batches may
be lost on shutdown. An unsampled parent suppresses export.
