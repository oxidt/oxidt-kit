//! W3C trace context and best-effort OTLP/HTTP JSON export.
//! Only add explicitly selected metadata. Never pass prompts or error messages.

use std::{fmt, str::FromStr, time::Duration};

use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TraceContext {
    trace: u128,
    span: u64,
    parent: Option<u64>,
    flags: u8,
}

fn span_id() -> u64 {
    Uuid::new_v4().as_u64_pair().0
}

impl TraceContext {
    pub fn root() -> Self {
        Self {
            trace: Uuid::new_v4().as_u128(),
            span: span_id(),
            parent: None,
            flags: 1,
        }
    }

    /// Create a new local span under this context, including a parsed remote parent.
    pub fn child(self) -> Self {
        Self {
            span: span_id(),
            parent: Some(self.span),
            ..self
        }
    }

    pub fn is_sampled(self) -> bool {
        self.flags & 1 != 0
    }
}

impl fmt::Display for TraceContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "00-{:032x}-{:016x}-{:02x}",
            self.trace, self.span, self.flags
        )
    }
}

impl FromStr for TraceContext {
    type Err = ();

    fn from_str(raw: &str) -> Result<Self, ()> {
        if raw.len() != 55
            || !raw
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f' | b'-'))
        {
            return Err(());
        }
        let mut parts = raw.split('-');
        let (Some("00"), Some(trace), Some(span), Some(flags), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return Err(());
        };
        if (trace.len(), span.len(), flags.len()) != (32, 16, 2) {
            return Err(());
        }
        let trace = u128::from_str_radix(trace, 16).map_err(|_| ())?;
        let span = u64::from_str_radix(span, 16).map_err(|_| ())?;
        if trace == 0 || span == 0 {
            return Err(());
        }
        Ok(Self {
            trace,
            span,
            parent: None,
            flags: u8::from_str_radix(flags, 16).map_err(|_| ())?,
        })
    }
}

/// A finished span with explicitly selected OTLP attributes.
pub struct Span {
    context: TraceContext,
    data: Value,
}

impl Span {
    pub fn new(
        context: TraceContext,
        name: &str,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> Self {
        let nanos = |t: DateTime<Utc>| t.timestamp_nanos_opt().unwrap_or_default().max(0);
        let start = nanos(start);
        let mut data = json!({
            "traceId": format!("{:032x}", context.trace),
            "spanId": format!("{:016x}", context.span),
            "name": name, "kind": 1,
            "startTimeUnixNano": start.to_string(),
            "endTimeUnixNano": nanos(end).max(start).to_string(),
            "attributes": [], "status": {"code": 0}
        });
        if let Some(id) = context.parent {
            data["parentSpanId"] = json!(format!("{id:016x}"));
        }
        Self { context, data }
    }

    pub fn client(mut self) -> Self {
        self.data["kind"] = json!(3);
        self
    }

    pub fn failed(mut self, failed: bool) -> Self {
        if failed {
            self.data["status"]["code"] = json!(2);
        }
        self
    }

    fn attr(mut self, key: &'static str, value: Value) -> Self {
        self.data["attributes"]
            .as_array_mut()
            .unwrap()
            .push(json!({"key": key, "value": value}));
        self
    }

    pub fn string(self, key: &'static str, value: &str) -> Self {
        self.attr(key, json!({"stringValue": value}))
    }

    pub fn int(self, key: &'static str, value: i64) -> Self {
        self.attr(key, json!({"intValue": value.to_string()}))
    }

    pub fn double(self, key: &'static str, value: f64) -> Self {
        if value.is_finite() {
            self.attr(key, json!({"doubleValue": value}))
        } else {
            self
        }
    }
}

#[derive(Clone)]
pub struct Exporter {
    queue: mpsc::Sender<Vec<Value>>,
}

impl Exporter {
    /// Initialize once per process inside a Tokio runtime.
    pub fn from_env(service: &'static str) -> Option<Self> {
        Self::new(
            service,
            &std::env::var("OXIDT_OTLP_TRACES_URL").ok()?,
            std::env::var("OXIDT_OTLP_TOKEN").ok(),
        )
    }

    pub fn new(service: &'static str, url: &str, token: Option<String>) -> Option<Self> {
        if url.is_empty() {
            return None;
        }
        let Ok(url) = reqwest::Url::parse(url) else {
            tracing::warn!("Invalid OTLP traces URL, export disabled");
            return None;
        };
        let local = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
        if (url.scheme() != "https" && !(local && url.scheme() == "http"))
            || !url.username().is_empty()
            || url.password().is_some()
        {
            tracing::warn!("OTLP requires HTTPS outside localhost and no URL credentials");
            return None;
        }
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()
            .ok()?;
        let token = token.filter(|v| !v.is_empty());
        let (queue, mut receiver) = mpsc::channel::<Vec<Value>>(64);
        tokio::spawn(async move {
            while let Some(spans) = receiver.recv().await {
                let body = json!({"resourceSpans": [{
                    "resource": {"attributes": [{"key":"service.name","value":{"stringValue":service}}]},
                    "scopeSpans": [{"scope": {"name": service}, "spans": spans}]
                }]});
                let mut request = http.post(url.clone()).json(&body);
                if let Some(token) = &token {
                    request = request.bearer_auth(token);
                }
                match request.send().await {
                    Ok(reply) if reply.status().is_success() => {
                        match partial_success(reply).await {
                            Ok(None) => {}
                            Ok(Some(0)) => tracing::warn!("OTLP collector reported a warning"),
                            Ok(Some(rejected_spans)) => {
                                tracing::warn!(rejected_spans, "OTLP collector rejected spans")
                            }
                            Err(()) => tracing::warn!("Invalid OTLP export response"),
                        }
                    }
                    Ok(reply) => tracing::warn!(status = %reply.status(), "OTLP export rejected"),
                    Err(_) => tracing::warn!("OTLP export failed"),
                }
            }
        });
        Some(Self { queue })
    }

    pub fn send(&self, span: Span) {
        self.send_batch([span]);
    }

    /// Never wait for the collector on a request or job path.
    pub fn send_batch(&self, spans: impl IntoIterator<Item = Span>) {
        let batch: Vec<_> = spans
            .into_iter()
            .filter(|s| s.context.is_sampled())
            .map(|s| s.data)
            .collect();
        if !batch.is_empty() && self.queue.try_send(batch).is_err() {
            tracing::warn!("OTLP queue unavailable, dropped spans");
        }
    }
}

/// A partial acceptance also returns HTTP 200. Never retry it or log collector text.
async fn partial_success(mut reply: reqwest::Response) -> Result<Option<u64>, ()> {
    let mut body = Vec::new();
    while let Some(chunk) = reply.chunk().await.map_err(|_| ())? {
        if body.len() + chunk.len() > 64 * 1024 {
            return Err(());
        }
        body.extend_from_slice(&chunk);
    }
    if body.is_empty() {
        return Ok(None);
    }
    let response: Value = serde_json::from_slice(&body).map_err(|_| ())?;
    let Some(partial) = response.get("partialSuccess") else {
        return Ok(None);
    };
    let count = match partial.get("rejectedSpans") {
        Some(Value::String(n)) => n.parse().map_err(|_| ())?,
        Some(n) => n.as_u64().ok_or(())?,
        None => 0,
    };
    let warning = partial["errorMessage"]
        .as_str()
        .is_some_and(|s| !s.is_empty());
    Ok((count > 0 || warning).then_some(count))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn http_success_can_report_rejections_or_warnings() {
        for (body, expected) in [
            ("{}", Ok(None)),
            (r#"{"partialSuccess":{}}"#, Ok(None)),
            (r#"{"partialSuccess":{"rejectedSpans":"12"}}"#, Ok(Some(12))),
            (r#"{"partialSuccess":{"rejectedSpans":3}}"#, Ok(Some(3))),
            (
                r#"{"partialSuccess":{"errorMessage":"private"}}"#,
                Ok(Some(0)),
            ),
            ("invalid", Err(())),
        ] {
            let reply = http::Response::new(body).into();
            assert_eq!(partial_success(reply).await, expected);
        }
    }

    const PARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

    #[test]
    fn only_valid_v00_headers_cross_the_queue() {
        for bad in [
            PARENT.to_uppercase(),
            PARENT.replace("00-", "ff-"),
            PARENT.replace("00f067aa0ba902b7", "0000000000000000"),
            PARENT.replace(&PARENT[3..35], &"0".repeat(32)),
            PARENT.replace("4b", "+b"),
            PARENT.replace("01", "0g"),
            format!("{PARENT}-extra"),
            PARENT[1..].into(),
        ] {
            assert!(bad.parse::<TraceContext>().is_err(), "{bad}");
        }
        let parent: TraceContext = PARENT.parse().unwrap();
        assert_eq!(parent.to_string(), PARENT);
        let root = TraceContext::root();
        assert_eq!(root.to_string().parse::<TraceContext>(), Ok(root));
    }

    #[test]
    fn retries_are_siblings_and_unsampled_parents_stay_silent() {
        let (queue, mut receiver) = mpsc::channel(1);
        let exporter = Exporter { queue };
        let now = Utc::now();
        let attempt = |parent: &str| {
            Span::new(
                parent.parse::<TraceContext>().unwrap().child(),
                "worker",
                now,
                now - chrono::Duration::seconds(1),
            )
        };
        exporter.send(attempt(&PARENT.replace("-01", "-00")));
        assert!(receiver.try_recv().is_err());
        exporter.send_batch([
            attempt(PARENT).int("attempt", 1).failed(true),
            attempt(PARENT).double("cost", 0.0),
        ]);
        // A full queue drops the next batch without waiting.
        exporter.send(attempt(PARENT));
        let spans = receiver.try_recv().unwrap();
        assert!(receiver.try_recv().is_err());
        assert_eq!(spans.len(), 2);
        for span in &spans {
            assert_eq!(span["traceId"], &PARENT[3..35]);
            assert_eq!(span["parentSpanId"], &PARENT[36..52]);
            assert_eq!(span["startTimeUnixNano"], span["endTimeUnixNano"]);
        }
        assert_ne!(spans[0]["spanId"], spans[1]["spanId"]);
        assert_eq!(spans[0]["status"]["code"], 2);
        assert_eq!(spans[0]["attributes"][0]["value"]["intValue"], "1");
        assert_eq!(spans[1]["attributes"][0]["value"]["doubleValue"], 0.0);
    }

    #[test]
    fn disabled_or_unsafe_endpoint_never_starts_an_exporter() {
        for url in [
            "",
            "http://example.org",
            "https://user:pass@example.org",
            "invalid",
        ] {
            assert!(Exporter::new("worker", url, None).is_none());
        }
    }
}
