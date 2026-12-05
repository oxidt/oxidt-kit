use std::time::Duration;

use crate::{Error, Pinned};

/// How long a pinned client may take. `total` bounds each whole request,
/// `connect` just the TCP + TLS handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeouts {
    pub connect: Duration,
    pub total: Duration,
}

/// A client that resolves only `pinned.host`, and only to the addresses that
/// were checked; any other host name fails to resolve. https only, no proxy,
/// no redirects, no retries.
///
/// Build a new one per host: a pin covers exactly one. Walk redirects yourself
/// with [`next_hop`](crate::next_hop), guarding and pinning each hop. A URL
/// with a literal IP address skips DNS altogether, so the pin cannot stop it:
/// send only URLs you guarded.
pub fn pinned_client(pinned: &Pinned, timeouts: Timeouts) -> Result<reqwest::Client, Error> {
    pin(reqwest::Client::builder(), pinned)
        .connect_timeout(timeouts.connect)
        .timeout(timeouts.total)
        .build()
        .map_err(|e| Error::Client(e.to_string()))
}

/// Apply the whole egress policy to a builder you configure further: https
/// only, no proxy (environment proxies included), no redirects, no retries,
/// `pinned.host` resolved to `pinned.addrs` only, and no other name resolved.
pub fn pin(builder: reqwest::ClientBuilder, pinned: &Pinned) -> reqwest::ClientBuilder {
    builder
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        // A replayed request is a second write the user never asked for.
        .retry(reqwest::retry::never())
        .dns_resolver(RefuseUnpinned)
        .resolve_to_addrs(&pinned.host, &pinned.addrs)
}

/// The resolver behind the pin. reqwest answers `pinned.host` from
/// `resolve_to_addrs` before asking it, so it only ever sees names nobody
/// checked, and refuses them.
struct RefuseUnpinned;

impl reqwest::dns::Resolve for RefuseUnpinned {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move { Err(format!("{host} is not the pinned host").into()) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn only_the_pinned_host_resolves() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let pinned = Pinned {
            host: "pinned.test".to_string(),
            addrs: vec![listener.local_addr().unwrap()],
        };
        let second = Duration::from_secs(2);
        let client = pinned_client(
            &pinned,
            Timeouts {
                connect: second,
                total: second,
            },
        )
        .unwrap();

        let err = client
            .get(format!("https://other.test:{port}/"))
            .send()
            .await
            .unwrap_err();
        let mut chain = String::new();
        let mut source: Option<&dyn std::error::Error> = Some(&err);
        while let Some(e) = source {
            chain.push_str(&e.to_string());
            source = e.source();
        }
        assert!(
            chain.contains("other.test is not the pinned host"),
            "{chain}"
        );

        // The pinned host still connects, to the checked address.
        let accepted = tokio::spawn(async move { listener.accept().await.is_ok() });
        let _ = client
            .get(format!("https://pinned.test:{port}/"))
            .send()
            .await;
        assert!(accepted.await.unwrap());
    }

    #[test]
    fn a_public_pin_builds_a_client() {
        let pinned = crate::guard_host(&url::Url::parse("https://1.1.1.1/").unwrap()).unwrap();
        let second = Duration::from_secs(1);
        assert!(
            pinned_client(
                &pinned,
                Timeouts {
                    connect: second,
                    total: second
                }
            )
            .is_ok()
        );
    }
}
