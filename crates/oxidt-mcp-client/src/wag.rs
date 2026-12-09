//! Get an access token for a remote MCP server with a Workload Authorization
//! Grant (feature `wag`), the way an agent platform does: no sign-in, no
//! client registration, no refresh token. **Experimental**: follows
//! draft-carleton-workload-authz-grant-02 and will change with it.
//!
//! 1. [`discover`] reads the MCP server's protected resource metadata (where
//!    its 401 challenge points, else the well-known locations), takes
//!    its first authorization server, and reads that server's metadata. The
//!    [`AuthorizationServer::issuer`] it returns is the `aud` of the grant to
//!    mint (with `oxidt-wag` or the platform's own signer).
//! 2. [`request_token`] posts the grant and returns the access token. When it
//!    expires, mint a new grant and ask again.
//!
//! Discovery is done here rather than by rmcp: rmcp's metadata type needs an
//! `authorization_endpoint`, which an authorization server that only accepts
//! grants does not have (the draft's own §8 example has none).
//!
//! Every request goes through the same public-https, address-pinned,
//! no-redirect client as [`crate::oauth`]. Nothing the server sends reaches
//! an [`Error`] message.

use std::time::{Duration, SystemTime};

use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::oauth::{FLOW_TIMEOUT, MAX_RESPONSE, REFRESH_TIMEOUT, endpoint, pinned, usable};

/// The `grant_type` of the token request.
pub const GRANT_TYPE_JWT_BEARER: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
/// What an authorization server lists in
/// `authorization_grant_profiles_supported` when it accepts these grants.
pub const GRANT_PROFILE: &str = "urn:ietf:params:oauth:grant-profile:wag";

/// Why no token was obtained. The text is safe to show.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("enter a public https server URL")]
    Url,
    #[error("this server publishes no protected resource metadata")]
    NotOffered,
    #[error("could not discover the server's authorization server")]
    Discovery,
    #[error("the authorization server's issuer could not be verified")]
    Issuer,
    #[error("could not reach the authorization server")]
    Unreachable,
    #[error("the authorization server refused the grant")]
    Refused,
    #[error("the authorization server did not allow the requested scope")]
    Scope,
    #[error("the authorization server does not issue tokens for this resource")]
    Target,
    #[error("the authorization server returned an unusable access token")]
    Token,
    #[error("the request timed out")]
    Timeout,
}

/// Where to post a grant for one MCP server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationServer {
    /// The MCP server's identifier from its protected resource metadata:
    /// what to send as `resource`.
    pub resource: String,
    /// The authorization server's issuer identifier, checked against its
    /// metadata: the grant's `aud`.
    pub issuer: String,
    pub token_endpoint: String,
    /// It lists the WAG grant profile. MCP's profile requires that; the draft
    /// and Claude Managed Agents only recommend it.
    pub wag: bool,
}

/// An access token and when it stops working.
#[derive(Debug)]
pub struct AccessToken {
    pub token: SecretString,
    pub expires_at: SystemTime,
    /// The scope granted, when the server said.
    pub scope: Option<String>,
}

/// How requests leave: through the address guard, or (tests) straight to a
/// local fake.
enum Net {
    Public,
    #[cfg(test)]
    Direct(reqwest::Client),
}

impl Net {
    async fn client(&self, address: &str) -> Result<(Url, reqwest::Client), Error> {
        match self {
            Net::Public => {
                let url = endpoint(address).map_err(|_| Error::Discovery)?;
                let client = pinned(&url).await.map_err(|_| Error::Unreachable)?;
                Ok((url, client))
            }
            #[cfg(test)]
            Net::Direct(client) => Ok((
                Url::parse(address).map_err(|_| Error::Discovery)?,
                client.clone(),
            )),
        }
    }
}

/// Find the authorization server for the MCP server at `mcp_url`.
pub async fn discover(mcp_url: &str) -> Result<AuthorizationServer, Error> {
    let url = oxidt_egress::check_url(mcp_url, &oxidt_egress::UrlPolicy::default())
        .map_err(|_| Error::Url)?;
    tokio::time::timeout(FLOW_TIMEOUT, find(&Net::Public, &url))
        .await
        .map_err(|_| Error::Timeout)?
}

async fn find(net: &Net, mcp: &Url) -> Result<AuthorizationServer, Error> {
    // Where the endpoint's 401 challenge points (RFC 9728 §5.1, as the MCP
    // spec asks). A pointer that cannot be fetched (not public https, not
    // reachable) is passed over, as rmcp does.
    let mut prm = match challenge(net, mcp).await? {
        Some(advertised) => get_json(net, &advertised).await.ok().flatten(),
        None => None,
    };
    // Then RFC 9728 §3.1 and the same fallbacks rmcp tries.
    for path in well_known(mcp.path(), "oauth-protected-resource") {
        if prm.is_some() {
            break;
        }
        prm = get_json(net, &at(mcp, &path)).await?;
    }
    let prm = prm.ok_or(Error::NotOffered)?;
    let resource = prm["resource"].as_str().ok_or(Error::Discovery)?;
    if !same_resource(mcp, &Url::parse(resource).map_err(|_| Error::Discovery)?) {
        return Err(Error::Discovery);
    }
    // The first one only, as the MCP spec and Claude do.
    let issuer = prm["authorization_servers"][0]
        .as_str()
        .ok_or(Error::Discovery)?;
    let base = Url::parse(issuer).map_err(|_| Error::Discovery)?;
    for candidate in authorization_server_metadata(&base) {
        let Some(doc) = get_json(net, &candidate).await? else {
            continue;
        };
        // RFC 8414 §3.3: the issuer it states must be the one named. The
        // grant is minted for it; a server answering for another issuer
        // would collect a grant meant for someone else.
        if doc["issuer"].as_str() != Some(issuer) {
            return Err(Error::Issuer);
        }
        let token_endpoint = doc["token_endpoint"].as_str().ok_or(Error::Discovery)?;
        let wag = doc["authorization_grant_profiles_supported"]
            .as_array()
            .is_some_and(|profiles| profiles.iter().any(|p| p == GRANT_PROFILE));
        return Ok(AuthorizationServer {
            resource: resource.to_owned(),
            issuer: issuer.to_owned(),
            token_endpoint: token_endpoint.to_owned(),
            wag,
        });
    }
    Err(Error::Discovery)
}

/// Post `assertion` to the token endpoint for `resource` (normally
/// [`AuthorizationServer::resource`]). The assertion is single-use: mint a
/// new one for every call.
pub async fn request_token(
    server: &AuthorizationServer,
    resource: &str,
    assertion: &str,
    scope: Option<&str>,
) -> Result<AccessToken, Error> {
    tokio::time::timeout(
        REFRESH_TIMEOUT,
        post(&Net::Public, server, resource, assertion, scope),
    )
    .await
    .map_err(|_| Error::Timeout)?
}

async fn post(
    net: &Net,
    server: &AuthorizationServer,
    resource: &str,
    assertion: &str,
    scope: Option<&str>,
) -> Result<AccessToken, Error> {
    // Finished before the first await: the serializer is not `Send`.
    let body = {
        let mut form = url::form_urlencoded::Serializer::new(String::new());
        form.append_pair("grant_type", GRANT_TYPE_JWT_BEARER)
            .append_pair("assertion", assertion)
            .append_pair("resource", resource);
        if let Some(scope) = scope {
            form.append_pair("scope", scope);
        }
        form.finish()
    };
    let (url, client) = net.client(&server.token_endpoint).await?;
    let response = client
        .post(url)
        .header("content-type", "application/x-www-form-urlencoded")
        .header("accept", "application/json")
        .body(body)
        .send()
        .await
        .map_err(|_| Error::Unreachable)?;
    let success = response.status().is_success();
    let body: Value = serde_json::from_slice(&read(response).await?).unwrap_or_default();
    if !success {
        // Only the protocol's own error code is read.
        return Err(match body["error"].as_str() {
            Some("invalid_scope") => Error::Scope,
            Some("invalid_target") => Error::Target,
            _ => Error::Refused,
        });
    }
    #[derive(Deserialize)]
    struct Answer {
        access_token: String,
        token_type: Option<String>,
        expires_in: u64,
        scope: Option<String>,
    }
    let answer: Answer = serde_json::from_value(body).map_err(|_| Error::Token)?;
    let bearer = answer
        .token_type
        .as_deref()
        .is_none_or(|t| t.eq_ignore_ascii_case("bearer"));
    if !bearer || answer.expires_in == 0 {
        return Err(Error::Token);
    }
    let expires_at = SystemTime::now()
        .checked_add(Duration::from_secs(answer.expires_in))
        .ok_or(Error::Token)?;
    Ok(AccessToken {
        token: usable(answer.access_token).map_err(|_| Error::Token)?,
        expires_at,
        scope: answer.scope,
    })
}

/// The `resource_metadata` URL in the MCP endpoint's 401 challenge, if it
/// answers an unauthenticated GET with one. Only the status and headers are
/// read: the body may be an endless event stream.
async fn challenge(net: &Net, mcp: &Url) -> Result<Option<Url>, Error> {
    let (url, client) = net.client(mcp.as_str()).await?;
    let response = client
        .get(url)
        .send()
        .await
        .map_err(|_| Error::Unreachable)?;
    if response.status() != reqwest::StatusCode::UNAUTHORIZED {
        return Ok(None);
    }
    Ok(response
        .headers()
        .get_all(reqwest::header::WWW_AUTHENTICATE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find_map(resource_metadata)
        .and_then(|metadata| mcp.join(&metadata).ok()))
}

/// The `resource_metadata` parameter of a `WWW-Authenticate` value, quoted
/// or not.
fn resource_metadata(header: &str) -> Option<String> {
    const KEY: &str = "resource_metadata=";
    let start = header.to_ascii_lowercase().find(KEY)? + KEY.len();
    let rest = header[start..].trim_start();
    let Some(quoted) = rest.strip_prefix('"') else {
        let token = rest.split([',', ' ']).next().unwrap_or_default();
        return (!token.is_empty()).then(|| token.to_owned());
    };
    let mut value = String::new();
    let mut chars = quoted.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(value),
            '\\' => value.push(chars.next()?),
            c => value.push(c),
        }
    }
    None
}

/// A JSON object from a 200, `None` for any other status or a body that is
/// not one.
async fn get_json(net: &Net, address: &Url) -> Result<Option<Value>, Error> {
    let (url, client) = net.client(address.as_str()).await?;
    let response = client
        .get(url)
        .header("accept", "application/json")
        .send()
        .await
        .map_err(|_| Error::Unreachable)?;
    if response.status() != reqwest::StatusCode::OK {
        return Ok(None);
    }
    let body = read(response).await?;
    Ok(serde_json::from_slice::<Value>(&body)
        .ok()
        .filter(Value::is_object))
}

async fn read(mut response: reqwest::Response) -> Result<Vec<u8>, Error> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| Error::Unreachable)? {
        if body.len() + chunk.len() > MAX_RESPONSE {
            return Err(Error::Unreachable);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn at(base: &Url, path: &str) -> Url {
    let mut url = base.clone();
    url.set_query(None);
    url.set_fragment(None);
    url.set_path(path);
    url
}

/// Protected resource metadata locations for a resource path, in rmcp's
/// order: path inserted (RFC 9728), path appended, root.
fn well_known(path: &str, document: &str) -> Vec<String> {
    let trimmed = path.trim_matches('/');
    let root = format!("/.well-known/{document}");
    if trimmed.is_empty() {
        return vec![root];
    }
    vec![
        format!("{root}/{trimmed}"),
        format!("/{trimmed}/.well-known/{document}"),
        root,
    ]
}

/// Authorization server metadata locations for an issuer, in rmcp's order
/// (MCP 2025-11-25 §4.3).
fn authorization_server_metadata(issuer: &Url) -> Vec<Url> {
    let trimmed = issuer.path().trim_matches('/');
    let paths = if trimmed.is_empty() {
        vec![
            "/.well-known/oauth-authorization-server".to_owned(),
            "/.well-known/openid-configuration".to_owned(),
        ]
    } else {
        vec![
            format!("/.well-known/oauth-authorization-server/{trimmed}"),
            format!("/.well-known/openid-configuration/{trimmed}"),
            format!("/{trimmed}/.well-known/openid-configuration"),
            "/.well-known/oauth-authorization-server".to_owned(),
        ]
    };
    paths.iter().map(|path| at(issuer, path)).collect()
}

/// The metadata's `resource` names this MCP server: the same origin, and the
/// same path or a parent of it (rmcp's rule).
fn same_resource(mcp: &Url, resource: &Url) -> bool {
    if mcp.origin() != resource.origin() || resource.fragment().is_some() {
        return false;
    }
    let (ours, theirs) = (mcp.path(), resource.path());
    ours == theirs
        || (ours.starts_with(theirs)
            && (theirs.ends_with('/') || ours.as_bytes().get(theirs.len()) == Some(&b'/')))
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        sync::{Arc, Mutex},
    };

    use axum::{
        Json, Router,
        http::StatusCode,
        response::IntoResponse,
        routing::{get, post as post_route},
    };
    use rmcp::transport::auth::AuthorizationMetadata;
    use secrecy::ExposeSecret;
    use serde_json::json;

    use super::*;

    type Seen = Arc<Mutex<Vec<HashMap<String, String>>>>;

    /// An MCP server's metadata and its grant-only authorization server, on
    /// one local origin. `issuer` overrides what the AS metadata claims;
    /// `answer` is the token endpoint's status and body.
    async fn fake(issuer: Option<&str>, answer: (StatusCode, Value)) -> (String, Seen) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let seen: Seen = Arc::default();
        let prm = json!({
            "resource": format!("{base}/mcp"),
            "authorization_servers": [format!("{base}/auth"), "https://second.example.com"],
        });
        // The draft's §8 example shape: no authorization_endpoint.
        let metadata = json!({
            "issuer": issuer.map_or(format!("{base}/auth"), str::to_owned),
            "token_endpoint": format!("{base}/auth/token"),
            "grant_types_supported": [GRANT_TYPE_JWT_BEARER],
            "authorization_grant_profiles_supported": [GRANT_PROFILE],
        });
        // More MCP endpoints that answer 401: one points at metadata outside
        // the well-known paths; the others at nothing, or at a URL that
        // cannot be fetched, their metadata being at the well-known path.
        let prm_for = |path: &str| {
            let mut doc = prm.clone();
            doc["resource"] = json!(format!("{base}/{path}"));
            doc
        };
        let (pointed, dangling, unfetchable) = (
            prm_for("challenged"),
            prm_for("dangling"),
            prm_for("unfetchable"),
        );
        let challenge = |metadata: String| {
            let header = format!(r#"Bearer error="invalid_token", resource_metadata="{metadata}""#);
            move || async move {
                (StatusCode::UNAUTHORIZED, [("www-authenticate", header)]).into_response()
            }
        };
        let requests = seen.clone();
        let router = Router::new()
            .route(
                "/.well-known/oauth-protected-resource/mcp",
                get(move || async move { Json(prm) }),
            )
            .route(
                "/challenged",
                get(challenge(format!("{base}/meta/challenged"))),
            )
            .route(
                "/meta/challenged",
                get(move || async move { Json(pointed) }),
            )
            .route("/dangling", get(challenge(format!("{base}/meta/gone"))))
            .route(
                "/.well-known/oauth-protected-resource/dangling",
                get(move || async move { Json(dangling) }),
            )
            // https to this plain-http listener: the fetch fails.
            .route(
                "/unfetchable",
                get(challenge(format!(
                    "{}/meta/challenged",
                    base.replace("http://", "https://")
                ))),
            )
            .route(
                "/.well-known/oauth-protected-resource/unfetchable",
                get(move || async move { Json(unfetchable) }),
            )
            .route(
                "/.well-known/oauth-authorization-server/auth",
                get(move || async move { Json(metadata) }),
            )
            .route(
                "/auth/token",
                post_route(move |body: String| {
                    let form = url::form_urlencoded::parse(body.as_bytes())
                        .into_owned()
                        .collect();
                    requests.lock().unwrap().push(form);
                    async move { (answer.0, Json(answer.1)).into_response() }
                }),
            );
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        (base, seen)
    }

    fn direct() -> Net {
        Net::Direct(reqwest::Client::builder().no_proxy().build().unwrap())
    }

    fn ok() -> (StatusCode, Value) {
        let body = json!({"access_token": "at-1", "token_type": "Bearer", "expires_in": 300, "scope": "mcp"});
        (StatusCode::OK, body)
    }

    #[tokio::test]
    async fn discovers_a_grant_only_authorization_server_and_gets_a_token() {
        let (base, seen) = fake(None, ok()).await;
        let mcp = Url::parse(&format!("{base}/mcp")).unwrap();
        let server = find(&direct(), &mcp).await.unwrap();
        assert_eq!(
            server,
            AuthorizationServer {
                resource: format!("{base}/mcp"),
                issuer: format!("{base}/auth"),
                token_endpoint: format!("{base}/auth/token"),
                wag: true,
            }
        );

        let before = SystemTime::now();
        let token = post(&direct(), &server, &server.resource, "a.b.c", Some("mcp"))
            .await
            .unwrap();
        assert_eq!(token.token.expose_secret(), "at-1");
        assert_eq!(token.scope.as_deref(), Some("mcp"));
        assert!(token.expires_at >= before + Duration::from_secs(300));

        let form = seen.lock().unwrap()[0].clone();
        let expected: HashMap<String, String> = [
            ("grant_type", GRANT_TYPE_JWT_BEARER),
            ("assertion", "a.b.c"),
            ("resource", &format!("{base}/mcp")),
            ("scope", "mcp"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
        // No client_id, no secret.
        assert_eq!(form, expected);
    }

    #[tokio::test]
    async fn the_endpoints_401_challenge_points_at_its_metadata() {
        let (base, _) = fake(None, ok()).await;
        let mcp = Url::parse(&format!("{base}/challenged")).unwrap();
        let server = find(&direct(), &mcp).await.unwrap();
        assert_eq!(server.resource, format!("{base}/challenged"));
        assert_eq!(server.issuer, format!("{base}/auth"));
        // A pointer to nothing, or one that cannot be fetched, falls back to
        // the well-known paths.
        for path in ["dangling", "unfetchable"] {
            let mcp = Url::parse(&format!("{base}/{path}")).unwrap();
            let server = find(&direct(), &mcp).await.unwrap();
            assert_eq!(server.resource, format!("{base}/{path}"));
        }
    }

    #[test]
    fn the_challenges_resource_metadata_is_read() {
        for (header, expected) in [
            (
                r#"Bearer resource_metadata="https://a.example.com/m", scope="mcp""#,
                Some("https://a.example.com/m"),
            ),
            (
                r#"Basic realm="x", Bearer Resource_Metadata=https://a.example.com/m"#,
                Some("https://a.example.com/m"),
            ),
            (r#"Bearer resource_metadata="a\"b""#, Some(r#"a"b"#)),
            (r#"Bearer error="invalid_token""#, None),
            (r#"Bearer resource_metadata="unterminated"#, None),
            ("Bearer resource_metadata=", None),
        ] {
            assert_eq!(resource_metadata(header).as_deref(), expected, "{header}");
        }
    }

    #[test]
    fn discovery_locations_and_resource_matching_follow_rmcp() {
        assert_eq!(
            well_known("/mcp", "oauth-protected-resource"),
            [
                "/.well-known/oauth-protected-resource/mcp",
                "/mcp/.well-known/oauth-protected-resource",
                "/.well-known/oauth-protected-resource",
            ]
        );
        assert_eq!(
            well_known("/", "oauth-protected-resource"),
            ["/.well-known/oauth-protected-resource"]
        );
        let urls = |issuer: &str| -> Vec<String> {
            authorization_server_metadata(&Url::parse(issuer).unwrap())
                .iter()
                .map(Url::to_string)
                .collect()
        };
        assert_eq!(
            urls("https://auth.example.com"),
            [
                "https://auth.example.com/.well-known/oauth-authorization-server",
                "https://auth.example.com/.well-known/openid-configuration",
            ]
        );
        assert_eq!(
            urls("https://auth.example.com/tenant1"),
            [
                "https://auth.example.com/.well-known/oauth-authorization-server/tenant1",
                "https://auth.example.com/.well-known/openid-configuration/tenant1",
                "https://auth.example.com/tenant1/.well-known/openid-configuration",
                "https://auth.example.com/.well-known/oauth-authorization-server",
            ]
        );

        let mcp = Url::parse("https://mcp.example.com/v1/mcp").unwrap();
        let same = |resource: &str| same_resource(&mcp, &Url::parse(resource).unwrap());
        for resource in [
            "https://mcp.example.com/v1/mcp",
            "https://mcp.example.com/v1",
            "https://mcp.example.com/v1/",
            "https://mcp.example.com/",
            "https://mcp.example.com:443/v1/mcp",
        ] {
            assert!(same(resource), "{resource}");
        }
        for resource in [
            "https://mcp.example.com/v1/mc",
            "https://mcp.example.com/v1/mcp/more",
            "https://mcp.example.com:8443/v1/mcp",
            "http://mcp.example.com/v1/mcp",
            "https://other.example.com/v1/mcp",
            "https://mcp.example.com/v1/mcp#frag",
        ] {
            assert!(!same(resource), "{resource}");
        }
    }

    #[test]
    fn rmcp_cannot_read_the_drafts_metadata_example() {
        let example = json!({
            "issuer": "https://as.example.com",
            "token_endpoint": "https://as.example.com/token",
            "grant_types_supported": [GRANT_TYPE_JWT_BEARER],
            "authorization_grant_profiles_supported": [GRANT_PROFILE]
        });
        assert!(serde_json::from_value::<AuthorizationMetadata>(example).is_err());
    }

    #[tokio::test]
    async fn metadata_for_another_issuer_is_refused() {
        let (base, _) = fake(Some("https://attacker.example.com"), ok()).await;
        let mcp = Url::parse(&format!("{base}/mcp")).unwrap();
        assert_eq!(find(&direct(), &mcp).await, Err(Error::Issuer));
        // Nothing published for this path: no metadata, no grant.
        let other = Url::parse(&format!("{base}/other")).unwrap();
        assert_eq!(find(&direct(), &other).await, Err(Error::NotOffered));
    }

    #[tokio::test]
    async fn refusals_and_bad_answers_map_to_fixed_errors() {
        let server = |base: &str| AuthorizationServer {
            resource: format!("{base}/mcp"),
            issuer: format!("{base}/auth"),
            token_endpoint: format!("{base}/auth/token"),
            wag: true,
        };
        for (answer, expected) in [
            (
                (
                    StatusCode::BAD_REQUEST,
                    json!({"error": "invalid_target", "error_description": "secret"}),
                ),
                Error::Target,
            ),
            (
                (StatusCode::BAD_REQUEST, json!({"error": "invalid_scope"})),
                Error::Scope,
            ),
            (
                (StatusCode::BAD_REQUEST, json!({"error": "invalid_grant"})),
                Error::Refused,
            ),
            (
                (
                    StatusCode::OK,
                    json!({"access_token": "at", "token_type": "Bearer"}),
                ),
                Error::Token,
            ),
            (
                (
                    StatusCode::OK,
                    json!({"access_token": "at", "token_type": "mac", "expires_in": 60}),
                ),
                Error::Token,
            ),
            (
                (
                    StatusCode::OK,
                    json!({"access_token": "at", "expires_in": u64::MAX}),
                ),
                Error::Token,
            ),
        ] {
            let (base, _) = fake(None, answer).await;
            let s = server(&base);
            let got = post(&direct(), &s, &s.resource, "a.b.c", None).await;
            assert_eq!(got.err(), Some(expected));
        }
        // token_type may be left out, or in any case.
        let (base, _) = fake(
            None,
            (
                StatusCode::OK,
                json!({"access_token": "at", "expires_in": 60}),
            ),
        )
        .await;
        let s = server(&base);
        assert!(
            post(&direct(), &s, &s.resource, "a.b.c", None)
                .await
                .is_ok()
        );
    }

    #[test]
    fn the_public_futures_can_be_spawned() {
        fn send<T: Send>(_: T) {}
        let server = AuthorizationServer {
            resource: String::new(),
            issuer: String::new(),
            token_endpoint: String::new(),
            wag: true,
        };
        send(discover(""));
        send(request_token(&server, "", "", None));
    }

    #[tokio::test]
    async fn the_public_functions_reach_only_public_https() {
        assert_eq!(
            discover("http://service.example.com/mcp").await,
            Err(Error::Url)
        );
        // A loopback address is refused at the address guard, before any
        // connection.
        for url in ["https://127.0.0.1/mcp", "https://[::1]/mcp"] {
            assert_eq!(discover(url).await, Err(Error::Unreachable), "{url}");
        }
        let local = AuthorizationServer {
            resource: "https://127.0.0.1/mcp".into(),
            issuer: "https://127.0.0.1".into(),
            token_endpoint: "https://127.0.0.1/token".into(),
            wag: true,
        };
        let got = request_token(&local, &local.resource, "a.b.c", None).await;
        assert_eq!(got.err(), Some(Error::Unreachable));
    }
}
