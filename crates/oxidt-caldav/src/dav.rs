use std::time::Duration;

use oxidt_egress::{Timeouts, UrlPolicy, check_url, guard_host_async, pinned_client};
use reqwest::{Method, StatusCode};
use secrecy::ExposeSecret;
use url::Url;

use crate::{Account, Calendar, Component, Error, Object, PutMode, PutOutcome, Query, Stored};

const TIMEOUTS: Timeouts = Timeouts {
    connect: Duration::from_secs(10),
    total: Duration::from_secs(20),
};
/// The most a single response body may hold, error pages included. A judgment
/// call, not a measurement: a multistatus entry is around a kilobyte, so this
/// fits thousands of objects in one REPORT while keeping a hostile server
/// from filling memory.
const MAX_BODY: usize = 8 * 1024 * 1024;
/// The most attributes one XML element may carry, and the most namespace
/// prefixes that may be in scope at once. Real answers use a handful of each.
/// The parser's work grows with the square of the first and its memory with the
/// second times the elements, so without a limit [`MAX_BODY`] bytes can keep
/// it busy for a minute or fill gigabytes.
const MAX_ATTRIBUTES: usize = 64;
const MAX_PREFIXES: usize = 64;
/// The most bytes a prefix's namespace name may have. The parser compares the
/// names for each pair of an element's attributes.
const MAX_NAMESPACE: usize = 1024;
const DAV: &str = "DAV:";
const CALDAV: &str = "urn:ietf:params:xml:ns:caldav";
const APPLE: &str = "http://apple.com/ns/ical/";

const PRINCIPAL: &str =
    r#"<d:propfind xmlns:d="DAV:"><d:prop><d:current-user-principal/></d:prop></d:propfind>"#;
const HOME: &str = r#"<d:propfind xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:prop><c:calendar-home-set/></d:prop></d:propfind>"#;
const RESOURCETYPE: &str =
    r#"<d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/></d:prop></d:propfind>"#;
const LIST: &str = r#"<d:propfind xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:a="http://apple.com/ns/ical/"><d:prop><d:displayname/><d:resourcetype/><c:supported-calendar-component-set/><a:calendar-color/></d:prop></d:propfind>"#;

/// Find the account's calendars: principal → calendar home → its collections.
pub async fn discover(account: &Account) -> Result<Vec<Calendar>, Error> {
    let mut base = check_url(account.base.as_str(), &UrlPolicy::default())?;
    let (mut status, mut body) = propfind(account, &base, "0", PRINCIPAL).await?;
    // A bare Nextcloud host serves DAV under /remote.php/dav/.
    if matches!(status.as_u16(), 404 | 405) && base.path() == "/" {
        base = base.join("/remote.php/dav/").map_err(|_| Error::Url)?;
        (status, body) = propfind(account, &base, "0", PRINCIPAL).await?;
    }
    let principal = match multistatus(status, &body)?
        .into_iter()
        .find_map(|r| r.principal)
    {
        Some(href) => resolve(account, &base, &href)?,
        None => base,
    };
    let (status, body) = propfind(account, &principal, "0", HOME).await?;
    let home = multistatus(status, &body)?
        .into_iter()
        .find_map(|r| r.home)
        .ok_or(Error::NotFound)?;
    let home = resolve(account, &principal, &home)?;
    let (status, body) = propfind(account, &home, "1", LIST).await?;
    multistatus(status, &body)?
        .into_iter()
        .filter(|r| r.calendar)
        .map(|r| {
            let href = resolve(account, &home, &r.href)?;
            let name = r.name.filter(|n| !n.is_empty()).unwrap_or_else(|| {
                href.as_str()
                    .trim_end_matches('/')
                    .rsplit('/')
                    .next()
                    .unwrap_or_default()
                    .to_string()
            });
            let components = match r.components {
                None => vec![Component::Event, Component::Todo],
                Some(names) => names
                    .iter()
                    .filter_map(|name| match name.as_str() {
                        "VEVENT" => Some(Component::Event),
                        "VTODO" => Some(Component::Todo),
                        _ => None,
                    })
                    .collect(),
            };
            Ok(Calendar {
                href,
                name,
                color: r.color.as_deref().and_then(hex_color),
                components,
            })
        })
        .collect()
}

/// Write `body` to `{collection}/{uid}.ics`.
///
/// Under [`PutMode::CreateOnly`] a `412` means the resource already exists and
/// is reported as [`PutOutcome::AlreadyExists`]; under
/// [`PutMode::Overwrite`] it is [`Error::PreconditionFailed`].
pub async fn put_ics(
    account: &Account,
    collection: &Url,
    uid: &str,
    body: &str,
    mode: PutMode<'_>,
) -> Result<PutOutcome, Error> {
    let url = check_url(
        resource_url(collection, uid)?.as_str(),
        &UrlPolicy::default(),
    )?;
    trusted(account, &url)?;
    let client = client_for(&url).await?;
    Ok(put_with(&client, account, url, body, mode).await?.outcome)
}

/// Write `body` to `url`, a resource the server already named (an
/// [`Object::href`]), and return the new ETag.
///
/// A `412` is [`PutOutcome::AlreadyExists`] under [`PutMode::CreateOnly`] and
/// [`Error::PreconditionFailed`] otherwise.
pub async fn put_object(
    account: &Account,
    url: &Url,
    body: &str,
    mode: PutMode<'_>,
) -> Result<Stored, Error> {
    let url = check_url(url.as_str(), &UrlPolicy::default())?;
    trusted(account, &url)?;
    let client = client_for(&url).await?;
    put_with(&client, account, url, body, mode).await
}

/// Read a collection's VTODOs, or its VEVENTs in a time range.
pub async fn query(
    account: &Account,
    collection: &Url,
    query: Query,
) -> Result<Vec<Object>, Error> {
    let url = check_url(collection.as_str(), &UrlPolicy::default())?;
    trusted(account, &url)?;
    let client = client_for(&url).await?;
    query_with(&client, account, url, query).await
}

/// Delete the resource at `url`. With an `etag`, only if it still carries it
/// (`412` → [`Error::PreconditionFailed`]). Already gone (`404`) counts as done.
pub async fn delete(account: &Account, url: &Url, etag: Option<&str>) -> Result<(), Error> {
    let url = check_url(url.as_str(), &UrlPolicy::default())?;
    trusted(account, &url)?;
    let client = client_for(&url).await?;
    delete_with(&client, account, url, etag).await
}

/// `{collection}/{uid}.ics`, tolerating a collection URL with or without its
/// trailing slash — people paste both, and a doubled slash names a different
/// resource. The uid is one path segment, percent-encoded: a `/`, `..`, `?`
/// or `#` in it never names a resource outside the collection.
pub fn resource_url(collection: &Url, uid: &str) -> Result<Url, Error> {
    let mut url = collection.clone();
    url.path_segments_mut()
        .map_err(|_| Error::Url)?
        .pop_if_empty()
        .push(&format!("{uid}.ics"));
    Ok(url)
}

/// Check that `url` is a WebDAV collection the account can reach — a folder to
/// write files into. Returns it with a trailing slash.
pub async fn validate_folder(account: &Account, url: &str) -> Result<Url, Error> {
    let url = folder_url(url)?;
    let (status, body) = propfind(account, &url, "0", RESOURCETYPE).await?;
    let folder = multistatus(status, &body)?.into_iter().next();
    if !folder.is_some_and(|r| r.collection) {
        return Err(Error::NotACollection);
    }
    Ok(url)
}

/// `url` with a trailing slash. Trimmed first, as [`check_url`] would: a slash
/// put after a pasted line break or space names another folder.
fn folder_url(url: &str) -> Result<Url, Error> {
    let url = url.trim();
    let slash = if url.ends_with('/') { "" } else { "/" };
    Ok(check_url(&format!("{url}{slash}"), &UrlPolicy::default())?)
}

/// A client for `url`'s host alone, pinned to its checked addresses. Built per
/// request, since discovery can hop to another iCloud host (see [`trusted`]).
async fn client_for(url: &Url) -> Result<reqwest::Client, Error> {
    let pinned = tokio::time::timeout(TIMEOUTS.connect, guard_host_async(url))
        .await
        .map_err(|_| oxidt_egress::Error::Resolve(url.host_str().unwrap_or_default().into()))??;
    Ok(pinned_client(&pinned, TIMEOUTS)?)
}

async fn put_with(
    client: &reqwest::Client,
    account: &Account,
    url: Url,
    body: &str,
    mode: PutMode<'_>,
) -> Result<Stored, Error> {
    let mut headers = vec![("Content-Type", "text/calendar; charset=utf-8")];
    match mode {
        PutMode::Overwrite => {}
        PutMode::CreateOnly => headers.push(("If-None-Match", "*")),
        PutMode::IfMatch(etag) => headers.push(("If-Match", etag)),
    }
    let reply = send(client, account, Method::PUT, url, &headers, body.into()).await?;
    let outcome = match reply.status.as_u16() {
        201 => PutOutcome::Created,
        200 | 204 => PutOutcome::Updated,
        412 if mode == PutMode::CreateOnly => PutOutcome::AlreadyExists,
        _ => return Err(failure(reply.status)),
    };
    Ok(Stored {
        outcome,
        etag: reply.etag,
    })
}

async fn query_with(
    client: &reqwest::Client,
    account: &Account,
    url: Url,
    query: Query,
) -> Result<Vec<Object>, Error> {
    let method = Method::from_bytes(b"REPORT").expect("valid method");
    let headers = [("Depth", "1"), ("Content-Type", "application/xml")];
    let body = report_body(query);
    let reply = send(client, account, method, url.clone(), &headers, body).await?;
    multistatus(reply.status, &reply.body)?
        .into_iter()
        .filter_map(|r| Some((r.href, r.etag, r.data?)))
        .map(|(href, etag, ics)| {
            Ok(Object {
                href: resolve(account, &url, &href)?,
                etag,
                ics,
            })
        })
        .collect()
}

/// The `calendar-query` body for `query` (RFC 4791 §7.8).
fn report_body(query: Query) -> String {
    let filter = match query {
        Query::Todos => r#"<c:comp-filter name="VTODO"/>"#.to_string(),
        Query::Events { start, end } => format!(
            r#"<c:comp-filter name="VEVENT"><c:time-range start="{}" end="{}"/></c:comp-filter>"#,
            start.format("%Y%m%dT%H%M%SZ"),
            end.format("%Y%m%dT%H%M%SZ"),
        ),
    };
    format!(
        r#"<c:calendar-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:prop><d:getetag/><c:calendar-data/></d:prop><c:filter><c:comp-filter name="VCALENDAR">{filter}</c:comp-filter></c:filter></c:calendar-query>"#
    )
}

async fn delete_with(
    client: &reqwest::Client,
    account: &Account,
    url: Url,
    etag: Option<&str>,
) -> Result<(), Error> {
    let headers: Vec<_> = etag.map(|etag| ("If-Match", etag)).into_iter().collect();
    let reply = send(
        client,
        account,
        Method::DELETE,
        url,
        &headers,
        String::new(),
    )
    .await?;
    match reply.status.as_u16() {
        200 | 204 | 404 => Ok(()),
        _ => Err(failure(reply.status)),
    }
}

async fn propfind(
    account: &Account,
    url: &Url,
    depth: &str,
    body: &str,
) -> Result<(StatusCode, String), Error> {
    trusted(account, url)?;
    let client = client_for(url).await?;
    let method = Method::from_bytes(b"PROPFIND").expect("valid method");
    let headers = [("Depth", depth), ("Content-Type", "application/xml")];
    let reply = send(&client, account, method, url.clone(), &headers, body.into()).await?;
    Ok((reply.status, reply.body))
}

struct Reply {
    status: StatusCode,
    etag: Option<String>,
    body: String,
}

/// One request with basic auth — only to the account's own origin
/// ([`trusted`]), so a server-sent href can't carry the credentials elsewhere.
async fn send(
    client: &reqwest::Client,
    account: &Account,
    method: Method,
    url: Url,
    headers: &[(&str, &str)],
    body: String,
) -> Result<Reply, Error> {
    trusted(account, &url)?;
    let mut request = client
        .request(method.clone(), url.clone())
        .basic_auth(&account.username, Some(account.password.expose_secret()))
        .body(body);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let response = request.send().await.map_err(Error::Transport)?;
    let status = response.status();
    tracing::debug!(%method, host = url.host_str(), status = status.as_u16(), "caldav");
    let etag = response
        .headers()
        .get(reqwest::header::ETAG)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let body = read_capped(response, MAX_BODY).await?;
    Ok(Reply { status, etag, body })
}

/// The response body, read chunk by chunk and abandoned past `limit` bytes.
/// The count is the authority, not `Content-Length`, which a server may omit
/// or get wrong.
async fn read_capped(mut response: reqwest::Response, limit: usize) -> Result<String, Error> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(Error::Transport)? {
        if body.len() + chunk.len() > limit {
            return Err(Error::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8_lossy(&body).into_owned())
}

/// Whether the account's credentials may go to `url`: the origin (scheme,
/// host, port) of [`Account::base`], and nothing else.
///
/// One exception, because iCloud needs it: an account on an `icloud.com`
/// host may reach any other `icloud.com` host over https on the default
/// port. `caldav.icloud.com` answers discovery, but the calendar home it
/// names lives on a partition host such as `p42-caldav.icloud.com`.
fn trusted(account: &Account, url: &Url) -> Result<(), Error> {
    let base = &account.base;
    if base.origin() == url.origin() {
        return Ok(());
    }
    let icloud = |u: &Url| {
        u.scheme() == "https"
            && u.port().is_none()
            && u.host_str().is_some_and(|h| h.ends_with(".icloud.com"))
    };
    if icloud(base) && icloud(url) {
        return Ok(());
    }
    Err(Error::OtherHost(url.origin().ascii_serialization()))
}

fn failure(status: StatusCode) -> Error {
    match status.as_u16() {
        401 => Error::Unauthorized,
        404 => Error::NotFound,
        412 => Error::PreconditionFailed,
        code => Error::Status {
            code,
            title: status.canonical_reason().unwrap_or_default().to_string(),
        },
    }
}

fn multistatus(status: StatusCode, body: &str) -> Result<Vec<Resource>, Error> {
    match status.as_u16() {
        207 => parse_multistatus(body).ok_or(Error::Xml),
        _ => Err(failure(status)),
    }
}

/// Resolve a server-sent href against the URL it came from, under the same
/// public-https policy as the user's own URL, and only onto an origin the
/// account's credentials may go to ([`trusted`]).
fn resolve(account: &Account, base: &Url, href: &str) -> Result<Url, Error> {
    let url = base.join(href).map_err(|_| Error::Url)?;
    let url = check_url(url.as_str(), &UrlPolicy::default())?;
    trusted(account, &url)?;
    Ok(url)
}

/// `#RRGGBB` from a CalDAV colour, which servers send as `#RRGGBB` or with an
/// alpha byte (`#RRGGBBAA`).
fn hex_color(raw: &str) -> Option<String> {
    let hex = raw.trim().strip_prefix('#')?;
    let rgb = hex.get(..6).filter(|_| matches!(hex.len(), 6 | 8))?;
    rgb.chars()
        .all(|c| c.is_ascii_hexdigit())
        .then(|| format!("#{rgb}"))
}

/// The properties of one `<d:response>` this crate cares about.
#[derive(Debug, Default, PartialEq)]
struct Resource {
    href: String,
    name: Option<String>,
    color: Option<String>,
    etag: Option<String>,
    /// `calendar-data`, entity-decoded.
    data: Option<String>,
    principal: Option<String>,
    home: Option<String>,
    calendar: bool,
    collection: bool,
    /// `None` when the server didn't report the component set (→ both).
    components: Option<Vec<String>>,
}

fn is(node: &roxmltree::Node, ns: &str, name: &str) -> bool {
    node.is_element() && node.tag_name().namespace() == Some(ns) && node.tag_name().name() == name
}

fn href_below(node: roxmltree::Node) -> Option<String> {
    node.descendants()
        .find(|n| is(n, DAV, "href"))
        .and_then(|n| n.text())
        .map(|t| t.trim().to_string())
}

/// All text below `node`, CDATA included — `calendar-data` may come in pieces.
fn text_of(node: roxmltree::Node) -> String {
    node.descendants()
        .filter(|n| n.is_text())
        .filter_map(|n| n.text())
        .collect()
}

/// Whether `xml` stays within [`MAX_ATTRIBUTES`], [`MAX_PREFIXES`] and
/// [`MAX_NAMESPACE`]. Reads tags the way the parser does; where the two could
/// part, the document is malformed and the parser stops there.
fn within_limits(xml: &str) -> bool {
    // The prefixes in scope, and how many there were outside each open element.
    let (mut prefixes, mut open_elements) = (Vec::new(), Vec::new());
    let mut rest = xml;
    while let Some((_, markup)) = rest.split_once('<') {
        rest = markup;
        // Comments, CDATA and instructions may hold anything up to their end.
        let skipped = [("!--", "-->"), ("![CDATA[", "]]>"), ("?", "?>")]
            .iter()
            .find_map(|(open, close)| Some((markup.strip_prefix(open)?, close)));
        if let Some((inside, close)) = skipped {
            rest = inside.split_once(close).map_or("", |(_, after)| after);
            continue;
        }
        let outside = prefixes.len();
        let (mut quote, mut attributes) = (None, 0);
        let (mut declares, mut value) = (false, 0);
        for (at, c) in markup.char_indices() {
            match (quote, c) {
                // Never inside a tag, quoted or not: the parser stops here.
                (_, '<') => return true,
                (Some(open), _) if open == c => {
                    if declares && at - value > MAX_NAMESPACE {
                        return false;
                    }
                    quote = None;
                }
                (Some(_), _) => {}
                (None, '"' | '\'') => (quote, value) = (Some(c), at + 1),
                (None, '=') => {
                    attributes += 1;
                    let name = markup[..at]
                        .trim_end()
                        .rsplit(|c: char| c.is_whitespace() || matches!(c, '"' | '\''))
                        .next()
                        .unwrap_or_default();
                    declares = name.starts_with("xmlns:");
                    if declares && !prefixes.contains(&name) {
                        prefixes.push(name);
                    }
                    if attributes > MAX_ATTRIBUTES || prefixes.len() > MAX_PREFIXES {
                        return false;
                    }
                }
                (None, '>') => {
                    if markup.starts_with('/') {
                        prefixes.truncate(open_elements.pop().unwrap_or_default());
                    } else if markup[..at].ends_with('/') {
                        prefixes.truncate(outside);
                    } else {
                        open_elements.push(outside);
                    }
                    rest = &markup[at..];
                    break;
                }
                (None, _) => {}
            }
        }
    }
    true
}

/// Parse a WebDAV multistatus, reading only properties from 200 propstats.
fn parse_multistatus(xml: &str) -> Option<Vec<Resource>> {
    if !within_limits(xml) {
        return None;
    }
    let doc = roxmltree::Document::parse(xml).ok()?;
    // Only the root's own: nested ones would each be read again by the outer.
    let responses = doc
        .root_element()
        .children()
        .filter(|n| is(n, DAV, "response"));
    Some(
        responses
            .map(|response| {
                let mut r = Resource {
                    href: response
                        .children()
                        .find(|n| is(n, DAV, "href"))
                        .and_then(|n| n.text())
                        .unwrap_or_default()
                        .trim()
                        .to_string(),
                    ..Resource::default()
                };
                let found = response
                    .children()
                    .filter(|n| is(n, DAV, "propstat"))
                    .filter(|p| {
                        p.children()
                            .find(|n| is(n, DAV, "status"))
                            .and_then(|n| n.text())
                            .is_some_and(|s| s.contains(" 200 "))
                    })
                    .flat_map(|p| p.children().filter(|n| is(n, DAV, "prop")))
                    .flat_map(|p| p.children());
                for prop in found {
                    if is(&prop, DAV, "displayname") {
                        r.name = prop.text().map(|t| t.trim().to_string());
                    } else if is(&prop, APPLE, "calendar-color") {
                        r.color = prop.text().map(|t| t.trim().to_string());
                    } else if is(&prop, DAV, "getetag") {
                        r.etag = prop.text().map(|t| t.trim().to_string());
                    } else if is(&prop, CALDAV, "calendar-data") {
                        r.data = Some(text_of(prop)).filter(|t| !t.trim().is_empty());
                    } else if is(&prop, DAV, "current-user-principal") {
                        r.principal = href_below(prop);
                    } else if is(&prop, CALDAV, "calendar-home-set") {
                        r.home = href_below(prop);
                    } else if is(&prop, DAV, "resourcetype") {
                        r.calendar = prop.children().any(|n| is(&n, CALDAV, "calendar"));
                        r.collection = prop.children().any(|n| is(&n, DAV, "collection"));
                    } else if is(&prop, CALDAV, "supported-calendar-component-set") {
                        r.components = Some(
                            prop.children()
                                .filter(|n| is(n, CALDAV, "comp"))
                                .filter_map(|n| n.attribute("name"))
                                .map(str::to_uppercase)
                                .collect(),
                        );
                    }
                }
                r
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;

    #[test]
    fn parses_a_nextcloud_calendar_home() {
        let xml = r#"<?xml version="1.0"?>
<d:multistatus xmlns:d="DAV:" xmlns:s="http://sabredav.org/ns" xmlns:cal="urn:ietf:params:xml:ns:caldav" xmlns:oc="http://owncloud.org/ns">
 <d:response>
  <d:href>/remote.php/dav/calendars/anna/</d:href>
  <d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>
  <d:propstat><d:prop><d:displayname/><cal:supported-calendar-component-set/></d:prop><d:status>HTTP/1.1 404 Not Found</d:status></d:propstat>
 </d:response>
 <d:response>
  <d:href>/remote.php/dav/calendars/anna/personal/</d:href>
  <d:propstat><d:prop>
   <d:displayname>Personal</d:displayname>
   <d:resourcetype><d:collection/><cal:calendar/></d:resourcetype>
   <cal:supported-calendar-component-set><cal:comp name="VEVENT"/><cal:comp name="VTODO"/></cal:supported-calendar-component-set>
  </d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>
 </d:response>
 <d:response>
  <d:href>/remote.php/dav/calendars/anna/tasks/</d:href>
  <d:propstat><d:prop>
   <d:displayname>Tasks</d:displayname>
   <d:resourcetype><d:collection/><cal:calendar/></d:resourcetype>
   <cal:supported-calendar-component-set><cal:comp name="VTODO"/></cal:supported-calendar-component-set>
  </d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>
 </d:response>
 <d:response>
  <d:href>/remote.php/dav/calendars/anna/inbox/</d:href>
  <d:propstat><d:prop><d:resourcetype><d:collection/><cal:schedule-inbox/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>
 </d:response>
</d:multistatus>"#;
        let found = parse_multistatus(xml).unwrap();
        let calendars: Vec<_> = found.iter().filter(|r| r.calendar).collect();
        assert_eq!(found.len(), 4);
        assert_eq!(calendars.len(), 2);
        assert_eq!(calendars[0].name.as_deref(), Some("Personal"));
        assert_eq!(calendars[1].href, "/remote.php/dav/calendars/anna/tasks/");
        assert_eq!(calendars[1].components, Some(vec!["VTODO".to_string()]));
        // A 404 propstat reports nothing, so the home's component set is unknown.
        assert_eq!(found[0].components, None);
        assert!(found[0].collection && !found[0].calendar);

        let principal = parse_multistatus(
            r#"<multistatus xmlns="DAV:"><response><href>/remote.php/dav/</href><propstat><prop><current-user-principal><href>/remote.php/dav/principals/users/anna/</href></current-user-principal></prop><status>HTTP/1.1 200 OK</status></propstat></response></multistatus>"#,
        )
        .unwrap();
        assert_eq!(
            principal[0].principal.as_deref(),
            Some("/remote.php/dav/principals/users/anna/")
        );
    }

    #[test]
    fn an_unreadable_multistatus_is_an_xml_error_and_a_401_is_unauthorized() {
        assert!(matches!(
            multistatus(StatusCode::MULTI_STATUS, "<not xml"),
            Err(Error::Xml)
        ));
        assert!(matches!(
            multistatus(StatusCode::UNAUTHORIZED, ""),
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            multistatus(StatusCode::FORBIDDEN, ""),
            Err(Error::Status { code: 403, .. })
        ));
    }

    #[test]
    fn a_hostile_multistatus_is_refused_before_it_exhausts_the_parser() {
        let many = |n: usize, attribute: &str| -> String {
            (0..n)
                .map(|i| attribute.replace('#', &i.to_string()))
                .collect()
        };
        // Elements nested without end: closed properly, so only depth is odd.
        let deep = format!("{}{}", "<a>".repeat(200_000), "</a>".repeat(200_000));
        assert_eq!(parse_multistatus(&deep), Some(vec![]));

        for hostile in [
            format!("<a {}/>", many(65, "a#='' ")),
            format!("<a {}/>", many(65, "xmlns:n#='u' ")),
            // Prefixes spread over nested elements, `=` spaced out, and a `/>`
            // inside a value; closed siblings give none of them back.
            format!("<a>{}</a>", many(65, "<b xmlns:n# = \"u/>\"><c/><c></c>")),
            // Few attributes, but long names to compare for each pair.
            format!("<a xmlns:n='{}'/>", "u".repeat(1025)),
            // Things that look like the start of a value or of a tag's end.
            format!("<a><!-- ' --><b {}/></a>", many(65, "a#='' ")),
            format!("<a><!--> <x y=' --><b {}/></a>", many(65, "a#='' ")),
            format!("<a><![CDATA[<x y=']]><b {}/></a>", many(65, "a#='' ")),
            format!("<?x y='?><a {}/>", many(65, "a#='' ")),
        ] {
            assert!(!within_limits(&hostile), "{hostile}");
        }
        // Unfinished tags are the parser's to refuse, and are not rescanned.
        let started = std::time::Instant::now();
        assert_eq!(parse_multistatus(&"<a ".repeat(500_000)), None);
        assert!(started.elapsed().as_secs() < 5, "{:?}", started.elapsed());

        // Text is not markup: an Outlook body declares dozens of prefixes.
        let html = many(200, "xmlns:n#=\"u\" ");
        for text in [
            format!("<a>&lt;html {html}></a>"),
            format!("<a><![CDATA[<html {html}>]]></a>"),
            format!("<a {}/>", many(64, "a#='' ")),
        ] {
            assert_eq!(parse_multistatus(&text), Some(vec![]), "{text}");
        }
    }

    #[test]
    fn prefixes_count_only_while_they_are_in_scope() {
        // Each entry names its own prefix, as a generated answer may.
        let entries: String = (0..200)
            .map(|i| {
                format!(
                    "<n{i}:response xmlns:n{i}=\"DAV:\"><n{i}:href>/{i}</n{i}:href>\
                     <x:y xmlns:x{i}='u' xmlns:x='u'/></n{i}:response>"
                )
            })
            .collect();
        let found = parse_multistatus(&format!(
            "<multistatus xmlns=\"DAV:\">{entries}</multistatus>"
        ));
        let hrefs: Vec<_> = found.unwrap().into_iter().map(|r| r.href).collect();
        assert_eq!(hrefs, (0..200).map(|i| format!("/{i}")).collect::<Vec<_>>());

        // Declared again further in, it is still one prefix.
        let again = format!(
            "{}{}",
            "<d:a xmlns:d='DAV:'>".repeat(65),
            "</d:a>".repeat(65)
        );
        assert_eq!(parse_multistatus(&again), Some(vec![]));
    }

    #[test]
    fn a_response_inside_another_is_not_read_again() {
        // Otherwise each of n levels copies all the text below it.
        let (open, close) = (
            "<response><propstat><status>HTTP/1.1 200 OK</status><prop><c:calendar-data>",
            "</c:calendar-data></prop></propstat></response>",
        );
        let xml = format!(
            "<multistatus xmlns=\"DAV:\" xmlns:c=\"{CALDAV}\">{}text{}</multistatus>",
            open.repeat(100),
            close.repeat(100)
        );
        assert_eq!(parse_multistatus(&xml).unwrap().len(), 1);
    }

    #[test]
    fn a_pasted_folder_keeps_its_address_whatever_surrounds_it() {
        for pasted in [
            "https://dav.example.com/notes",
            "https://dav.example.com/notes/",
            " https://dav.example.com/notes \n",
            "https://dav.example.com/notes/\n",
        ] {
            assert_eq!(
                folder_url(pasted).unwrap().as_str(),
                "https://dav.example.com/notes/",
                "{pasted:?}"
            );
        }
    }

    #[test]
    fn server_hrefs_resolve_against_their_origin_under_the_egress_policy() {
        let home = Url::parse("https://dav.example.com/calendars/anna/").unwrap();
        assert_eq!(
            resolve(&account(), &home, "/calendars/anna/work/")
                .unwrap()
                .as_str(),
            "https://dav.example.com/calendars/anna/work/"
        );
        // A server may not bounce discovery onto plain http.
        assert!(matches!(
            resolve(&account(), &home, "http://dav.example.com/calendars/"),
            Err(Error::Egress(oxidt_egress::Error::Scheme))
        ));
    }

    #[test]
    fn an_href_on_another_origin_is_refused_before_the_credentials_go_there() {
        let home = Url::parse("https://dav.example.com/calendars/anna/").unwrap();
        for href in [
            "https://evil.example.net/calendars/",
            "https://p01-caldav.icloud.com/1/calendars/",
            "https://dav.example.com:8443/calendars/",
        ] {
            assert!(
                matches!(resolve(&account(), &home, href), Err(Error::OtherHost(_))),
                "{href}"
            );
        }
    }

    #[test]
    fn an_icloud_account_may_move_to_its_partition_host_and_nowhere_else() {
        let icloud = Account {
            base: Url::parse("https://caldav.icloud.com/").unwrap(),
            ..account()
        };
        let principal = Url::parse("https://caldav.icloud.com/123/principal/").unwrap();
        // How iCloud names the calendar home: absolute, default port spelled out.
        let home = resolve(
            &icloud,
            &principal,
            "https://p42-caldav.icloud.com:443/123/calendars/",
        )
        .unwrap();
        assert_eq!(
            home.as_str(),
            "https://p42-caldav.icloud.com/123/calendars/"
        );
        // A collection stored from discovery is still the account's to write.
        let collection = Url::parse("https://p42-caldav.icloud.com/123/calendars/home/").unwrap();
        trusted(&icloud, &collection).unwrap();

        for href in [
            "https://caldav.icloud.com.evil.com/x/",
            "https://evil-icloud.com/x/",
            "https://p42-caldav.icloud.com:8443/x/",
        ] {
            assert!(
                matches!(resolve(&icloud, &principal, href), Err(Error::OtherHost(_))),
                "{href}"
            );
        }
    }

    #[tokio::test]
    async fn a_request_to_another_origin_never_leaves_with_the_credentials() {
        // Refused before the client is used, so no server is needed.
        let url = Url::parse("https://evil.example.net/cal/x.ics").unwrap();
        let outcome = put_with(
            &reqwest::Client::new(),
            &account(),
            url.clone(),
            "",
            PutMode::Overwrite,
        )
        .await;
        assert!(matches!(outcome, Err(Error::OtherHost(o)) if o == "https://evil.example.net"));
        let outcome = delete_with(&reqwest::Client::new(), &account(), url.clone(), None).await;
        assert!(matches!(outcome, Err(Error::OtherHost(_))));

        // The public entry points refuse before resolving the other host.
        let collection = Url::parse("https://evil.example.net/cal/").unwrap();
        assert!(matches!(
            query(&account(), &collection, Query::Todos).await,
            Err(Error::OtherHost(_))
        ));
        assert!(matches!(
            put_ics(&account(), &collection, "x", "", PutMode::Overwrite).await,
            Err(Error::OtherHost(_))
        ));
        assert!(matches!(
            put_object(&account(), &url, "", PutMode::Overwrite).await,
            Err(Error::OtherHost(_))
        ));
        assert!(matches!(
            delete(&account(), &url, None).await,
            Err(Error::OtherHost(_))
        ));
        assert!(matches!(
            validate_folder(&account(), "https://evil.example.net/notes").await,
            Err(Error::OtherHost(o)) if o == "https://evil.example.net"
        ));
    }

    #[test]
    fn a_collection_url_yields_the_same_resource_with_or_without_a_slash() {
        let with = Url::parse("https://caldav.fastmail.com/dav/calendars/u/1/work/").unwrap();
        let without = Url::parse("https://caldav.fastmail.com/dav/calendars/u/1/work").unwrap();
        assert_eq!(
            resource_url(&with, "dowat-2026-07-30-0900").unwrap(),
            resource_url(&without, "dowat-2026-07-30-0900").unwrap(),
            "people paste both, and a doubled slash is a different resource"
        );
        assert_eq!(
            resource_url(&with, "dowat-2026-07-30-0900")
                .unwrap()
                .as_str(),
            "https://caldav.fastmail.com/dav/calendars/u/1/work/dowat-2026-07-30-0900.ics",
            "the resource name is the uid, which is how the PUT stays idempotent"
        );
    }

    #[tokio::test]
    async fn a_collection_on_the_private_network_is_refused_before_any_request() {
        let collection = Url::parse("https://169.254.169.254/dav/").unwrap();
        let outcome = put_ics(
            &account_at(&collection),
            &collection,
            "x",
            "",
            PutMode::Overwrite,
        )
        .await;
        assert!(matches!(
            outcome,
            Err(Error::Egress(oxidt_egress::Error::Forbidden(_)))
        ));
    }

    #[tokio::test]
    async fn plain_http_is_refused() {
        let collection = Url::parse("http://caldav.fastmail.com/dav/calendars/u/1/work/").unwrap();
        let outcome = put_ics(&account(), &collection, "x", "", PutMode::Overwrite).await;
        assert!(matches!(
            outcome,
            Err(Error::Egress(oxidt_egress::Error::Scheme))
        ));
    }

    fn account() -> Account {
        account_at(&Url::parse("https://dav.example.com/").unwrap())
    }

    /// An account whose own origin is `base` — the loopback test server's.
    fn account_at(base: &Url) -> Account {
        Account {
            base: base.clone(),
            username: "anna".into(),
            password: "app-password".into(),
        }
    }

    /// A one-shot HTTP server on loopback: answers the first request with
    /// `status` and hands back the request head it received. Reached through a
    /// plain client, since the egress guard refuses loopback by design.
    fn serve_once(status: &'static str) -> (Url, mpsc::Receiver<String>) {
        serve_once_with(status, "", "")
    }

    /// [`serve_once`] with extra response header lines (each ending `\r\n`)
    /// and a body.
    fn serve_once_with(
        status: &'static str,
        headers: &'static str,
        reply: &'static str,
    ) -> (Url, mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = Url::parse(&format!("http://{}/cal/", listener.local_addr().unwrap())).unwrap();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut head = String::new();
            let mut length = 0;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap();
                }
                if line == "\r\n" {
                    break;
                }
                head.push_str(&line);
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            let mut stream = stream;
            write!(
                stream,
                "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                reply.len()
            )
            .unwrap();
            tx.send(head).unwrap();
        });
        (url, rx)
    }

    #[tokio::test]
    async fn create_only_reports_a_412_as_already_exists() {
        let (collection, request) = serve_once("412 Precondition Failed");
        let url = resource_url(&collection, "abc").unwrap();
        let outcome = put_with(
            &reqwest::Client::new(),
            &account_at(&collection),
            url,
            "BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n",
            PutMode::CreateOnly,
        )
        .await
        .unwrap();
        assert_eq!(outcome.outcome, PutOutcome::AlreadyExists);

        let head = request.recv().unwrap().to_ascii_lowercase();
        assert!(head.starts_with("put /cal/abc.ics "), "{head}");
        assert!(head.contains("if-none-match: *"), "{head}");
        assert!(head.contains("authorization: basic "), "{head}");
    }

    #[tokio::test]
    async fn overwrite_sends_no_precondition_and_treats_a_412_as_an_error() {
        let (collection, request) = serve_once("412 Precondition Failed");
        let url = resource_url(&collection, "abc").unwrap();
        let outcome = put_with(
            &reqwest::Client::new(),
            &account_at(&collection),
            url,
            "",
            PutMode::Overwrite,
        )
        .await;
        assert!(matches!(outcome, Err(Error::PreconditionFailed)));
        assert!(
            !request
                .recv()
                .unwrap()
                .to_ascii_lowercase()
                .contains("if-none-match")
        );
    }

    #[tokio::test]
    async fn if_match_sends_the_etag_verbatim_and_returns_the_new_one() {
        let (collection, request) = serve_once_with("204 No Content", "ETag: \"v2\"\r\n", "");
        let url = resource_url(&collection, "abc").unwrap();
        let stored = put_with(
            &reqwest::Client::new(),
            &account_at(&collection),
            url,
            "",
            PutMode::IfMatch("\"v1\""),
        )
        .await
        .unwrap();
        assert_eq!(stored.outcome, PutOutcome::Updated);
        assert_eq!(stored.etag.as_deref(), Some("\"v2\""));
        let head = request.recv().unwrap().to_ascii_lowercase();
        assert!(head.contains("if-match: \"v1\""), "{head}");
    }

    #[tokio::test]
    async fn if_match_reports_a_412_as_changed_since_read() {
        let (collection, _) = serve_once("412 Precondition Failed");
        let url = resource_url(&collection, "abc").unwrap();
        let outcome = put_with(
            &reqwest::Client::new(),
            &account_at(&collection),
            url,
            "",
            PutMode::IfMatch("\"v1\""),
        )
        .await;
        assert!(matches!(outcome, Err(Error::PreconditionFailed)));
    }

    #[tokio::test]
    async fn delete_treats_already_gone_as_done_and_a_412_as_changed() {
        let (collection, request) = serve_once("404 Not Found");
        let url = resource_url(&collection, "abc").unwrap();
        delete_with(
            &reqwest::Client::new(),
            &account_at(&collection),
            url,
            Some("\"v1\""),
        )
        .await
        .unwrap();
        let head = request.recv().unwrap().to_ascii_lowercase();
        assert!(head.starts_with("delete /cal/abc.ics "), "{head}");
        assert!(head.contains("if-match: \"v1\""), "{head}");

        let (collection, request) = serve_once("412 Precondition Failed");
        let url = resource_url(&collection, "abc").unwrap();
        let outcome =
            delete_with(&reqwest::Client::new(), &account_at(&collection), url, None).await;
        assert!(matches!(outcome, Err(Error::PreconditionFailed)));
        assert!(
            !request
                .recv()
                .unwrap()
                .to_ascii_lowercase()
                .contains("if-match")
        );
    }

    #[test]
    fn a_report_yields_each_object_with_its_href_and_verbatim_etag() {
        const BODY: &str = r#"<?xml version="1.0"?>
<multistatus xmlns="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
 <response>
  <href>/cal/0b1.ics</href>
  <propstat><prop><getetag>"e1"</getetag><C:calendar-data>BEGIN:VCALENDAR&#13;
BEGIN:VTODO&#13;
UID:0b1&#13;
SUMMARY:Milk &amp; eggs&#13;
END:VTODO&#13;
END:VCALENDAR&#13;
</C:calendar-data></prop><status>HTTP/1.1 200 OK</status></propstat>
 </response>
 <response>
  <href>/cal/from-another-client.ics</href>
  <propstat><prop><getetag>W/"e2"</getetag><C:calendar-data><![CDATA[BEGIN:VCALENDAR
BEGIN:VTODO
UID:other
SUMMARY:Call <Anna>
END:VTODO
END:VCALENDAR
]]></C:calendar-data></prop><status>HTTP/1.1 200 OK</status></propstat>
  <propstat><prop><displayname/></prop><status>HTTP/1.1 404 Not Found</status></propstat>
 </response>
</multistatus>"#;
        let found: Vec<_> = parse_multistatus(BODY)
            .unwrap()
            .into_iter()
            .filter(|r| r.data.is_some())
            .collect();
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].href, "/cal/0b1.ics");
        assert_eq!(found[0].etag.as_deref(), Some("\"e1\""));
        assert_eq!(found[1].href, "/cal/from-another-client.ics");
        assert_eq!(found[1].etag.as_deref(), Some("W/\"e2\""));
        let todos: Vec<_> = found
            .iter()
            .flat_map(|r| crate::ics::todos(r.data.as_deref().unwrap()))
            .collect();
        assert_eq!(todos[0].summary, "Milk & eggs");
        assert_eq!(todos[1].summary, "Call <Anna>");
    }

    #[tokio::test]
    async fn a_query_is_a_depth_1_report_and_its_hrefs_meet_the_egress_policy() {
        const BODY: &str = r#"<multistatus xmlns="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><response><href>/cal/a.ics</href><propstat><prop><getetag>"e"</getetag><C:calendar-data>BEGIN:VCALENDAR
END:VCALENDAR
</C:calendar-data></prop><status>HTTP/1.1 200 OK</status></propstat></response></multistatus>"#;
        let (collection, request) = serve_once_with("207 Multi-Status", "", BODY);
        let outcome = query_with(
            &reqwest::Client::new(),
            &account_at(&collection),
            collection,
            Query::Todos,
        )
        .await;
        // The test server is plain-http loopback, so the href it sends back is
        // refused like any other the policy wouldn't allow.
        assert!(matches!(
            outcome,
            Err(Error::Egress(oxidt_egress::Error::Scheme))
        ));
        let head = request.recv().unwrap().to_ascii_lowercase();
        assert!(head.starts_with("report /cal/ "), "{head}");
        assert!(head.contains("depth: 1"), "{head}");
    }

    /// A one-shot loopback server that writes `response` verbatim — status
    /// line, headers and body — then closes.
    fn serve_raw(response: String) -> Url {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap() > 0 && line != "\r\n" {
                line.clear();
            }
            let mut stream = stream;
            // The client may hang up mid-body once the cap is hit.
            let _ = stream.write_all(response.as_bytes());
        });
        url
    }

    #[tokio::test]
    async fn a_body_past_the_cap_is_an_error_with_or_without_a_length() {
        let body = "x".repeat(64);
        for response in [
            format!(
                "HTTP/1.1 207 Multi-Status\r\nContent-Length: 64\r\nConnection: close\r\n\r\n{body}"
            ),
            // No Content-Length: only counting the bytes catches it.
            format!("HTTP/1.1 500 Internal Server Error\r\nConnection: close\r\n\r\n{body}"),
        ] {
            let url = serve_raw(response);
            let reply = reqwest::get(url.clone()).await.unwrap();
            assert!(matches!(read_capped(reply, 63).await, Err(Error::TooLarge)));
        }
        let url = serve_raw(format!(
            "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{body}"
        ));
        let reply = reqwest::get(url).await.unwrap();
        assert_eq!(read_capped(reply, 64).await.unwrap(), body);
    }

    #[test]
    fn an_event_query_filters_on_the_time_range_in_utc() {
        let body = report_body(Query::Events {
            start: "2026-10-26T00:00:00Z".parse().unwrap(),
            end: "2026-11-02T00:00:00+01:00".parse().unwrap(),
        });
        assert!(body.contains(r#"<c:comp-filter name="VEVENT">"#), "{body}");
        assert!(
            body.contains(r#"<c:time-range start="20261026T000000Z" end="20261101T230000Z"/>"#),
            "{body}"
        );
        assert!(report_body(Query::Todos).contains(r#"<c:comp-filter name="VTODO"/>"#));
    }

    #[test]
    fn calendar_colours_lose_their_alpha_byte() {
        let found = parse_multistatus(
            r#"<d:multistatus xmlns:d="DAV:" xmlns:x1="http://apple.com/ns/ical/"><d:response><d:href>/c/</d:href><d:propstat><d:prop><x1:calendar-color>#0082C9FF</x1:calendar-color></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>"#,
        )
        .unwrap();
        assert_eq!(found[0].color.as_deref(), Some("#0082C9FF"));
        assert_eq!(hex_color("#0082C9FF").as_deref(), Some("#0082C9"));
        assert_eq!(hex_color("#0082c9").as_deref(), Some("#0082c9"));
        assert_eq!(hex_color("blue"), None);
        assert_eq!(hex_color("#12345"), None);
    }
}
