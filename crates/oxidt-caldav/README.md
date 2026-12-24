# oxidt-caldav

CalDAV/WebDAV for apps that sync a user's own calendar: discovery, `REPORT`
queries, a create-only, overwrite or ETag-guarded `PUT`, `DELETE`, a WebDAV
folder check, and VTODO/VEVENT bodies written and read.
Every request goes through [`oxidt-egress`](../oxidt-egress).

```toml
[dependencies]
oxidt-caldav = { git = "https://github.com/oxidt/oxidt-kit.git", tag = "oxidt-caldav-v0.3.1" }
```

This page describes the current source. `oxidt-caldav-v0.3.1` still lacks the
clock-change rule and the limits on XML and on nested components, and writes
control characters into calendar bodies unchanged.

An app that also calls egress directly depends on `oxidt-caldav` only and
reaches it as `oxidt_caldav::oxidt_egress`. Cargo treats each distinct git
`tag` as its own source, so pinning `oxidt-egress` with its own tag builds a
second copy, and `Error::Egress` then wraps a type the app cannot match on.

## Why

**Writing to the user's own calendar needs no paperwork.** Microsoft Graph and
Google Calendar both want a registered OAuth app: an Azure tenant, or a Google
Cloud project plus verification for a sensitive scope. CalDAV only needs an
app password and a URL. That covers iCloud, Fastmail, Nextcloud and Radicale.

**Discovery is a chain.** RFC 4791 finds calendars through `PROPFIND`s:
`current-user-principal`, then `calendar-home-set`, then the collections in the
home. Every URL in the chain is checked and pinned on its own. A bare
Nextcloud host is tried again under `/remote.php/dav/`.

The alternative is to skip discovery and have the user paste one collection
URL. That takes one paste, avoids three round trips, and removes the guess
about which calendar they meant. `put_ics` works either way.

**Why `If-None-Match: *`.** We choose the resource name
(`{collection}/{uid}.ics`), so a write is a single `PUT` with no
server-assigned id to read back. With `PutMode::CreateOnly`, a retried export
finds the entry already there. The server answers 412, which comes back as
`PutOutcome::AlreadyExists`, not as an error and not as a duplicate.

**Why overwrite in place is also a mode.** Sometimes the uid is derived from
what the entry *stands for*, such as a time slot, rather than from a row id.
Then re-planning should replace the entry, not leave it alone.
`PutMode::Overwrite` sends no precondition, so writing again updates the entry
instead of adding a copy.

**Two-way sync goes by href and ETag.** `query` returns each object's href
and ETag exactly as the server sent them. Update and delete by that href:
other clients name their own resources, so `{uid}.ics` is only right for
entries this app created. Hand the ETag back as `PutMode::IfMatch` or to
`delete`, and a `412` (`Error::PreconditionFailed`) means someone edited the
entry since you read it — re-read instead of clobbering their change. ETags
stay opaque, quotes and `W/` included; stripping them makes every `If-Match`
fail.

**Reading times.** `ics::todos` and `ics::events` turn `TZID` times into UTC
through the IANA zone they name. A floating time, or a zone name the tz
database doesn't know, is taken as UTC. Around a clock change RFC 5545 decides:
a time that occurs twice is the first one, a skipped one uses the offset from
before the gap.

**No redirects, public https only.** The account URL is user input. A `PUT`
that followed a redirect would write to a URL the user never saw.

**Credentials stay on the account's origin.** Every request sends the
account's Basic credentials, so it only goes to the scheme, host and port of
`Account::base`. An href on another origin, from discovery, a `query` or the
caller, is `Error::OtherHost` and nothing is sent. The exception is iCloud:
`caldav.icloud.com` names a calendar home on a partition host such as
`p42-caldav.icloud.com`, so an account on an `icloud.com` host may reach other
`icloud.com` hosts (https, default port). A WebDAV folder on another host than
the calendar server needs its own `Account` with the folder as `base`.

**Bodies are capped at 8 MiB.** Each response, error pages included, is read
in chunks and abandoned past the cap (`Error::TooLarge`). A multistatus with
more than 64 attributes on an element, 64 namespace prefixes in scope or a
prefix bound to a name over 1024 bytes is `Error::Xml`: they exist only to
exhaust the parser. `ics::todos` / `ics::events` read nothing from a text with
components nested more than 16 deep, or with parameters that don't reach their
`:` on the same (unfolded) line, which could hide such nesting.

## API

```rust
pub struct Account { pub base: Url, pub username: String, pub password: SecretString }
pub struct Calendar { pub href: Url, pub name: String, pub color: Option<String>,
                      pub components: Vec<Component> }
pub enum Component { Event, Todo }
pub enum PutMode<'a> { Overwrite, CreateOnly, IfMatch(&'a str) }
pub enum PutOutcome { Created, Updated, AlreadyExists }
pub struct Stored { pub outcome: PutOutcome, pub etag: Option<String> }
pub enum Query { Todos, Events { start: DateTime<Utc>, end: DateTime<Utc> } }
pub struct Object { pub href: Url, pub etag: Option<String>, pub ics: String }

pub async fn discover(account: &Account) -> Result<Vec<Calendar>, Error>;
pub async fn query(account: &Account, collection: &Url, query: Query) -> Result<Vec<Object>, Error>;
pub async fn put_ics(account: &Account, collection: &Url, uid: &str, body: &str, mode: PutMode)
    -> Result<PutOutcome, Error>;
pub async fn put_object(account: &Account, url: &Url, body: &str, mode: PutMode)
    -> Result<Stored, Error>;
pub async fn delete(account: &Account, url: &Url, etag: Option<&str>) -> Result<(), Error>;
pub fn resource_url(collection: &Url, uid: &str) -> Result<Url, Error>;
pub async fn validate_folder(account: &Account, url: &str) -> Result<Url, Error>;

pub mod ics {
    pub enum When { Date(NaiveDate), Time(DateTime<Utc>) }
    pub fn todo(uid, summary, description, due: Option<When>, priority: Option<u32>,
                stamped: DateTime<Utc>) -> String;
    pub fn event(uid, summary, description, start: When, end: Option<When>,
                 location: Option<&str>, stamped: DateTime<Utc>) -> String;
    // The same with every field, including completion and RRULE:
    pub fn todo_body(body: &TodoBody) -> String;
    pub fn event_body(body: &EventBody) -> String;
    pub fn todos(ics: &str) -> Vec<ReadTodo>;
    pub fn events(ics: &str) -> Vec<ReadEvent>;
}
```

`Error` keeps the status: `Unauthorized` (401), `NotFound` (404, or no calendar
home), `PreconditionFailed` (412 under `Overwrite` or `IfMatch`, or on `delete`), `NotACollection`,
`Status { code, title }` for everything else, plus `Transport`,
`Egress(oxidt_egress::Error)`, `Xml` and `Url`. It has no user-facing copy.
The app writes its own; a 403 or 409 on `PUT` usually means the URL is a
calendar home, not a single calendar.

`resource_url` accepts the collection with or without a trailing slash. People
paste both, and a doubled slash names a different resource.

`ics::event` without an `end` makes an all-day event last one day and a timed
event last one hour. `stamped` becomes `DTSTAMP`. It is a parameter, not read
from the clock, so the body depends only on its inputs. A zone-less local time
has no `When` variant: convert it to UTC in the zone you know it was written in.

## Two shapes

**Export once, never duplicate.** The user picks a calendar from discovery.
Each note is exported under its own id.

```rust
use oxidt_caldav::{Account, Component, PutMode, PutOutcome, discover, ics, put_ics};

let calendars = discover(&account).await?;
let tasks = calendars.iter().find(|c| c.components.contains(&Component::Todo)).unwrap();
let body = ics::todo(&note.id, &title, &note.text, due, Some(1), Utc::now());
match put_ics(&account, &tasks.href, &note.id, &body, PutMode::CreateOnly).await? {
    PutOutcome::Created | PutOutcome::Updated => {}
    PutOutcome::AlreadyExists => {} // an earlier attempt landed
}
```

**Holds that follow the plan.** The user pastes one collection URL, and the uid
comes from the slot. Re-planning a day overwrites its own holds. A partial
failure should still report what landed.

```rust
for hold in holds {
    let uid = hold.slot_uid();
    let body = my_vevent(hold, stamped, &uid); // the app's own builder is fine
    match put_ics(&account, &collection, &uid, &body, PutMode::Overwrite).await {
        Ok(_) => written.push(uid),
        Err(e) => failures.push(explain(&e)),
    }
}
```

**Two-way sync.** Read, edit locally, write back without clobbering.

```rust
use oxidt_caldav::{PutMode, Query, delete, ics, put_object, query};

for object in query(&account, &calendar.href, Query::Todos).await? {
    for todo in ics::todos(&object.ics) {
        store.upsert(&todo, &object.href, object.etag.as_deref());
    }
}
// later, after a local edit:
let stored = put_object(&account, &task.href, &body, PutMode::IfMatch(&task.etag)).await?;
task.etag = stored.etag; // None: read it back on the next query
delete(&account, &gone.href, Some(&gone.etag)).await?;
```

## Tests

No network. The `PUT` tests run against a one-shot HTTP server on a raw
`TcpListener`. They reach it through an internal function that takes a
prebuilt client, because the public API always goes through the egress guard,
and the guard refuses loopback by design.

## License

MIT — see [LICENSE](../../LICENSE).
