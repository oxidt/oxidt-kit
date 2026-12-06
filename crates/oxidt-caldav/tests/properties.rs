//! Properties of the calendar bodies and their addresses: what is written is
//! read back as written, and a resource is always `{collection}/{uid}.ics`.

use chrono::{DateTime, NaiveDate, Utc};
use ephyra::prelude::*;
use ephyra::{Config, check};
use oxidt_caldav::ics::{EventBody, TodoBody, When, event_body, events, todo_body, todos};
use oxidt_caldav::resource_url;
use url::Url;

/// Text with what iCalendar must escape or fold: commas, semicolons,
/// backslashes, line breaks, colons, and long lines of multibyte letters.
fn text(g: &mut Source) -> String {
    let n = if g.bool_with(0.2) {
        g.int(60usize..=200)
    } else {
        g.int(0usize..=12)
    };
    (0..n)
        .map(|_| {
            *g.pick(&[
                'a', ' ', ',', ';', '\\', '\n', ':', 'ü', '🙂', '"', 'N', 'n',
            ])
        })
        .collect()
}

fn when(g: &mut Source) -> When {
    let day =
        NaiveDate::from_ymd_opt(g.int(1990i32..=2090), g.int(1u32..=12), g.int(1u32..=28)).unwrap();
    if g.bool() {
        When::Date(day)
    } else {
        When::Time(
            day.and_hms_opt(g.int(0u32..=23), g.int(0u32..=59), g.int(0u32..=59))
                .unwrap()
                .and_utc(),
        )
    }
}

fn stamped() -> DateTime<Utc> {
    "2026-07-01T00:00:00Z".parse().unwrap()
}

fn config(name: &str) -> Config {
    Config::default().name(name).tests(3_000)
}

#[derive(Clone, Debug)]
struct Written {
    uid: String,
    summary: String,
    description: Option<String>,
    location: Option<String>,
    start: When,
    end: Option<When>,
}

fn written(g: &mut Source) -> Written {
    let start = when(g);
    let end = g.bool().then(|| when(g));
    Written {
        uid: format!("u-{}", g.int(0u32..=u32::MAX)),
        summary: text(g),
        description: g.bool().then(|| text(g)),
        location: g.bool().then(|| text(g)),
        start,
        end,
    }
}

/// An event is read back with the words, place and times it was written with.
#[test]
fn an_event_is_read_back_as_written() {
    check(&config("event"), written, |w: Written| {
        let body = event_body(&EventBody {
            uid: &w.uid,
            summary: &w.summary,
            description: w.description.as_deref(),
            start: w.start,
            end: w.end,
            location: w.location.as_deref(),
            rrule: None,
            stamped: stamped(),
        });
        let read = events(&body);
        assert_eq!(read.len(), 1, "{body}");
        let read = &read[0];
        assert_eq!(read.uid, w.uid);
        assert_eq!(read.summary, w.summary, "{body}");
        assert_eq!(read.description, w.description, "{body}");
        assert_eq!(read.location, w.location, "{body}");
        assert_eq!(read.start, w.start);
        if w.end.is_some() {
            assert_eq!(read.end, w.end);
        }
    })
    .assert_passed();
}

/// A task is read back with its words, due time and priority.
#[test]
fn a_task_is_read_back_as_written() {
    let cases = |g: &mut Source| (written(g), g.bool().then(|| g.int(1u32..=9)), g.bool());
    check(
        &config("todo"),
        cases,
        |(w, priority, done): (Written, Option<u32>, bool)| {
            let body = todo_body(&TodoBody {
                uid: &w.uid,
                summary: &w.summary,
                description: w.description.as_deref(),
                due: Some(w.start),
                priority,
                done: done.then_some(None),
                stamped: stamped(),
            });
            let read = todos(&body);
            assert_eq!(read.len(), 1, "{body}");
            let read = &read[0];
            assert_eq!(read.summary, w.summary, "{body}");
            assert_eq!(read.description, w.description, "{body}");
            assert_eq!(read.due, Some(w.start));
            assert_eq!(read.priority, priority);
            assert_eq!(read.completed, done);
        },
    )
    .assert_passed();
}

/// "`{collection}/{uid}.ics`, tolerating a collection URL with or without
/// its trailing slash": whatever the uid, the resource is a file directly in
/// the collection, never beside it or above it.
#[test]
fn a_resource_is_a_file_in_its_collection() {
    let cases = |g: &mut Source| {
        let collection = *g.pick(&[
            "https://dav.example.com/cal/home/",
            "https://dav.example.com/cal/home",
        ]);
        let uid: String = (0..g.int(1usize..=8))
            .map(|_| {
                *g.pick(&[
                    "a", "1", "-", ".", "/", "..", "?", "#", "%2F", "%2e%2e", "@", " ", "\\",
                ])
            })
            .collect();
        (collection, uid)
    };
    check(
        &config("resource"),
        cases,
        |(collection, uid): (&str, String)| {
            let collection = Url::parse(collection).unwrap();
            let Ok(url) = resource_url(&collection, &uid) else {
                return;
            };
            let folder = format!("{}/", collection.path().trim_end_matches('/'));
            let file = url.path().strip_prefix(&folder);
            assert!(
                file.is_some_and(|file| !file.contains('/') && file.ends_with(".ics"))
                    && url.query().is_none()
                    && url.fragment().is_none()
                    && url.origin() == collection.origin(),
                "{uid:?} -> {url}"
            );
        },
    )
    .assert_passed();
}
