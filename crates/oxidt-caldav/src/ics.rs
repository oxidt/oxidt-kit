//! VTODO and VEVENT bodies for [`put_ics`](crate::put_ics), and reading them
//! back from [`query`](crate::query), built on the [`icalendar`] crate.
//!
//! `stamped` becomes `DTSTAMP`. It is a parameter instead of a read of the
//! clock, so a body depends only on its inputs.

use chrono::{DateTime, Days, Duration, NaiveDate, NaiveDateTime, Offset, TimeZone, Utc};
use icalendar::{
    Calendar, CalendarDateTime, Component, DatePerhapsTime, EventLike, Todo, TodoStatus, parser,
};

/// How deep components may nest. Real calendars reach three (a calendar, its
/// timezone, a standard-time rule); the parser recurses, so a body that never
/// stops nesting would overflow the stack and abort the process.
const MAX_DEPTH: usize = 16;

/// A point in time as calendars see it: a whole day, or an instant.
///
/// A zone-less local time has no variant here. Convert it to UTC in the
/// timezone you know it was written in before building the body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum When {
    /// All-day: `VALUE=DATE`.
    Date(NaiveDate),
    /// An instant, written in UTC (`…Z`).
    Time(DateTime<Utc>),
}

impl From<When> for DatePerhapsTime {
    fn from(when: When) -> Self {
        match when {
            When::Date(date) => date.into(),
            When::Time(time) => time.into(),
        }
    }
}

impl When {
    /// From what a calendar stored. A `TZID` time is converted through the
    /// IANA zone it names; a floating time, or a zone the tz database doesn't
    /// know (an Outlook "W. Europe Standard Time"), is taken as UTC.
    fn read(stored: DatePerhapsTime) -> Option<Self> {
        Some(match stored {
            DatePerhapsTime::Date(date) => When::Date(date),
            DatePerhapsTime::DateTime(time) => When::Time(match time {
                CalendarDateTime::Utc(utc) => utc,
                CalendarDateTime::Floating(naive) => naive.and_utc(),
                CalendarDateTime::WithTimezone { date_time, tzid } => {
                    zoned(date_time, &tzid).unwrap_or(date_time.and_utc())
                }
            }),
        })
    }
}

/// `local` in the IANA zone `tzid`, by the rules of RFC 5545 §3.3.5 where the
/// clocks change: a time that occurs twice is the first of the two, and one
/// that is skipped is read with the offset from before the gap.
fn zoned(local: NaiveDateTime, tzid: &str) -> Option<DateTime<Utc>> {
    let tz: chrono_tz::Tz = tzid.parse().ok()?;
    if let Some(time) = tz.from_local_datetime(&local).earliest() {
        return Some(time.to_utc());
    }
    let day_before = local.checked_sub_signed(Duration::days(1))?;
    let offset = tz.offset_from_local_datetime(&day_before).earliest()?;
    Some(local.checked_sub_offset(offset.fix())?.and_utc())
}

/// Text as iCalendar may hold it. A line break is `\n`, which the writer
/// escapes; the `\r` of a web form's `\r\n` and other control characters are
/// not allowed in a value (RFC 5545 §3.3.11) and would go out raw.
fn text(raw: &str) -> String {
    raw.replace("\r\n", "\n").replace('\r', "\n").replace(
        |c: char| c.is_ascii_control() && !matches!(c, '\n' | '\t'),
        "",
    )
}

/// A calendar holding one VTODO. `priority` is iCalendar's 1 (highest) to 9
/// (lowest).
pub fn todo(
    uid: &str,
    summary: &str,
    description: &str,
    due: Option<When>,
    priority: Option<u32>,
    stamped: DateTime<Utc>,
) -> String {
    todo_body(&TodoBody {
        uid,
        summary,
        description: Some(description),
        due,
        priority,
        done: None,
        stamped,
    })
}

/// A calendar holding one VEVENT. Without an `end`, an all-day event lasts
/// its one day and a timed event one hour.
pub fn event(
    uid: &str,
    summary: &str,
    description: &str,
    start: When,
    end: Option<When>,
    location: Option<&str>,
    stamped: DateTime<Utc>,
) -> String {
    event_body(&EventBody {
        uid,
        summary,
        description: Some(description),
        start,
        end,
        location,
        rrule: None,
        stamped,
    })
}

/// Everything [`todo_body`] writes. `done: Some(at)` writes
/// `STATUS:COMPLETED`, plus `COMPLETED` when `at` is known; `None` writes no
/// status, which calendars read as open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TodoBody<'a> {
    pub uid: &'a str,
    pub summary: &'a str,
    pub description: Option<&'a str>,
    pub due: Option<When>,
    pub priority: Option<u32>,
    pub done: Option<Option<DateTime<Utc>>>,
    pub stamped: DateTime<Utc>,
}

/// A calendar holding the VTODO `body` describes.
pub fn todo_body(body: &TodoBody) -> String {
    let mut todo = Todo::new();
    todo.uid(&text(body.uid))
        .summary(&text(body.summary))
        .timestamp(body.stamped);
    if let Some(description) = body.description {
        todo.description(&text(description));
    }
    if let Some(due) = body.due {
        todo.due(due);
    }
    if let Some(priority) = body.priority {
        todo.priority(priority);
    }
    if let Some(at) = body.done {
        todo.status(TodoStatus::Completed);
        if let Some(at) = at {
            todo.completed(at);
        }
    }
    Calendar::new().push(todo.done()).done().to_string()
}

/// Everything [`event_body`] writes. `rrule` is written as given
/// (`FREQ=WEEKLY;BYDAY=MO`), minus line breaks and other control characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventBody<'a> {
    pub uid: &'a str,
    pub summary: &'a str,
    pub description: Option<&'a str>,
    pub start: When,
    pub end: Option<When>,
    pub location: Option<&'a str>,
    pub rrule: Option<&'a str>,
    pub stamped: DateTime<Utc>,
}

/// A calendar holding the VEVENT `body` describes. Without an `end`, an
/// all-day event lasts its one day and a timed event one hour.
pub fn event_body(body: &EventBody) -> String {
    let end = body.end.unwrap_or(match body.start {
        When::Date(date) => When::Date(date + Days::new(1)),
        When::Time(time) => When::Time(time + Duration::hours(1)),
    });
    let mut event = icalendar::Event::new();
    event
        .uid(&text(body.uid))
        .summary(&text(body.summary))
        .timestamp(body.stamped)
        .starts(body.start)
        .ends(end);
    if let Some(description) = body.description {
        event.description(&text(description));
    }
    if let Some(location) = body.location {
        event.location(&text(location));
    }
    if let Some(rrule) = body.rrule {
        // Written unescaped, so a line break in it would start a property.
        event.add_property("RRULE", rrule.replace(char::is_control, ""));
    }
    Calendar::new().push(event.done()).done().to_string()
}

/// A VTODO read back from a calendar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadTodo {
    pub uid: String,
    pub summary: String,
    pub description: Option<String>,
    pub due: Option<When>,
    pub priority: Option<u32>,
    /// `STATUS:COMPLETED`, or a `COMPLETED` time without a status.
    pub completed: bool,
    pub completed_at: Option<DateTime<Utc>>,
}

/// A VEVENT read back from a calendar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadEvent {
    pub uid: String,
    pub summary: String,
    pub description: Option<String>,
    pub start: When,
    /// As stored; `DURATION`-only events have none.
    pub end: Option<When>,
    pub location: Option<String>,
    pub rrule: Option<String>,
}

/// The calendar in `ics`, or `None` when it can't be read.
fn parse(ics: &str) -> Option<Calendar> {
    // One kind of line ending: the parser looks for `\r\n` first, and in a
    // text without any it searches to the end for every single line.
    let lines = ics.replace("\r\n", "\n").replace('\n', "\r\n");
    let unfolded = parser::unfold(&lines);
    if too_deep(&unfolded) {
        return None;
    }
    // Not `read_calendar`: it panics while it describes an error more than
    // 65535 characters into a line.
    let components = parser::read_calendar_simple(&unfolded).ok()?;
    Some(Calendar::from(components))
}

/// Whether components in the unfolded `ics` nest past [`MAX_DEPTH`], or could
/// without it showing: a line the parser would read differently from this
/// count is refused too. An `END` that doesn't close the innermost component
/// is not counted as closing one.
fn too_deep(ics: &str) -> bool {
    fn after<'a>(line: &'a str, keyword: &str) -> Option<&'a str> {
        let (start, name) = line.split_at_checked(keyword.len())?;
        start
            .eq_ignore_ascii_case(keyword)
            .then_some(name.trim_end())
    }
    // Whatever follows a name on its line, the parser reads as more content.
    let is_name = |name: &str| {
        name.chars()
            .all(|c| c.is_alphanumeric() || ".,/_-".contains(c))
    };
    let mut open = Vec::new();
    for line in ics.lines() {
        if let Some(name) = after(line, "BEGIN:") {
            open.push(name);
            if open.len() > MAX_DEPTH || !is_name(name) {
                return true;
            }
        } else if let Some(name) = after(line, "END:") {
            if !is_name(name) {
                return true;
            }
            if open.last() == Some(&name) {
                open.pop();
            }
        } else if runs_on(line) {
            return true;
        }
    }
    false
}

/// Whether the parameters of a property don't reach their `:` on its line. The
/// parser then takes the next line, an `END` perhaps, for part of a parameter.
fn runs_on(line: &str) -> bool {
    let Some(at) = line.find([';', ':']) else {
        return false;
    };
    let mut rest = &line[at..];
    while let Some(parameter) = rest.strip_prefix(';') {
        let Some(at) = parameter.find(['=', ';', ':']) else {
            return true;
        };
        rest = &parameter[at..];
        if let Some(value) = rest.strip_prefix('=') {
            // Quotes count only around the whole value.
            let end = match value.strip_prefix('"') {
                Some(quoted) => quoted.find('"').map(|at| at + 2),
                None => value.find([';', ':']),
            };
            let Some(end) = end else {
                return true;
            };
            rest = &value[end..];
        }
    }
    !rest.starts_with(':')
}

/// The VTODOs in an iCalendar text. Entries without a `UID` are skipped; an
/// unreadable text yields none.
pub fn todos(ics: &str) -> Vec<ReadTodo> {
    let Some(calendar) = parse(ics) else {
        return Vec::new();
    };
    calendar
        .todos()
        .filter_map(|todo| {
            let completed_at = todo.get_completed();
            Some(ReadTodo {
                uid: todo.get_uid()?.to_string(),
                summary: todo.get_summary().unwrap_or_default().to_string(),
                description: todo.get_description().map(str::to_string),
                due: todo.get_due().and_then(When::read),
                priority: todo.get_priority(),
                completed: todo.get_status() == Some(TodoStatus::Completed)
                    || completed_at.is_some(),
                completed_at,
            })
        })
        .collect()
}

/// The VEVENTs in an iCalendar text. Entries without a `UID` or `DTSTART`
/// are skipped; an unreadable text yields none. A recurring series comes back
/// as its master and any overridden instances, each once.
pub fn events(ics: &str) -> Vec<ReadEvent> {
    let Some(calendar) = parse(ics) else {
        return Vec::new();
    };
    calendar
        .events()
        .filter_map(|event| {
            Some(ReadEvent {
                uid: event.get_uid()?.to_string(),
                summary: event.get_summary().unwrap_or_default().to_string(),
                description: event.get_description().map(str::to_string),
                start: event.get_start().and_then(When::read)?,
                end: event.get_end().and_then(When::read),
                location: event.get_location().map(str::to_string),
                rrule: event.property_value("RRULE").map(str::to_string),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const UID: &str = "00000000-0000-0000-0000-000000000000";

    fn stamped() -> DateTime<Utc> {
        "2026-07-01T00:00:00Z".parse().unwrap()
    }

    #[test]
    fn task_becomes_a_vtodo_with_due_and_priority() {
        let due = When::Time("2026-07-08T10:00:00+02:00".parse().unwrap());
        let ics = todo(
            UID,
            "Call Anna about the offer",
            "Call Anna about the offer\nshe wants numbers",
            Some(due),
            Some(1),
            stamped(),
        );
        assert!(ics.contains("BEGIN:VTODO"));
        assert!(ics.contains(&format!("UID:{UID}")));
        assert!(ics.contains("SUMMARY:Call Anna about the offer\r\n"));
        assert!(ics.contains("DUE:20260708T080000Z"));
        assert!(ics.contains("PRIORITY:1"));
        assert!(ics.contains("DTSTAMP:20260701T000000Z"));
    }

    #[test]
    fn all_day_event_ends_the_next_day() {
        let start = When::Date(NaiveDate::from_ymd_opt(2026, 9, 18).unwrap());
        let ics = event(UID, "Offsite", "", start, None, Some("Berlin"), stamped());
        assert!(ics.contains("BEGIN:VEVENT"));
        assert!(ics.contains("SUMMARY:Offsite"));
        assert!(ics.contains("DTSTART;VALUE=DATE:20260918"));
        assert!(ics.contains("DTEND;VALUE=DATE:20260919"));
        assert!(ics.contains("LOCATION:Berlin"));
    }

    #[test]
    fn timed_event_defaults_to_one_hour() {
        let start = When::Time("2026-09-18T07:00:00Z".parse().unwrap());
        let ics = event(UID, "Standup", "", start, None, None, stamped());
        assert!(ics.contains("DTSTART:20260918T070000Z"), "{ics}");
        assert!(ics.contains("DTEND:20260918T080000Z"), "{ics}");
        assert!(!ics.contains("LOCATION"), "{ics}");
    }

    #[test]
    fn a_completed_task_carries_its_status_and_time() {
        let done: DateTime<Utc> = "2026-07-02T09:30:00Z".parse().unwrap();
        let ics = todo_body(&TodoBody {
            uid: UID,
            summary: "Pay rent; then, relax",
            description: None,
            due: None,
            priority: None,
            done: Some(Some(done)),
            stamped: stamped(),
        });
        assert!(ics.contains("STATUS:COMPLETED"), "{ics}");
        assert!(ics.contains("COMPLETED:20260702T093000Z"), "{ics}");
        assert!(!ics.contains("DESCRIPTION"), "{ics}");

        let read = &todos(&ics)[0];
        assert_eq!(read.summary, "Pay rent; then, relax");
        assert!(read.completed);
        assert_eq!(read.completed_at, Some(done));
    }

    #[test]
    fn a_recurring_event_keeps_its_rule() {
        let ics = event_body(&EventBody {
            uid: UID,
            summary: "Standup",
            description: None,
            start: When::Time("2026-09-18T07:00:00Z".parse().unwrap()),
            end: None,
            location: None,
            rrule: Some("FREQ=WEEKLY;BYDAY=MO,WE"),
            stamped: stamped(),
        });
        assert!(ics.contains("RRULE:FREQ=WEEKLY;BYDAY=MO,WE"), "{ics}");
        assert_eq!(
            events(&ics)[0].rrule.as_deref(),
            Some("FREQ=WEEKLY;BYDAY=MO,WE")
        );
    }

    #[test]
    fn reading_converts_zoned_times_and_keeps_all_day_dates() {
        let ics = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n\
BEGIN:VEVENT\r\nUID:a\r\nSUMMARY:Dentist\r\n\
DTSTART;TZID=Europe/Berlin:20260715T090000\r\nDTEND;TZID=Europe/Berlin:20260715T100000\r\n\
LOCATION:Hauptstr. 1\\, Kiel\r\nEND:VEVENT\r\n\
BEGIN:VEVENT\r\nUID:b\r\nSUMMARY:Holiday\r\nDTSTART;VALUE=DATE:20261003\r\nEND:VEVENT\r\n\
BEGIN:VEVENT\r\nSUMMARY:no uid\r\nDTSTART:20261003T100000Z\r\nEND:VEVENT\r\n\
BEGIN:VTODO\r\nUID:t\r\nSUMMARY:Taxes\r\nDUE;VALUE=DATE:20270531\r\nPRIORITY:1\r\n\
STATUS:NEEDS-ACTION\r\nEND:VTODO\r\nEND:VCALENDAR\r\n";
        let found = events(ics);
        assert_eq!(found.len(), 2, "the uid-less event is skipped");
        assert_eq!(
            found[0].start,
            When::Time("2026-07-15T07:00:00Z".parse().unwrap()),
            "09:00 in Berlin summer time is 07:00 UTC"
        );
        assert_eq!(found[0].location.as_deref(), Some("Hauptstr. 1, Kiel"));
        assert_eq!(
            found[1].start,
            When::Date(NaiveDate::from_ymd_opt(2026, 10, 3).unwrap())
        );
        assert_eq!(found[1].end, None);

        let tasks = todos(ics);
        assert_eq!(tasks.len(), 1);
        assert_eq!(
            tasks[0].due,
            Some(When::Date(NaiveDate::from_ymd_opt(2027, 5, 31).unwrap()))
        );
        assert_eq!(tasks[0].priority, Some(1));
        assert!(!tasks[0].completed);

        assert!(todos("not a calendar").is_empty());
    }

    fn start_in(tzid: &str, local: &str) -> When {
        events(&format!(
            "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:a\r\nDTSTART;TZID={tzid}:{local}\r\n\
             END:VEVENT\r\nEND:VCALENDAR\r\n"
        ))[0]
            .start
    }

    #[test]
    fn times_around_a_clock_change_follow_rfc_5545() {
        for (tzid, local, utc) in [
            // Skipped: read with the offset from before the gap.
            ("Europe/Berlin", "20260329T023000", "2026-03-29T01:30:00Z"),
            (
                "America/New_York",
                "20260308T023000",
                "2026-03-08T07:30:00Z",
            ),
            // Twice: the first, still in summer time.
            ("Europe/Berlin", "20261025T023000", "2026-10-25T00:30:00Z"),
            (
                "America/New_York",
                "20261101T013000",
                "2026-11-01T05:30:00Z",
            ),
            // No such zone: taken as UTC.
            ("Nowhere/Land", "20261025T023000", "2026-10-25T02:30:00Z"),
        ] {
            assert_eq!(
                start_in(tzid, local),
                When::Time(utc.parse().unwrap()),
                "{local} {tzid}"
            );
        }
    }

    #[test]
    fn a_web_forms_line_breaks_and_control_characters_never_go_out_raw() {
        let ics = event_body(&EventBody {
            uid: UID,
            summary: "Call\rATTENDEE:mailto:x@example.com",
            description: Some("first\r\nsecond\u{0}\tthird"),
            start: When::Time("2026-09-18T07:00:00Z".parse().unwrap()),
            end: None,
            location: None,
            rrule: Some("FREQ=DAILY\r\nATTENDEE:mailto:x@example.com"),
            stamped: stamped(),
        });
        assert!(
            ics.contains("DESCRIPTION:first\\nsecond\tthird\r\n"),
            "{ics}"
        );
        assert!(
            !ics.replace("\r\n", "").contains(['\r', '\n', '\0']),
            "{ics}"
        );
        assert!(!ics.contains("\nATTENDEE"), "{ics}");
    }

    #[test]
    fn two_uids_that_differ_in_a_non_ascii_character_stay_apart() {
        // U+0085 is a control character to Unicode, but text to RFC 5545.
        let ics = todo("a\u{85}b\u{7f}", "s", "", None, None, stamped());
        assert_eq!(todos(&ics)[0].uid, "a\u{85}b");
    }

    #[test]
    fn endless_nesting_is_unreadable_instead_of_a_stack_overflow() {
        let nested = |begin: &str, depth: usize| {
            let (open, close) = (begin.repeat(depth), "END:A\r\n".repeat(depth));
            format!(
                "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:a\r\nDTSTART:20261003T100000Z\r\n\
                 {open}{close}END:VEVENT\r\nEND:VCALENDAR\r\n"
            )
        };
        for begin in ["BEGIN:A\r\n", "begin:A\r\n", "BE\r\n GIN:A\r\n"] {
            // The same text one level apart: the limit refuses it, not its syntax.
            assert_eq!(events(&nested(begin, MAX_DEPTH - 2)).len(), 1, "{begin:?}");
            assert!(
                events(&nested(begin, MAX_DEPTH - 1)).is_empty(),
                "{begin:?}"
            );
            assert!(events(&nested(begin, 50_000)).is_empty(), "{begin:?}");
        }
        // Mixed line endings, which the depth check and the parser must read
        // alike: here nothing nests, so the event is found.
        for flat in ["BEGIN:A\nX:a\nEND:A\n\r\n", "BE\n\n  GIN:A\r\n"] {
            let ics = nested("", 0).replace("END:VEVENT", &(flat.repeat(50_000) + "END:VEVENT"));
            assert_eq!(events(&ics).len(), 1, "{flat:?}");
        }
    }

    #[test]
    fn nesting_hidden_from_the_depth_check_is_unreadable() {
        // Each reads as closed line by line, but the parser takes the `END`
        // for part of a parameter and nests on.
        for hidden in [
            "BEGIN:A\r\nX;P=z\r\nEND:A\r\n",
            "BEGIN:A\r\nX;P=\"\r\nEND:A\r\n\":v\r\n",
            "BEGIN:A\r\nX;P=\":\r\nEND:A\r\n\":v\r\n",
            "BEGIN:A\r\nX;P=\"\"\r\nEND:A\r\n",
            "BEGIN:A;P=z\r\nEND:A;P=z\r\n",
            "BEGIN:A\r\nEND:ABEGIN:A;P=z\r\nEND:A\r\n",
        ] {
            for ending in ["\r\n", "\n"] {
                let ics = format!(
                    "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:a\r\nDTSTART:20261003T100000Z\r\n\
                     {}END:VEVENT\r\nEND:VCALENDAR\r\n",
                    hidden.repeat(50_000)
                )
                .replace("\r\n", ending);
                assert!(events(&ics).is_empty(), "{hidden:?}");
            }
        }
    }

    #[test]
    fn a_real_event_with_quoted_parameters_and_folds_is_read() {
        let ics = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Google Inc//Google Calendar 70.9054//EN\r\n\
BEGIN:VTIMEZONE\r\nTZID:Europe/Berlin\r\nBEGIN:STANDARD\r\nDTSTART:19701025T030000\r\n\
TZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\n\
BEGIN:VEVENT\r\nUID:a@google.com\r\nDTSTART;TZID=Europe/Berlin:20260918T090000\r\n\
ORGANIZER;CN=\"Müller; Anna: Sales, EU\":mailto:anna@example.com\r\n\
ATTENDEE;CUTYPE=INDIVIDUAL;CN=\"Bob; B\r\n .\";X-EMPTY=\"\";X-NONE=;ROLE=REQ-PARTICIPANT;\r\n RSVP=TRUE:mailto:bob@example.com\r\n\
X-APPLE-STRUCTURED-LOCATION;VALUE=URI;X-TITLE=5\" Bar:geo:52.5,13.4\r\n\
X-NO-VALUE\r\n\
SUMMARY:Review; \"Q3: numbers\r\n\
DESCRIPTION:a \"stray quote; and a=\"b\\nBEGIN:VEVENT;x=\"y\r\n\
\r\n\
BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT10M\r\nEND:VALARM\r\n\
END:VEVENT\r\nEND:VCALENDAR\r\n";
        let mixed = ics.replacen("\r\n", "\n", 9);
        for ics in [ics.to_string(), ics.replace("\r\n", "\n"), mixed] {
            let found = events(&ics);
            assert_eq!(found.len(), 1, "{ics}");
            assert_eq!(found[0].summary, "Review; \"Q3: numbers");
            assert_eq!(
                found[0].start,
                When::Time("2026-09-18T07:00:00Z".parse().unwrap())
            );
        }
    }

    #[test]
    fn a_calendar_cut_off_in_a_long_line_is_unreadable_instead_of_a_panic() {
        let ics = format!("BEGIN:VCALENDAR\r\nX:{}", "a".repeat(70_000));
        assert!(events(&ics).is_empty());
        assert!(todos(&ics).is_empty());
    }

    #[test]
    fn a_long_calendar_with_bare_line_feeds_is_read_in_linear_time() {
        // What an XML parser leaves of `\r\n`. Minutes, when every line
        // searches the rest of the text.
        let ics = format!(
            "BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:a\nDTSTART:20261003T100000Z\n{}\
             END:VEVENT\nEND:VCALENDAR\n",
            "X-A:b\n".repeat(100_000)
        );
        let started = std::time::Instant::now();
        assert_eq!(events(&ics).len(), 1);
        assert!(started.elapsed().as_secs() < 5, "{:?}", started.elapsed());
    }
}
