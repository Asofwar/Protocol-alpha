use serde_json::json;

use super::*;

#[test]
fn certificate_details_are_optional_for_old_and_new_journals() {
    let old = json!({"code": "https_failed", "reason": "certificate"});
    let event: Event = serde_json::from_value(old.clone()).unwrap();
    assert_eq!(serde_json::to_value(event).unwrap(), old);

    let future =
        json!({"code": "https_failed", "reason": "certificate", "certificate_issue": "new_issue"});
    assert!(matches!(
        serde_json::from_value(future).unwrap(),
        Event::HttpsFailed {
            reason: HttpsFailure::Certificate,
            certificate_issue: Some(CertificateIssue::Unknown),
            ..
        }
    ));
}

#[test]
fn android_stop_reason_survives_storage_and_marks_unexpected_stops() {
    let dir = TempDir::new();
    let journal = Journal::open(dir.file());
    for reason in [
        "permission_revoked",
        "service_destroyed",
        "replaced",
        "requested",
    ] {
        let json = json!({"code": "stopped", "reason": reason});
        let event = serde_json::from_value(json).unwrap();
        journal.note(Some("phone"), event);
    }
    let old = serde_json::from_value(json!({"code": "stopped"})).unwrap();
    journal.note(Some("phone"), old);
    drop(journal);
    let rows = Journal::open(dir.file()).read(0).entries;
    assert_eq!(rows.len(), 5);
    assert_eq!(rows[0].level, Level::Warn);
    assert_eq!(rows[1].level, Level::Warn);
    for row in &rows[2..] {
        assert_eq!(row.level, Level::Info);
    }
    assert_eq!(json!(rows[0].event)["reason"], "permission_revoked");
    assert_eq!(json!(rows[4].event), json!({"code": "stopped"}));
}

/// A directory that goes away with the test.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("alpha-journal-{:016x}", OsRng.next_u64()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn file(&self) -> PathBuf {
        self.0.join("journal")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn no_answer(server: &str) -> Event {
    Event::NoAnswer {
        transport: Transport::Udp,
        server: server.into(),
    }
}

fn failed(error: &str) -> Event {
    Event::Failed {
        error: error.into(),
    }
}

/// Every entry as `(event, count)`.
fn all(journal: &Journal) -> Vec<(Event, u64)> {
    let page = journal.read(0);
    assert!(!page.more, "use pages in this test");
    let mut entries = page.entries;
    entries.sort_by_key(|e| e.seq);
    entries.into_iter().map(|e| (e.event, e.count)).collect()
}

#[test]
fn repeated_events_are_counted_in_one_entry() {
    let journal = Journal::new();
    let start = Event::Start { restored: false };
    journal.note_at(Some("home"), start.clone(), 1_000);
    // Two kinds take turns while there is no server.
    for i in 0..5 {
        journal.note_at(Some("home"), no_answer("192.0.2.1:1"), 2_000 + i * 90_000);
        journal.note_at(Some("home"), failed("no route"), 3_000 + i * 90_000);
    }
    // Another value, another tunnel: entries of their own.
    journal.note_at(Some("home"), no_answer("192.0.2.2:1"), 400_000);
    journal.note_at(Some("work"), no_answer("192.0.2.1:1"), 400_000);
    assert_eq!(
        all(&journal),
        [
            (start.clone(), 1),
            (no_answer("192.0.2.1:1"), 5),
            (failed("no route"), 5),
            (no_answer("192.0.2.2:1"), 1),
            (no_answer("192.0.2.1:1"), 1),
        ]
    );
    let first = &journal.read(0).entries[1];
    assert_eq!((first.time_ms, first.last_ms), (2_000, 362_000));

    // What happened since is not hidden inside an older entry.
    journal.note_at(Some("home"), Event::Stopped { reason: None }, 401_000);
    journal.note_at(Some("home"), start.clone(), 402_000);
    journal.note_at(Some("home"), start.clone(), 403_000);
    journal.note_at(Some("home"), failed("no route"), 404_000);
    let tail: Vec<_> = all(&journal).split_off(5);
    assert_eq!(
        tail,
        [
            (Event::Stopped { reason: None }, 1),
            (start.clone(), 1),
            (start, 1),
            (failed("no route"), 1),
        ]
    );
}

/// A server that takes HTTPS connections but never answers inside them,
/// all night long.
#[test]
fn https_connections_that_lead_nowhere_do_not_push_the_rest_out() {
    let journal = Journal::new();
    let server = || "192.0.2.1:443".to_owned();
    let up = Event::HttpsConnected {
        server: server(),
        framing: "h2".into(),
    };
    let lost = Event::HttpsLost {
        server: server(),
        reason: Some(HttpsLoss::ReadFailed),
        framing: Some("h2".into()),
        retry_ms: Some(1000),
    };
    let silent = Event::NoAnswer {
        transport: Transport::Https,
        server: server(),
    };
    let start = Event::Start { restored: false };
    journal.note_at(None, start.clone(), 0);
    let night = 2 * MAX_ENTRIES as u64;
    for i in 0..night {
        for event in [&up, &silent, &lost] {
            journal.note_at(None, event.clone(), i * 30_000);
        }
    }
    let mut expected = vec![
        (start, 1),
        (up.clone(), night),
        (silent, night),
        (lost.clone(), night),
    ];
    assert_eq!(all(&journal), expected);

    // In between the tunnel worked: what comes after is told anew.
    let connected = Event::Connected {
        transport: Transport::Https,
        server: server(),
    };
    for event in [&up, &connected, &lost, &up] {
        journal.note_at(None, event.clone(), night * 30_000);
    }
    expected[1].1 += 1;
    expected.extend([(connected, 1), (lost, 1), (up, 1)]);
    assert_eq!(all(&journal), expected);
}

/// The last entry says how HTTPS is now, however often it went up and down
/// before.
#[test]
fn an_https_connection_and_its_failure_do_not_hide_behind_each_other() {
    let up = Event::HttpsConnected {
        server: "192.0.2.1:443".into(),
        framing: "h2".into(),
    };
    let old = json!({"code":"https_lost","server":"192.0.2.1:443"});
    let lost: Event = serde_json::from_value(old.clone()).unwrap();
    assert_eq!(serde_json::to_value(&lost).unwrap(), old);
    let refused = Event::HttpsFailed {
        reason: HttpsFailure::Tcp,
        certificate_issue: None,
        status: None,
        detail: Some("refused".into()),
    };
    let journal = Journal::new();
    let note = |tunnel: &str, event: &Event| journal.note_at(Some(tunnel), event.clone(), 1_000);
    for event in [&up, &lost, &up, &lost, &refused, &refused, &up] {
        note("a", event);
    }
    let mut expected = vec![
        (up.clone(), 2),
        (lost, 2),
        (refused.clone(), 2),
        (up.clone(), 1),
    ];
    assert_eq!(all(&journal), expected);
    note("a", &refused);
    note("a", &refused);
    expected.push((refused.clone(), 2));
    assert_eq!(all(&journal), expected);

    // Another tunnel has a connection of its own.
    note("b", &up);
    note("a", &refused);
    expected.last_mut().unwrap().1 += 1;
    expected.push((up.clone(), 1));
    assert_eq!(all(&journal), expected);

    // The entries in a row end exactly at the limit.
    let row = Journal::new();
    for i in 0..=MAX_ROW {
        assert_eq!(all(&row).len(), i);
        let event = if i % 2 == 0 { &up } else { &refused };
        row.note_at(Some("a"), event.clone(), 1_000);
    }
    let entries = all(&row);
    assert_eq!(entries.len(), MAX_ROW);
    assert_eq!(entries[MAX_ROW - 2], (up.clone(), 2));

    // A whole night of that: only so many entries, the rest is counted.
    for _ in 0..MAX_ENTRIES {
        note("a", &up);
        note("a", &refused);
    }
    let told = all(&journal);
    assert_eq!(told[0].0, up);
    assert_eq!(told.len(), MAX_ROW);
    let counted: u64 = told.iter().map(|(_, count)| count).sum();
    assert_eq!(counted, 11 + 2 * MAX_ENTRIES as u64);
}

#[test]
fn a_repeat_after_a_long_quiet_time_is_a_new_entry() {
    let journal = Journal::new();
    journal.note_at(None, failed("x"), 1_000);
    journal.note_at(None, failed("x"), 1_000 + REPEAT_WITHIN_MS);
    journal.note_at(None, failed("x"), 1_002 + 2 * REPEAT_WITHIN_MS);
    assert_eq!(all(&journal), [(failed("x"), 2), (failed("x"), 1)]);
    // A clock that was set back does not turn the times around.
    journal.note_at(None, failed("x"), 5);
    let last = journal.read(0).entries.pop().unwrap();
    assert_eq!(last.count, 2);
    assert!(last.last_ms >= last.time_ms);
}

#[test]
fn the_oldest_entries_go_first() {
    let journal = Journal::new();
    for i in 0..MAX_ENTRIES as u64 + 7 {
        journal.note_at(None, Event::NetworkChanged, i);
    }
    let page = journal.read(0);
    assert_eq!(page.first, 8);
    assert_eq!(journal.lock().entries.len(), MAX_ENTRIES);
}

#[test]
fn a_reader_gets_only_what_changed() {
    let journal = Journal::new();
    journal.note_at(None, Event::Stopped { reason: None }, 1);
    journal.note_at(None, failed("a"), 2);
    journal.note_at(None, failed("b"), 3);
    let page = journal.read(0);
    assert_eq!(page.entries.len(), 3);
    assert_eq!((page.first, page.more), (1, false));

    let quiet = journal.read(page.next);
    assert!(quiet.entries.is_empty());
    assert_eq!((quiet.next, quiet.journal), (page.next, page.journal));

    // A repeated event changes its old entry.
    journal.note_at(None, failed("a"), 4);
    journal.note_at(None, Event::NetworkChanged, 5);
    let news = journal.read(page.next);
    let seen: Vec<_> = news.entries.iter().map(|e| (e.seq, e.count)).collect();
    assert_eq!(seen, [(2, 2), (4, 1)]);

    // Another journal is recognised by its id.
    let other = Journal::new().read(news.next);
    assert!(other.entries.is_empty());
    assert_ne!(other.journal, page.journal);
}

#[test]
fn a_page_fits_in_a_line_of_the_control_channel() {
    let journal = Journal::new();
    // The longest entries there can be: every character takes the most
    // bytes in JSON.
    let long = "\u{1f980}".repeat(MAX_TEXT);
    let name = "\u{1f980}".repeat(crate::service::protocol::MAX_NAME_LEN);
    for i in 0..MAX_ENTRIES as u64 {
        journal.note_at(
            Some(&name),
            Event::HttpsConnected {
                server: long.clone(),
                framing: long.clone(),
            },
            // Too far apart to be counted in one entry.
            i * (REPEAT_WITHIN_MS + 1),
        );
    }
    let mut seqs = Vec::new();
    let mut after = 0;
    loop {
        let page = journal.read(after);
        let line = crate::service::protocol::ok_line(u64::MAX, &page);
        assert!(line.len() <= crate::service::protocol::MAX_LINE);
        assert!(!page.entries.is_empty());
        seqs.extend(page.entries.iter().map(|e| e.seq));
        after = page.next;
        if !page.more {
            break;
        }
    }
    assert!(seqs.iter().copied().eq(1..=MAX_ENTRIES as u64));
    assert!(journal.read(after).entries.is_empty());
}

#[test]
fn cleared_entries_do_not_come_back() {
    let dir = TempDir::new();
    let journal = Journal::open(dir.file());
    journal.note(None, failed("a"));
    let page = journal.read(0);
    journal.clear();
    let after = journal.read(page.next);
    assert!(after.entries.is_empty());
    assert_eq!(after.first, 2, "entry 1 is gone");
    assert!(!dir.file().exists());

    journal.note(None, failed("a"));
    assert_eq!(all(&journal), [(failed("a"), 1)]);
    drop(journal);
    assert_eq!(all(&Journal::open(dir.file())), [(failed("a"), 1)]);
}

#[test]
fn the_journal_survives_a_restart() {
    let dir = TempDir::new();
    let journal = Journal::open(dir.file());
    let id = journal.read(0).journal;
    journal.note(Some("home"), Event::Start { restored: true });
    for _ in 0..8 {
        journal.note(Some("home"), failed("no \"route\"\nhere"));
    }
    let before = journal.read(0).entries;
    drop(journal);

    let journal = Journal::open(dir.file());
    let page = journal.read(0);
    assert_eq!(page.entries, before);
    assert_ne!(page.journal, id, "readers start over");
    // It goes on counting where it stopped.
    journal.note(Some("home"), failed("no \"route\" here"));
    assert_eq!(all(&journal)[1].1, 9);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(dir.file()).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn the_last_count_and_time_reach_the_file() {
    let dir = TempDir::new();
    let journal = Journal::open(dir.file());
    // Counts that are not written on the way.
    for i in 1..=7 {
        journal.note_at(Some("home"), no_answer("192.0.2.1:1"), i);
        journal.note_at(Some("home"), failed("no route"), i * 10);
    }
    journal.note_at(None, Event::ServiceStopped, 100);
    let before = journal.read(0).entries;
    drop(journal);

    let mut after = Journal::open(dir.file()).read(0).entries;
    after.sort_by_key(|e| e.seq);
    assert_eq!(after, before);
    let seen: Vec<_> = after.iter().map(|e| (e.count, e.last_ms)).collect();
    assert_eq!(seen, [(7, 7), (7, 70), (1, 100)]);
}

#[test]
fn the_file_stays_small() {
    let dir = TempDir::new();
    let journal = Journal::open(dir.file());
    let lines = || fs::read(dir.file()).unwrap().split(|b| *b == b'\n').count();
    for i in 0..10_000 {
        journal.note_at(None, failed("again"), i);
    }
    assert!(lines() < 20, "{} lines for one entry", lines());
    for i in 0..5 * MAX_ENTRIES as u64 {
        journal.note_at(None, Event::NetworkChanged, i);
        assert!(lines() <= MAX_LINES + 1);
    }
    drop(journal);
    let page = Journal::open(dir.file()).read(0);
    assert_eq!(page.entries.last().unwrap().time_ms, 2_499);
    assert_eq!(page.first, 1);
    assert!(!dir.file().with_extension("tmp").exists());
}

#[test]
fn negative_a_damaged_file_loses_only_the_damaged_lines() {
    let dir = TempDir::new();
    let journal = Journal::open(dir.file());
    journal.note(None, failed("a"));
    journal.note(None, failed("b"));
    drop(journal);
    let mut data = b"\xff\xfe garbage\n{}\n[1,2]\n\n".to_vec();
    data.extend_from_slice(&fs::read(dir.file()).unwrap());
    // A code of a newer version, a line that is too long, half a line.
    data.extend_from_slice(
        br#"{"seq":9,"time_ms":1,"last_ms":1,"count":1,"level":"info","event":{"code":"new"}}"#,
    );
    data.push(b'\n');
    let long = json!({
        "seq": 10, "time_ms": 1, "last_ms": 1, "count": 1, "level": "error",
        "event": {"code": "failed", "error": "x".repeat(MAX_LINE_LEN)},
    });
    data.extend_from_slice(long.to_string().as_bytes());
    data.extend_from_slice(b"\n{\"seq\":11,\"time_ms\":");
    fs::write(dir.file(), &data).unwrap();

    let journal = Journal::open(dir.file());
    assert_eq!(all(&journal), [(failed("a"), 1), (failed("b"), 1)]);
    // The half line does not swallow the next event.
    journal.note(None, failed("c"));
    drop(journal);
    assert_eq!(all(&Journal::open(dir.file())).len(), 3);

    fs::write(dir.file(), b"no line break and no JSON").unwrap();
    let journal = Journal::open(dir.file());
    journal.note(None, failed("d"));
    drop(journal);
    assert_eq!(all(&Journal::open(dir.file())), [(failed("d"), 1)]);
}

#[test]
fn negative_numbers_from_a_damaged_file_do_not_overflow() {
    let dir = TempDir::new();
    let max = u64::MAX;
    let line = format!(
        r#"{{"seq":{max},"time_ms":{max},"last_ms":{max},"count":{max},"level":"error","event":{{"code":"failed","error":"a"}}}}"#
    );
    fs::write(dir.file(), line).unwrap();
    let journal = Journal::open(dir.file());
    journal.note(None, failed("a"));
    journal.note(None, Event::Stopped { reason: None });
    assert_eq!(
        all(&journal),
        [(failed("a"), max), (Event::Stopped { reason: None }, 1)]
    );
}

#[test]
fn negative_a_file_that_cannot_be_written_does_not_stop_the_journal() {
    let dir = TempDir::new();
    let path = dir.0.join("missing").join("journal");
    let journal = Journal::open(&path);
    journal.note(None, failed("a"));
    journal.note(None, failed("b"));
    assert_eq!(all(&journal).len(), 2);
    // Once it can be written, nothing is missing.
    fs::create_dir(dir.0.join("missing")).unwrap();
    journal.note(None, failed("c"));
    drop(journal);
    assert_eq!(all(&Journal::open(&path)).len(), 3);
}

#[test]
fn texts_are_cut_and_stay_on_one_line() {
    let journal = Journal::new();
    let detail = format!("first\r\nsecond\u{1b}[31m{}", "я".repeat(2 * MAX_TEXT));
    journal.note(
        None,
        Event::HttpsFailed {
            reason: HttpsFailure::Tls,
            certificate_issue: None,
            status: None,
            detail: Some(detail),
        },
    );
    let page = journal.read(0);
    let Event::HttpsFailed {
        detail: Some(text), ..
    } = &page.entries[0].event
    else {
        panic!("{page:?}");
    };
    assert!(text.starts_with("first  second [31mя"));
    assert_eq!(text.chars().count(), MAX_TEXT);
}

/// The apps read these names (`docs/desktop-service.md`).
#[test]
fn entries_in_json() {
    let journal = Arc::new(Journal::new());
    journal.note_at(
        None,
        Event::ServiceStarted {
            version: "1.2.3".into(),
        },
        1,
    );
    let tunnel = TunnelJournal::new(Arc::clone(&journal), "home");
    tunnel.note(Event::Moved {
        from: Transport::Udp,
        to: Transport::Https,
        server: "192.0.2.1:443".into(),
    });
    tunnel.note(Event::HttpsFailed {
        reason: HttpsFailure::NoHttp2,
        certificate_issue: None,
        status: None,
        detail: None,
    });
    let page = serde_json::to_value(journal.read(0)).unwrap();
    assert_eq!(page["next"], 3);
    assert_eq!(page["first"], 1);
    assert_eq!(page["more"], false);
    assert!(page["journal"].is_u64());
    let entries = &page["entries"];
    assert_eq!(
        entries[0],
        json!({
            "seq": 1, "time_ms": 1, "last_ms": 1, "count": 1, "level": "info",
            "event": {"code": "service_started", "version": "1.2.3"},
        })
    );
    assert_eq!(entries[1]["tunnel"], "home");
    assert_eq!(
        entries[1]["event"],
        json!({"code": "moved", "from": "udp", "to": "https", "server": "192.0.2.1:443"})
    );
    assert_eq!(entries[2]["level"], "warn");
    assert_eq!(
        entries[2]["event"],
        json!({"code": "https_failed", "reason": "no_http2"})
    );
}
