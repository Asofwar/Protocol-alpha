use std::os::unix::fs::{symlink, DirBuilderExt, PermissionsExt};

use super::*;
use crate::system::tests::Temp;
use serde_json::json;

#[test]
fn full_route_event_has_no_collision_with_any_segment_or_reserve() {
    let whole = json!({"action":"speedtest","number":8});
    for hops in [1, 8] {
        assert_eq!(
            json!(Event::request(&Action::SpeedtestChain { hops })),
            whole
        );
    }
    for hop in 0..=9 {
        let cmd = format!(r#"{{"action":"speedtest","hop":{hop}}}"#);
        if let Some(action) = crate::system::request::parse(cmd.as_bytes()) {
            assert_ne!(json!(Event::request(&action)), whole);
        } else {
            assert_eq!(hop, WHOLE_CASCADE);
        }
    }
}

#[test]
fn map_only_mutations_without_request_payloads() {
    for action in [
        Action::Snapshot {},
        Action::History { id: 7 },
        Action::ReleaseStatus { hop: 1 },
        Action::Metrics {},
    ] {
        assert!(Event::request(&action).is_none());
    }
    for (action, expected) in [
        (
            Action::Speedtest { hop: 9 },
            json!({"action":"speedtest","number":9}),
        ),
        (
            Action::Rename {
                revision: 20,
                id: 3,
                name: "private".into(),
            },
            json!({"action":"rename","number":3}),
        ),
        (
            Action::LabelNode {
                hop: 1,
                name: "private".into(),
                expected: "old".into(),
            },
            json!({"action":"label_node","number":1}),
        ),
        (
            Action::Offer {
                revision: 20,
                id: 3,
                enable: true,
            },
            json!({"action":"offer"}),
        ),
        (
            Action::Claim { id: 3, grant: 102 },
            json!({"action":"claim"}),
        ),
    ] {
        assert_eq!(json!(Event::request(&action)), expected);
    }
}

#[test]
fn client_platform_preserves_legacy_audit_entries_and_stores_only_the_id() {
    let dir = Temp::new();
    let legacy = json!({"at":1,"event":{"action":"rename","number":4},"outcome":"ok"});
    save_json(&dir.0.join("audit.json"), &[&legacy]).unwrap();
    let mut audit = Audit::open(&dir.0);
    assert!(!audit.warning);
    let action = crate::system::request::parse(
        br#"{"action":"client_platform","revision":20,"id":3,"platform":"keenetic"}"#,
    )
    .unwrap();
    assert!(audit.record(Event::request(&action).unwrap(), Outcome::Ok));
    audit.flush();
    let report = json!(Audit::open(&dir.0).list());
    assert_eq!(report["warning"], false);
    assert_eq!(
        report["entries"][0]["event"],
        json!({"action":"terms","number":3})
    );
    assert_eq!(report["entries"][1], legacy);
}

#[test]
fn full_log_with_widest_entries_fits_and_reopens_newest_first() {
    let dir = Temp::new();
    let mut audit = Audit::open(&dir.0);
    // client_path is the longest action with a u64 target. Include one extra
    // record to exercise eviction while retaining full-width numbers.
    for offset in (0..=LIMIT).rev() {
        let event = Event::ClientPath(u64::MAX - offset as u64);
        assert!(audit.record(event, Outcome::Unknown));
    }
    for entry in &mut audit.entries {
        entry.at = u64::MAX;
    }
    audit.flush();
    let file = fs::metadata(dir.0.join("audit.json")).unwrap();
    assert_eq!(file.mode() & 0o777, 0o600);
    assert!(file.len() <= MAX_BYTES as u64);
    let report = json!(audit.list());
    assert_eq!(report["warning"], false);
    let rows = report["entries"].as_array().unwrap();
    assert_eq!(rows.len(), LIMIT);
    assert_eq!(
        rows[0]["event"],
        json!({"action":"client_path","number":u64::MAX})
    );
    assert_eq!(rows[0]["outcome"], "unknown");
    assert_eq!(
        rows[LIMIT - 1]["event"]["number"],
        u64::MAX - (LIMIT - 1) as u64
    );
    assert_eq!(json!(Audit::open(&dir.0).list()), report);
}

#[test]
fn only_bad_admin_tokens_mark_unauthorized_replies() {
    let marked = |event: Event, status| {
        event
            .mark(fail(status, "login"))
            .extensions()
            .get::<Event>()
            .is_some()
    };
    assert!(marked(Event::LoginToken, StatusCode::UNAUTHORIZED));
    for event in [
        Event::LoginTotp,
        Event::LoginPasskey,
        Event::LoginPasskeyTotp,
        Event::RemovePasskey,
    ] {
        assert!(!marked(event, StatusCode::UNAUTHORIZED));
        assert!(marked(event, StatusCode::FORBIDDEN));
    }
}

#[test]
fn anonymous_failures_share_a_budget_and_cannot_flush_operator_history() {
    let dir = Temp::new();
    let mut audit = Audit::open(&dir.0);
    assert!(audit.record(Event::LoginToken, Outcome::Denied));
    for _ in 0..300 {
        assert!(!audit.record(Event::LoginPasskey, Outcome::Denied));
        assert!(!audit.record(Event::LoginToken, Outcome::Unknown));
    }
    assert_eq!(audit.entries.len(), 1);
    audit.record(Event::LoginTotp, Outcome::Ok);
    assert_eq!(audit.entries.len(), 2);
    audit.path = None;
    for _ in 0..250 {
        audit.last_failure = [None; 2];
        audit.record(Event::LoginToken, Outcome::Denied);
    }
    assert_eq!(audit.entries.len(), 17);
    assert!(audit.entries.iter().any(|e| e.failed_login().is_none()));
}

#[test]
fn anonymous_noise_never_hides_a_wrong_code_after_the_right_key() {
    let mut audit = Audit::default();
    let codes = |audit: &Audit| {
        let wrong = |e: &&Entry| e.failed_login() == Some(Failure::Code);
        audit.entries.iter().filter(wrong).count()
    };
    audit.record(Event::LoginToken, Outcome::Denied);
    audit.record(Event::LoginTotp, Outcome::Denied);
    assert_eq!(codes(&audit), 1);
    audit.record(Event::LoginPasskeyTotp, Outcome::Denied);
    assert_eq!(codes(&audit), 1);
    for _ in 0..250 {
        audit.last_failure = [None; 2];
        audit.record(Event::LoginToken, Outcome::Denied);
        audit.record(Event::LoginPasskey, Outcome::Denied);
    }
    assert_eq!(codes(&audit), 1);
    for _ in 0..250 {
        audit.last_failure = [None; 2];
        audit.record(Event::LoginTotp, Outcome::Denied);
    }
    assert_eq!((codes(&audit), audit.entries.len()), (16, 32));
}

#[test]
fn unreadable_or_private_data_is_never_displayed_or_overwritten() {
    let dir = Temp::new();
    let path = dir.0.join("audit.json");
    for data in [
        b"[".to_vec(),
        br#"[{"at":1,"event":{"action":"logout","cookie":"secret"},"outcome":"ok"}]"#.to_vec(),
        vec![b' '; MAX_BYTES].into_iter().chain(*b"[]").collect(),
    ] {
        fs::write(&path, &data).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let mut audit = Audit::open(&dir.0);
        assert_eq!(json!(audit.list()), json!({"entries":[], "warning":true}));
        assert!(!audit.record(Event::Logout, Outcome::Ok));
        assert_eq!(fs::read(&path).unwrap(), data);
    }
    fs::write(&path, b"[]").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(Audit::open(&dir.0).warning);
    let other = dir.0.join("other");
    fs::rename(&path, &other).unwrap();
    fs::set_permissions(&other, fs::Permissions::from_mode(0o600)).unwrap();
    symlink(other, &path).unwrap();
    assert!(Audit::open(&dir.0).warning);
}

#[test]
fn repairing_an_unreadable_log_requires_reopening_before_writes_resume() {
    let dir = Temp::new();
    let path = dir.0.join("audit.json");
    crate::system::atomic(&path, b"[").unwrap();
    let mut detached = Audit::open(&dir.0);
    crate::system::atomic(&path, b"[]").unwrap();
    assert!(!detached.record(Event::Logout, Outcome::Ok));
    assert!(detached.warning);
    assert_eq!(detached.entries.len(), 1);
    let mut restored = Audit::open(&dir.0);
    assert!(!restored.warning);
    assert!(restored.entries.is_empty());
    assert!(restored.record(Event::LoginToken, Outcome::Ok));
    restored.flush();
    assert_eq!(json!(Audit::open(&dir.0).list()), json!(restored.list()));
}

#[test]
fn transient_failure_keeps_previous_file_and_retries_all_in_memory_entries() {
    let dir = Temp::new();
    let live = dir.0.join("live");
    let moved = dir.0.join("moved");
    fs::DirBuilder::new().mode(0o700).create(&live).unwrap();
    let mut audit = Audit::open(&live);
    assert!(audit.record(Event::LoginPasskey, Outcome::Ok));
    audit.flush();
    let previous = json!(audit.list());
    fs::rename(&live, &moved).unwrap();
    assert!(audit.record(Event::Revoke, Outcome::Denied));
    audit.flush();
    assert_eq!(json!(audit.list())["warning"], true);
    assert_eq!(json!(Audit::open(&moved).list()), previous);
    fs::rename(&moved, &live).unwrap();
    assert!(audit.record(Event::Logout, Outcome::Ok));
    audit.flush();
    let recovered = Audit::open(&live);
    assert!(!recovered.warning);
    assert_eq!(recovered.entries.len(), 3);
    assert_eq!(json!(recovered.list()), json!(audit.list()));
}
