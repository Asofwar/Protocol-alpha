use std::os::unix::fs::{symlink, DirBuilderExt, PermissionsExt};

use super::*;
use crate::system::tests::Temp;
use serde_json::json;

#[test]
fn map_only_mutations_without_request_payloads() {
    for action in [
        Action::Snapshot {},
        Action::History { id: 7 },
        Action::Metrics {},
    ] {
        assert!(Event::request(&action).is_none());
    }
    for (action, expected) in [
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
fn restart_restores_newest_first_and_writes_privately() {
    let dir = Temp::new();
    let path = dir.0.join("audit.json");
    let mut audit = Audit::default();
    for id in 0..=LIMIT {
        audit.record(Event::Rate(id as u64), Outcome::Ok);
    }
    assert_eq!(audit.entries.len(), LIMIT);
    audit.path = Some(path.clone());
    assert!(audit.record(Event::Speedtest(9), Outcome::Unknown));
    audit.flush();
    let report = json!(audit.list());
    assert_eq!(report["warning"], false);
    assert_eq!(
        report["entries"][0]["event"],
        json!({"action":"speedtest","number":9})
    );
    assert_eq!(report["entries"][0]["outcome"], "unknown");
    assert_eq!(report["entries"][LIMIT - 1]["event"]["number"], 2);
    assert_eq!(fs::metadata(path).unwrap().mode() & 0o777, 0o600);
    assert_eq!(json!(Audit::open(&dir.0).list()), report);
}

#[test]
fn failed_logins_share_a_budget_and_cannot_flush_operator_history() {
    let dir = Temp::new();
    let mut audit = Audit::open(&dir.0);
    assert!(audit.record(Event::LoginToken, Outcome::Denied));
    for _ in 0..300 {
        assert!(!audit.record(Event::LoginPasskey, Outcome::Denied));
        assert!(!audit.record(Event::LoginTotp, Outcome::Unknown));
    }
    assert_eq!(audit.entries.len(), 1);
    audit.record(Event::LoginTotp, Outcome::Ok);
    assert_eq!(audit.entries.len(), 2);
    audit.path = None;
    for _ in 0..250 {
        audit.last_failure = None;
        audit.record(Event::LoginToken, Outcome::Denied);
    }
    assert_eq!(audit.entries.len(), 17);
    assert!(audit.entries.iter().any(|e| !e.failed_login()));
}

#[test]
fn unreadable_or_private_data_is_never_displayed_or_overwritten() {
    let dir = Temp::new();
    let path = dir.0.join("audit.json");
    for data in [
        b"[".to_vec(),
        br#"[{"at":1,"event":{"action":"logout","cookie":"secret"},"outcome":"ok"}]"#.to_vec(),
        vec![b' '; 65536].into_iter().chain(*b"[]").collect(),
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
