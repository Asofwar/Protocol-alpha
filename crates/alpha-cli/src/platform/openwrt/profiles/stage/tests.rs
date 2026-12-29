use super::*;

fn fixture() -> PrivateDir {
    let dir =
        PrivateDir::new(std::env::temp_dir().join(format!("alpha-stage-{}", next_id()))).unwrap();
    for part in ["config", "run", "delta", "run/rpcd", "run/rpcd/uci-session"] {
        fs::create_dir(dir.0.join(part)).unwrap();
    }
    for name in PACKAGES {
        fs::write(dir.0.join("config").join(name), b"original").unwrap();
    }
    dir
}

fn open(root: &PrivateDir) -> Change<Stage> {
    Stage::open(
        &root.0.join("config"),
        &root.0.join("run"),
        &root.0.join("delta"),
    )
}

#[test]
fn one_writer_and_no_shared_snapshots() {
    let root = fixture();
    let s = open(&root).unwrap();
    let path = s.work.0.clone();
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o700);
    assert!(matches!(open(&root), Err("BUSY")));
    fs::write(path.join("next/network"), b"edited").unwrap();
    s.unchanged().unwrap();
    drop(s);
    assert!(!path.exists());
    assert_eq!(
        fs::read(root.0.join("config/network")).unwrap(),
        b"original"
    );
    assert!(open(&root).is_ok());
}

#[test]
fn respect_shell_luci_and_concurrent_edits() {
    let root = fixture();
    let s = open(&root).unwrap();
    for file in [
        "delta/network",
        "run/rpcd/uci-session/firewall",
        "delta/alpha_profiles",
    ] {
        let path = root.0.join(file);
        fs::write(&path, b"pending").unwrap();
        assert_eq!(s.unchanged(), Err("PENDING"));
        fs::write(path, b"").unwrap();
        s.unchanged().unwrap();
    }
    fs::write(root.0.join("config/alpha_profiles"), b"changed").unwrap();
    assert_eq!(s.unchanged(), Err("PENDING"));
}

#[test]
fn do_not_follow_links_to_other_configuration() {
    let root = fixture();
    let path = root.0.join("config/network");
    fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink("firewall", path).unwrap();
    assert!(matches!(open(&root), Err("NOT_CONFIGURED")));
}

fn ready(root: &PrivateDir) -> Stage {
    let s = open(root).unwrap();
    for file in ["network", "firewall"] {
        fs::write(s.work.0.join("next").join(file), b"updated").unwrap();
    }
    s
}

#[test]
fn files_move_together_and_rollback_on_activation_failure() {
    let root = fixture();
    let verify = |bytes: &[u8]| {
        for file in ["network", "firewall"] {
            assert_eq!(fs::read(root.0.join("config").join(file)).unwrap(), bytes);
        }
    };
    let mut calls = Vec::new();
    let result = ready(&root).publish(|restore| {
        calls.push(restore);
        verify(if restore { b"original" } else { b"updated" });
        restore
    });
    assert_eq!(result, Err("APPLY_FAILED"));
    assert_eq!(calls, [false, true]);
    verify(b"original");
    ready(&root).publish(|restore| !restore).unwrap();
    verify(b"updated");
    assert!(!root.0.join("config/.alpha-profile-save").exists());
}

#[test]
fn interrupted_rollback_preserves_the_other_writers_file_and_blocks_retry() {
    let root = fixture();
    let path = root.0.join("config/network");
    let result = ready(&root).publish(|_| {
        fs::write(&path, b"external edit").unwrap();
        false
    });
    assert_eq!(result, Err("ROLLBACK_FAILED"));
    assert_eq!(fs::read(&path).unwrap(), b"external edit");
    let recovery = root.0.join("config/.alpha-profile-save/network.original");
    assert_eq!(fs::read(recovery).unwrap(), b"original");
    assert_eq!(ready(&root).publish(|_| panic!()), Err("ROLLBACK_FAILED"));
}
