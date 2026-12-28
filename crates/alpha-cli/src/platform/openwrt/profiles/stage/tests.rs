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
