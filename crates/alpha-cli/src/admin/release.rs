//! Local installation metadata only. Compatibility checks belong to upgrade.sh.
use std::{
    fs::{self, OpenOptions},
    io::ErrorKind,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

use serde::Serialize;

/// Program version and local installation metadata, without paths or credentials.
#[derive(Serialize)]
pub(super) struct Release {
    version: &'static str,
    revision: Option<String>,
    rollback: Rollback,
    previous: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Rollback {
    None,
    Copy,
    Pending,
    Unknown,
}

/// Describe the installed revision and any saved copy without executing it.
pub(super) fn local(dir: &Path) -> Release {
    read(dir, Path::new("/var/lib/alpha-releases"))
}

fn read(dir: &Path, store: &Path) -> Release {
    let (rollback, previous) = backup(store).unwrap_or((Rollback::Unknown, None));
    Release {
        version: env!("CARGO_PKG_VERSION"),
        revision: revision(dir),
        rollback,
        previous,
    }
}

fn trusted(md: &fs::Metadata) -> bool {
    md.uid() == nix::unistd::Uid::effective().as_raw() && md.mode() & 0o022 == 0
}

fn revision(dir: &Path) -> Option<String> {
    let md = dir.symlink_metadata().ok()?;
    if !md.is_dir() || !trusted(&md) {
        return None;
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir.join("version"))
        .ok()?;
    let md = file.metadata().ok()?;
    if !md.is_file() || !trusted(&md) {
        return None;
    }
    let bytes = super::bounded(file, 41).ok()?;
    let sha = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    if sha.len() != 40 || !sha.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    Some(std::str::from_utf8(sha).ok()?.to_owned())
}

// Only a missing store or previous directory means no copy. An unreadable
// or incomplete package says nothing about whether rollback will succeed.
fn backup(store: &Path) -> Option<(Rollback, Option<String>)> {
    let absent = Some((Rollback::None, None));
    let md = match store.symlink_metadata() {
        Err(e) if e.kind() == ErrorKind::NotFound => return absent,
        result => result.ok()?,
    };
    // Match the private store required by deploy/upgrade.sh.
    if !md.is_dir() || !trusted(&md) || md.mode() & 0o7777 != 0o700 {
        return None;
    }
    match store.join("pending").symlink_metadata() {
        Ok(md) if md.is_file() && trusted(&md) => return Some((Rollback::Pending, None)),
        Err(e) if e.kind() == ErrorKind::NotFound => (),
        _ => return None,
    }
    let previous = store.join("previous");
    if let Err(e) = previous.symlink_metadata() {
        return if e.kind() == ErrorKind::NotFound {
            absent
        } else {
            None
        };
    }
    let sha = revision(&previous)?;
    for name in ["alpha", "alpha-admin", "SHA256SUMS"] {
        let md = previous.join(name).symlink_metadata().ok()?;
        if !md.is_file() || !trusted(&md) || md.len() == 0 {
            return None;
        }
    }
    Some((Rollback::Copy, Some(sha)))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{symlink, DirBuilderExt, PermissionsExt};

    use super::super::{atomic, tests::Temp};
    use super::*;
    use serde_json::json;

    #[test]
    fn release_reports_a_copy_only_until_a_transaction_starts() {
        let tmp = Temp::new();
        let store = tmp.0.join("releases");
        let previous = store.join("previous");
        let current = "a".repeat(40);
        let saved = "b".repeat(40);
        atomic(&tmp.0.join("version"), format!("{current}\n").as_bytes()).unwrap();
        let status = || json!(read(&tmp.0, &store));
        assert_eq!(
            status(),
            json!({
                "version": env!("CARGO_PKG_VERSION"), "revision": current,
                "rollback": "none", "previous": null
            })
        );
        fs::DirBuilder::new().mode(0o700).create(&store).unwrap();
        assert_eq!(status()["rollback"], "none");
        fs::DirBuilder::new().mode(0o700).create(&previous).unwrap();
        atomic(&previous.join("version"), saved.as_bytes()).unwrap();
        assert_eq!(status()["rollback"], "unknown");
        for name in ["alpha", "alpha-admin", "SHA256SUMS"] {
            atomic(&previous.join(name), b"present").unwrap();
        }
        assert_eq!(
            status(),
            json!({
                "version": env!("CARGO_PKG_VERSION"), "revision": current,
                "rollback": "copy", "previous": saved
            })
        );
        atomic(&store.join("pending"), b"../../untrusted").unwrap();
        assert_eq!(
            status(),
            json!({
                "version": env!("CARGO_PKG_VERSION"), "revision": current,
                "rollback": "pending", "previous": null
            })
        );
    }

    #[test]
    fn release_distinguishes_an_inaccessible_store_from_no_copy() {
        let tmp = Temp::new();
        let store = tmp.0.join("releases");
        fs::DirBuilder::new().mode(0o700).create(&store).unwrap();
        for mode in [0o000, 0o755] {
            fs::set_permissions(&store, fs::Permissions::from_mode(mode)).unwrap();
            let status = json!(read(&tmp.0, &store));
            assert_eq!(status["rollback"], "unknown");
            assert!(status["previous"].is_null());
        }
    }

    #[test]
    fn release_ignores_bad_revisions_and_never_follows_links() {
        let tmp = Temp::new();
        let store = tmp.0.join("releases");
        let previous = store.join("previous");
        let version = tmp.0.join("version");
        let status = || json!(read(&tmp.0, &store));
        for bad in [
            "a".repeat(39),
            "A".repeat(40),
            "x".repeat(40),
            "a".repeat(41),
            format!("{}\nextra", "a".repeat(40)),
        ] {
            atomic(&version, bad.as_bytes()).unwrap();
            assert_eq!(status()["revision"], json!(null));
        }
        fs::remove_file(&version).unwrap();
        let other = Temp::new();
        atomic(&other.0.join("version"), "b".repeat(40).as_bytes()).unwrap();
        for name in ["alpha", "alpha-admin", "SHA256SUMS"] {
            atomic(&other.0.join(name), b"present").unwrap();
        }
        symlink(other.0.join("version"), &version).unwrap();
        assert_eq!(status()["revision"], json!(null));
        symlink(&other.0, &store).unwrap();
        assert_eq!(status()["rollback"], "unknown");
        fs::remove_file(&store).unwrap();
        fs::DirBuilder::new().mode(0o700).create(&store).unwrap();
        symlink(&other.0, &previous).unwrap();
        assert_eq!(status()["rollback"], "unknown");
        fs::remove_file(&previous).unwrap();
        symlink(other.0.join("version"), store.join("pending")).unwrap();
        assert_eq!(status()["rollback"], "unknown");
    }
}
