//! A single package approved locally by root via stage-package.
use std::{
    fs::OpenOptions,
    io::ErrorKind,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    process::{Command, Stdio},
};

use ring::digest;
use serde::Serialize;

use super::{bounded, node::Role, release};

#[derive(Serialize, PartialEq)]
pub(super) struct Prepared {
    id: String,
    base: String,
    target: String,
}

pub(super) fn local(dir: &Path, role: Role) -> Option<Prepared> {
    read(dir, Path::new(release::STORE), role, 0)
}

type Outcome = std::result::Result<(), &'static str>;

pub(super) fn apply(dir: &Path, role: Role, id: &str) -> Outcome {
    let outcome = submit(id, || local(dir, role), super::checked);
    match outcome {
        Ok(()) => eprintln!("local prepared update queued"),
        Err("prepared_changed") => eprintln!("local prepared update declined"),
        Err(_) => eprintln!("local prepared update queue failed"),
    }
    outcome
}

fn submit(
    expected: &str,
    mut current: impl FnMut() -> Option<Prepared>,
    run: impl FnOnce(&mut Command) -> super::Result<()>,
) -> Outcome {
    let approved = current()
        .filter(|p| p.id == expected)
        .ok_or("prepared_changed")?;
    let mut cmd = Command::new("/usr/bin/systemd-run");
    cmd.args([
        "--quiet",
        "--collect",
        "--no-block",
        "--unit=alpha-upgrade",
        "/usr/local/lib/alpha-console/upgrade.sh",
        "apply-prepared",
        &approved.id,
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null());
    // A restage invalidates the operator's approval even for the same build.
    // upgrade.sh claims this exact ID under the node lock after dispatch.
    if current().as_ref() != Some(&approved) {
        return Err("prepared_changed");
    }
    run(&mut cmd).map_err(|_| "unavailable")
}

// The staged manifest is a digest of a fixed file list. Do not follow its
// paths or read binaries while polling. upgrade.sh verifies them under lock.
fn read(dir: &Path, store: &Path, role: Role, owner: u32) -> Option<Prepared> {
    let private = |path: &Path| {
        let md = path.symlink_metadata().ok()?;
        (md.is_dir() && md.uid() == owner && md.mode() & 0o7777 == 0o700)
            .then_some((md.dev(), md.ino()))
    };
    let pending = store.join("pending");
    let idle = || matches!(pending.symlink_metadata(), Err(e) if e.kind() == ErrorKind::NotFound);
    if !role.users() || private(store).is_none() || !idle() {
        return None;
    }
    let pkg = store.join("prepared");
    let original = private(&pkg)?;
    let file = |name: &str, limit| {
        let input = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(pkg.join(name))
            .ok()?;
        let md = input.metadata().ok()?;
        if !md.is_file()
            || md.uid() != owner
            || md.mode() & 0o022 != 0
            || md.len() == 0
            || (name == "metadata" && (md.mode() & 0o7777 != 0o600 || md.len() != 212))
        {
            return None;
        }
        bounded(input, limit).ok()
    };
    let metadata = file("metadata", 212)?;
    let mut fields = std::str::from_utf8(&metadata)
        .ok()?
        .strip_suffix('\n')?
        .split(' ');
    let (id, base, target, expected) = (
        fields.next()?,
        fields.next()?,
        fields.next()?,
        fields.next()?,
    );
    if fields.next().is_some()
        || !super::request::valid_package_id(id)
        || base == target
        || release::revision(dir)? != base
        || release::revision(&pkg)? != target
    {
        return None;
    }
    let actual: String = digest::digest(&digest::SHA256, &file("SHA256SUMS", 4096)?)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    if actual != expected || private(&pkg)? != original || !idle() {
        return None;
    }
    Some(Prepared {
        id: id.to_owned(),
        base: base.to_owned(),
        target: target.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::super::{atomic, tests::Temp};
    use super::*;
    use serde_json::json;
    use std::fs;
    use std::os::unix::fs::{symlink, DirBuilderExt, PermissionsExt};

    const DIGEST: &str = "720c7f24225ecb3540191cd8b0b028ea937207e7fa939926a09d272f23b0fc14";

    fn fixture() -> Temp {
        let tmp = Temp::new();
        let pkg = tmp.0.join("prepared");
        fs::DirBuilder::new().mode(0o700).create(&pkg).unwrap();
        atomic(&tmp.0.join("version"), &[b'a'; 40]).unwrap();
        atomic(&pkg.join("version"), &[b'b'; 40]).unwrap();
        atomic(
            &pkg.join("SHA256SUMS"),
            format!("{:064}  version\n", 0).as_bytes(),
        )
        .unwrap();
        atomic(
            &pkg.join("metadata"),
            format!(
                "{} {} {} {DIGEST}\n",
                "c".repeat(64),
                "a".repeat(40),
                "b".repeat(40)
            )
            .as_bytes(),
        )
        .unwrap();
        tmp
    }

    fn inspect(tmp: &Temp, role: Role) -> Option<Prepared> {
        read(&tmp.0, &tmp.0, role, nix::unistd::Uid::effective().as_raw())
    }

    #[test]
    fn apply_prepared_queues_only_the_local_id_with_fixed_arguments() {
        let tmp = fixture();
        let id = "c".repeat(64);
        let current = || inspect(&tmp, Role::Server);
        let mut calls = 0;
        submit(&id, current, |cmd| {
            calls += 1;
            assert_eq!(cmd.get_program(), "/usr/bin/systemd-run");
            assert!(cmd.get_args().eq([
                "--quiet",
                "--collect",
                "--no-block",
                "--unit=alpha-upgrade",
                "/usr/local/lib/alpha-console/upgrade.sh",
                "apply-prepared",
                &id
            ]));
            Ok(())
        })
        .unwrap();
        assert_eq!(calls, 1);
        assert_eq!(
            submit(&id, current, |_| Err("failed".into())),
            Err("unavailable")
        );
        assert_eq!(
            submit(&"a".repeat(64), current, |_| panic!()),
            Err("prepared_changed")
        );
        assert_eq!(
            submit(&id, || inspect(&tmp, Role::Relay), |_| panic!()),
            Err("prepared_changed")
        );
    }

    #[test]
    fn apply_prepared_refuses_a_package_replaced_before_dispatch() {
        let tmp = fixture();
        let id = inspect(&tmp, Role::Entry).unwrap().id;
        let next = fixture();
        let file = next.0.join("prepared/metadata");
        let changed = fs::read_to_string(&file)
            .unwrap()
            .replacen(&id, &"d".repeat(64), 1);
        atomic(&file, changed.as_bytes()).unwrap();
        let mut seen = false;
        let current = || {
            if seen {
                fs::rename(tmp.0.join("prepared"), tmp.0.join("retired")).unwrap();
                fs::rename(next.0.join("prepared"), tmp.0.join("prepared")).unwrap();
            }
            seen = true;
            inspect(&tmp, Role::Entry)
        };
        assert_eq!(submit(&id, current, |_| panic!()), Err("prepared_changed"));
        assert_ne!(inspect(&tmp, Role::Entry).unwrap().id, id);
        assert_eq!(
            submit(&id, || inspect(&tmp, Role::Entry), |_| panic!()),
            Err("prepared_changed")
        );
    }

    #[test]
    fn prepared_exposes_only_the_local_approval_on_panel_nodes() {
        let tmp = fixture();
        for role in [Role::Entry, Role::Server] {
            assert_eq!(
                json!(inspect(&tmp, role)),
                json!({"id":"c".repeat(64),"base":"a".repeat(40),"target":"b".repeat(40)})
            );
        }
        for role in [Role::Exit, Role::Relay] {
            assert!(inspect(&tmp, role).is_none());
        }
        let other = nix::unistd::Uid::effective().as_raw() ^ 1;
        assert!(read(&tmp.0, &tmp.0, Role::Entry, other).is_none());
        atomic(&tmp.0.join("version"), &[b'd'; 40]).unwrap();
        assert!(inspect(&tmp, Role::Server).is_none());
    }

    #[test]
    fn prepared_requires_exact_metadata_and_intact_manifest() {
        let tmp = fixture();
        let path = tmp.0.join("prepared/metadata");
        let original = fs::read_to_string(&path).unwrap();
        for text in [
            original.trim_end().to_string(),
            format!("{original}\n"),
            original.replacen('c', "C", 1),
            original.replacen(' ', "\t", 1),
            original.replace(&"b".repeat(40), &"a".repeat(40)),
            original.replace(DIGEST, &"d".repeat(64)),
            original.replace(DIGEST, &"x".repeat(64)),
        ] {
            atomic(&path, text.as_bytes()).unwrap();
            assert!(inspect(&tmp, Role::Entry).is_none());
        }
        atomic(&path, original.as_bytes()).unwrap();
        let version = tmp.0.join("prepared/version");
        atomic(&version, &[b'f'; 40]).unwrap();
        assert!(inspect(&tmp, Role::Entry).is_none());
        atomic(&version, &[b'b'; 40]).unwrap();
        atomic(&tmp.0.join("prepared/SHA256SUMS"), b"changed").unwrap();
        assert!(inspect(&tmp, Role::Entry).is_none());
    }

    #[test]
    fn prepared_rejects_pending_updates_links_and_untrusted_files() {
        let tmp = fixture();
        let pending = tmp.0.join("pending");
        atomic(&pending, b"").unwrap();
        assert!(inspect(&tmp, Role::Entry).is_none());
        fs::remove_file(&pending).unwrap();
        symlink("missing", &pending).unwrap();
        assert!(inspect(&tmp, Role::Entry).is_none());
        for (name, mode) in [
            ("", 0o755),
            ("prepared", 0o750),
            ("prepared/metadata", 0o644),
            ("prepared/SHA256SUMS", 0o666),
        ] {
            let tmp = fixture();
            fs::set_permissions(tmp.0.join(name), fs::Permissions::from_mode(mode)).unwrap();
            assert!(inspect(&tmp, Role::Entry).is_none());
        }
        for name in [
            "prepared",
            "prepared/version",
            "prepared/metadata",
            "prepared/SHA256SUMS",
        ] {
            let tmp = fixture();
            let path = tmp.0.join(name);
            let saved = tmp.0.join("other");
            fs::rename(&path, &saved).unwrap();
            assert!(inspect(&tmp, Role::Server).is_none());
            symlink(&saved, &path).unwrap();
            assert!(inspect(&tmp, Role::Server).is_none());
        }
    }
}
