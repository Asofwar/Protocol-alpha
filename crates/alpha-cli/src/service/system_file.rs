//! Writes the files that register the service with the system manager:
//! the launchd property list on macOS ([`super::launchd`]) and the systemd
//! unit on Linux ([`super::systemd`]).

use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Writes `text` to `path` (which must not exist) with mode `0644`, as
/// launchd and systemd read it: written to `path` + `.tmp` in the same
/// directory first and linked into place, so the manager never sees half a
/// file, and an existing file is never replaced.
pub fn write_new(path: &Path, text: &str) -> io::Result<()> {
    if path.exists() {
        return Err(installed_already());
    }
    let tmp = temporary_path(path);
    // Left by an install that died before it finished.
    match std::fs::remove_file(&tmp) {
        Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
        _ => {}
    }
    let result = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&tmp)?;
        // Whatever the umask: the manager and its tools read it.
        file.set_permissions(std::fs::Permissions::from_mode(0o644))?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        // Unlike `rename`, a hard link never replaces a file that appeared
        // since the check above.
        std::fs::hard_link(&tmp, path).map_err(|err| {
            if err.kind() == io::ErrorKind::AlreadyExists {
                installed_already()
            } else {
                err
            }
        })
    })();
    let _ = std::fs::remove_file(&tmp);
    result
}

/// `path` with `.tmp` appended to its name.
fn temporary_path(path: &Path) -> PathBuf {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    PathBuf::from(tmp)
}

/// The error of [`write_new`] when the file exists.
fn installed_already() -> io::Error {
    io::Error::new(
        io::ErrorKind::AlreadyExists,
        "the service is installed already; run `alpha service uninstall` first",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            use rand_core::{OsRng, RngCore};
            let dir =
                std::env::temp_dir().join(format!("alpha-system-file-{:016x}", OsRng.next_u64()));
            std::fs::create_dir_all(&dir).expect("temp dir");
            Self(dir)
        }

        fn count(&self) -> usize {
            std::fs::read_dir(&self.0).expect("list").count()
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn file_is_world_readable_and_never_replaced() {
        let dir = TempDir::new();
        let path = dir.0.join("x.service");
        write_new(&path, "first").expect("write");
        let mode = std::fs::metadata(&path).expect("stat").permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
        let err = write_new(&path, "second").expect_err("never replaced");
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read_to_string(&path).expect("read"), "first");
        assert_eq!(dir.count(), 1, "no temp file");
    }

    #[test]
    fn temporary_file_of_an_interrupted_install_is_replaced() {
        let dir = TempDir::new();
        let path = dir.0.join("x.plist");
        std::fs::write(dir.0.join("x.plist.tmp"), "half written").expect("stale temp");
        write_new(&path, "whole").expect("write over the stale temp file");
        assert_eq!(std::fs::read_to_string(&path).expect("read"), "whole");
        assert_eq!(dir.count(), 1, "no temp file");
    }

    #[test]
    fn temporary_file_sits_next_to_the_file() {
        assert_eq!(
            temporary_path(Path::new("/etc/systemd/system/alpha-service.service")),
            Path::new("/etc/systemd/system/alpha-service.service.tmp")
        );
        assert_eq!(
            temporary_path(Path::new("/Library/LaunchDaemons/x.plist")),
            Path::new("/Library/LaunchDaemons/x.plist.tmp")
        );
    }
}
