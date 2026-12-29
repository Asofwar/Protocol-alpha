//! Publish both packages from the same filesystem, keeping the previous files
//! until fw4 and the selected server confirm the new policy.

use std::fs::{self, File, Permissions};
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use super::{same, Change, PrivateDir, Stage};

const FILES: [&str; 2] = ["firewall", "network"];

impl Stage {
    fn backups(&self, dir: &Path) -> io::Result<()> {
        for name in FILES {
            let path = self.config.join(name);
            let meta = fs::symlink_metadata(&path)?;
            if !meta.is_file() || meta.gid() != nix::unistd::getegid().as_raw() {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            for sub in ["original", "next"] {
                let staged = dir.join(format!("{name}.{sub}"));
                fs::copy(self.work.0.join(sub).join(name), &staged)?;
                fs::set_permissions(&staged, Permissions::from_mode(meta.mode() & 0o777))?;
                File::open(&staged)?.sync_all()?;
            }
        }
        File::open(dir)?.sync_all()
    }

    fn replace(&self, dir: &Path, name: &str, restore: bool) -> io::Result<()> {
        let path = self.config.join(name);
        let (source, target) = if restore {
            ("next", "original")
        } else {
            ("original", "next")
        };
        // Never overwrite a concurrent edit, including during rollback.
        if !same(&path, &self.work.0.join(source).join(name))? {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        fs::rename(dir.join(format!("{name}.{target}")), path)
    }

    pub(in crate::platform::openwrt::profiles) fn publish(
        self,
        mut activate: impl FnMut(bool) -> bool,
    ) -> Change<()> {
        self.unchanged()?;
        // Refuse to start on top of an interrupted transaction. An operator
        // can inspect or restore the original files from this directory.
        let dir = PrivateDir::new(self.config.join(".alpha-profile-save")).map_err(|e| {
            if e.kind() == io::ErrorKind::AlreadyExists {
                "ROLLBACK_FAILED"
            } else {
                "APPLY_FAILED"
            }
        })?;
        self.backups(&dir.0).map_err(|_| "APPLY_FAILED")?;
        self.unchanged()?;
        let mut written = Vec::new();
        for name in FILES {
            if self.replace(&dir.0, name, false).is_err() {
                break;
            }
            written.push(name);
        }
        let sync = || File::open(&self.config)?.sync_all();
        let applied = written.len() == FILES.len() && sync().is_ok();
        if applied && activate(false) {
            return Ok(());
        }
        let mut restored = true;
        for name in written.into_iter().rev() {
            restored &= self.replace(&dir.0, name, true).is_ok();
        }
        if !restored || sync().is_err() || (applied && !activate(true)) {
            // Preserve the recovery files and block further writes.
            dir.keep();
            return Err("ROLLBACK_FAILED");
        }
        Err("APPLY_FAILED")
    }
}
