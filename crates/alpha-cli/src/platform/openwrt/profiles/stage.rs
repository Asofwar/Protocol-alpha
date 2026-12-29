//! Prepare edits in RAM. Do not commit LuCI's pending changes or expose a copy
//! of another interface's configuration in the process arguments or in /tmp.

use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use zeroize::Zeroizing;

use super::next_id;

mod commit;

pub(super) type Change<T> = std::result::Result<T, &'static str>;
pub(super) type Edit = (&'static str, String);
const PACKAGES: [&str; 3] = ["network", "firewall", "alpha_profiles"];

struct PrivateDir(PathBuf);

impl PrivateDir {
    fn new(path: PathBuf) -> std::io::Result<Self> {
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }

    fn keep(mut self) {
        self.0.clear();
    }
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        if !self.0.as_os_str().is_empty() {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

fn pending(dir: &Path) -> std::io::Result<bool> {
    for package in PACKAGES {
        let path = dir.join(package);
        if path.try_exists()? && fs::metadata(path)?.len() > 0 {
            return Ok(true);
        }
    }
    Ok(false)
}

fn idle(run: &Path, delta: &Path) -> std::io::Result<bool> {
    if pending(delta)? || pending(&run.join("uci"))? {
        return Ok(false);
    }
    let rpcd = run.join("rpcd");
    if rpcd.try_exists()? {
        for entry in fs::read_dir(rpcd)? {
            let path = entry?.path();
            if path.is_dir() && pending(&path)? {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

fn same(a: &Path, b: &Path) -> std::io::Result<bool> {
    Ok(Zeroizing::new(fs::read(a)?) == Zeroizing::new(fs::read(b)?))
}

pub(super) struct Stage {
    _lock: File,
    work: PrivateDir,
    config: PathBuf,
    run: PathBuf,
    delta: PathBuf,
}

impl Stage {
    pub(super) fn begin() -> Change<Self> {
        Self::open(
            Path::new("/etc/config"),
            Path::new("/var/run"),
            Path::new("/tmp/.uci"),
        )
    }

    fn open(config: &Path, run: &Path, delta: &Path) -> Change<Self> {
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(run.join("alpha-profiles.lock"))
            .map_err(|_| "APPLY_FAILED")?;
        lock.try_lock().map_err(|_| "BUSY")?;
        let work = PrivateDir::new(run.join(format!("alpha-profiles-{}", next_id())))
            .map_err(|_| "APPLY_FAILED")?;
        let s = Self {
            _lock: lock,
            work,
            config: config.into(),
            run: run.into(),
            delta: delta.into(),
        };
        s.snapshot().map_err(|_| "NOT_CONFIGURED")?;
        s.unchanged()?;
        Ok(s)
    }

    fn snapshot(&self) -> std::io::Result<()> {
        for dir in ["original", "next", "delta"] {
            fs::create_dir(self.work.0.join(dir))?;
        }
        for package in PACKAGES {
            let path = self.config.join(package);
            let m = fs::symlink_metadata(&path)?;
            if !m.is_file() || m.uid() != nix::unistd::geteuid().as_raw() || m.mode() & 0o022 != 0 {
                return Err(std::io::ErrorKind::PermissionDenied.into());
            }
            let original = self.work.0.join("original").join(package);
            fs::copy(&path, &original)?;
            fs::copy(&original, self.work.0.join("next").join(package))?;
        }
        Ok(())
    }

    pub(super) fn unchanged(&self) -> Change<()> {
        if !idle(&self.run, &self.delta).unwrap_or(false) {
            return Err("PENDING");
        }
        for package in PACKAGES {
            if !same(
                &self.config.join(package),
                &self.work.0.join("original").join(package),
            )
            .unwrap_or(false)
            {
                return Err("PENDING");
            }
        }
        Ok(())
    }

    pub(super) fn prepare(&self, edits: &[Edit]) -> Change<()> {
        self.unchanged()?;
        for (verb, arg) in edits {
            self.uci(verb, arg)?;
        }
        for package in ["network", "firewall"] {
            self.uci("commit", package)?;
        }
        self.unchanged()
    }

    fn uci(&self, verb: &str, arg: &str) -> Change<()> {
        let status = Command::new("/sbin/uci")
            .arg("-c")
            .arg(self.work.0.join("next"))
            .arg("-t")
            .arg(self.work.0.join("delta"))
            .args(["-q", verb, arg])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|_| "APPLY_FAILED")?;
        if !status.success() {
            return Err("APPLY_FAILED");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
