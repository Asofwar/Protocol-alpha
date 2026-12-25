//! PID file of a running `alpha up`, read by `alpha down` (Linux and macOS).
//!
//! `alpha up` holds an exclusive `flock` on its PID file for as long as it
//! runs. The kernel drops the lock when the process exits, however it
//! exits, so a file that nobody holds is left over from a process that was
//! killed (`kill -9`, a crash). `alpha up` takes such a file over, and
//! `alpha down` refuses to signal the number in it: by now that number may
//! belong to another program.

use std::error::Error;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// How many times `alpha up` reopens a PID file that its previous owner
/// removed between our `open` and our lock.
const ACQUIRE_ATTEMPTS: usize = 4;

/// Longest PID file worth reading: a PID and a newline.
const MAX_PID_FILE_LEN: u64 = 32;

/// The PID file of this process, locked until drop. Refuses a second
/// `alpha up` with the same `--interface` and is removed on drop.
pub(crate) struct PidFile {
    path: PathBuf,
    // Holds the lock; closing it releases the lock.
    _file: File,
}

impl PidFile {
    /// Creates the PID file at `path`, or takes over one left by a process
    /// that no longer runs, and writes the PID of this process into it.
    pub(crate) fn acquire(path: PathBuf) -> Result<Self, Box<dyn Error>> {
        for _ in 0..ACQUIRE_ATTEMPTS {
            let mut file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&path)
                .map_err(|err| format!("cannot open {}: {err}", path.display()))?;
            match file.try_lock() {
                Ok(()) => {}
                Err(TryLockError::WouldBlock) => {
                    let pid = read_pid(&mut file)
                        .map_or_else(|| "unknown".to_owned(), |pid| pid.to_string());
                    return Err(format!(
                        "another `alpha up` with this --interface is running (pid {pid}, {})",
                        path.display()
                    )
                    .into());
                }
                Err(TryLockError::Error(err)) => {
                    return Err(format!("cannot lock {}: {err}", path.display()).into());
                }
            }
            // The previous owner removes the path on exit. If it did so
            // after our `open`, this file is no longer the one that
            // `alpha down` reads: open the path again.
            if !is_same_file(&file, &path) {
                continue;
            }
            file.set_len(0)?;
            writeln!(file, "{}", std::process::id())?;
            file.sync_all()?;
            return Ok(Self { path, _file: file });
        }
        Err(format!(
            "cannot take over {}: it keeps being replaced",
            path.display()
        )
        .into())
    }
}

impl Drop for PidFile {
    fn drop(&mut self) {
        // Removed while the lock is still held; the lock goes with the file
        // right after.
        let _ = fs::remove_file(&self.path);
    }
}

/// Returns the PID of the running `alpha up` that holds the PID file at
/// `path`. Fails without a PID when nobody holds the file: the process that
/// wrote it is gone, and its number may have been reused.
pub(crate) fn running_pid(path: &Path) -> Result<i32, Box<dyn Error>> {
    let mut file = File::open(path).map_err(|err| {
        format!(
            "cannot read {}: {err} (is `alpha up` with this --interface running?)",
            path.display()
        )
    })?;
    match file.try_lock_shared() {
        // Nobody holds the file. Our shared lock goes with `file`.
        Ok(()) => {
            return Err(format!(
                "{} is left over from an `alpha up` that no longer runs, so nothing was \
                 stopped; the next `alpha up` with this --interface replaces the file",
                path.display()
            )
            .into());
        }
        Err(TryLockError::WouldBlock) => {}
        Err(TryLockError::Error(err)) => {
            return Err(format!("cannot lock {}: {err}", path.display()).into());
        }
    }
    read_pid(&mut file)
        .ok_or_else(|| format!("invalid PID file contents in {}", path.display()).into())
}

/// Parses the contents of a PID file. Refuses 0 and 1: `kill` would signal
/// the whole process group or `init` (`launchd`).
pub(crate) fn parse_pid(text: &str) -> Option<i32> {
    let pid = text.trim();
    if pid.is_empty() || !pid.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    pid.parse::<i32>().ok().filter(|&pid| pid > 1)
}

fn read_pid(file: &mut File) -> Option<i32> {
    let mut text = String::new();
    file.take(MAX_PID_FILE_LEN).read_to_string(&mut text).ok()?;
    parse_pid(&text)
}

fn is_same_file(file: &File, path: &Path) -> bool {
    match (file.metadata(), fs::metadata(path)) {
        (Ok(open), Ok(named)) => open.dev() == named.dev() && open.ino() == named.ino(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A PID file path of its own for each test; removed when dropped.
    struct TestPath(PathBuf);

    impl TestPath {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "alpha-pidfile-test-{}-{name}.pid",
                std::process::id()
            ));
            let _ = fs::remove_file(&path);
            Self(path)
        }
    }

    impl Drop for TestPath {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    fn own_pid() -> i32 {
        i32::try_from(std::process::id()).unwrap()
    }

    #[test]
    fn acquire_writes_own_pid_and_drop_removes_the_file() {
        let path = TestPath::new("acquire");
        let pid_file = PidFile::acquire(path.0.clone()).unwrap();
        assert_eq!(
            fs::read_to_string(&path.0).unwrap(),
            format!("{}\n", own_pid())
        );
        drop(pid_file);
        assert!(!path.0.exists());
    }

    #[test]
    fn running_pid_of_a_live_instance() {
        let path = TestPath::new("live");
        let _pid_file = PidFile::acquire(path.0.clone()).unwrap();
        assert_eq!(running_pid(&path.0).unwrap(), own_pid());
    }

    #[test]
    fn stale_file_is_taken_over() {
        // Left by an `alpha up` that was killed with `kill -9`.
        let path = TestPath::new("takeover");
        fs::write(&path.0, "4242\n").unwrap();
        let _pid_file = PidFile::acquire(path.0.clone()).unwrap();
        assert_eq!(running_pid(&path.0).unwrap(), own_pid());
    }

    #[test]
    fn longer_stale_contents_are_replaced_whole() {
        let path = TestPath::new("truncate");
        fs::write(&path.0, "4242424\n").unwrap();
        let _pid_file = PidFile::acquire(path.0.clone()).unwrap();
        assert_eq!(
            fs::read_to_string(&path.0).unwrap(),
            format!("{}\n", own_pid())
        );
    }

    #[test]
    fn negative_second_instance_is_refused() {
        let path = TestPath::new("second");
        let _first = PidFile::acquire(path.0.clone()).unwrap();
        let err = PidFile::acquire(path.0.clone()).err().unwrap().to_string();
        assert!(err.contains("another `alpha up`"), "{err}");
        assert!(err.contains(&format!("pid {}", own_pid())), "{err}");
        // The refused instance leaves the file of the first one alone.
        assert_eq!(running_pid(&path.0).unwrap(), own_pid());
    }

    #[test]
    fn negative_stale_file_is_not_signalled() {
        // The number in a file that nobody holds may belong to any program
        // by now, even a live one such as this test process.
        let path = TestPath::new("stale");
        fs::write(&path.0, format!("{}\n", own_pid())).unwrap();
        let err = running_pid(&path.0).err().unwrap().to_string();
        assert!(err.contains("no longer runs"), "{err}");
        assert!(err.contains("nothing was stopped"), "{err}");
    }

    #[test]
    fn negative_missing_file() {
        let path = TestPath::new("missing");
        let err = running_pid(&path.0).err().unwrap().to_string();
        assert!(
            err.contains("is `alpha up` with this --interface running?"),
            "{err}"
        );
    }

    #[test]
    fn negative_invalid_contents_of_a_held_file() {
        for (i, text) in ["", "0\n", "1\n", "abc\n", "-5\n"].into_iter().enumerate() {
            // A new file each time: a process that another test starts may
            // hold a copy of the last lock for a moment after we drop it.
            let path = TestPath::new(&format!("invalid-{i}"));
            fs::write(&path.0, text).unwrap();
            let holder = File::open(&path.0).unwrap();
            holder.try_lock().unwrap();
            let err = running_pid(&path.0).err().unwrap().to_string();
            assert!(err.contains("invalid PID file contents"), "{text:?}: {err}");
        }
    }

    #[test]
    fn pid_file_contents() {
        assert_eq!(parse_pid("4242\n"), Some(4242));
        assert_eq!(parse_pid("  77 "), Some(77));
        for text in [
            "",
            "\n",
            "0",
            "1",
            "-5",
            "+5",
            "12a",
            "4242 1",
            "99999999999",
        ] {
            assert_eq!(parse_pid(text), None, "{text:?}");
        }
    }
}
