//! Profiles kept by the service (`ROADMAP.md` T-20.4).
//!
//! On a desktop the GUI runs without administrator rights, so it cannot
//! keep the keys anywhere ordinary users cannot read. The service keeps
//! them instead: one file per profile in a directory that only the service
//! account can read (mode `0700`, files `0600` on Unix). The GUI addresses
//! a profile by an opaque id and treats the content as a blob.

use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use super::protocol::MAX_PROFILE_LEN;

/// Longest profile id.
pub const MAX_ID_LEN: usize = 64;

/// File name suffix of a stored profile.
const SUFFIX: &str = ".profile";

/// File with the tunnel to bring back after a restart: its name, a line
/// break and its profile. Not a profile of the list: no [`SUFFIX`].
const REMEMBERED: &str = "running";

/// Largest file [`REMEMBERED`]: a name is much shorter than this margin.
const MAX_REMEMBERED_LEN: usize = MAX_PROFILE_LEN + 1024;

/// Why a store operation failed. Messages never hold profile content.
#[derive(Debug)]
pub enum StoreError {
    /// The id is empty, too long or has characters other than ASCII
    /// letters, digits, `-` and `_`.
    BadId,
    /// The profile is larger than [`MAX_PROFILE_LEN`].
    TooLarge,
    /// No profile with this id.
    NotFound,
    /// A file system error.
    Io(io::Error),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadId => f.write_str("bad profile id"),
            Self::TooLarge => f.write_str("profile too large"),
            Self::NotFound => f.write_str("no such profile"),
            Self::Io(err) => write!(f, "profile store: {}", err.kind()),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<io::Error> for StoreError {
    fn from(err: io::Error) -> Self {
        if err.kind() == io::ErrorKind::NotFound {
            Self::NotFound
        } else {
            Self::Io(err)
        }
    }
}

/// Name and profile of the tunnel to bring back after a restart.
pub type Remembered = (String, Zeroizing<Vec<u8>>);

/// A directory of profiles.
#[derive(Debug)]
pub struct ProfileStore {
    dir: PathBuf,
    // Serializes writes, so two clients saving the same id cannot interleave
    // a rename with a half-written file.
    write_lock: Mutex<()>,
}

impl ProfileStore {
    /// Opens `dir`, creating it if needed. On Unix the directory is made
    /// private to the service account (`0700`).
    pub fn open(dir: impl Into<PathBuf>) -> io::Result<Self> {
        let dir = dir.into();
        fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        }
        remove_stale_temporaries(&dir);
        Ok(Self {
            dir,
            write_lock: Mutex::new(()),
        })
    }

    /// The directory of the store.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Ids of all stored profiles, sorted.
    pub fn list(&self) -> Result<Vec<String>, StoreError> {
        let mut ids = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let Some(id) = name.strip_suffix(SUFFIX) else {
                continue;
            };
            if valid_id(id) && entry.file_type()?.is_file() {
                ids.push(id.to_owned());
            }
        }
        ids.sort();
        Ok(ids)
    }

    /// Reads the profile `id` into a zeroized buffer.
    pub fn get(&self, id: &str) -> Result<Zeroizing<Vec<u8>>, StoreError> {
        read_limited(&self.path(id)?, MAX_PROFILE_LEN)
    }

    /// Stores `data` under `id`, replacing an older profile atomically: a
    /// crash leaves either the old or the new file.
    pub fn put(&self, id: &str, data: &[u8]) -> Result<(), StoreError> {
        let path = self.path(id)?;
        if data.len() > MAX_PROFILE_LEN {
            return Err(StoreError::TooLarge);
        }
        self.replace(id, &path, data)
    }

    /// Deletes the profile `id`.
    pub fn delete(&self, id: &str) -> Result<(), StoreError> {
        let path = self.path(id)?;
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        Ok(fs::remove_file(path)?)
    }

    /// Notes that the tunnel `name` with `profile` is to run, also after a
    /// restart of the service or the computer.
    pub fn remember(&self, name: &str, profile: &[u8]) -> Result<(), StoreError> {
        if profile.len() > MAX_PROFILE_LEN {
            return Err(StoreError::TooLarge);
        }
        // Of the final size from the start: a Vec that grows leaves
        // unzeroized copies of the keys behind.
        let mut data = Zeroizing::new(Vec::with_capacity(name.len() + 1 + profile.len()));
        data.extend_from_slice(name.as_bytes());
        data.push(b'\n');
        data.extend_from_slice(profile);
        self.replace(REMEMBERED, &self.dir.join(REMEMBERED), &data)
    }

    /// The tunnel of the last [`ProfileStore::remember`]; `None` after
    /// [`ProfileStore::forget`] or if the file is damaged.
    pub fn remembered(&self) -> Result<Option<Remembered>, StoreError> {
        let data = match read_limited(&self.dir.join(REMEMBERED), MAX_REMEMBERED_LEN) {
            Ok(data) => data,
            Err(StoreError::NotFound) => return Ok(None),
            Err(err) => return Err(err),
        };
        let mut parts = data.splitn(2, |b| *b == b'\n');
        let (Some(name), Some(profile)) = (parts.next(), parts.next()) else {
            return Ok(None);
        };
        Ok(std::str::from_utf8(name)
            .ok()
            .filter(|name| !name.is_empty())
            .map(|name| (name.to_owned(), Zeroizing::new(profile.to_vec()))))
    }

    /// Notes that no tunnel is to run.
    pub fn forget(&self) -> Result<(), StoreError> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        match fs::remove_file(self.dir.join(REMEMBERED)) {
            Err(err) if err.kind() != io::ErrorKind::NotFound => Err(err.into()),
            _ => Ok(()),
        }
    }

    /// Writes `data` to `path` through a temporary file named after `id`.
    fn replace(&self, id: &str, path: &Path, data: &[u8]) -> Result<(), StoreError> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = self
            .dir
            .join(format!(".{id}.{:016x}.tmp", OsRng.next_u64()));
        let result = write_new_private(&tmp, data).and_then(|()| fs::rename(&tmp, path));
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        Ok(result?)
    }

    fn path(&self, id: &str) -> Result<PathBuf, StoreError> {
        if !valid_id(id) {
            return Err(StoreError::BadId);
        }
        Ok(self.dir.join(format!("{id}{SUFFIX}")))
    }
}

/// Removes the temporary files of writes that a crash cut short
/// (`.<id>.<16 hex digits>.tmp`); they may hold part of a profile. Nothing
/// else in the directory is touched, and errors are ignored: the store works
/// without this cleanup.
fn remove_stale_temporaries(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.filter_map(Result::ok) {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if is_temporary_name(name) && entry.file_type().is_ok_and(|t| t.is_file()) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// True for the name `put` gives its temporary file.
fn is_temporary_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix('.').and_then(|n| n.strip_suffix(".tmp")) else {
        return false;
    };
    let Some((id, random)) = rest.rsplit_once('.') else {
        return false;
    };
    valid_id(id) && random.len() == 16 && random.bytes().all(|b| b.is_ascii_hexdigit())
}

/// An id names a file inside the store and nothing else: no separators, no
/// dots, so no `..` and no hidden or temporary file.
fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Reads a file of at most `max` bytes into a zeroized buffer.
pub(super) fn read_limited(path: &Path, max: usize) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    let mut file = fs::File::open(path)?;
    let len = file.metadata()?.len();
    let len = usize::try_from(len).map_err(|_| StoreError::TooLarge)?;
    if len > max {
        return Err(StoreError::TooLarge);
    }
    // Read into a buffer of the final size: growing a Vec would leave
    // unzeroized copies behind. One extra byte detects a file that grew
    // since `metadata`.
    let mut buf = Zeroizing::new(vec![0u8; len + 1]);
    let mut filled = 0;
    while let Some(rest) = buf.get_mut(filled..) {
        if rest.is_empty() {
            return Err(StoreError::TooLarge);
        }
        let n = file.read(rest)?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    buf.truncate(filled);
    Ok(buf)
}

/// Replaces the file `path` with `data` atomically, readable only by its
/// owner. For one writer at a time.
pub(super) fn replace_file(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    // Left by a crash.
    let _ = fs::remove_file(&tmp);
    let result = write_new_private(&tmp, data).and_then(|()| fs::rename(&tmp, path));
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Creates `path` (which must not exist) readable only by its owner, writes
/// `data` and flushes it to disk.
fn write_new_private(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(data)?;
    file.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_store() -> (tempdir::Dir, ProfileStore) {
        let dir = tempdir::Dir::new();
        let store = ProfileStore::open(dir.path().join("profiles")).expect("open store");
        (dir, store)
    }

    /// Minimal self-cleaning temp directory (no extra dev-dependency).
    mod tempdir {
        use std::path::{Path, PathBuf};

        use rand_core::{OsRng, RngCore};

        pub struct Dir(PathBuf);

        impl Dir {
            pub fn new() -> Self {
                let path =
                    std::env::temp_dir().join(format!("alpha-store-{:016x}", OsRng.next_u64()));
                std::fs::create_dir_all(&path).expect("create temp dir");
                Self(path)
            }

            pub fn path(&self) -> &Path {
                &self.0
            }
        }

        impl Drop for Dir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
    }

    #[test]
    fn put_get_list_delete() {
        let (_dir, store) = temp_store();
        assert!(store.list().expect("list").is_empty());
        store.put("b-2", b"second").expect("put");
        store.put("a_1", b"first").expect("put");
        assert_eq!(store.list().expect("list"), ["a_1", "b-2"]);
        assert_eq!(store.get("a_1").expect("get").as_slice(), b"first");
        store.put("a_1", b"replaced").expect("replace");
        assert_eq!(store.get("a_1").expect("get").as_slice(), b"replaced");
        store.delete("a_1").expect("delete");
        assert_eq!(store.list().expect("list"), ["b-2"]);
        assert!(matches!(store.get("a_1"), Err(StoreError::NotFound)));
        assert!(matches!(store.delete("a_1"), Err(StoreError::NotFound)));
    }

    #[test]
    fn the_running_tunnel_is_remembered_apart_from_the_profiles() {
        let (_dir, store) = temp_store();
        assert!(store.remembered().expect("none").is_none());
        store.forget().expect("nothing to forget");
        store
            .remember("Дом 1", b"line 1\nline 2")
            .expect("remember");
        store
            .remember("Работа", b"line 1\nline 2")
            .expect("replace");
        let (name, profile) = store.remembered().expect("read").expect("some");
        assert_eq!(name, "Работа");
        assert_eq!(profile.as_slice(), b"line 1\nline 2");
        assert!(store.list().expect("list").is_empty());
        store.forget().expect("forget");
        assert!(store.remembered().expect("none").is_none());
    }

    #[test]
    fn negative_a_damaged_memory_is_no_tunnel() {
        let (_dir, store) = temp_store();
        let path = store.dir().join(REMEMBERED);
        for damaged in [
            b"".as_slice(),
            b"no profile",
            b"\xff\xfe\nprofile",
            b"\nprofile",
        ] {
            std::fs::write(&path, damaged).expect("write");
            assert!(store.remembered().expect("read").is_none(), "{damaged:?}");
        }
        std::fs::write(&path, vec![b'x'; 2 * MAX_PROFILE_LEN]).expect("write");
        assert!(matches!(store.remembered(), Err(StoreError::TooLarge)));
        let big = vec![b'x'; MAX_PROFILE_LEN + 1];
        assert!(matches!(
            store.remember("a", &big),
            Err(StoreError::TooLarge)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn the_remembered_tunnel_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let (_dir, store) = temp_store();
        store.remember("a", b"keys").expect("remember");
        let meta = std::fs::metadata(store.dir().join(REMEMBERED)).expect("metadata");
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn empty_profile_round_trips() {
        let (_dir, store) = temp_store();
        store.put("empty", b"").expect("put");
        assert!(store.get("empty").expect("get").is_empty());
    }

    #[test]
    fn negative_bad_ids_never_touch_the_file_system() {
        let (dir, store) = temp_store();
        std::fs::write(dir.path().join("outside.profile"), b"x").expect("write");
        let long = "a".repeat(MAX_ID_LEN + 1);
        for id in [
            "",
            "../outside",
            "..",
            "a/b",
            "a\\b",
            "a.b",
            ".hidden",
            "имя",
            "a b",
            &long,
        ] {
            assert!(matches!(store.get(id), Err(StoreError::BadId)), "{id:?}");
            assert!(
                matches!(store.put(id, b"x"), Err(StoreError::BadId)),
                "{id:?}"
            );
            assert!(matches!(store.delete(id), Err(StoreError::BadId)), "{id:?}");
        }
        assert!(dir.path().join("outside.profile").exists());
        assert!(store.list().expect("list").is_empty());
        assert!(store.put(&"a".repeat(MAX_ID_LEN), b"x").is_ok());
    }

    #[test]
    fn negative_too_large_profiles_are_refused() {
        let (_dir, store) = temp_store();
        let big = vec![b'x'; MAX_PROFILE_LEN + 1];
        assert!(matches!(store.put("big", &big), Err(StoreError::TooLarge)));
        assert!(store.put("max", &big[..MAX_PROFILE_LEN]).is_ok());
        // A file planted next to the store that is too big is not read.
        std::fs::write(store.dir().join("planted.profile"), &big).expect("write");
        assert!(matches!(store.get("planted"), Err(StoreError::TooLarge)));
    }

    #[test]
    fn list_skips_temporary_and_foreign_files() {
        let (_dir, store) = temp_store();
        store.put("real", b"x").expect("put");
        std::fs::write(store.dir().join(".real.0000.tmp"), b"x").expect("write");
        std::fs::write(store.dir().join("notes.txt"), b"x").expect("write");
        std::fs::create_dir(store.dir().join("dir.profile")).expect("mkdir");
        assert_eq!(store.list().expect("list"), ["real"]);
        // No temporary file is left after a put.
        let leftovers = std::fs::read_dir(store.dir())
            .expect("read dir")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .count();
        assert_eq!(leftovers, 1, "only the planted temporary file");
    }

    #[test]
    fn open_removes_temporaries_of_interrupted_writes_only() {
        let (dir, store) = temp_store();
        store.put("real", b"x").expect("put");
        let stale = store.dir().join(".real.0123456789abcdef.tmp");
        std::fs::write(&stale, b"part of a profile").expect("write");
        for keep in [".real.0000.tmp", "notes.tmp", ".x.0123456789abcdeg.tmp"] {
            std::fs::write(store.dir().join(keep), b"x").expect("write");
        }
        drop(store);
        let store = ProfileStore::open(dir.path().join("profiles")).expect("reopen");
        assert!(!stale.exists(), "stale temporary file left");
        for keep in [".real.0000.tmp", "notes.tmp", ".x.0123456789abcdeg.tmp"] {
            assert!(store.dir().join(keep).exists(), "{keep} was removed");
        }
        assert_eq!(store.get("real").expect("get").as_slice(), b"x");
    }

    #[test]
    fn errors_do_not_show_content() {
        let err = StoreError::Io(io::Error::other("secret-key-material"));
        assert!(!err.to_string().contains("secret"));
    }

    #[cfg(unix)]
    #[test]
    fn files_and_directory_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let (_dir, store) = temp_store();
        store.put("p", b"x").expect("put");
        let mode = |p: &Path| std::fs::metadata(p).expect("stat").permissions().mode() & 0o777;
        assert_eq!(mode(store.dir()), 0o700);
        assert_eq!(mode(&store.dir().join("p.profile")), 0o600);
    }
}
