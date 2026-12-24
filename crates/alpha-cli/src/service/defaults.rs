//! Default paths and names of `alpha service` on each OS
//! (`ROADMAP.md` T-20.4, `docs/desktop-service.md`).
//!
//! Plain data, built on every OS, so that the tests of every platform's
//! defaults run on the Linux CI too.

/// Defaults of the service on Linux and macOS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnixDefaults {
    /// Path of the control socket.
    pub socket: &'static str,
    /// Group whose members may connect to the socket.
    pub group: &'static str,
    /// Directory of the stored profiles, readable by root only.
    pub store_dir: &'static str,
    /// Directory of the notes about new versions of the client.
    pub updates_dir: &'static str,
}

/// Defaults on Linux: the group `alpha` is created by the administrator
/// for the users of the desktop app.
pub const LINUX: UnixDefaults = UnixDefaults {
    socket: "/run/alpha/control.sock",
    group: "alpha",
    store_dir: "/var/lib/alpha/profiles",
    updates_dir: "/var/lib/alpha/updates",
};

/// Defaults on macOS: every administrator of the Mac (group `admin`) may
/// use the service.
pub const MACOS: UnixDefaults = UnixDefaults {
    socket: "/var/run/alpha/control.sock",
    group: "admin",
    store_dir: "/Library/Application Support/ProtocolAlpha/profiles",
    updates_dir: "/Library/Application Support/ProtocolAlpha/updates",
};

/// Defaults for `os` as in [`std::env::consts::OS`]; `None` where the
/// service has no Unix socket.
#[must_use]
pub fn unix_defaults(os: &str) -> Option<UnixDefaults> {
    match os {
        "linux" => Some(LINUX),
        "macos" => Some(MACOS),
        _ => None,
    }
}

/// Name of the control pipe on Windows. Below `ProtectedPrefix\Administrators`
/// Windows lets only administrators and SYSTEM create pipes: elsewhere any
/// program could take the name while the service restarts, for example during
/// an update, and keep the service from starting. Clients need no rights
/// there, only those that the DACL of the pipe gives them.
pub const PIPE_NAME: &str = r"\\.\pipe\ProtectedPrefix\Administrators\ProtocolAlpha\control";

/// Directories of the profile store below `%ProgramData%` on Windows. Both
/// get a DACL for SYSTEM and administrators only.
pub const WINDOWS_STORE_DIRS: [&str; 2] = ["ProtocolAlpha", "profiles"];

/// Directories of downloaded updates below `%ProgramData%` on Windows, with
/// the same DACL.
pub const WINDOWS_UPDATES_DIRS: [&str; 2] = ["ProtocolAlpha", "updates"];

/// `%ProgramData%` when the variable is not set.
pub const WINDOWS_PROGRAM_DATA: &str = r"C:\ProgramData";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_per_os() {
        let linux = unix_defaults("linux").expect("linux");
        assert_eq!(linux.socket, "/run/alpha/control.sock");
        assert_eq!(linux.group, "alpha");
        assert_eq!(linux.store_dir, "/var/lib/alpha/profiles");
        let macos = unix_defaults("macos").expect("macos");
        assert_eq!(macos.socket, "/var/run/alpha/control.sock");
        assert_eq!(macos.group, "admin");
        assert_eq!(
            macos.store_dir,
            "/Library/Application Support/ProtocolAlpha/profiles"
        );
        assert_eq!(unix_defaults("windows"), None);
        assert_eq!(unix_defaults("android"), None);
    }

    #[test]
    fn windows_names() {
        // A local pipe with a name that only administrators can take.
        assert_eq!(
            PIPE_NAME,
            "\\\\.\\pipe\\ProtectedPrefix\\Administrators\\ProtocolAlpha\\control"
        );
        assert_eq!(WINDOWS_STORE_DIRS, ["ProtocolAlpha", "profiles"]);
        assert_eq!(WINDOWS_UPDATES_DIRS, ["ProtocolAlpha", "updates"]);
        for dir in WINDOWS_STORE_DIRS.iter().chain(&WINDOWS_UPDATES_DIRS) {
            assert!(!dir.contains(['\\', '/', ':']) && *dir != "..");
        }
    }

    #[test]
    fn socket_and_store_never_share_a_directory() {
        // The socket directory is group-readable, the store is root-only.
        for d in [LINUX, MACOS] {
            let socket_dir = std::path::Path::new(d.socket).parent().expect("dir");
            assert!(!std::path::Path::new(d.store_dir).starts_with(socket_dir));
            assert!(!std::path::Path::new(d.updates_dir).starts_with(socket_dir));
        }
    }
}
