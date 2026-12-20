//! `alpha service` as a launchd daemon on macOS (`ROADMAP.md` T-20.4,
//! `docs/desktop-service.md`): the property list and the `launchctl`
//! arguments of `alpha service install` and `uninstall`.
//!
//! Pure text and one file write, built on macOS and in tests everywhere.

/// Label of the daemon.
pub const LABEL: &str = "io.github.asofwar.protocolalpha";

/// Where the property list goes.
pub const PLIST_PATH: &str = "/Library/LaunchDaemons/io.github.asofwar.protocolalpha.plist";

/// `launchctl`, by absolute path so that `PATH` cannot replace it.
pub const LAUNCHCTL: &str = "/bin/launchctl";

/// Where launchd writes the service's stderr (its log). Root only.
pub const LOG_PATH: &str = "/var/log/alpha-service.log";

/// Seconds launchd waits after SIGTERM before it kills the service: the
/// tunnel needs up to `STOP_TIMEOUT` to remove its routes.
pub const EXIT_TIMEOUT_SECS: u64 = super::STOP_TIMEOUT.as_secs() + 15;

/// The property list of the daemon: runs `exe service run` as root at boot
/// and again whenever it exits, with `--group group` if given.
#[must_use]
pub fn plist(exe: &str, group: Option<&str>) -> String {
    let mut args = vec![exe, "service", "run"];
    if let Some(group) = group {
        args.extend(["--group", group]);
    }
    let args: String = args
        .iter()
        .map(|a| format!("\t\t<string>{}</string>\n", xml_escape(a)))
        .collect();
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>{LABEL}</string>
	<key>ProgramArguments</key>
	<array>
{args}	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>ExitTimeOut</key>
	<integer>{EXIT_TIMEOUT_SECS}</integer>
	<key>StandardErrorPath</key>
	<string>{LOG_PATH}</string>
</dict>
</plist>
"#
    )
}

/// `launchctl` arguments that load and start the daemon.
#[must_use]
pub fn bootstrap_args() -> [&'static str; 3] {
    ["bootstrap", "system", PLIST_PATH]
}

/// `launchctl` arguments that stop and unload the daemon (SIGTERM first).
#[must_use]
pub fn bootout_args() -> [String; 2] {
    ["bootout".to_owned(), format!("system/{LABEL}")]
}

/// Escapes the five XML special characters.
fn xml_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Writes `text` to `path` (which must not exist) with mode `0644`, as
/// launchd requires: written to a temporary file in the same directory
/// first and linked into place, so launchd never sees half a file, and an
/// existing file is never replaced.
#[cfg(unix)]
pub fn write_plist(path: &std::path::Path, text: &str) -> std::io::Result<()> {
    use std::io::{self, Write};
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    if path.exists() {
        return Err(installed_already());
    }
    let tmp = path.with_extension("plist.tmp");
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
        // Whatever the umask: launchd and `launchctl print` read it.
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

/// The error of [`write_plist`] when the property list exists.
#[cfg(unix)]
fn installed_already() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "the service is installed already; run `alpha service uninstall` first",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plist_runs_the_service_at_boot_and_keeps_it_alive() {
        let text = plist("/usr/local/bin/alpha", None);
        assert!(text.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"));
        assert!(text.contains(
            "\t<key>ProgramArguments</key>\n\t<array>\n\
             \t\t<string>/usr/local/bin/alpha</string>\n\
             \t\t<string>service</string>\n\
             \t\t<string>run</string>\n\t</array>\n"
        ));
        assert!(
            text.contains("<key>Label</key>\n\t<string>io.github.asofwar.protocolalpha</string>")
        );
        assert!(text.contains("<key>RunAtLoad</key>\n\t<true/>"));
        assert!(text.contains("<key>KeepAlive</key>\n\t<true/>"));
        assert!(text.contains(&format!(
            "<key>ExitTimeOut</key>\n\t<integer>{EXIT_TIMEOUT_SECS}</integer>"
        )));
        assert!(EXIT_TIMEOUT_SECS > super::super::STOP_TIMEOUT.as_secs());
        assert!(text.ends_with("</dict>\n</plist>\n"));
    }

    #[test]
    fn plist_passes_the_group() {
        let text = plist("/opt/alpha/bin/alpha", Some("staff"));
        assert!(text.contains(
            "\t\t<string>run</string>\n\t\t<string>--group</string>\n\t\t<string>staff</string>\n"
        ));
    }

    #[test]
    fn negative_markup_in_a_path_is_escaped() {
        let text = plist("/Users/x/<evil>&\"'/alpha", Some("</string><string>--x"));
        assert!(text.contains("<string>/Users/x/&lt;evil&gt;&amp;&quot;&apos;/alpha</string>"));
        assert!(text.contains("<string>&lt;/string&gt;&lt;string&gt;--x</string>"));
        assert_eq!(text.matches("<string>").count(), 7, "no injected elements");
    }

    #[test]
    fn launchctl_arguments() {
        assert_eq!(bootstrap_args(), ["bootstrap", "system", PLIST_PATH]);
        assert_eq!(
            bootout_args(),
            ["bootout", "system/io.github.asofwar.protocolalpha"]
        );
        assert!(PLIST_PATH.ends_with(&format!("{LABEL}.plist")));
        // A macOS path: check it as text, since Windows does not treat "/bin" as absolute.
        assert!(LAUNCHCTL.starts_with('/'));
    }

    #[cfg(unix)]
    #[test]
    fn plist_file_is_world_readable_and_never_replaced() {
        use rand_core::{OsRng, RngCore};
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("alpha-launchd-{:016x}", OsRng.next_u64()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("x.plist");
        write_plist(&path, "first").expect("write");
        let mode = std::fs::metadata(&path).expect("stat").permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
        let err = write_plist(&path, "second").expect_err("never replaced");
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read_to_string(&path).expect("read"), "first");
        assert_eq!(
            std::fs::read_dir(&dir).expect("list").count(),
            1,
            "no temp file"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn temporary_file_of_an_interrupted_install_is_replaced() {
        use rand_core::{OsRng, RngCore};

        let dir = std::env::temp_dir().join(format!("alpha-launchd-{:016x}", OsRng.next_u64()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("x.plist");
        std::fs::write(dir.join("x.plist.tmp"), "half written").expect("stale temp");
        write_plist(&path, "whole").expect("write over the stale temp file");
        assert_eq!(std::fs::read_to_string(&path).expect("read"), "whole");
        assert_eq!(
            std::fs::read_dir(&dir).expect("list").count(),
            1,
            "no temp file"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
