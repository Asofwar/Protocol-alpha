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

/// Writes the property list `text` to `path`, which must not exist yet
/// ([`super::system_file::write_new`]).
#[cfg(unix)]
pub fn write_plist(path: &std::path::Path, text: &str) -> std::io::Result<()> {
    super::system_file::write_new(path, text)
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
}
