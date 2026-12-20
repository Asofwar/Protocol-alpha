//! `alpha service` as a systemd unit on Linux (`ROADMAP.md` T-20.4f,
//! `docs/desktop-service.md`): the unit file and the `systemctl` arguments
//! of `alpha service install` and `uninstall`.
//!
//! Pure text, built on Linux and in tests everywhere.

/// Name of the unit.
pub const UNIT_NAME: &str = "alpha-service.service";

/// Where the unit file goes.
pub const UNIT_PATH: &str = "/etc/systemd/system/alpha-service.service";

/// Seconds systemd waits after SIGTERM before it kills the service: the
/// tunnel needs up to `STOP_TIMEOUT` to remove its routes.
pub const STOP_TIMEOUT_SECS: u64 = super::STOP_TIMEOUT.as_secs() + 15;

/// The unit: runs `exe service run` as root at boot and again whenever it
/// exits, with `--group group` if given. `None` when a path or the group
/// has a character a unit file cannot hold (a control character).
#[must_use]
pub fn unit(exe: &str, group: Option<&str>) -> Option<String> {
    let mut args = vec![exe, "service", "run"];
    if let Some(group) = group {
        args.extend(["--group", group]);
    }
    let command = args
        .iter()
        .map(|a| quote(a))
        .collect::<Option<Vec<_>>>()?
        .join(" ");
    Some(format!(
        "[Unit]
Description=Protocol Alpha service for the desktop app
Documentation=https://github.com/Asofwar/Protocol-alpha/blob/main/docs/desktop-service.md
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
ExecStart={command}
Restart=always
RestartSec=2
TimeoutStopSec={STOP_TIMEOUT_SECS}
NoNewPrivileges=yes
ProtectSystem=full
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
"
    ))
}

/// `systemctl` arguments that load the new unit, start it now and at every
/// boot.
#[must_use]
pub fn enable_args() -> [&'static str; 3] {
    ["enable", "--now", UNIT_NAME]
}

/// `systemctl` arguments that stop the service (SIGTERM first) and keep it
/// from starting at boot.
#[must_use]
pub fn disable_args() -> [&'static str; 3] {
    ["disable", "--now", UNIT_NAME]
}

/// `systemctl` arguments that reload the unit files.
#[must_use]
pub fn reload_args() -> [&'static str; 1] {
    ["daemon-reload"]
}

/// One word of `ExecStart`, in double quotes: systemd reads `\` escapes
/// inside them and expands `%` specifiers and `$` variables, so those are
/// doubled or escaped. `None` for a control character, which would end
/// the line or that no escape here keeps.
fn quote(word: &str) -> Option<String> {
    let mut out = String::with_capacity(word.len() + 2);
    out.push('"');
    for ch in word.chars() {
        match ch {
            c if c.is_control() => return None,
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            '$' => out.push_str("$$"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_runs_the_service_at_boot_and_keeps_it_alive() {
        let text = unit("/usr/local/bin/alpha", None).expect("unit");
        assert!(text.starts_with("[Unit]\n"));
        assert!(text.contains("\nExecStart=\"/usr/local/bin/alpha\" \"service\" \"run\"\n"));
        assert!(text.contains("\nRestart=always\n"));
        assert!(text.contains(&format!("\nTimeoutStopSec={STOP_TIMEOUT_SECS}\n")));
        assert!(STOP_TIMEOUT_SECS > super::super::STOP_TIMEOUT.as_secs());
        assert!(text.contains("\n[Install]\nWantedBy=multi-user.target\n"));
        assert!(text.ends_with('\n'));
        // The tunnel needs /dev/net/tun and the network: no PrivateDevices,
        // no PrivateNetwork, no capability limits that `ip` would hit.
        for forbidden in ["PrivateDevices", "PrivateNetwork", "CapabilityBoundingSet"] {
            assert!(!text.contains(forbidden), "{forbidden}");
        }
    }

    #[test]
    fn unit_passes_the_group() {
        let text = unit("/opt/alpha/alpha", Some("vpn")).expect("unit");
        assert!(text.contains(
            "\nExecStart=\"/opt/alpha/alpha\" \"service\" \"run\" \"--group\" \"vpn\"\n"
        ));
    }

    #[test]
    fn negative_specials_in_a_path_are_escaped() {
        let text = unit("/opt/a b/%h/$HOME/\"x\\/alpha", None).expect("unit");
        assert!(text
            .contains("\nExecStart=\"/opt/a b/%%h/$$HOME/\\\"x\\\\/alpha\" \"service\" \"run\"\n"));
    }

    #[test]
    fn negative_line_break_in_a_path_or_group_is_refused() {
        assert_eq!(
            unit("/opt/x\n[Service]\nExecStartPre=/bin/sh/alpha", None),
            None
        );
        assert_eq!(unit("/opt/alpha", Some("vpn\nUser=nobody")), None);
        assert_eq!(unit("/opt/alpha\r", None), None);
    }

    #[test]
    fn systemctl_arguments() {
        assert_eq!(enable_args(), ["enable", "--now", "alpha-service.service"]);
        assert_eq!(
            disable_args(),
            ["disable", "--now", "alpha-service.service"]
        );
        assert_eq!(reload_args(), ["daemon-reload"]);
        assert!(UNIT_PATH.ends_with(UNIT_NAME));
    }
}
