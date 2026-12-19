//! Platform-specific TUN, UDP, and routing runners (`ROADMAP.md` T-07, T-08).

#[cfg(target_os = "linux")]
mod linux;

use std::path::Path;

use crate::config::Config;

/// Default TUN interface name.
pub const DEFAULT_INTERFACE_NAME: &str = "alpha0";

/// Brings up the tunnel interface and runs the packet loop until Ctrl+C / `alpha down`.
pub fn up(config: Config, ifname: &str) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(target_os = "linux")]
    {
        linux::up(config, ifname)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (config, ifname);
        Err(
            "`alpha up` is currently supported on Linux only (Windows support is planned in T-08)"
                .into(),
        )
    }
}

/// Signals a running `alpha up` instance to shut down and clean up routes.
pub fn down(ifname: &str) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(target_os = "linux")]
    {
        linux::down(ifname)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = ifname;
        Err("`alpha down` is currently supported on Linux only (Windows support is planned in T-08)".into())
    }
}

/// Path to the PID file used by `alpha up` / `alpha down`.
#[cfg(target_os = "linux")]
pub(crate) fn pid_file_path(ifname: &str) -> std::path::PathBuf {
    Path::new("/run").join(format!("alpha-{ifname}.pid"))
}
