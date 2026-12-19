//! Platform-specific TUN, UDP, and routing runners (`ROADMAP.md` T-07, T-08).

#[cfg(target_os = "linux")]
mod dataplane;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "windows")]
mod windows;

use crate::config::Config;

/// Default TUN interface name.
pub const DEFAULT_INTERFACE_NAME: &str = "alpha0";

/// Brings up the tunnel interface and runs the packet loop until Ctrl+C / `alpha down`.
pub fn up(config: Config, ifname: &str) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(target_os = "linux")]
    {
        linux::up(config, ifname)
    }
    #[cfg(target_os = "windows")]
    {
        windows::up(config, ifname)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = (config, ifname);
        Err("`alpha up` is currently supported on Linux and Windows only".into())
    }
}

/// Signals a running `alpha up` instance to shut down and clean up routes.
pub fn down(ifname: &str) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(target_os = "linux")]
    {
        linux::down(ifname)
    }
    #[cfg(target_os = "windows")]
    {
        windows::down(ifname)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = ifname;
        Err("`alpha down` is currently supported on Linux and Windows only".into())
    }
}

/// Path to the PID file used by `alpha up` / `alpha down` on Linux.
#[cfg(target_os = "linux")]
pub(crate) fn pid_file_path(ifname: &str) -> std::path::PathBuf {
    std::path::Path::new("/run").join(format!("alpha-{ifname}.pid"))
}
