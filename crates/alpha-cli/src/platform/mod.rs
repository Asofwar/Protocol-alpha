//! Platform-specific TUN, UDP, and routing runners (`ROADMAP.md` T-07, T-08,
//! T-15).

#[cfg(target_os = "linux")]
pub(crate) mod channels;
#[cfg(target_os = "linux")]
mod dataplane;
#[cfg(all(target_os = "linux", feature = "keenetic"))]
pub(crate) mod keenetic;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "linux")]
pub(crate) mod managed;
#[cfg(all(target_os = "linux", feature = "openwrt"))]
pub(crate) mod openwrt;
#[cfg(all(target_os = "linux", any(feature = "openwrt", feature = "keenetic")))]
mod qr;
#[cfg(all(
    target_os = "linux",
    any(feature = "openwrt", feature = "keenetic", feature = "routeros")
))]
mod router_exit;
#[cfg(all(target_os = "linux", any(feature = "openwrt", feature = "keenetic")))]
mod router_tool;
#[cfg(all(target_os = "linux", feature = "routeros"))]
pub(crate) mod routeros;
// Pure helpers of the macOS client, built everywhere so that their tests
// run on Linux CI too.
mod macos_net;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod pidfile;
mod uplink;
#[cfg(target_os = "windows")]
mod windows;
// Pure helpers of the Windows client, built everywhere like `macos_net`.
mod windows_net;

use crate::config::Config;

/// Default TUN interface name.
pub const DEFAULT_INTERFACE_NAME: &str = "alpha0";

/// Brings up the tunnel interface and runs the packet loop until Ctrl+C / `alpha down`.
pub fn up(
    config: Config,
    ifname: &str,
    #[cfg(target_os = "linux")] group: Option<channels::Group>,
) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(target_os = "linux")]
    {
        linux::up(config, ifname, group)
    }
    #[cfg(target_os = "windows")]
    {
        windows::up(config, ifname)
    }
    #[cfg(target_os = "macos")]
    {
        macos::up(config, ifname)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        let _ = (config, ifname);
        Err("`alpha up` is currently supported on Linux, Windows and macOS only".into())
    }
}

/// Runs a tunnel until `control` is stopped, for a caller that stops it and
/// reads its counters itself instead of waiting for a signal: the desktop
/// service (`ROADMAP.md` T-20.4). `setup` comes with its keys (from a
/// profile, not from key files); `config` gives the addresses and routes.
/// The system looks all names up at the DNS servers `dns`: through a rule of
/// the DNS client on Windows, systemd-resolved on Linux and the dynamic
/// store on macOS. If that fails, the tunnel runs all the same and
/// `Control::dns_applied` is false. The tunnel runs the portable loop (`alpha_cli::client`)
/// everywhere, on Linux too, where `alpha up` has its own data plane.
#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
pub fn run(
    config: &Config,
    setup: alpha_cli::client::TunnelSetup,
    dns: &[std::net::IpAddr],
    ifname: &str,
    control: std::sync::Arc<alpha_cli::client::Control>,
) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(target_os = "windows")]
    {
        windows::run(config, setup, dns, ifname, control)
    }
    #[cfg(target_os = "macos")]
    {
        macos::run(config, setup, dns, ifname, control)
    }
    #[cfg(target_os = "linux")]
    {
        linux::run(config, setup, dns, ifname, control)
    }
}

/// Takes back the DNS settings that the tunnel of a killed service left.
/// Everything else goes with its process or its interface; on Linux the DNS
/// settings do too.
pub fn recover() {
    #[cfg(target_os = "windows")]
    windows::reset_dns();
    #[cfg(target_os = "macos")]
    macos::reset_dns();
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
    #[cfg(target_os = "macos")]
    {
        macos::down(ifname)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        let _ = ifname;
        Err("`alpha down` is currently supported on Linux, Windows and macOS only".into())
    }
}

/// Path to the PID file used by `alpha up` / `alpha down` on Linux.
#[cfg(target_os = "linux")]
pub(crate) fn pid_file_path(ifname: &str) -> std::path::PathBuf {
    std::path::Path::new("/run").join(format!("alpha-{ifname}.pid"))
}

/// Path to the PID file used by `alpha up` / `alpha down` on macOS, which
/// has no `/run`. `ifname` is the `--interface` name, not the utun one.
#[cfg(target_os = "macos")]
pub(crate) fn pid_file_path(ifname: &str) -> std::path::PathBuf {
    std::path::Path::new("/var/run").join(format!("alpha-{ifname}.pid"))
}

// Shared with the portable client loop (`ROADMAP.md` T-15), which owns it.
#[cfg(target_os = "linux")]
pub(crate) use alpha_cli::client::HTTPS_INBOUND_DEPTH;

/// [`alpha_cli::client::https_client_settings`] with the error type of the
/// platform runners.
#[cfg(target_os = "linux")]
pub(crate) fn https_client_settings(
    peer: &crate::config::PeerFileConfig,
    server_public: &[u8; 32],
) -> Result<
    Option<alpha_cli::transport::https_client::HttpsClientSettings>,
    Box<dyn std::error::Error>,
> {
    alpha_cli::client::https_client_settings(peer, server_public)
        .map_err(|e| e as Box<dyn std::error::Error>)
}
