//! Platform-specific TUN, UDP, and routing runners (`ROADMAP.md` T-07, T-08).

#[cfg(target_os = "linux")]
mod dataplane;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(any(target_os = "linux", target_os = "windows"))]
use std::net::{SocketAddr, ToSocketAddrs};

#[cfg(any(target_os = "linux", target_os = "windows"))]
use alpha_cli::transport::https::ws_path;
#[cfg(any(target_os = "linux", target_os = "windows"))]
use alpha_cli::transport::https_client::{
    client_tls_config, client_tls_config_with_ca_file, HttpsClientSettings,
};
#[cfg(any(target_os = "linux", target_os = "windows"))]
use alpha_cli::transport::select::TransportMode;

use crate::config::Config;
#[cfg(any(target_os = "linux", target_os = "windows"))]
use crate::config::{HttpsEndpoint, PeerFileConfig};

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

/// Most received HTTPS messages waiting for the packet loop; beyond this
/// they are dropped like lost UDP datagrams (`SPEC.md` §12.7).
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub(crate) const HTTPS_INBOUND_DEPTH: usize = 4096;

/// Settings of the HTTPS transport client for `peer`, or `None` when the
/// peer is not reached over HTTPS (`transport = "udp"` or no
/// `https_endpoint`, `SPEC.md` §12.8). Resolves the server name once, see
/// [`resolve_https_endpoint`].
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub(crate) fn https_client_settings(
    peer: &PeerFileConfig,
    server_public: &[u8; 32],
) -> Result<Option<HttpsClientSettings>, Box<dyn std::error::Error>> {
    let (Some(https), TransportMode::Https | TransportMode::Auto) =
        (&peer.https_endpoint, peer.effective_transport())
    else {
        return Ok(None);
    };
    Ok(Some(HttpsClientSettings {
        host: https.host.clone(),
        port: https.port,
        addrs: resolve_https_endpoint(https)?,
        ws_path: peer
            .https_path
            .clone()
            .unwrap_or_else(|| ws_path(server_public)),
        tls: match &peer.https_ca_file {
            Some(ca) => client_tls_config_with_ca_file(ca)?,
            None => client_tls_config(),
        },
        // SPEC §12.8: the client offers ALPN by this setting.
        framing: peer.effective_https_framing(),
    }))
}

/// Resolves the HTTPS server name once, before the tunnel routes exist.
///
/// The client then connects only to these addresses, and each of them gets
/// a bypass route around a full tunnel; a later DNS answer could point into
/// the tunnel, which is down exactly when the fallback is needed.
#[cfg(any(target_os = "linux", target_os = "windows"))]
fn resolve_https_endpoint(
    https: &HttpsEndpoint,
) -> Result<Vec<SocketAddr>, Box<dyn std::error::Error>> {
    let mut addrs: Vec<SocketAddr> = (https.host.as_str(), https.port)
        .to_socket_addrs()
        .map_err(|e| format!("cannot resolve https_endpoint host: {e}"))?
        .collect();
    addrs.sort_unstable();
    addrs.dedup();
    if addrs.is_empty() {
        return Err("https_endpoint host resolves to no address".into());
    }
    Ok(addrs)
}

#[cfg(all(test, any(target_os = "linux", target_os = "windows")))]
mod tests {
    use super::*;
    use crate::config::parse_and_validate_config;

    const SERVER_PUB: [u8; 32] = [0x66; 32];

    fn peer(extra: &str) -> PeerFileConfig {
        use base64::Engine as _;
        let pk = base64::engine::general_purpose::STANDARD.encode(SERVER_PUB);
        let config = parse_and_validate_config(&format!(
            "[interface]\nprivate_key_file = \"/k\"\naddress = [\"10.77.0.2/32\"]\n\n\
             [[peer]]\npublic_key = \"{pk}\"\nallowed_ips = [\"0.0.0.0/0\"]\n{extra}\n"
        ))
        .unwrap();
        config.peers.into_iter().next().unwrap()
    }

    #[test]
    fn https_settings_for_auto_and_https_peers() {
        let auto = peer("endpoint = \"203.0.113.1:51820\"\nhttps_endpoint = \"203.0.113.1\"");
        let settings = https_client_settings(&auto, &SERVER_PUB).unwrap().unwrap();
        assert_eq!(settings.host, "203.0.113.1");
        assert_eq!(settings.port, 443);
        // An IP host resolves to itself, without DNS (tests stay offline).
        assert_eq!(settings.addrs, vec!["203.0.113.1:443".parse().unwrap()]);
        assert_eq!(settings.ws_path, ws_path(&SERVER_PUB));

        let https = peer("https_endpoint = \"[2001:db8::1]:8443\"\nhttps_path = \"/own\"");
        let settings = https_client_settings(&https, &SERVER_PUB).unwrap().unwrap();
        assert_eq!(settings.addrs, vec!["[2001:db8::1]:8443".parse().unwrap()]);
        assert_eq!(settings.ws_path, "/own");
    }

    #[test]
    fn negative_no_https_settings_for_udp_peers() {
        let udp = peer("endpoint = \"203.0.113.1:51820\"");
        assert!(https_client_settings(&udp, &SERVER_PUB).unwrap().is_none());
        let forced_udp = peer(
            "endpoint = \"203.0.113.1:51820\"\nhttps_endpoint = \"203.0.113.1\"\n\
             transport = \"udp\"",
        );
        assert!(https_client_settings(&forced_udp, &SERVER_PUB)
            .unwrap()
            .is_none());
    }

    #[test]
    fn negative_missing_ca_file_is_an_error() {
        let bad =
            peer("https_endpoint = \"203.0.113.1\"\nhttps_ca_file = \"/nonexistent/alpha-ca.pem\"");
        assert!(https_client_settings(&bad, &SERVER_PUB).is_err());
    }
}
