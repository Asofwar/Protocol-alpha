//! Choose the initial TUN MTU before the tunnel installs any routes.
//! A connected UDP socket asks the local kernel, without sending a probe.

use std::{
    io,
    mem::size_of,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    os::fd::AsRawFd,
};

use alpha_core::constants::{DATA_PACKET_OVERHEAD, MAX_HANDSHAKE_PAYLOAD};
use tracing::warn;

use crate::{
    config::{Config, MIN_TUN_MTU},
    transport::select::TransportMode,
};

/// Initial MTU for Linux clients. An explicit choice, a listening server
/// and a pure HTTPS client never depend on a UDP route.
pub fn tunnel_mtu(config: &Config) -> u16 {
    select(config, |addr| route_mtu(addr).ok())
}

fn select(config: &Config, lookup: impl Fn(SocketAddr) -> Option<usize>) -> u16 {
    let interface = &config.interface;
    let mut mtu = interface.effective_mtu();
    if interface.mtu.is_some() || interface.listen_port.is_some() {
        return mtu;
    }
    let peers = &config.peers;
    let uses_v6 = interface
        .address
        .iter()
        .chain(peers.iter().flat_map(|p| &p.allowed_ips))
        .any(|net| net.addr().is_ipv6());
    let floor = if uses_v6 { 1280 } else { MIN_TUN_MTU };
    // SPEC §7: lowering the data MTU cannot shrink a handshake. Warn
    // once even on a host with several peers on the same small link.
    let mut short = false;
    for addr in peers
        .iter()
        .filter(|peer| peer.effective_transport() != TransportMode::Https)
        .filter_map(|peer| peer.endpoint)
        .map(super::canonical)
    {
        let Some(path) = lookup(addr) else { continue };
        let udp = path.saturating_sub(if addr.is_ipv6() { 40 + 8 } else { 20 + 8 });
        short |= udp < MAX_HANDSHAKE_PAYLOAD;
        let inner = udp.saturating_sub(DATA_PACKET_OVERHEAD);
        if let Ok(limit) = u16::try_from(inner) {
            mtu = mtu.min(limit.max(floor));
        }
    }
    if short {
        warn!(
            mtu,
            "UDP path may fragment handshake packets; consider HTTPS"
        );
    }
    mtu
}

fn route_mtu(addr: SocketAddr) -> io::Result<usize> {
    let (socket, level, option) = if addr.is_ipv6() {
        (
            UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0))?,
            libc::IPPROTO_IPV6,
            libc::IPV6_MTU,
        )
    } else {
        (
            UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?,
            libc::IPPROTO_IP,
            libc::IP_MTU,
        )
    };
    socket.connect(addr)?;
    let mut raw: libc::c_int = 0;
    let size = size_of::<libc::c_int>() as libc::socklen_t;
    let mut len = size;
    // SAFETY: the socket stays open for this call. Both options return
    // one int, and raw and len are writable for their entire advertised size.
    if unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            level,
            option,
            std::ptr::from_mut(&mut raw).cast(),
            &mut len,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if len != size || raw <= 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(raw as usize)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse_and_validate_config;

    fn client() -> Config {
        // Synthetic public key, no corresponding private key.
        parse_and_validate_config(
            r#"
[interface]
private_key_file = "/unused"
address = ["10.0.0.2/32"]
[[peer]]
public_key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
endpoint = "192.0.2.1:1234"
allowed_ips = ["10.0.0.1/32"]
"#,
        )
        .unwrap()
    }

    #[test]
    fn smallest_known_budget_uses_the_outer_family() {
        let mut cfg = client();
        assert_eq!(select(&cfg, |_| Some(1492)), 1380);
        assert_eq!(select(&cfg, |_| Some(1428)), 1370);
        let mut peer = cfg.peers[0].clone();
        peer.endpoint = Some("[2001:db8::1]:1234".parse().unwrap());
        peer.transport = Some(TransportMode::Auto);
        cfg.peers.push(peer);
        assert_eq!(select(&cfg, |_| Some(1428)), 1350);
        assert_eq!(select(&cfg, |addr| addr.is_ipv6().then_some(1448)), 1370);
        assert_eq!(select(&cfg, |_| None), 1380);
        assert_eq!(select(&cfg, |_| Some(65536)), 1380);
    }

    #[test]
    fn small_routes_never_disable_inner_ipv6() {
        let mut cfg = client();
        assert_eq!(select(&cfg, |_| Some(40)), 576);
        cfg.peers[0].allowed_ips.push("::/0".parse().unwrap());
        assert_eq!(select(&cfg, |_| Some(1280)), 1280);
        cfg.peers[0].allowed_ips.clear();
        cfg.interface.address.push("fd00::1/128".parse().unwrap());
        assert_eq!(select(&cfg, |_| Some(1280)), 1280);
    }

    #[test]
    fn no_lookup_for_overrides_listeners_or_https() {
        let mut config = client();
        let no_route = |_| panic!("unexpected UDP route query");
        config.interface.mtu = Some(1410);
        assert_eq!(select(&config, no_route), 1410);
        config.interface.mtu = None;
        config.interface.listen_port = Some(1234);
        assert_eq!(select(&config, no_route), 1380);
        config.interface.listen_port = None;
        config.peers[0].transport = Some(TransportMode::Https);
        assert_eq!(select(&config, no_route), 1380);
    }
}
