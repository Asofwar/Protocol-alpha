//! Authorization for the two authenticated legs of a bridge.

use std::net::{Ipv4Addr, SocketAddr};

use alpha_cli::config::Config;
use ipnet::{IpNet, Ipv4Net};

mod packet;
pub use packet::Policy;

impl Policy {
    /// Check two validated responder configs. The UDP peer is one router,
    /// the HTTPS peer either one test host or an explicit Internet exit.
    pub fn new(udp: &Config, https: &Config) -> Result<Self, &'static str> {
        let (entry, router) = leg(udp)?;
        let (exit, remote) = leg(https)?;
        if router.prefix_len() != 32 || entry.contains(&exit.addr()) || exit.contains(&entry.addr())
        {
            return Err("bridge needs one UDP host and disjoint IPv4 links");
        }
        let a = &udp.interface;
        let b = &https.interface;
        if a.private_key_file == b.private_key_file || a.effective_mtu() != b.effective_mtu() {
            return Err("bridge needs separate keys and matching MTUs");
        }
        let listener = https.https.as_ref().ok_or("missing HTTPS listener")?;
        let SocketAddr::V6(addr) = listener.effective_listen() else {
            return Err("bridge requires an IPv6 listener");
        };
        if udp.https.is_some()
            || !listener.effective_http2()
            || addr.ip().is_unspecified()
            || addr.ip().is_multicast()
            || addr.ip().to_ipv4_mapped().is_some()
        {
            return Err("enable HTTP/2 only on the exit's unicast IPv6 listener");
        }
        let host = (remote.prefix_len() == 32).then_some(remote.addr());
        if exit.contains(&router.addr())
            || host.is_some_and(|ip| ip == router.addr() || entry.contains(&ip))
        {
            return Err("peer addresses must belong to separate links");
        }
        Ok(Self {
            router: router.addr(),
            host,
            mtu: usize::from(a.effective_mtu()),
        })
    }
}

fn leg(config: &Config) -> Result<(Ipv4Net, Ipv4Net), &'static str> {
    let [peer] = config.peers.as_slice() else {
        return Err("each bridge side requires one peer");
    };
    if config.interface.listen_port.is_none()
        || peer.endpoint.is_some()
        || peer.https_endpoint.is_some()
        || peer.transport.is_some()
    {
        return Err("bridge sides must be responders without client settings");
    }
    let ([IpNet::V4(local)], [IpNet::V4(route)]) = (
        config.interface.address.as_slice(),
        peer.allowed_ips.as_slice(),
    ) else {
        return Err("each side requires one IPv4 link and one IPv4 route");
    };
    let usable = |ip: Ipv4Addr| {
        ip.is_private()
            && (local.prefix_len() >= 31 || (ip != local.network() && ip != local.broadcast()))
    };
    if !local.network().is_private() || !local.broadcast().is_private() || !usable(local.addr()) {
        return Err("bridge links require private unicast IPv4 addresses");
    }
    let internet = route.prefix_len() == 0 && route.addr().is_unspecified();
    let host = route.prefix_len() == 32
        && usable(route.addr())
        && route.addr() != local.addr()
        && (local.prefix_len() == 32 || local.contains(&route.addr()));
    if !internet && !host {
        return Err("use one private peer /32 or the explicit 0.0.0.0/0 exit");
    }
    Ok((*local, *route))
}

#[cfg(test)]
mod tests;
