//! The native controller (NDM) owns persistent OpkgTun devices and routing.
//! Only print commands built from validated numbers and addresses.

use std::{fs, net::IpAddr, path::Path};

use ipnet::IpNet;
use nix::{ifaddrs::getifaddrs, net::if_::if_nametoindex, sys::socket::SockaddrStorage};
use tun_rs::{DeviceBuilder, SyncDevice};

use super::{Config, Result};

pub(super) fn commands(cfg: &Config, slot: u8, policy: bool) -> Result<Vec<String>> {
    check_addresses(&cfg.interface.address, slot)?;
    let server = cfg.interface.listen_port.is_some();
    if policy && server {
        return Err("only a client can serve as an Internet uplink".into());
    }
    let name = format!("OpkgTun{slot}");
    let role = if server { "Server" } else { "Client" };
    let mtu = alpha_cli::udp_family::tunnel_mtu(cfg);
    let mut result = vec![
        format!("interface {name} description Alpha{role}{slot}"),
        format!("interface {name} security-level public"),
        format!("interface {name} ip mtu {mtu}"),
        format!("interface {name} ip tcp adjust-mss pmtu"),
    ];
    let mut v4 = false;
    for address in &cfg.interface.address {
        match address {
            IpNet::V4(a) => {
                if v4 {
                    return Err("OpkgTun requires a single primary IPv4 address".into());
                }
                result.push(format!(
                    "interface {name} ip address {} {}",
                    a.addr(),
                    a.netmask()
                ));
                v4 = true;
            }
            IpNet::V6(a) => result.push(format!("interface {name} ipv6 address {a}")),
        }
    }
    result.push(format!("interface {name} up"));
    if policy {
        if !v4
            || !cfg
                .peers
                .iter()
                .flat_map(|p| &p.allowed_ips)
                .any(|a| a.addr().is_ipv4() && a.prefix_len() == 0)
        {
            return Err("an IPv4 Internet uplink needs an IPv4 address and 0.0.0.0/0".into());
        }
        result.push(format!("interface {name} ip global auto"));
        result.push(format!("ip route default {name}"));
    }
    Ok(result)
}

fn addr(storage: &SockaddrStorage) -> Option<IpAddr> {
    if let Some(v4) = storage.as_sockaddr_in() {
        return Some(v4.ip().into());
    }
    storage.as_sockaddr_in6().map(|v6| v6.ip().into())
}

// Even without installing a default route, adding a /24 (or a host /32)
// can redirect LAN traffic. Inspect the kernel immediately before use.
pub(super) fn check_addresses(requested: &[IpNet], slot: u8) -> Result<()> {
    let own = format!("opkgtun{slot}");
    for row in getifaddrs()?.filter(|r| r.interface_name != own) {
        let Some(ip) = row.address.as_ref().and_then(addr) else {
            continue;
        };
        let current = row
            .netmask
            .as_ref()
            .and_then(addr)
            .and_then(|mask| IpNet::with_netmask(ip, mask).ok())
            .filter(|net| net.prefix_len() != 0)
            .unwrap_or_else(|| ip.into());
        let tunnel = row
            .interface_name
            .strip_prefix("opkgtun")
            .is_some_and(|n| n.parse::<u8>().is_ok());
        if requested
            .iter()
            .any(|other| overlaps(*other, current, tunnel))
        {
            return Err("tunnel overlaps an address or subnet already in use".into());
        }
    }
    Ok(())
}

fn overlaps(new: IpNet, existing: IpNet, tunnel: bool) -> bool {
    if new.addr() == existing.addr() {
        return true;
    }
    // A local client and server can be on different OpkgTun interfaces
    // within the same tunnel network, as long as one is just a host.
    if tunnel && (new == new.addr().into() || existing == existing.addr().into()) {
        return false;
    }
    new.contains(&existing.addr()) || existing.contains(&new.addr())
}

pub(in crate::platform) fn attach(cfg: &Config, name: &str, mtu: u16) -> Result<SyncDevice> {
    let index = if_nametoindex(name).map_err(|_| "registered OpkgTun not found")?;
    let root = Path::new("/sys/class/net").join(name);
    let flags = fs::read_to_string(root.join("tun_flags"))?;
    // IFF_TUN | IFF_NO_PI | IFF_PERSIST. Never share another queue or
    // silently change the framing of an existing device.
    if u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16)? != 0x1801 {
        return Err("expected a persistent single-queue TUN without packet headers".into());
    }
    if fs::read_to_string(root.join("mtu"))?
        .trim()
        .parse::<u16>()?
        != mtu
    {
        return Err("OpkgTun MTU differs from the profile".into());
    }
    let mut expected = cfg.interface.address.clone();
    for row in getifaddrs()?.filter(|row| row.interface_name == name) {
        let Some(ip) = row.address.as_ref().and_then(addr) else {
            continue;
        };
        if !row.flags.contains(nix::net::if_::InterfaceFlags::IFF_UP) {
            return Err("enable OpkgTun in KeeneticOS first".into());
        }
        let mask = row.netmask.as_ref().and_then(addr);
        if let Some(i) = expected
            .iter()
            .position(|a| a.addr() == ip && Some(a.netmask()) == mask)
        {
            expected.swap_remove(i);
        } else if !matches!(ip, IpAddr::V6(a) if a.is_unicast_link_local()) {
            return Err("unexpected address on OpkgTun".into());
        }
    }
    if !expected.is_empty() {
        return Err("OpkgTun addresses differ from the profile".into());
    }
    let dev = DeviceBuilder::new()
        .name(name)
        .inherit_enable_state()
        .build_sync()?;
    if if_nametoindex(name)? != index {
        return Err("OpkgTun changed during attach".into());
    }
    Ok(dev)
}

#[cfg(test)]
mod tests {
    use super::overlaps;

    #[test]
    fn both_prefix_directions_and_host_collisions_are_blocked() {
        let lan = "10.77.0.1/24".parse().unwrap();
        let part = "10.77.0.9/25".parse().unwrap();
        let host = "10.77.0.2/32".parse().unwrap();
        assert!(overlaps(lan, part, false));
        assert!(overlaps(part, lan, false));
        assert!(overlaps(host, lan, false));
        assert!(overlaps(lan, part, true));
        assert!(!overlaps(host, lan, true));
        assert!(overlaps(host, host, true));
        let v6 = "fd77::1/64".parse().unwrap();
        assert!(overlaps("fd77::2/128".parse().unwrap(), v6, false));
        assert!(!overlaps(host, v6, false));
        assert!(!overlaps("10.78.0.1/24".parse().unwrap(), lan, false));
    }
}
