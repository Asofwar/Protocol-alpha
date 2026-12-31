//! One opt-in egress check on a running router client.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use alpha_cli::trace;
use nix::net::if_::{if_nametoindex, InterfaceFlags};
use nix::unistd::geteuid;
use socket2::SockRef;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, UnixListener, UnixStream};
use tokio::time::timeout;

use super::{dataplane::Shared, linux::Network};
use crate::config::Config;

fn permitted(uid: u32, other: Option<u32>) -> bool {
    uid == 0 && other == Some(0)
}

fn assigned(name: &str, index: u32, ip: IpAddr) -> bool {
    if_nametoindex(name) == Ok(index)
        && nix::ifaddrs::getifaddrs().is_ok_and(|mut rows| {
            rows.any(|row| {
                row.interface_name == name
                    && row.flags.contains(InterfaceFlags::IFF_UP)
                    && row.address.is_some_and(|addr| match ip {
                        IpAddr::V4(v4) => addr.as_sockaddr_in().is_some_and(|a| a.ip() == v4),
                        IpAddr::V6(v6) => addr.as_sockaddr_in6().is_some_and(|a| a.ip() == v6),
                    })
            })
        })
}

fn pinned(socket: &impl std::os::fd::AsFd, name: &str, ip: IpAddr) -> bool {
    let socket = SockRef::from(socket);
    socket
        .device()
        .is_ok_and(|v| v.as_deref() == Some(name.as_bytes()))
        && socket
            .local_addr()
            .ok()
            .and_then(|a| a.as_socket())
            .is_some_and(|a| a.ip() == ip)
}

fn platform(network: &Network) -> Option<&'static str> {
    match network {
        #[cfg(feature = "routeros")]
        Network::RouterOsClient => Some("routeros"),
        #[cfg(feature = "openwrt")]
        Network::Netifd(link) if link.transit.is_none() => Some("openwrt"),
        #[cfg(feature = "keenetic")]
        Network::Keenetic { .. } => Some("keenetic"),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum Family {
    V4 = 4,
    V6 = 6,
}

// Keep only the two addresses, never a second copy of the live configuration.
fn target(config: &Config, family: Family) -> Option<(IpAddr, IpAddr)> {
    let [peer] = config.peers.as_slice() else {
        return None;
    };
    let remote = match family {
        Family::V4 => IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        Family::V6 => IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
    };
    if config.interface.listen_port.is_some()
        || !peer.allowed_ips.iter().any(|net| net.contains(&remote))
    {
        return None;
    }
    let local = config
        .interface
        .address
        .iter()
        .map(|net| net.addr())
        .find(|ip| {
            ip.is_ipv6() == remote.is_ipv6()
                && *ip != remote
                && !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
        })?;
    Some((local, remote))
}

async fn read_family(stream: &mut UnixStream) -> Option<Family> {
    let mut request = Vec::new();
    stream.take(2).read_to_end(&mut request).await.ok()?;
    match request.as_slice() {
        [4] => Some(Family::V4),
        [6] => Some(Family::V6),
        _ => None,
    }
}

async fn query(stream: &mut UnixStream, family: Family) -> Option<trace::Exit> {
    stream.write_u8(family as u8).await.ok()?;
    stream.shutdown().await.ok()?;
    let mut body = Vec::new();
    if stream.take(65).read_to_end(&mut body).await.ok()? > 64 {
        return None;
    }
    let exit = trace::parse(&body)?;
    (exit.ip.is_ipv6() == (family == Family::V6)).then_some(exit)
}

// Linux abstract sockets have no file permissions. Check both endpoints.
fn trusted(stream: &UnixStream, expected_pid: Option<u32>) -> bool {
    let Ok(peer) = stream.peer_cred() else {
        return false;
    };
    permitted(geteuid().as_raw(), Some(peer.uid()))
        && expected_pid
            .is_none_or(|pid| peer.pid().and_then(|v| u32::try_from(v).ok()) == Some(pid))
}

fn channel(platform: &str, name: &str) -> String {
    format!("\0alpha-exit-v1/{platform}/{name}")
}

// The same runtime that waits for the tunnel to stop owns the listener,
// the optional single check and the TUN handle. No on-disk control files.
pub(super) struct Service {
    channel: String,
    name: String,
    index: u32,
    v4: Option<(IpAddr, IpAddr)>,
    v6: Option<(IpAddr, IpAddr)>,
    shared: Arc<Shared>,
}

impl Service {
    pub(super) fn new(
        network: &Network,
        config: &Config,
        name: &str,
        shared: &Arc<Shared>,
    ) -> Option<Self> {
        let platform = platform(network)?;
        let v4 = target(config, Family::V4);
        let v6 = target(config, Family::V6);
        if !geteuid().is_root() || (v4.is_none() && v6.is_none()) {
            return None;
        }
        Some(Self {
            channel: channel(platform, name),
            name: name.into(),
            index: if_nametoindex(name).ok()?,
            v4,
            v6,
            shared: Arc::clone(shared),
        })
    }

    pub(super) async fn run(self) {
        let Ok(listener) = UnixListener::bind(&self.channel) else {
            return;
        };
        while let Ok((mut stream, _)) = listener.accept().await {
            if !trusted(&stream, None) {
                continue;
            }
            // Refuse overlapping checks instead of queuing stale requests.
            let check = timeout(Duration::from_secs(11), self.reply(&mut stream));
            tokio::pin!(check);
            loop {
                tokio::select! {
                    biased;
                    _ = &mut check => break,
                    extra = listener.accept() => if extra.is_err() { return },
                }
            }
        }
    }

    async fn reply(&self, stream: &mut UnixStream) -> Option<()> {
        let family = timeout(Duration::from_secs(1), read_family(stream))
            .await
            .ok()??;
        let (local, remote) = match family {
            Family::V4 => self.v4?,
            Family::V6 => self.v6?,
        };
        let active = || {
            self.shared.active_client_tun() == Some(self.index)
                && assigned(&self.name, self.index, local)
        };
        if !active() {
            return None;
        }
        let tcp = match family {
            Family::V4 => TcpSocket::new_v4(),
            Family::V6 => TcpSocket::new_v6(),
        }
        .ok()?;
        tcp.bind_device(Some(self.name.as_bytes())).ok()?;
        tcp.bind((local, 0).into()).ok()?;
        if !pinned(&tcp, &self.name, local) || !active() {
            return None;
        }
        let connection = tcp.connect((remote, 443).into()).await.ok()?;
        if !pinned(&connection, &self.name, local) || !active() {
            return None;
        }
        let exit = trace::check(connection).await?;
        if exit.ip.is_ipv6() != remote.is_ipv6() || !active() {
            return None;
        }
        let response = format!("ip={}\nloc={}\n", exit.ip, exit.country);
        stream.write_all(response.as_bytes()).await.ok()
    }
}

// A supervised panel request must reach the exact child that owns the slot.
pub(super) async fn check(
    platform: &str,
    name: &str,
    family: Family,
    expected_pid: Option<u32>,
) -> Option<trace::Exit> {
    super::linux::validate_ifname(name).ok()?;
    if !geteuid().is_root() {
        return None;
    }
    timeout(Duration::from_secs(12), async {
        let mut stream = UnixStream::connect(channel(platform, name)).await.ok()?;
        if !trusted(&stream, expected_pid) {
            return None;
        }
        query(&mut stream, family).await
    })
    .await
    .ok()?
}

pub(super) fn run(
    platform: &str,
    name: &str,
    family: Family,
) -> Result<(), Box<dyn std::error::Error>> {
    super::linux::validate_ifname(name)?;
    if !geteuid().is_root() {
        return Err("client exit check requires root".into());
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let exit = runtime
        .block_on(check(platform, name, family, None))
        .ok_or("client exit check unavailable")?;
    println!("{}", serde_json::to_string(&exit)?);
    Ok(())
}

#[cfg(test)]
mod tests;
