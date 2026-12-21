//! One TCP stream inside the tunnel for an explicit egress check.
//! The only device here is a local packet pair, never an OS network interface.
//! The platform is responsible for delivering just this flow to the pair.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use alpha_cli::trace;
use rand_core::{OsRng, RngCore};
use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{self, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as Tick;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};
use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::UnixDatagram;

const CAPACITY: usize = 32 * 1024;
const DEADLINE: Duration = Duration::from_secs(10);

/// The address of one.one.one.one for the requested family. No DNS query.
pub fn destination(v6: bool) -> IpAddr {
    if v6 {
        Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111).into()
    } else {
        Ipv4Addr::new(1, 1, 1, 1).into()
    }
}

/// Check the return tuple before giving a packet to the private TCP device.
/// Other connections to the same host and fragmented packets stay on the TUN.
pub fn is_reply(packet: &[u8], local: IpAddr, port: u16) -> bool {
    use smoltcp::wire::{IpProtocol, Ipv4Packet, Ipv6Packet, TcpPacket};
    let peer = destination(local.is_ipv6());
    let payload = match local {
        IpAddr::V4(address) => {
            let Ok(ip) = Ipv4Packet::new_checked(packet) else {
                return false;
            };
            if ip.version() != 4
                || ip.header_len() < 20
                || ip.next_header() != IpProtocol::Tcp
                || ip.more_frags()
                || ip.frag_offset() != 0
                || ip.dst_addr() != address
                || IpAddr::from(ip.src_addr()) != peer
            {
                return false;
            }
            ip.payload()
        }
        IpAddr::V6(address) => {
            let Ok(ip) = Ipv6Packet::new_checked(packet) else {
                return false;
            };
            if ip.version() != 6
                || ip.next_header() != IpProtocol::Tcp
                || ip.dst_addr() != address
                || IpAddr::from(ip.src_addr()) != peer
            {
                return false;
            }
            ip.payload()
        }
    };
    TcpPacket::new_checked(payload)
        .is_ok_and(|tcp| tcp.src_port() == 443 && tcp.dst_port() == port && port != 0)
}

/// A fresh measurement. The delay covers the TCP handshake, excluding TLS and HTTP.
#[derive(serde::Serialize)]
pub struct Measurement {
    /// Fields from the verified HTTPS response.
    #[serde(flatten)]
    pub exit: trace::Exit,
    /// Time elapsed up to the SYN acknowledgement, in milliseconds.
    pub tcp_ms: u64,
}

/// Measure over an isolated packet pair for a single, already authorised route.
/// The caller reserves `port` on the TUN side for the duration of the check.
pub async fn measure(
    link: &UnixDatagram,
    local: IpAddr,
    port: u16,
    mtu: u16,
) -> Option<Measurement> {
    tokio::time::timeout(DEADLINE, async {
        let (app, stream) = duplex(CAPACITY);
        let (elapsed, response) = tokio::join!(
            transfer(link, local, Side::Client(port), mtu, stream),
            trace::check(app),
        );
        Some(Measurement {
            exit: response?,
            tcp_ms: elapsed?.as_millis().try_into().ok()?,
        })
    })
    .await
    .ok()?
}

// One input packet per poll, and a bounded number of outputs. A busy peer
// cannot prevent the timeout or the TLS task from running.
struct Device {
    input: Option<Vec<u8>>,
    output: Vec<Vec<u8>>,
    mtu: usize,
}

struct Received(Vec<u8>);
struct SendTo<'a>(&'a mut Vec<Vec<u8>>);

impl phy::RxToken for Received {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl phy::TxToken for SendTo<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut bytes = vec![0; len];
        let result = f(&mut bytes);
        self.0.push(bytes);
        result
    }
}

impl phy::Device for Device {
    type RxToken<'a> = Received;
    type TxToken<'a> = SendTo<'a>;

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }

    fn receive(&mut self, _: Tick) -> Option<(Received, SendTo<'_>)> {
        Some((Received(self.input.take()?), SendTo(&mut self.output)))
    }

    fn transmit(&mut self, _: Tick) -> Option<SendTo<'_>> {
        (self.output.len() < 16).then_some(SendTo(&mut self.output))
    }
}

enum Side {
    Client(u16),
    #[cfg(test)]
    Server,
}

async fn transfer(
    link: &UnixDatagram,
    local: IpAddr,
    side: Side,
    mtu: u16,
    mut stream: DuplexStream,
) -> Option<Duration> {
    if !IpAddress::from(local).is_unicast() || mtu < 576 {
        return None;
    }
    let mut device = Device {
        input: None,
        output: Vec::new(),
        mtu: usize::from(mtu.min(1280)),
    };
    let mut config = Config::new(HardwareAddress::Ip);
    config.random_seed = OsRng.next_u64();
    let mut iface = Interface::new(config, &mut device, Tick::ZERO);
    // This point-to-point link has exactly one local address and no ARP.
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(local.into(), 0));
    });
    let buffer = || tcp::SocketBuffer::new(vec![0; CAPACITY]);
    let mut socket = tcp::Socket::new(buffer(), buffer());
    socket.set_ack_delay(None);
    match side {
        Side::Client(port) => {
            let peer = IpAddress::from(destination(local.is_ipv6()));
            socket
                .connect(iface.context(), (peer, 443), (IpAddress::from(local), port))
                .ok()?;
        }
        #[cfg(test)]
        Side::Server => socket.listen(443).ok()?,
    }
    let mut sockets = SocketSet::new(vec![]);
    let handle = sockets.add(socket);
    let start = Instant::now();
    let mut delay = None;
    let mut packet = vec![0; u16::MAX as usize];
    let mut bytes = [0; 4096];
    loop {
        let now = Tick::from_micros(i64::try_from(start.elapsed().as_micros()).ok()?);
        iface.poll(now, &mut device, &mut sockets);
        for data in device.output.drain(..) {
            link.send(&data).await.ok()?;
        }
        let wait = iface
            .poll_delay(now, &sockets)
            .map_or(Duration::from_secs(1), |d| {
                Duration::from_micros(d.total_micros())
            });
        let socket = sockets.get_mut::<tcp::Socket>(handle);
        if socket.may_send() && delay.is_none() {
            delay = Some(start.elapsed());
        }
        if socket.can_recv() {
            let n = socket.recv_slice(&mut bytes).ok()?;
            if stream.write_all(bytes.get(..n)?).await.is_err() {
                return delay;
            }
            continue;
        }
        if socket.state() == tcp::State::Closed || (delay.is_some() && !socket.may_recv()) {
            return delay;
        }
        let free = socket
            .send_capacity()
            .saturating_sub(socket.send_queue())
            .min(bytes.len());
        tokio::select! {
            n = link.recv(&mut packet) => {
                device.input = Some(packet.get(..n.ok()?)?.to_vec());
            }
            n = stream.read(bytes.get_mut(..free)?), if socket.can_send() && free > 0 => {
                let n = n.ok()?;
                if n == 0 {
                    socket.abort();
                    iface.poll(now, &mut device, &mut sockets);
                    for data in device.output.drain(..) {
                        let _ = link.try_send(&data);
                    }
                    return delay;
                }
                if socket.send_slice(bytes.get(..n)?).ok()? != n {
                    return None;
                }
            }
            _ = tokio::time::sleep(wait) => {}
        }
    }
}

/// Simulate the remote TCP peer on a loopback Alpha server's IP endpoint.
#[cfg(test)]
pub(crate) async fn test_server(link: &UnixDatagram, v6: bool, stream: DuplexStream) {
    transfer(link, destination(v6), Side::Server, 1280, stream).await;
}

#[cfg(test)]
mod tests;
