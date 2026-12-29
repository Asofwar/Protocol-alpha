use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use clap::Parser;
use nix::errno::Errno;
use nix::sys::socket::{recv, send, MsgFlags};
use socket2::{Domain, Protocol, Socket, Type};

const WINDOW: Duration = Duration::from_secs(2);
const CHALLENGE: usize = 32;
// Bound work even when the remote keeps the receive queue nonempty.
const LIMIT: usize = 64;

/// Check a fixed IPv4 return path through one Linux tunnel device.
#[derive(Parser)]
#[command(name = "alpha-probe", version)]
pub(super) struct Args {
    #[arg(long, value_parser = unicast)]
    server: Ipv4Addr,
    #[arg(long, value_parser = unicast)]
    client: Ipv4Addr,
    #[arg(long, value_parser = device)]
    device: String,
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
    server_port: u16,
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
    client_port: u16,
    /// Probe period in seconds. The return-path check requires four.
    #[arg(long, default_value_t = 4, value_parser = clap::value_parser!(u64).range(4..=4))]
    interval: u64,
}

fn unicast(value: &str) -> Result<Ipv4Addr, &'static str> {
    value
        .parse::<Ipv4Addr>()
        .ok()
        .filter(|ip| matches!(ip.octets(), [1..=223, ..]))
        .ok_or("expected a unicast IPv4 address")
}

fn device(name: &str) -> Result<String, &'static str> {
    if name.is_empty()
        || name.len() > 15
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err("expected a tunnel interface name");
    }
    Ok(name.to_owned())
}

// Drop delayed replies and duplicates before sending a new request. If the
// queue could not be drained, do not accept a challenge in this round.
fn drain(socket: &Socket) -> bool {
    for _ in 0..LIMIT {
        match recv(socket.as_raw_fd(), &mut [0], MsgFlags::MSG_DONTWAIT) {
            Err(Errno::EAGAIN) => return true,
            Err(_) => return false,
            Ok(_) => {}
        }
    }
    false
}

fn receive(socket: &Socket, until: Instant) -> io::Result<Option<[u8; CHALLENGE]>> {
    let mut bytes = [0; CHALLENGE];
    for _ in 0..LIMIT {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        socket.set_read_timeout(Some(left))?;
        // On Linux MSG_TRUNC reports the original datagram length even
        // when the buffer is shorter. Never reflect an oversized prefix.
        match recv(socket.as_raw_fd(), &mut bytes, MsgFlags::MSG_TRUNC) {
            Ok(CHALLENGE) if Instant::now() < until => return Ok(Some(bytes)),
            Ok(_) | Err(Errno::EINTR) => {}
            Err(_) => break,
        }
    }
    Ok(None)
}

fn send_bound(socket: &Socket, device: &[u8], bytes: &[u8]) -> io::Result<bool> {
    if socket.device()?.as_deref() != Some(device) {
        return Err(io::Error::other("tunnel device binding lost"));
    }
    // A transient network error costs this round. There is no retry loop.
    Ok(send(socket.as_raw_fd(), bytes, MsgFlags::MSG_DONTWAIT) == Ok(bytes.len()))
}

pub(super) fn run(args: Args) -> io::Result<()> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    let device = args.device.as_bytes();
    socket.bind_device(Some(device))?;
    socket.bind(&SocketAddrV4::new(args.client, args.client_port).into())?;
    // One connected socket so the kernel filters both the source address
    // and port. Never reconnect or look up an alternative route or device.
    socket.connect(&SocketAddrV4::new(args.server, args.server_port).into())?;

    let period = Duration::from_secs(args.interval);
    let mut next = Instant::now();
    loop {
        let ready = drain(&socket);
        if send_bound(&socket, device, &[1])? && ready {
            if let Some(bytes) = receive(&socket, next + WINDOW)? {
                send_bound(&socket, device, &bytes)?;
            }
        }
        next += period;
        let now = Instant::now();
        if next <= now {
            // No burst of missed probes after a process suspension.
            next = now + period;
        }
        std::thread::sleep(next - now);
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
