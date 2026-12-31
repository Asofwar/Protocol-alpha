//! The address family of the tunnel's UDP socket (`ROADMAP.md` T-23.8).
//!
//! A server listens on one dual-stack socket (`[::]`, `IPV6_V6ONLY` off),
//! so clients reach it over IPv4 and IPv6 alike. The system reports an
//! IPv4 client on such a socket as an IPv4-mapped IPv6 address
//! (`::ffff:192.0.2.1`); the loops turn it back into the IPv4 address with
//! [`canonical`] before the core sees it, so a client has one address
//! whatever socket it came through, and turn an IPv4 destination into the
//! mapped form with [`for_socket`] before sending. A host without IPv6
//! gets an IPv4 socket instead ([`bind_udp`]).

#[cfg(target_os = "linux")]
mod mtu;
#[cfg(target_os = "linux")]
pub use mtu::tunnel_mtu;
#[cfg(target_os = "linux")]
mod transit;
#[cfg(target_os = "linux")]
pub use transit::TransitBuffers;

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};

use alpha_core::endpoint::EndpointRole;
use socket2::{Domain, Protocol, Socket, Type};
use tracing::warn;

/// Binds a UDP socket to `addr`. The unspecified IPv6 address `[::]`
/// gives a dual-stack socket; where the system has no IPv6 at all, an
/// IPv4 socket on `0.0.0.0` and the same port instead. A port in use is
/// an error either way.
pub fn bind_udp(addr: SocketAddr) -> io::Result<UdpSocket> {
    bind_tunnel_udp(addr, EndpointRole::Responder)
}

/// Bind the transport before starting any packet loops. Only a listener can
/// fall back to IPv4: an IPv6 client bind means at least one peer needs it.
pub fn bind_tunnel_udp(addr: SocketAddr, role: EndpointRole) -> io::Result<UdpSocket> {
    bind_with(addr, role, open_udp)
}

fn bind_with(
    addr: SocketAddr,
    role: EndpointRole,
    open: impl Fn(SocketAddr) -> io::Result<Socket>,
) -> io::Result<UdpSocket> {
    let (socket, addr) = match open(addr) {
        Ok(socket) => (socket, addr),
        Err(err) if is_dual_stack(addr) && is_no_ipv6(&err) => {
            if role == EndpointRole::Initiator {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "a UDP peer requires IPv6, which is unavailable on this host",
                ));
            }
            warn!(%err, "no IPv6 on this host, listening on IPv4 only");
            let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), addr.port());
            (open(v4)?, v4)
        }
        Err(err) => return Err(err),
    };
    socket.bind(&addr.into())?;
    Ok(socket.into())
}

/// An unbound UDP socket of `addr`'s family; dual-stack for `[::]`.
fn open_udp(addr: SocketAddr) -> io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if is_dual_stack(addr) {
        // Off by default on Linux and macOS, on by default on Windows.
        socket.set_only_v6(false)?;
    }
    Ok(socket)
}

/// Whether `err` says that the system has no IPv6 at all (`EAFNOSUPPORT`:
/// a kernel without IPv6, or `ipv6.disable=1`). Only then does
/// [`bind_udp`] fall back to IPv4; any other error, such as too many open
/// files, is returned.
pub(crate) fn is_no_ipv6(err: &io::Error) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const EAFNOSUPPORT: Option<i32> = Some(97);
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    const EAFNOSUPPORT: Option<i32> = Some(47);
    // `WSAEAFNOSUPPORT`.
    #[cfg(windows)]
    const EAFNOSUPPORT: Option<i32> = Some(10047);
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        windows
    )))]
    const EAFNOSUPPORT: Option<i32> = None;
    EAFNOSUPPORT.is_some_and(|code| err.raw_os_error() == Some(code))
}

/// Whether binding `addr` asks for a dual-stack socket: `[::]`.
#[must_use]
pub fn is_dual_stack(addr: SocketAddr) -> bool {
    addr.ip() == IpAddr::V6(Ipv6Addr::UNSPECIFIED)
}

/// The address a datagram came from, with an IPv4-mapped IPv6 address
/// (`::ffff:192.0.2.1`, an IPv4 sender on a dual-stack socket) turned back
/// into the IPv4 address. Other addresses are returned as they are.
#[must_use]
pub fn canonical(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => addr,
        },
        SocketAddr::V4(_) => addr,
    }
}

/// The destination to give a socket of family `socket_v6`: an IPv4 address
/// in its IPv4-mapped form on an IPv6 socket, which cannot take IPv4
/// addresses otherwise. The reverse of [`canonical`].
#[must_use]
pub fn for_socket(addr: SocketAddr, socket_v6: bool) -> SocketAddr {
    match addr {
        SocketAddr::V4(v4) if socket_v6 => {
            SocketAddr::new(IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port())
        }
        _ => addr,
    }
}

/// Whether `udp` is an IPv6 socket, so that [`for_socket`] maps IPv4
/// destinations for it. A socket whose address cannot be read counts as
/// IPv4, the family that needs no mapping.
#[must_use]
pub fn is_ipv6_socket(udp: &UdpSocket) -> bool {
    udp.local_addr().is_ok_and(|a| a.is_ipv6())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn canonical_unmaps_ipv4_senders_only() {
        assert_eq!(
            canonical(addr("[::ffff:192.0.2.1]:4000")),
            addr("192.0.2.1:4000")
        );
        assert_eq!(canonical(addr("192.0.2.1:4000")), addr("192.0.2.1:4000"));
        assert_eq!(
            canonical(addr("[2001:db8::1]:4000")),
            addr("[2001:db8::1]:4000")
        );
        // Not mapped addresses: IPv4-compatible (deprecated) and loopback.
        assert_eq!(
            canonical(addr("[::192.0.2.1]:4000")),
            addr("[::192.0.2.1]:4000")
        );
        assert_eq!(canonical(addr("[::1]:4000")), addr("[::1]:4000"));
    }

    #[test]
    fn for_socket_maps_ipv4_on_ipv6_sockets_only() {
        assert_eq!(
            for_socket(addr("192.0.2.1:4000"), true),
            addr("[::ffff:192.0.2.1]:4000")
        );
        assert_eq!(
            for_socket(addr("192.0.2.1:4000"), false),
            addr("192.0.2.1:4000")
        );
        assert_eq!(
            for_socket(addr("[2001:db8::1]:4000"), true),
            addr("[2001:db8::1]:4000")
        );
        for a in ["192.0.2.1:4000", "[2001:db8::1]:4000", "[::1]:1"] {
            assert_eq!(canonical(for_socket(addr(a), true)), addr(a));
        }
    }

    #[test]
    fn dual_stack_is_only_the_unspecified_ipv6_address() {
        assert!(is_dual_stack(addr("[::]:51820")));
        assert!(!is_dual_stack(addr("[::1]:51820")));
        assert!(!is_dual_stack(addr("0.0.0.0:51820")));
    }

    /// `[::]` gives a dual-stack socket where the host has IPv6, else an
    /// IPv4 socket on the same port; IPv4 senders show up as IPv4.
    #[test]
    fn a_dual_stack_socket_takes_ipv4_or_falls_back_to_it() {
        let udp = bind_udp(addr("[::]:0")).unwrap();
        let local = udp.local_addr().unwrap();
        let v6 = is_ipv6_socket(&udp);
        assert_eq!(v6, local.is_ipv6());
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        tx.send_to(b"over IPv4", (Ipv4Addr::LOCALHOST, local.port()))
            .unwrap();
        udp.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let mut buf = [0u8; 64];
        let (len, src) = udp.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..len], b"over IPv4");
        assert_eq!(canonical(src), tx.local_addr().unwrap());
        // And the reply goes back to the IPv4 sender.
        udp.send_to(b"reply", for_socket(canonical(src), v6))
            .unwrap();
        tx.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let (len, _) = tx.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..len], b"reply");
    }

    #[test]
    fn negative_only_a_missing_ipv6_falls_back() {
        assert!(!is_no_ipv6(&io::Error::from(
            io::ErrorKind::PermissionDenied
        )));
        assert!(!is_no_ipv6(&io::Error::other("not an OS error")));
        // Too many open files is not a missing IPv6.
        #[cfg(unix)]
        assert!(!is_no_ipv6(&io::Error::from_raw_os_error(24)));
        #[cfg(any(target_os = "linux", target_os = "android"))]
        assert!(is_no_ipv6(&io::Error::from_raw_os_error(97)));
        // The real error of an IPv6 socket on this host, where it fails.
        if let Err(err) = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)) {
            assert!(is_no_ipv6(&err), "{err}");
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn only_servers_can_fall_back_on_an_ipv4_only_kernel() {
        let v4_only = |a: SocketAddr| {
            if a.is_ipv6() {
                Err(io::Error::from_raw_os_error(97))
            } else {
                open_udp(a)
            }
        };
        let any = addr("[::]:0");
        let listener = bind_with(any, EndpointRole::Responder, v4_only).unwrap();
        assert!(listener.local_addr().unwrap().is_ipv4());
        let error = bind_with(any, EndpointRole::Initiator, v4_only).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    }

    #[test]
    fn negative_a_port_in_use_is_an_error_not_a_fallback() {
        let first = bind_udp(addr("[::]:0")).unwrap();
        let port = first.local_addr().unwrap().port();
        assert_eq!(
            bind_udp(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port))
                .unwrap_err()
                .kind(),
            io::ErrorKind::AddrInUse
        );
    }
}
