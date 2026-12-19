//! Transport-qualified peer addresses (`SPEC.md` §12.5).

use std::fmt;
use std::net::{IpAddr, SocketAddr};

/// Network address of a peer as seen by [`crate::Endpoint`] (`SPEC.md` §12.5).
///
/// An address is the pair (transport, IP address and port). Addresses of
/// different transports never compare equal, even when their IP address and
/// port are the same. Addresses are not secrets and may be logged.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PeerAddr {
    /// UDP socket address of the peer.
    Udp(SocketAddr),
    /// Remote IP address and TCP port of the peer's HTTPS (WebSocket)
    /// connection (`SPEC.md` §12.5).
    Https(SocketAddr),
}

impl PeerAddr {
    /// Returns the IP address and port, without the transport.
    #[must_use]
    pub const fn socket_addr(&self) -> SocketAddr {
        match *self {
            Self::Udp(addr) | Self::Https(addr) => addr,
        }
    }

    /// Returns the IP address, without the transport or port.
    ///
    /// The handshake rate limit is counted per IP address regardless of the
    /// transport (`SPEC.md` §8, §12.5).
    #[must_use]
    pub fn ip(&self) -> IpAddr {
        self.socket_addr().ip()
    }

    /// Returns `true` for a UDP address.
    #[must_use]
    pub const fn is_udp(&self) -> bool {
        matches!(self, Self::Udp(_))
    }

    /// Returns `true` for an HTTPS address.
    #[must_use]
    pub const fn is_https(&self) -> bool {
        matches!(self, Self::Https(_))
    }
}

impl From<SocketAddr> for PeerAddr {
    /// Treats a bare socket address as a UDP address.
    fn from(addr: SocketAddr) -> Self {
        Self::Udp(addr)
    }
}

impl fmt::Display for PeerAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Udp(addr) => write!(f, "udp://{addr}"),
            Self::Https(addr) => write!(f, "https://{addr}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    fn hash_of(addr: &PeerAddr) -> u64 {
        let mut hasher = DefaultHasher::new();
        addr.hash(&mut hasher);
        hasher.finish()
    }

    fn sock() -> SocketAddr {
        SocketAddr::from(([192, 0, 2, 1], 443))
    }

    #[test]
    fn transports_with_same_socket_addr_differ() {
        let udp = PeerAddr::Udp(sock());
        let https = PeerAddr::Https(sock());
        assert_ne!(udp, https);
        assert_ne!(hash_of(&udp), hash_of(&https));
        assert_eq!(udp, PeerAddr::Udp(sock()));
        assert_eq!(hash_of(&https), hash_of(&PeerAddr::Https(sock())));
    }

    #[test]
    fn accessors() {
        let udp = PeerAddr::Udp(sock());
        let https = PeerAddr::Https(sock());
        assert_eq!(udp.socket_addr(), sock());
        assert_eq!(https.socket_addr(), sock());
        assert_eq!(udp.ip(), IpAddr::from([192, 0, 2, 1]));
        assert_eq!(https.ip(), IpAddr::from([192, 0, 2, 1]));
        assert!(udp.is_udp() && !udp.is_https());
        assert!(https.is_https() && !https.is_udp());

        let v6 = PeerAddr::Https("[2001:db8::1]:8443".parse().unwrap());
        assert_eq!(v6.ip(), "2001:db8::1".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn from_socket_addr_is_udp() {
        assert_eq!(PeerAddr::from(sock()), PeerAddr::Udp(sock()));
    }

    #[test]
    fn display_names_transport() {
        assert_eq!(PeerAddr::Udp(sock()).to_string(), "udp://192.0.2.1:443");
        assert_eq!(PeerAddr::Https(sock()).to_string(), "https://192.0.2.1:443");
        let v6 = PeerAddr::Udp("[2001:db8::1]:51820".parse().unwrap());
        assert_eq!(v6.to_string(), "udp://[2001:db8::1]:51820");
    }
}
