//! Receive queue settings shared only by the Linux bridge and relay.

use std::net::UdpSocket;

/// Socket settings for a UDP to HTTPS transit process. The default never
/// requests privileged operations, including when the process runs as root.
#[derive(clap::Args, Clone, Copy, Debug, Default)]
pub struct TransitBuffers {
    /// Request 1-4 MiB for UDP receive bursts. On Linux the reported size
    /// includes overhead and is twice the request. If capped, try the larger
    /// socket buffer only with existing permissions.
    #[arg(long, value_name = "MIB", value_parser = clap::value_parser!(u8).range(1..=4))]
    udp_receive_mib: Option<u8>,
}

impl TransitBuffers {
    /// Configure a freshly bound socket. Leave the regular buffer in place
    /// if the kernel denies the optional increase.
    pub fn apply(self, udp: &UdpSocket) {
        self.configure(udp, |socket, bytes| {
            use nix::sys::socket::{setsockopt, sockopt};
            if let Err(err) = setsockopt(socket, sockopt::RcvBufForce, &bytes) {
                eprintln!("UDP receive limit retained ({err})");
            }
        });
    }

    fn configure(self, udp: &UdpSocket, force: impl FnOnce(&UdpSocket, usize)) {
        let socket = socket2::SockRef::from(udp);
        let bytes = usize::from(self.udp_receive_mib.unwrap_or(4)) << 20;
        let _ = socket.set_recv_buffer_size(bytes);
        let _ = socket.set_send_buffer_size(4 << 20);
        if self.udp_receive_mib.is_none() {
            return;
        }
        // SO_RCVBUF returns twice the requested size, including accounting
        // overhead. Do not issue a privileged request if this one already fits.
        if socket.recv_buffer_size().is_ok_and(|size| size < bytes * 2) {
            force(udp, bytes);
        }
        match socket.recv_buffer_size() {
            Ok(size) => eprintln!("UDP receive buffer requested={bytes} kernel={size} bytes"),
            Err(err) => eprintln!("Cannot read UDP receive buffer ({err})"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct Opts {
        #[command(flatten)]
        buffers: TransitBuffers,
    }

    #[test]
    fn force_is_opt_in_and_the_request_is_bounded() {
        let defaults = Opts::try_parse_from(["alpha"]).unwrap().buffers;
        assert!(defaults.udp_receive_mib.is_none());
        for bad in ["0", "5", "-1", "256", "3.7"] {
            assert!(Opts::try_parse_from(["alpha", "--udp-receive-mib", bad]).is_err());
        }
        for n in 1..=4 {
            let opts =
                Opts::try_parse_from(["alpha", "--udp-receive-mib", &n.to_string()]).unwrap();
            assert_eq!(opts.buffers.udp_receive_mib, Some(n));
        }
    }

    #[test]
    fn normal_limit_stays_usable_without_extra_privileges() {
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let socket = socket2::SockRef::from(&udp);
        TransitBuffers::default().configure(&udp, |_, _| panic!("default must not force"));
        let other = UdpSocket::bind("127.0.0.1:0").unwrap();
        let legacy = socket2::SockRef::from(&other);
        legacy.set_recv_buffer_size(4 << 20).unwrap();
        legacy.set_send_buffer_size(4 << 20).unwrap();
        assert_eq!(
            socket.recv_buffer_size().unwrap(),
            legacy.recv_buffer_size().unwrap()
        );
        assert_eq!(
            socket.send_buffer_size().unwrap(),
            legacy.send_buffer_size().unwrap()
        );

        let explicit = TransitBuffers {
            udp_receive_mib: Some(2),
        };
        let mut forced = None;
        explicit.configure(&udp, |_, bytes| forced = Some(bytes));
        legacy.set_recv_buffer_size(2 << 20).unwrap();
        let available = legacy.recv_buffer_size().unwrap();
        assert_eq!(forced, (available < 4 << 20).then_some(2 << 20));
        assert_eq!(socket.recv_buffer_size().unwrap(), available);
        assert_eq!(
            socket.send_buffer_size().unwrap(),
            legacy.send_buffer_size().unwrap()
        );
    }
}
