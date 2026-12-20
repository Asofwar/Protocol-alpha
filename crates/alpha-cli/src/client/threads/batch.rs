//! Batched UDP sends for the loop on OS threads (`ROADMAP.md` T-14.9).
//!
//! The TUN reader seals a run of packets for one peer and hands them to the
//! operating system in one call: Linux and Android cut the buffer back into
//! the datagrams (`UDP_SEGMENT`, UDP GSO), Windows does the same with
//! `UDP_SEND_MSG_SIZE` (USO). The datagrams on the wire are exactly the ones
//! that one send per datagram would give. Elsewhere, or once the system
//! refused, every datagram goes out on its own.

use std::io;
use std::net::{SocketAddr, UdpSocket};

/// Most datagrams in one batched send: Linux accepts 64
/// (`UDP_MAX_SEGMENTS`), Windows more.
pub(super) const MAX_SEGMENTS: usize = 64;

/// Most bytes in one batched send: one IPv4 datagram minus the IP and UDP
/// headers.
pub(super) const MAX_BYTES: usize = 65_507;

/// True if the system can batch sends on `udp`. Asked once, before the
/// first batch: a system without the feature might ignore the segment size
/// and send the whole buffer as one large datagram.
pub(super) fn probe(udp: &UdpSocket) -> bool {
    imp::probe(udp)
}

/// Number of leading datagrams of `lens` that one batched send can carry:
/// all `lens[0]` bytes long except that the last may be shorter, at most
/// [`MAX_SEGMENTS`] and [`MAX_BYTES`] in total. At least 1 for a non-empty
/// list (one datagram is always sendable on its own).
pub(super) fn run_len(lens: &[usize]) -> usize {
    let Some(&segment) = lens.first() else {
        return 0;
    };
    let mut total = 0usize;
    let mut run = 0usize;
    for &len in lens.iter().take(MAX_SEGMENTS) {
        if len == 0 || len > segment {
            break;
        }
        total = total.saturating_add(len);
        if total > MAX_BYTES {
            break;
        }
        run += 1;
        if len < segment {
            break; // a shorter datagram can only be the last one
        }
    }
    run.max(1)
}

/// Sends `datagrams` (as [`run_len`] allows) to `dst` in one system call.
/// Fails with [`io::ErrorKind::Unsupported`] where batching does not exist.
pub(super) fn send_segments(
    udp: &UdpSocket,
    dst: SocketAddr,
    datagrams: &[&[u8]],
) -> io::Result<()> {
    let Some(first) = datagrams.first() else {
        return Ok(());
    };
    let segment = u16::try_from(first.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    imp::send_segments(udp, dst, segment, datagrams)
}

/// Errors after which batched sends will not start working, so the caller
/// switches them off and sends one datagram at a time until the tunnel
/// stops. Some of them can also come once (Linux refuses a segment larger
/// than the route's MTU with `EINVAL`): batches then stay off, which costs
/// speed but never correctness.
pub(super) fn unsupported(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::Unsupported || imp::unsupported(err)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod imp {
    use std::io;
    use std::mem::size_of;
    use std::net::{SocketAddr, UdpSocket};
    use std::os::fd::AsRawFd;
    use std::ptr;

    /// Room for one `UDP_SEGMENT` control message (`CMSG_SPACE(2)`, 24
    /// bytes on 64-bit), aligned like a `cmsghdr`.
    #[repr(C, align(8))]
    struct ControlBuf([u8; 32]);

    /// Kernels before 4.18 have no `UDP_SEGMENT` and would ignore its
    /// control message; they refuse the socket option.
    pub(super) fn probe(udp: &UdpSocket) -> bool {
        let mut value: libc::c_int = 0;
        let mut len = size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `value` and `len` are live locals of the sizes passed;
        // the descriptor is owned by `udp`, which outlives the call.
        let rc = unsafe {
            libc::getsockopt(
                udp.as_raw_fd(),
                libc::SOL_UDP,
                libc::UDP_SEGMENT,
                ptr::from_mut(&mut value).cast(),
                &raw mut len,
            )
        };
        rc == 0
    }

    /// One `sendmsg` with `UDP_SEGMENT` (UDP GSO). One iovec per datagram:
    /// the kernel gathers them, nothing is copied here. Raw `libc`, because
    /// `nix` offers this control message on Linux only, not on Android.
    pub(super) fn send_segments(
        udp: &UdpSocket,
        dst: SocketAddr,
        segment: u16,
        datagrams: &[&[u8]],
    ) -> io::Result<()> {
        let mut iov: Vec<libc::iovec> = datagrams
            .iter()
            .map(|d| libc::iovec {
                iov_base: d.as_ptr().cast_mut().cast(),
                iov_len: d.len(),
            })
            .collect();
        let addr = socket2::SockAddr::from(dst);
        let mut control = ControlBuf([0; 32]);
        // SAFETY: pure arithmetic on the length.
        let space = unsafe { libc::CMSG_SPACE(size_of::<u16>() as u32) } as usize;
        if space > control.0.len() {
            return Err(io::ErrorKind::Unsupported.into());
        }
        // SAFETY: an all-zero `msghdr` is valid (null pointers, zero
        // lengths); the fields that matter are set below.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = addr.as_ptr().cast_mut().cast();
        msg.msg_namelen = addr.len();
        msg.msg_iov = iov.as_mut_ptr();
        msg.msg_iovlen = iov.len() as _;
        msg.msg_control = control.0.as_mut_ptr().cast();
        msg.msg_controllen = space as _;
        // SAFETY: `msg` points at `control`, which is aligned for and
        // larger than one `cmsghdr` plus a `u16` (checked above), so the
        // first header is non-null and its data lies inside `control`.
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
            if cmsg.is_null() {
                return Err(io::ErrorKind::Unsupported.into());
            }
            (*cmsg).cmsg_level = libc::SOL_UDP;
            (*cmsg).cmsg_type = libc::UDP_SEGMENT;
            (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<u16>() as u32) as _;
            ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<u16>(), segment);
        }
        loop {
            // SAFETY: every pointer in `msg` (address, iovecs and the
            // datagrams they point at, control buffer) is alive until the
            // call returns, with the lengths given; the kernel only reads.
            let rc = unsafe { libc::sendmsg(udp.as_raw_fd(), &raw const msg, 0) };
            if rc >= 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }

    /// `EIO` (the device cannot checksum or segment), `EINVAL` (segment
    /// size refused), `ENOPROTOOPT` and `EOPNOTSUPP` (no `UDP_SEGMENT`).
    pub(super) fn unsupported(err: &io::Error) -> bool {
        err.raw_os_error().is_some_and(|code| {
            [libc::EIO, libc::EINVAL, libc::ENOPROTOOPT, libc::EOPNOTSUPP].contains(&code)
        })
    }
}

#[cfg(target_os = "windows")]
mod imp {
    use std::cell::RefCell;
    use std::io;
    use std::mem::{offset_of, size_of};
    use std::net::{SocketAddr, UdpSocket};
    use std::os::windows::io::AsRawSocket;
    use std::ptr;

    use windows_sys::Win32::Networking::WinSock::{
        setsockopt, WSAGetLastError, WSASendMsg, CMSGHDR, IPPROTO_UDP, SOCKADDR, SOCKET,
        UDP_SEND_MSG_SIZE, WSABUF, WSAEINVAL, WSAENOPROTOOPT, WSAEOPNOTSUPP, WSAMSG,
    };

    /// A `UDP_SEND_MSG_SIZE` control message: the header and its `u32`, laid
    /// out as `WSA_CMSG_SPACE(4)` (the data follows the header at its natural
    /// alignment on both 64-bit and 32-bit Windows).
    #[repr(C)]
    struct SegmentSize {
        header: CMSGHDR,
        size: u32,
    }

    thread_local! {
        /// The datagrams of one send, end to end: reused, never shrunk.
        static JOINED: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    }

    fn raw(udp: &UdpSocket) -> SOCKET {
        // A socket handle is pointer-sized on every Windows target.
        udp.as_raw_socket() as SOCKET
    }

    fn last_error() -> io::Error {
        // SAFETY: reads the calling thread's last Winsock error; no
        // arguments, no memory is touched.
        io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
    }

    /// Windows without USO (before Windows 10 2004 and Server 2022) does
    /// not know the option. Setting it to 0 leaves sends unsegmented unless
    /// a call asks with the control message.
    pub(super) fn probe(udp: &UdpSocket) -> bool {
        let off: u32 = 0;
        // SAFETY: `optval` points at a live `u32` of the length given, and
        // the socket handle is owned by `udp`, which outlives the call.
        let rc = unsafe {
            setsockopt(
                raw(udp),
                IPPROTO_UDP,
                UDP_SEND_MSG_SIZE,
                ptr::from_ref(&off).cast(),
                size_of::<u32>() as i32,
            )
        };
        rc == 0
    }

    /// One `WSASendMsg` of the datagrams joined end to end, with the
    /// segment size in a `UDP_SEND_MSG_SIZE` control message (USO); the
    /// system cuts the buffer back into the datagrams.
    pub(super) fn send_segments(
        udp: &UdpSocket,
        dst: SocketAddr,
        segment: u16,
        datagrams: &[&[u8]],
    ) -> io::Result<()> {
        JOINED.with_borrow_mut(|joined| {
            joined.clear();
            for d in datagrams {
                joined.extend_from_slice(d);
            }
            let len = u32::try_from(joined.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
            let addr = socket2::SockAddr::from(dst);
            let mut control = SegmentSize {
                header: CMSGHDR {
                    cmsg_len: offset_of!(SegmentSize, size) + size_of::<u32>(),
                    cmsg_level: IPPROTO_UDP,
                    cmsg_type: UDP_SEND_MSG_SIZE,
                },
                size: u32::from(segment),
            };
            let mut data = WSABUF {
                len,
                buf: joined.as_mut_ptr(),
            };
            let msg = WSAMSG {
                name: addr.as_ptr().cast::<SOCKADDR>().cast_mut(),
                namelen: addr.len(),
                lpBuffers: &raw mut data,
                dwBufferCount: 1,
                Control: WSABUF {
                    len: size_of::<SegmentSize>() as u32,
                    buf: (&raw mut control).cast(),
                },
                dwFlags: 0,
            };
            let mut sent = 0u32;
            // SAFETY: every pointer in `msg` (address, data and control
            // buffers) points at locals or at `joined`, all alive until the
            // call returns; the lengths are their sizes. The call is
            // synchronous (no OVERLAPPED), so nothing is used afterwards.
            let rc = unsafe {
                WSASendMsg(
                    raw(udp),
                    &raw const msg,
                    0,
                    &raw mut sent,
                    ptr::null_mut(),
                    None,
                )
            };
            if rc == 0 {
                Ok(())
            } else {
                Err(last_error())
            }
        })
    }

    /// `WSAEINVAL` (segment size refused), `WSAEOPNOTSUPP` and
    /// `WSAENOPROTOOPT` (no USO on this path).
    pub(super) fn unsupported(err: &io::Error) -> bool {
        err.raw_os_error()
            .is_some_and(|code| [WSAEINVAL, WSAEOPNOTSUPP, WSAENOPROTOOPT].contains(&code))
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "windows")))]
mod imp {
    use std::io;
    use std::net::{SocketAddr, UdpSocket};

    pub(super) fn probe(_udp: &UdpSocket) -> bool {
        false
    }

    pub(super) fn send_segments(
        _udp: &UdpSocket,
        _dst: SocketAddr,
        _segment: u16,
        _datagrams: &[&[u8]],
    ) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Only the `Unsupported` of `send_segments`, which [`super::unsupported`]
    /// already catches.
    pub(super) fn unsupported(_err: &io::Error) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_run_takes_equal_datagrams_and_a_shorter_last_one() {
        assert_eq!(run_len(&[1400, 1400, 1400, 600, 1400]), 4);
        assert_eq!(run_len(&[1400, 1400, 1400]), 3);
        assert_eq!(run_len(&[700]), 1);
        assert_eq!(run_len(&[]), 0);
    }

    #[test]
    fn negative_a_run_stops_at_a_longer_or_empty_datagram() {
        assert_eq!(run_len(&[700, 1400]), 1);
        assert_eq!(run_len(&[1400, 1400, 1500]), 2);
        assert_eq!(run_len(&[1400, 0, 1400]), 1);
        // A first datagram that cannot be batched still goes alone.
        assert_eq!(run_len(&[0, 0]), 1);
    }

    #[test]
    fn a_run_respects_the_system_limits() {
        assert_eq!(run_len(&[100; 200]), MAX_SEGMENTS);
        let run = run_len(&[1450; 64]);
        assert_eq!(run, MAX_BYTES / 1450);
        assert!(run * 1450 <= MAX_BYTES);
    }

    #[test]
    fn unsupported_is_only_for_permanent_errors() {
        assert!(unsupported(&io::ErrorKind::Unsupported.into()));
        assert!(!unsupported(&io::ErrorKind::WouldBlock.into()));
        assert!(!unsupported(&io::Error::other("not an OS error")));
    }

    /// The receiver gets the same datagrams that separate sends would give,
    /// where the system batches; elsewhere the call says it cannot.
    #[test]
    fn a_batched_send_arrives_as_the_original_datagrams() {
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let dst = rx.local_addr().unwrap();
        let sent: Vec<Vec<u8>> = (0u8..5)
            .map(|i| vec![i; 1200])
            .chain(std::iter::once(vec![9u8; 333]))
            .collect();
        let lens: Vec<usize> = sent.iter().map(Vec::len).collect();
        assert_eq!(run_len(&lens), sent.len());
        let slices: Vec<&[u8]> = sent.iter().map(Vec::as_slice).collect();
        if !probe(&tx) {
            // Linux CI kernels are far newer than 4.18.
            if cfg!(target_os = "linux") {
                panic!("no UDP GSO on Linux");
            }
            eprintln!("batched UDP sends not supported here");
            return;
        }
        match send_segments(&tx, dst, &slices) {
            Ok(()) => {}
            Err(err) if unsupported(&err) => {
                if cfg!(target_os = "linux") {
                    panic!("UDP GSO refused on Linux: {err}");
                }
                eprintln!("batched UDP sends refused here: {err}");
                return;
            }
            Err(err) => panic!("batched send failed: {err}"),
        }
        eprintln!("batched UDP send of {} datagrams", sent.len());
        let mut buf = [0u8; 2048];
        for want in &sent {
            let (len, src) = rx.recv_from(&mut buf).unwrap();
            assert_eq!(src, tx.local_addr().unwrap());
            assert_eq!(&buf[..len], want.as_slice());
        }
    }
}
