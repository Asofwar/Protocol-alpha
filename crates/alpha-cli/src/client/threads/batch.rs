//! Batched UDP sends and receives for the loop on OS threads (`ROADMAP.md`
//! T-14.9, T-14.11).
//!
//! The TUN reader seals a run of packets for one peer and hands them to the
//! operating system in one call: Linux and Android cut the buffer back into
//! the datagrams (`UDP_SEGMENT`, UDP GSO), Windows does the same with
//! `UDP_SEND_MSG_SIZE` (USO). The datagrams on the wire are exactly the ones
//! that one send per datagram would give. Elsewhere, or once the system
//! refused, the portable loop sends datagrams individually. The Linux
//! pipeline can still use `sendmmsg` for independent datagrams.
//!
//! On Linux and Android the UDP reader also lets the kernel join datagrams
//! of one sender into one read (`UDP_GRO`) and cuts them apart again by the
//! size the kernel reports. Windows has the same (URO), but it is left off:
//! `quinn` found it unreliable.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::ops::Range;

/// Most datagrams in one batched send: Linux accepts 64
/// (`UDP_MAX_SEGMENTS`), Windows more.
pub const MAX_SEGMENTS: usize = 64;

/// Limit stack space for sendmmsg headers and iovecs on small routers
/// (2.5 KiB on Linux with 64-bit pointers).
#[cfg(target_os = "linux")]
pub const MAX_MESSAGES: usize = 32;

#[cfg(target_os = "linux")]
pub use imp::send_messages;

/// Most bytes in one batched send: one IPv4 datagram minus the IP and UDP
/// headers.
pub const MAX_BYTES: usize = 65_507;

/// True if the system can batch sends on `udp`. Asked once, before the
/// first batch: a system without the feature might ignore the segment size
/// and send the whole buffer as one large datagram.
pub fn probe(udp: &UdpSocket) -> bool {
    imp::probe(udp)
}

/// Number of leading datagrams of `lens` that one batched send can carry:
/// all `lens[0]` bytes long except that the last may be shorter, at most
/// [`MAX_SEGMENTS`] and [`MAX_BYTES`] in total. At least 1 for a non-empty
/// list (one datagram is always sendable on its own).
pub fn run_len(lens: impl IntoIterator<Item = usize>) -> usize {
    let mut lens = lens.into_iter().take(MAX_SEGMENTS);
    let Some(segment) = lens.next() else {
        return 0;
    };
    if segment == 0 || segment > MAX_BYTES {
        return 1;
    }
    let mut total = segment;
    let mut run = 1;
    for len in lens {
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
    run
}

/// The UDP reader and sender share one socket. If enabling nonblocking
/// reads also makes a send return WouldBlock, wait once for write space.
fn send<T>(udp: &UdpSocket, operation: impl Fn(&UdpSocket) -> io::Result<T>) -> io::Result<T> {
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::Networking::WinSock::POLLWRNORM;
        imp::try_io(udp, POLLWRNORM, || operation(udp))
    }
    #[cfg(not(target_os = "windows"))]
    operation(udp)
}

pub(super) fn send_to(udp: &UdpSocket, bytes: &[u8], dst: SocketAddr) -> io::Result<usize> {
    send(udp, |socket| socket.send_to(bytes, dst))
}

/// Sends `datagrams` (as [`run_len`] allows) to `dst` in one system call.
/// Fails with [`io::ErrorKind::Unsupported`] where batching does not exist.
pub fn send_segments(udp: &UdpSocket, dst: SocketAddr, datagrams: &[&[u8]]) -> io::Result<()> {
    let Some(first) = datagrams.first() else {
        return Ok(());
    };
    if datagrams.len() > MAX_SEGMENTS {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let segment = u16::try_from(first.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    send(udp, |socket| {
        imp::send_segments(socket, dst, segment, datagrams)
    })
}

/// Asks the kernel to join received datagrams of one sender (UDP GRO).
/// True if it will: reads must then go through [`recv_coalesced`] with a
/// buffer of 64 KiB, or joined datagrams would be cut short.
pub(super) fn enable_gro(udp: &UdpSocket) -> bool {
    imp::enable_gro(udp)
}

/// One read: its length, the sender, and the size of each joined datagram
/// if the kernel joined several (UDP GRO; the last may be shorter). Fails
/// with [`io::ErrorKind::InvalidData`] when the read did not fit in `buf`.
pub(super) fn recv_coalesced(
    udp: &UdpSocket,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr, Option<usize>)> {
    imp::recv_coalesced(udp, buf)
}

/// The datagrams of a read of `len` bytes: `segment`-sized pieces when the
/// kernel joined several (the last may be shorter), or the whole read.
/// Nothing for an empty read; never panics on any length (`CLAUDE.md`
/// §6.7).
pub(super) fn segments(len: usize, segment: Option<usize>) -> impl Iterator<Item = Range<usize>> {
    let step = match segment {
        Some(size) if size > 0 => size,
        _ => len.max(1),
    };
    (0..len)
        .step_by(step)
        .map(move |start| start..start.saturating_add(step).min(len))
}

/// Errors after which batched sends will not start working, so the caller
/// switches them off and sends one datagram at a time until the tunnel
/// stops. Some of them can also come once (Linux refuses a segment larger
/// than the route's MTU with `EINVAL`): batches then stay off, which costs
/// speed but never correctness.
pub fn unsupported(err: &io::Error) -> bool {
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
        let mut iov = [libc::iovec {
            iov_base: ptr::null_mut(),
            iov_len: 0,
        }; super::MAX_SEGMENTS];
        let iov = iov
            .get_mut(..datagrams.len())
            .ok_or(io::ErrorKind::InvalidInput)?;
        for (slot, d) in iov.iter_mut().zip(datagrams) {
            slot.iov_base = d.as_ptr().cast_mut().cast();
            slot.iov_len = d.len();
        }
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

    /// Send up to [`super::MAX_MESSAGES`] independent UDP datagrams to one
    /// destination. Linux reports the accepted prefix even when a later
    /// datagram fails. An error (including EINTR) means none were accepted.
    #[cfg(target_os = "linux")]
    pub fn send_messages<'a>(
        udp: &UdpSocket,
        dst: SocketAddr,
        datagrams: impl Iterator<Item = &'a [u8]>,
    ) -> io::Result<usize> {
        let addr = socket2::SockAddr::from(dst);
        let mut iov = [libc::iovec {
            iov_base: ptr::null_mut(),
            iov_len: 0,
        }; super::MAX_MESSAGES];
        // SAFETY: zero is valid for all fields of mmsghdr, including
        // msghdr's null pointers and empty control buffer on musl.
        let mut messages: [libc::mmsghdr; super::MAX_MESSAGES] = unsafe { std::mem::zeroed() };
        let mut count = 0;
        for ((msg, slot), bytes) in messages.iter_mut().zip(&mut iov).zip(datagrams) {
            slot.iov_base = bytes.as_ptr().cast_mut().cast();
            slot.iov_len = bytes.len();
            msg.msg_hdr.msg_name = addr.as_ptr().cast_mut().cast();
            msg.msg_hdr.msg_namelen = addr.len();
            msg.msg_hdr.msg_iov = slot;
            msg.msg_hdr.msg_iovlen = 1;
            count += 1;
        }
        if count == 0 {
            return Ok(0);
        }
        // SAFETY: count is bounded by both arrays. Each header has its
        // own live iovec. The shared destination and datagram slices stay
        // readable until return. Only the message lengths are written.
        let sent = unsafe { libc::sendmmsg(udp.as_raw_fd(), messages.as_mut_ptr(), count, 0) };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(sent as usize)
    }

    /// `EIO` (the device cannot checksum or segment), `EINVAL` (segment
    /// size refused), `ENOPROTOOPT` and `EOPNOTSUPP` (no `UDP_SEGMENT`).
    pub(super) fn unsupported(err: &io::Error) -> bool {
        err.raw_os_error().is_some_and(|code| {
            [libc::EIO, libc::EINVAL, libc::ENOPROTOOPT, libc::EOPNOTSUPP].contains(&code)
        })
    }

    /// `UDP_GRO` exists since Linux 5.0; older kernels refuse the option.
    pub(super) fn enable_gro(udp: &UdpSocket) -> bool {
        let on: libc::c_int = 1;
        // SAFETY: `optval` points at a live `c_int` of the length given;
        // the descriptor is owned by `udp`, which outlives the call.
        let rc = unsafe {
            libc::setsockopt(
                udp.as_raw_fd(),
                libc::SOL_UDP,
                libc::UDP_GRO,
                ptr::from_ref(&on).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        rc == 0
    }

    /// One `recvmsg` that also reads the `UDP_GRO` control message.
    pub(super) fn recv_coalesced(
        udp: &UdpSocket,
        buf: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, Option<usize>)> {
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let mut control = ControlBuf([0; 32]);
        let mut segment = None;
        let mut truncated = false;
        // SAFETY: `try_init` hands over zeroed address storage and its
        // length; `msg` points at it, at `iov` (which covers `buf`) and at
        // `control`, all alive for the call and with the lengths given.
        // The control messages walked afterwards lie inside `control`:
        // `CMSG_FIRSTHDR` and `CMSG_NXTHDR` stop at `msg_controllen`, which
        // the kernel set to what it wrote.
        let (len, addr) = unsafe {
            socket2::SockAddr::try_init(|storage, addr_len| {
                let mut msg: libc::msghdr = std::mem::zeroed();
                msg.msg_name = storage.cast();
                msg.msg_namelen = *addr_len;
                msg.msg_iov = &raw mut iov;
                msg.msg_iovlen = 1;
                msg.msg_control = control.0.as_mut_ptr().cast();
                msg.msg_controllen = control.0.len() as _;
                let read = loop {
                    let rc = libc::recvmsg(udp.as_raw_fd(), &raw mut msg, 0);
                    if let Ok(read) = usize::try_from(rc) {
                        break read;
                    }
                    let err = io::Error::last_os_error();
                    if err.kind() != io::ErrorKind::Interrupted {
                        return Err(err);
                    }
                };
                *addr_len = msg.msg_namelen;
                truncated = msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0;
                let mut cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
                while !cmsg.is_null() {
                    if (*cmsg).cmsg_level == libc::SOL_UDP && (*cmsg).cmsg_type == libc::UDP_GRO {
                        let size = ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<libc::c_int>());
                        segment = usize::try_from(size).ok().filter(|&s| s > 0);
                    }
                    cmsg = libc::CMSG_NXTHDR(&raw const msg, cmsg);
                }
                Ok(read)
            })
        }?;
        if truncated {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "UDP read did not fit its buffer",
            ));
        }
        let src = addr
            .as_socket()
            .ok_or_else(|| io::Error::other("datagram without IP source"))?;
        Ok((len, src, segment))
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
        setsockopt, WSAGetLastError, WSAPoll, WSASendMsg, CMSGHDR, IPPROTO_UDP, POLLRDNORM,
        SOCKADDR, SOCKET, UDP_SEND_MSG_SIZE, WSABUF, WSAEINVAL, WSAENOPROTOOPT, WSAEOPNOTSUPP,
        WSAMSG, WSAPOLLFD, WSAPOLL_EVENT_FLAGS,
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

    /// No receive coalescing here (URO on Windows stays off).
    pub(super) fn enable_gro(_udp: &UdpSocket) -> bool {
        false
    }

    /// Avoid an extra system call on a busy socket. A readiness timeout
    /// cancels only the wait. No receive owns a packet at that point.
    pub(super) fn try_io<T>(
        udp: &UdpSocket,
        events: WSAPOLL_EVENT_FLAGS,
        mut operation: impl FnMut() -> io::Result<T>,
    ) -> io::Result<T> {
        match operation() {
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
            result => return result,
        }
        let mut fd = WSAPOLLFD {
            fd: raw(udp),
            events,
            revents: 0,
        };
        let timeout = super::super::STOP_POLL.as_millis() as i32;
        // SAFETY: `fd` is one initialized descriptor. Both the descriptor
        // and its borrowed socket outlive this synchronous call.
        match unsafe { WSAPoll(&raw mut fd, 1, timeout) } {
            -1 => Err(last_error()),
            0 => Err(io::ErrorKind::TimedOut.into()),
            // Retry on error notifications too, to get the socket error.
            _ => operation(),
        }
    }

    /// One datagram per read.
    pub(super) fn recv_coalesced(
        udp: &UdpSocket,
        buf: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, Option<usize>)> {
        let (len, src) = try_io(udp, POLLRDNORM, || udp.recv_from(buf))?;
        Ok((len, src, None))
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

    /// No receive coalescing on this system.
    pub(super) fn enable_gro(_udp: &UdpSocket) -> bool {
        false
    }

    /// A plain `recv_from`: one datagram per read.
    pub(super) fn recv_coalesced(
        udp: &UdpSocket,
        buf: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, Option<usize>)> {
        let (len, src) = udp.recv_from(buf)?;
        Ok((len, src, None))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use crate::client::tests::ipv6_loopback_available;

    #[cfg(target_os = "windows")]
    #[test]
    fn nonblocking_udp_send_retries_only_would_block_and_only_once() {
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        udp.set_nonblocking(true).unwrap();
        let calls = std::cell::Cell::new(0);
        let result = send(&udp, |_| {
            calls.set(calls.get() + 1);
            Err::<(), _>(io::ErrorKind::WouldBlock.into())
        });
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::WouldBlock);
        assert_eq!(calls.get(), 2);
        let result = send(&udp, |_| {
            calls.set(calls.get() + 1);
            Err::<(), _>(io::ErrorKind::ConnectionReset.into())
        });
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(calls.get(), 3);
    }

    #[test]
    fn mixed_sizes_only_inspect_the_prefix_and_first_boundary() {
        let mut visited = 0;
        let lengths = (1..=MAX_SEGMENTS).inspect(|_| visited += 1);
        assert_eq!(run_len(lengths), 1);
        assert_eq!(visited, 2);
    }

    #[test]
    fn negative_a_call_cannot_exceed_the_segment_array() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let dst = socket.local_addr().unwrap();
        let datagrams = [&[0u8][..]; MAX_SEGMENTS + 1];
        let err = send_segments(&socket, dst, &datagrams).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn a_run_takes_equal_datagrams_and_a_shorter_last_one() {
        assert_eq!(run_len([1400, 1400, 1400, 600, 1400]), 4);
        assert_eq!(run_len([1400, 1400, 1400]), 3);
        assert_eq!(run_len([700]), 1);
        assert_eq!(run_len([]), 0);
    }

    #[test]
    fn negative_a_run_stops_at_a_longer_or_empty_datagram() {
        assert_eq!(run_len([700, 1400]), 1);
        assert_eq!(run_len([1400, 1400, 1500]), 2);
        assert_eq!(run_len([1400, 0, 1400]), 1);
        // A first datagram that cannot be batched still goes alone.
        assert_eq!(run_len([0, 0]), 1);
    }

    #[test]
    fn a_run_respects_the_system_limits() {
        assert_eq!(run_len([100; 200]), MAX_SEGMENTS);
        let run = run_len([1450; 64]);
        assert_eq!(run, MAX_BYTES / 1450);
        assert!(run * 1450 <= MAX_BYTES);
    }

    #[test]
    fn segments_cover_every_read_length() {
        let cut: Vec<_> = segments(251, Some(100)).collect();
        assert_eq!(cut, vec![0..100, 100..200, 200..251]);
        assert_eq!(
            segments(200, Some(100)).collect::<Vec<_>>(),
            vec![0..100, 100..200]
        );
        assert_eq!(segments(80, None).collect::<Vec<_>>(), vec![0..80]);
        assert_eq!(segments(80, Some(0)).collect::<Vec<_>>(), vec![0..80]);
    }

    #[test]
    fn negative_segments_of_an_empty_or_huge_read_never_panic() {
        assert_eq!(segments(0, None).count(), 0);
        assert_eq!(segments(0, Some(100)).count(), 0);
        assert_eq!(segments(usize::MAX, Some(usize::MAX)).count(), 1);
        let last = segments(usize::MAX, Some(usize::MAX - 1)).last().unwrap();
        assert_eq!(last.end, usize::MAX);
    }

    /// Datagrams of one sender that the kernel joins come back as the same
    /// datagrams after [`segments`]; without GRO each read is one datagram.
    #[test]
    fn coalesced_reads_give_back_the_sent_datagrams() {
        coalesced_reads_on(Ipv4Addr::LOCALHOST.into());
    }

    /// The same on IPv6 sockets, which a client of an IPv6 server uses
    /// (`ROADMAP.md` T-23.8).
    #[test]
    fn coalesced_reads_give_back_the_sent_datagrams_over_ipv6() {
        if ipv6_loopback_available() {
            coalesced_reads_on(Ipv6Addr::LOCALHOST.into());
        }
    }

    fn coalesced_reads_on(lo: IpAddr) {
        let rx = UdpSocket::bind((lo, 0)).unwrap();
        rx.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let gro = enable_gro(&rx);
        if cfg!(target_os = "linux") && !gro {
            panic!("no UDP GRO on Linux");
        }
        let tx = UdpSocket::bind((lo, 0)).unwrap();
        let dst = rx.local_addr().unwrap();
        let sent: Vec<Vec<u8>> = (0u8..8)
            .map(|i| vec![i; 1000])
            .chain(std::iter::once(vec![9u8; 77]))
            .collect();
        // One batched send where there is one: the kernel then has a whole
        // run to join on receive.
        let slices: Vec<&[u8]> = sent.iter().map(Vec::as_slice).collect();
        if !(probe(&tx) && send_segments(&tx, dst, &slices).is_ok()) {
            for d in &sent {
                tx.send_to(d, dst).unwrap();
            }
        }
        let mut got = Vec::new();
        let mut buf = vec![0u8; 65_535];
        let mut joined = false;
        while got.len() < sent.len() {
            let (len, src, segment) = recv_coalesced(&rx, &mut buf).unwrap();
            assert_eq!(src, tx.local_addr().unwrap());
            joined |= segment.is_some_and(|s| s < len);
            for range in segments(len, segment) {
                got.push(buf[range].to_vec());
            }
        }
        assert_eq!(got, sent);
        eprintln!(
            "UDP GRO {}, joined reads: {joined}",
            if gro { "on" } else { "off" }
        );
    }

    #[test]
    fn negative_a_read_too_large_for_its_buffer_is_refused() {
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        tx.send_to(&[7u8; 600], rx.local_addr().unwrap()).unwrap();
        let mut small = [0u8; 100];
        let linux_like = cfg!(any(target_os = "linux", target_os = "android"));
        match recv_coalesced(&rx, &mut small) {
            // Linux and Android report the cut instead of half a datagram;
            // Windows' `recv_from` fails as well (`WSAEMSGSIZE`).
            Err(err) => assert!(
                !linux_like || err.kind() == io::ErrorKind::InvalidData,
                "{err}"
            ),
            // macOS' `recv_from` cuts silently: the AEAD check drops it.
            Ok((len, _, _)) => assert!(!linux_like && len <= small.len()),
        }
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
        batched_send_on(Ipv4Addr::LOCALHOST.into());
    }

    /// The same on IPv6 sockets (`ROADMAP.md` T-23.8).
    #[test]
    fn a_batched_send_arrives_as_the_original_datagrams_over_ipv6() {
        if ipv6_loopback_available() {
            batched_send_on(Ipv6Addr::LOCALHOST.into());
        }
    }

    fn batched_send_on(lo: IpAddr) {
        let rx = UdpSocket::bind((lo, 0)).unwrap();
        rx.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let tx = UdpSocket::bind((lo, 0)).unwrap();
        let dst = rx.local_addr().unwrap();
        let sent: Vec<Vec<u8>> = (0u8..5)
            .map(|i| vec![i; 1200])
            .chain(std::iter::once(vec![9u8; 333]))
            .collect();
        assert_eq!(run_len(sent.iter().map(Vec::len)), sent.len());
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
