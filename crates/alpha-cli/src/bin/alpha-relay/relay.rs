//! One UDP datagram is one HTTPS message, including for each half of the
//! post-quantum handshake (SPEC §§6.2.1, 12.4.2). Never learn addresses.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::mpsc::{sync_channel, Receiver};

use alpha_cli::client::{udp_batch, ClientError, HTTPS_INBOUND_DEPTH};
use alpha_cli::transport::https_client::{start_client, HttpsClient, HttpsClientSettings};
use alpha_core::constants::{AEAD_TAG_LEN, MAX_WS_MESSAGE};
use alpha_core::data::SEAL_HEADROOM;
use tokio::io::Interest;

pub(super) async fn forward(
    udp: UdpSocket,
    peer: SocketAddr,
    settings: HttpsClientSettings,
) -> Result<(), ClientError> {
    let &[exit] = settings.addrs.as_slice() else {
        return Err("expected one fixed HTTPS address".into());
    };
    udp.connect(peer)?;
    udp.set_nonblocking(true)?;
    let socket = socket2::SockRef::from(&udp);
    // Request the usual Alpha buffers, subject to the host's unprivileged limits.
    let _ = socket.set_recv_buffer_size(4 << 20);
    let _ = socket.set_send_buffer_size(4 << 20);
    let reader = tokio::net::UdpSocket::from_std(udp.try_clone()?)?;
    // The descriptors share a receive queue. Tokio handles readiness while
    // recv_coalesced reads the kernel's UDP_GRO control message.
    let gro = udp_batch::enable_gro(&udp)
        .then(|| udp.try_clone())
        .transpose()?;
    let (tx, rx) = sync_channel(HTTPS_INBOUND_DEPTH);
    let client = start_client(settings, tx);
    client.set_enabled(true);
    // The HTTPS transport delivers to a bounded synchronous channel. Its
    // consumer must never block the thread driving TLS and HTTP/2.
    let writer = tokio::task::spawn_blocking(move || download(udp, exit, rx));
    tokio::select! {
        end = upload(reader, gro, peer, &client) => end?,
        end = writer => end??,
    }
    Err("relay stopped".into())
}

fn valid_size(len: usize) -> bool {
    // Even an unpadded keepalive has a header, a length and an AEAD tag.
    (SEAL_HEADROOM + AEAD_TAG_LEN..=MAX_WS_MESSAGE).contains(&len)
}

async fn upload(
    udp: tokio::net::UdpSocket,
    gro: Option<UdpSocket>,
    peer: SocketAddr,
    client: &HttpsClient,
) -> io::Result<()> {
    // One kernel read can hold multiple complete Alpha messages.
    let mut buf = vec![0; 64 * 1024];
    loop {
        let read = match &gro {
            Some(raw) => {
                udp.async_io(Interest::READABLE, || {
                    udp_batch::recv_coalesced(raw, &mut buf)
                })
                .await
            }
            None => udp
                .recv_from(&mut buf)
                .await
                .map(|(n, from)| (n, from, None)),
        };
        match read {
            // Also check datagrams the kernel queued between bind and connect.
            Ok((n, from, segment)) if from == peer => {
                for range in udp_batch::segments(n, segment) {
                    // Preserve one cooperative scheduling unit per packet.
                    // The first already counted in async_io.
                    if range.start != 0 {
                        tokio::task::consume_budget().await;
                    }
                    if let Some(packet) = buf.get(range).filter(|p| valid_size(p.len())) {
                        client.send(packet);
                    }
                }
            }
            Ok(_) => {}
            // Drop truncated reads whole, including truncated control data.
            Err(e) if e.kind() == io::ErrorKind::InvalidData || transient(&e) => {}
            Err(e) => return Err(e),
        }
    }
}

fn download(
    udp: UdpSocket,
    exit: SocketAddr,
    rx: Receiver<(SocketAddr, Vec<u8>)>,
) -> io::Result<()> {
    for (from, packet) in rx {
        if from == exit && valid_size(packet.len()) {
            if let Err(e) = udp.send(&packet) {
                if !transient(&e) {
                    return Err(e);
                }
            }
        }
    }
    Ok(())
}

// A connected UDP socket can report ICMP errors on either a read or a write.
fn transient(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(
            libc::ECONNREFUSED
                | libc::EHOSTUNREACH
                | libc::ENETUNREACH
                | libc::ENOBUFS
                | libc::EINTR
                | libc::EAGAIN
                | libc::EMSGSIZE
        )
    )
}
