//! Linux adapters for the in-memory bridge. Each blocking reader drains at
//! most one burst before handing control back to the other direction.

use std::{
    future::Future,
    io::IoSliceMut,
    net::{Ipv4Addr, SocketAddr, UdpSocket},
    os::fd::AsRawFd,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError},
        Arc, Mutex,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use alpha_cli::{
    client::{udp_batch, HTTPS_INBOUND_DEPTH},
    clock::TunnelClock,
    transport::https::{start_server, HttpsHub, HttpsServerSettings},
};
use alpha_core::{constants::MAX_WS_MESSAGE, Action, PeerAddr, Tai64n};
use nix::sys::socket::{recvmmsg, MsgFlags, MultiHeaders, SockaddrIn};
use tokio::signal::unix::{signal, SignalKind};
use zeroize::Zeroize;

use super::{
    bridge::{Bridge, Frame, BURST},
    Error,
};

// Bound shutdown latency without polling an idle link on the packet path.
const READ_TIMEOUT: Duration = Duration::from_millis(250);

struct Server {
    udp: UdpSocket,
    gso: AtomicBool,
    hub: Arc<HttpsHub>,
    bridge: Mutex<Bridge>,
    clock: TunnelClock,
    stopping: AtomicBool,
}

pub(super) fn run(port: u16, settings: HttpsServerSettings, bridge: Bridge) -> Result<(), Error> {
    let udp = bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)))?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let mut interrupt = signal(SignalKind::interrupt())?;
        let mut terminate = signal(SignalKind::terminate())?;
        let (tx, rx) = mpsc::sync_channel(HTTPS_INBOUND_DEPTH);
        let hub = start_server(settings, tx).await?;
        serve(udp, hub, rx, bridge, async {
            tokio::select! {
                _ = interrupt.recv() => {}
                _ = terminate.recv() => {}
            }
        })
        .await
    })
}

fn bind(addr: SocketAddr) -> std::io::Result<UdpSocket> {
    let udp = UdpSocket::bind(addr)?;
    udp.set_read_timeout(Some(READ_TIMEOUT))?;
    udp.set_write_timeout(Some(Duration::from_millis(10)))?;
    let socket = socket2::SockRef::from(&udp);
    let _ = socket.set_recv_buffer_size(4 << 20);
    let _ = socket.set_send_buffer_size(4 << 20);
    Ok(udp)
}

/// Forward between both transports until `stop` resolves or a worker fails.
async fn serve(
    udp: UdpSocket,
    hub: Arc<HttpsHub>,
    rx: Receiver<Frame>,
    bridge: Bridge,
    stop: impl Future<Output = ()>,
) -> Result<(), Error> {
    let server = Arc::new(Server {
        gso: AtomicBool::new(udp_batch::probe(&udp)),
        udp,
        hub,
        bridge: Mutex::new(bridge),
        clock: TunnelClock::new(),
        stopping: AtomicBool::new(false),
    });
    let incoming = Arc::clone(&server);
    let outgoing = Arc::clone(&server);
    let mut from_udp = tokio::task::spawn_blocking(move || incoming.receive_udp());
    let mut from_https = tokio::task::spawn_blocking(move || outgoing.receive_https(rx));
    let result = tokio::select! {
        () = stop => Ok(()),
        status = &mut from_udp => status.unwrap_or_else(|_| Err("UDP reader failed".into())),
        status = &mut from_https => status.unwrap_or_else(|_| Err("HTTPS reader failed".into())),
        status = server.timers() => status,
    };
    server.stopping.store(true, Ordering::Relaxed);
    result
}

fn wall() -> Result<Tai64n, Error> {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH)?;
    Ok(Tai64n::from_unix(
        elapsed.as_secs(),
        elapsed.subsec_nanos(),
    )?)
}

impl Server {
    fn state(&self) -> Result<std::sync::MutexGuard<'_, Bridge>, Error> {
        self.bridge
            .lock()
            .map_err(|_| "session worker failed".into())
    }

    async fn timers(&self) -> Result<(), Error> {
        loop {
            let (actions, delay) = {
                let mut state = self.state()?;
                let now = self.clock.now();
                (state.tick(now, wall()?), state.wake_after(now))
            };
            self.control(actions);
            tokio::time::sleep(delay).await;
        }
    }

    fn receive_https(&self, rx: Receiver<Frame>) -> Result<(), Error> {
        let mut frames = Vec::with_capacity(BURST);
        while !self.stopping.load(Ordering::Relaxed) {
            let first = match rx.recv_timeout(READ_TIMEOUT) {
                Ok(frame) => frame,
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => return Err("HTTPS listener stopped".into()),
            };
            frames.clear();
            frames.push(first);
            frames.extend(rx.try_iter().take(BURST - 1));
            self.process(false, &mut frames)?;
        }
        Ok(())
    }

    fn receive_udp(&self) -> Result<(), Error> {
        let empty = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
        let mut frames: [Frame; BURST] =
            std::array::from_fn(|_| (empty, Vec::with_capacity(MAX_WS_MESSAGE)));
        let mut headers = MultiHeaders::<SockaddrIn>::preallocate(BURST, None);
        while !self.stopping.load(Ordering::Relaxed) {
            let mut slices = frames.each_mut().map(|(_, buf)| {
                buf.resize(MAX_WS_MESSAGE, 0);
                [IoSliceMut::new(buf)]
            });
            // SO_RCVTIMEO bounds the first wait. Never wait to fill a burst.
            let received = match recvmmsg(
                self.udp.as_raw_fd(),
                &mut headers,
                &mut slices,
                MsgFlags::MSG_WAITFORONE,
                None,
            ) {
                Ok(messages) => messages,
                Err(nix::errno::Errno::EINTR | nix::errno::Errno::EAGAIN) => continue,
                Err(err) => return Err(err.into()),
            };
            let mut meta = [(empty, 0); BURST];
            let mut n = 0;
            for (slot, msg) in meta.iter_mut().zip(received) {
                if let Some(addr) = msg.address {
                    if !msg.flags.contains(MsgFlags::MSG_TRUNC) {
                        *slot = (SocketAddr::V4(addr.into()), msg.bytes);
                    }
                }
                n += 1;
            }
            for ((addr, data), (remote, len)) in frames.iter_mut().zip(meta).take(n) {
                *addr = remote;
                data.truncate(len);
            }
            self.process(true, &mut frames[..n])?;
        }
        Ok(())
    }

    fn process(&self, from_udp: bool, frames: &mut [Frame]) -> Result<(), Error> {
        let out = self
            .state()?
            .forward(from_udp, frames, self.clock.now(), wall()?);
        if let Some(remote) = out.touched {
            self.hub.touch(remote);
        }
        self.control(out.control);
        let batch = &frames[..out.count];
        match out.target {
            Some(PeerAddr::Udp(addr)) => send_udp(&self.udp, addr, batch, &self.gso),
            Some(PeerAddr::Https(addr)) => {
                self.hub
                    .send_tun_batch(addr, batch.iter().map(|(_, buf)| buf.as_slice()));
            }
            None => {}
        }
        Ok(())
    }

    fn control(&self, actions: Vec<Action>) {
        for action in actions {
            match action {
                Action::SendDatagram {
                    addr: PeerAddr::Udp(addr),
                    bytes,
                } => {
                    let _ = self.udp.send_to(&bytes, addr);
                }
                Action::SendDatagram {
                    addr: PeerAddr::Https(addr),
                    bytes,
                } => {
                    self.hub.send(addr, &bytes);
                }
                // The bridge never sends plaintext returned by a control path.
                Action::DeliverIpPacket { mut bytes, .. } => bytes.zeroize(),
                Action::ScheduleTick { .. } => {} // timers() uses Endpoint deadlines
            }
        }
    }
}

fn send_udp(udp: &UdpSocket, addr: SocketAddr, mut frames: &[Frame], gso: &AtomicBool) {
    while !frames.is_empty() {
        let data = frames.iter().map(|(_, bytes)| bytes.as_slice());
        if gso.load(Ordering::Relaxed) {
            let run = udp_batch::run_len(data.clone().map(<[u8]>::len));
            if run > 1 {
                let mut batch = [&[][..]; BURST];
                for (slot, packet) in batch.iter_mut().zip(data.clone()).take(run) {
                    *slot = packet;
                }
                match udp_batch::send_segments(udp, addr, &batch[..run]) {
                    Ok(()) => {
                        frames = &frames[run..];
                        continue;
                    }
                    Err(err) if udp_batch::unsupported(&err) => gso.store(false, Ordering::Relaxed),
                    Err(_) => {}
                }
            }
        }
        // sendmmsg reports a prefix. Never duplicate an accepted datagram.
        let sent = udp_batch::send_messages(udp, addr, data).unwrap_or(0);
        for (_, bytes) in frames.iter().skip(sent) {
            let _ = udp.send_to(bytes, addr);
        }
        break;
    }
}

#[cfg(test)]
mod tests;
