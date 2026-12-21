//! A temporary IP stream to one destination allowed by the active profile.
//! Neither direction waits for the check's lock.

use std::io;
use std::net::IpAddr;
use std::os::unix::net::UnixDatagram;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Mutex;

use rand_core::{OsRng, RngCore};
use tokio::sync::Notify;

use crate::egress::{destination, is_reply, measure, Measurement};
use crate::profile::ProfileView;

const FLUSH: u32 = 1 << 17;
const V6: u32 = 1 << 16;

pub(super) struct Probe {
    v4: Option<IpAddr>,
    v6: Option<IpAddr>,
    mtu: u16,
    pub(super) packets: UnixDatagram,
    client: UnixDatagram,
    serial: Mutex<()>,
    // Zero when idle. Otherwise a local TCP port and one family bit.
    flow: AtomicU32,
    stopped: AtomicBool,
    cancel: Notify,
}

impl Probe {
    pub(super) fn new(profile: &ProfileView) -> Option<Self> {
        let source = |v6| {
            let peer = destination(v6);
            if !profile
                .peer
                .allowed_ips
                .iter()
                .any(|net| net.contains(&peer))
            {
                return None;
            }
            profile
                .addresses
                .iter()
                .map(|net| net.addr())
                .find(|ip| ip.is_ipv6() == v6 && *ip != peer)
        };
        let (v4, v6) = (source(false), source(true));
        if v4.is_none() && v6.is_none() {
            return None;
        }
        let (packets, client) = UnixDatagram::pair().ok()?;
        packets.set_nonblocking(true).ok()?;
        client.set_nonblocking(true).ok()?;
        Some(Self {
            v4,
            v6,
            mtu: profile
                .mtu
                .unwrap_or(alpha_core::constants::DEFAULT_TUN_MTU),
            packets,
            client,
            serial: Mutex::new(()),
            flow: AtomicU32::new(0),
            stopped: AtomicBool::new(false),
            cancel: Notify::new(),
        })
    }

    pub(super) fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        self.cancel.notify_one();
    }

    pub(super) fn run(&self, v6: bool) -> Option<Measurement> {
        let source = if v6 { self.v6 } else { self.v4 }?;
        let _lock = self.serial.try_lock().ok()?;
        if self.stopped.load(Ordering::Acquire) || tokio::runtime::Handle::try_current().is_ok() {
            return None;
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .ok()?;
        // Avoid the usual OS ephemeral range. Ignore replies left by a finished check.
        let port = 12_000 + (OsRng.next_u32() % 16_000) as u16;
        drain(&self.client);
        self.flow
            .store(u32::from(port) | if v6 { V6 } else { 0 }, Ordering::Release);
        let _reset = Reset(self);
        let result = runtime.block_on(async {
            let link = tokio::net::UnixDatagram::from_std(self.client.try_clone().ok()?).ok()?;
            tokio::select! {
                _ = self.cancel.notified() => None,
                result = measure(&link, source, port, self.mtu) => result,
            }
        });
        result.filter(|_| !self.stopped.load(Ordering::Acquire))
    }

    // The private socket only receives datagrams produced by the in-process TCP stack.
    pub(super) fn read(&self, dst: &mut [u8]) -> Option<usize> {
        let flow = self.flow.load(Ordering::Acquire);
        if flow == 0 {
            return None;
        }
        // Serialize only the transition back to idle, without ever waiting.
        // A second check can start and finish between a read and a state change.
        let idle = if flow == FLUSH {
            self.serial.try_lock().ok()
        } else {
            None
        };
        match self.packets.recv(dst) {
            Ok(n) if n > 0 => Some(n),
            Err(e) if idle.is_some() && e.kind() == io::ErrorKind::WouldBlock => {
                self.flow.store(0, Ordering::Release);
                None
            }
            _ => None,
        }
    }

    pub(super) fn capture(&self, packet: &[u8]) -> bool {
        let flow = self.flow.load(Ordering::Acquire);
        if matches!(flow, 0 | FLUSH) {
            return false;
        }
        let addr = if flow & V6 != 0 { self.v6 } else { self.v4 };
        if !addr.is_some_and(|ip| is_reply(packet, ip, flow as u16)) {
            return false;
        }
        // An overloaded probe drops its own packet. It never delays application traffic.
        let _ = self.packets.send(packet);
        true
    }
}

fn drain(socket: &UnixDatagram) {
    loop {
        match socket.recv(&mut [0; 1]) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
}

struct Reset<'a>(&'a Probe);

impl Drop for Reset<'_> {
    fn drop(&mut self) {
        // Leave any queued TCP reset for the TUN reader, even after the TLS
        // worker exits. Replies are no longer intercepted.
        self.0.flow.store(FLUSH, Ordering::Release);
    }
}
