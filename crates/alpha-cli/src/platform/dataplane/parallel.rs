//! One TUN reader chooses a channel only after the ordinary destination check.
//! Inbound checks still use each authenticated peer's own allowed IPs.

use super::{HttpsSide, Mode, PeerAddr, PeerId, Shared};
use alpha_cli::flow::FlowMap;
use std::sync::Arc;
use std::time::Duration;

// The standard reader is monomorphized with () and has no flow table,
// channel selection or extra flushes.
pub(super) trait Routes {
    fn begin(&mut self, _main: &Shared) {}

    fn select(&mut self, _packet: &[u8], peer: PeerId) -> Option<PeerId> {
        Some(peer)
    }

    fn channel<'a>(&'a self, main: &'a Shared, id: PeerId) -> Option<(&'a Shared, PeerId)> {
        Some((main, id))
    }

    fn flush_run(&self) -> bool {
        false
    }
}

impl Routes for () {}

pub(super) struct Distribution {
    flows: FlowMap,
    // On the server, all channels are peers of the same endpoint.
    clients: Vec<Arc<Shared>>,
    count: usize,
    now: Duration,
    refresh: Duration,
    ready: u8,
}

impl Distribution {
    pub(super) fn new(mode: Mode, clients: Vec<Arc<Shared>>) -> Self {
        Self {
            flows: FlowMap::new(mode == Mode::Adaptive),
            clients,
            count: mode.count(),
            now: Duration::ZERO,
            refresh: Duration::ZERO,
            ready: 0,
        }
    }
}

impl Routes for Distribution {
    fn begin(&mut self, main: &Shared) {
        self.now = main.now();
        if self.now < self.refresh {
            return;
        }
        // Keep locks out of the packet loop. Only a confirmed session and a
        // live connection to that address qualify (SPEC §§4.5, 12.5).
        self.refresh = self.now.saturating_add(Duration::from_millis(10));
        self.ready = 0;
        for i in 0..self.count {
            if let Some((lane, id)) = self.channel(main, PeerId(i)) {
                if available(lane, id) {
                    self.ready |= 1 << i;
                }
            }
        }
        if self.ready == 0 && !self.clients.is_empty() {
            // The initiator queues traffic during the initial handshake, once,
            // on its primary endpoint (SPEC §12.7).
            self.ready = 1;
        }
    }

    fn select(&mut self, packet: &[u8], _peer: PeerId) -> Option<PeerId> {
        self.flows.select(packet, self.ready, self.now).map(PeerId)
    }

    fn channel<'a>(&'a self, main: &'a Shared, id: PeerId) -> Option<(&'a Shared, PeerId)> {
        if self.clients.is_empty() || id.0 == 0 {
            Some((main, id))
        } else {
            Some((self.clients.get(id.0 - 1)?, PeerId(0)))
        }
    }

    fn flush_run(&self) -> bool {
        !self.clients.is_empty()
    }
}

fn available(lane: &Shared, peer: PeerId) -> bool {
    let addr = {
        let ep = lane.endpoint();
        if !ep
            .handshake_status(lane.now(), peer)
            .is_some_and(|s| s.has_session)
        {
            return false;
        }
        ep.peer_addr(peer)
    };
    let Some(PeerAddr::Https(remote)) = addr else {
        return false;
    };
    match &lane.https {
        Some(HttpsSide::Server(hub)) => hub.has_verified_connection(remote),
        Some(HttpsSide::Client(client)) => client.remote_addr() == Some(remote),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_only_uses_ready_members_and_keeps_the_replacement() {
        let mut routes = Distribution::new(Mode::Balanced, Vec::new());
        let mut packet = [0u8; 40];
        packet[0] = 0x60;
        packet[6] = 59; // IPv6, no next header.
        let matched = PeerId(0);
        assert_eq!(routes.select(&packet, matched), None);
        routes.ready = 2;
        assert_eq!(routes.select(&packet, matched), Some(PeerId(1)));
        routes.ready = 3;
        assert_eq!(routes.select(&packet, matched), Some(PeerId(1)));
        routes.ready = 1;
        assert_eq!(routes.select(&packet, matched), Some(PeerId(0)));
        routes.ready = 3;
        assert_eq!(routes.select(&packet, matched), Some(PeerId(0)));
        routes.ready = 0;
        assert_eq!(routes.select(&packet, matched), None);
    }
}
