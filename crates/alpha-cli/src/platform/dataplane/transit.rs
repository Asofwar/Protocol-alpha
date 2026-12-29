//! Separate initiator for the optional OpenWrt return path.
//!
//! Each server has its own handshake identity (SPEC §4, §6). Its sole
//! endpoint peer is 0. Only the routing table and LuCI see peers 0 and 1.

use std::net::SocketAddr;
use std::time::Duration;

use alpha_core::constants::DEAD_PEER_SECS;
use alpha_core::endpoint::{
    Action, Endpoint, EndpointConfig, EndpointRole, HandshakeStatus, PeerAddr, PeerConfig, PeerId,
};
use alpha_core::{PqPublicKey, Tai64n};
use rand_core::OsRng;

use super::{commit_item, RxBatch, RxItem, RxOutcome};
use crate::config::Config;
use crate::keys::{read_pq_private_key_file, read_private_key_file};

const LOCAL: PeerId = PeerId(0);
const SECONDARY: PeerId = PeerId(1);

// Preserve the config order expected by the LuCI status socket.
pub(super) fn sessions(
    first: &Endpoint,
    transit: Option<&Transit>,
    now: Duration,
) -> Vec<(HandshakeStatus, Option<PeerAddr>)> {
    std::iter::once(first)
        .chain(transit.map(|tr| &tr.endpoint))
        .flat_map(|ep| {
            (0..ep.peer_count())
                .map(PeerId)
                .filter_map(move |id| Some((ep.handshake_status(now, id)?, ep.peer_addr(id))))
        })
        .collect()
}

pub(in crate::platform) struct Transit {
    pub(super) endpoint: Endpoint,
    primary: PeerAddr,
    secondary: PeerAddr,
    last_received: Duration,
}

impl Transit {
    pub(in crate::platform) fn load(
        config: &Config,
        primary: &EndpointConfig,
        peers: &mut Vec<PeerConfig>,
        pq: &mut Vec<Option<PqPublicKey>>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        // The keys deliberately do not implement Clone. A rotation between
        // reads must fail startup rather than mix two router identities.
        let key = read_private_key_file(&config.interface.private_key_file)?;
        let mut second = EndpointConfig::new(EndpointRole::Initiator, key);
        second.local_pq = config
            .interface
            .pq_private_key_file
            .as_deref()
            .map(read_pq_private_key_file)
            .transpose()?;
        second.tun_mtu = primary.tun_mtu;
        second.padding_mode = primary.padding_mode;
        Ok(Self::split(primary, second, peers, pq)?)
    }

    fn split(
        first: &EndpointConfig,
        second: EndpointConfig,
        peers: &mut Vec<PeerConfig>,
        pq: &mut Vec<Option<PqPublicKey>>,
    ) -> Result<Self, &'static str> {
        let (Some(local_pq), Some(other_pq)) = (&first.local_pq, &second.local_pq) else {
            return Err("transit requires both local post-quantum identities");
        };
        let local = first.local_static.public_bytes();
        if first.role != EndpointRole::Initiator
            || local != second.local_static.public_bytes()
            || local_pq.public_key().as_bytes() != other_pq.public_key().as_bytes()
        {
            return Err("transit identity changed during startup");
        }
        let ([a, b], [Some(x), Some(y)]) = (peers.as_slice(), pq.as_slice()) else {
            return Err("transit requires two post-quantum peers");
        };
        let (
            Some(primary @ PeerAddr::Udp(SocketAddr::V4(addr))),
            Some(secondary @ PeerAddr::Udp(SocketAddr::V4(other))),
        ) = (a.endpoint, b.endpoint)
        else {
            return Err("transit requires two UDP/IPv4 addresses");
        };
        if addr.ip() != other.ip()
            || addr.port() == other.port()
            || b.keepalive_secs != Some(5)
            || a.psk.is_some()
            || b.psk.is_some()
            || a.public_key == b.public_key
            || [a.public_key, b.public_key].contains(&local)
            || x.as_bytes() == y.as_bytes()
            || [x.as_bytes(), y.as_bytes()].contains(&local_pq.public_key().as_bytes())
        {
            return Err("invalid transit peers or keepalive");
        }
        let mut endpoint = Endpoint::new(second, vec![peers.pop().ok_or("missing transit peer")?]);
        endpoint.set_peer_pq_public_key(LOCAL, pq.pop().ok_or("missing transit key")?);
        Ok(Self {
            endpoint,
            primary,
            secondary,
            last_received: Duration::ZERO,
        })
    }

    // The socket address selects the candidate, never the authorization.
    // A packet from any other source must not reach even the handshake path.
    pub(super) fn select<'a>(&'a self, first: &'a Endpoint, src: PeerAddr) -> Option<&'a Endpoint> {
        if src == self.secondary {
            Some(&self.endpoint)
        } else if src == self.primary {
            Some(first)
        } else {
            None
        }
    }

    pub(super) fn commit(
        &mut self,
        first: &mut Endpoint,
        now: Duration,
        wall: Tai64n,
        batch: &RxBatch,
        item: &RxItem,
    ) -> RxOutcome {
        if item.src == self.primary {
            return commit_item(first, now, wall, batch, item);
        }
        if item.src != self.secondary {
            return RxOutcome::Drop;
        }
        let mut outcome = commit_item(&mut self.endpoint, now, wall, batch, item);
        match &mut outcome {
            RxOutcome::Deliver(id) => {
                // An authenticated keepalive counts too. A replay never does.
                self.last_received = now;
                *id = SECONDARY;
            }
            RxOutcome::Slow(actions) => {
                for action in actions {
                    if let Action::DeliverIpPacket { peer_id, .. } = action {
                        self.last_received = now;
                        *peer_id = SECONDARY;
                    }
                }
            }
            RxOutcome::Drop => {}
        }
        outcome
    }

    /// Bring up both idle sessions without sending an IP probe. The primary
    /// keeps its ordinary timers. The secondary cannot rely on application
    /// traffic to notice a restart, since only replies may select it.
    pub(super) fn tick(
        &mut self,
        first: &mut Endpoint,
        now: Duration,
        wall: Tai64n,
        actions: &mut Vec<Action>,
    ) {
        actions.extend(self.endpoint.tick(now, wall, &mut OsRng));
        for (endpoint, addr, watch) in [
            (first, self.primary, false),
            (&mut self.endpoint, self.secondary, true),
        ] {
            let Some(status) = endpoint.handshake_status(now, LOCAL) else {
                continue;
            };
            if status.pending_attempts != 0 {
                continue;
            }
            if let Some(start) = status.session_started_at {
                let silent = now.saturating_sub(self.last_received.max(start));
                if !watch || silent < Duration::from_secs(DEAD_PEER_SECS) {
                    continue;
                }
            }
            actions.extend(endpoint.start_handshake_via(now, wall, LOCAL, addr, &mut OsRng));
        }
    }
}

#[cfg(test)]
mod tests;
