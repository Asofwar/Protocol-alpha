//! In-memory forwarding between two independent responders. Socket I/O and
//! queue waits happen only after releasing the session lock.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use alpha_core::{
    constants::DATA_PACKET_OVERHEAD, Action, Endpoint, PeerAddr, PeerId, PreparedSend, Tai64n,
    SEAL_HEADROOM,
};
use rand_core::OsRng;
use zeroize::Zeroize;

use super::policy::Policy;

/// Maximum datagrams handled under one session lock.
pub const BURST: usize = 32;
/// One datagram and its transport source.
pub type Frame = (SocketAddr, Vec<u8>);

/// Two authenticated sessions with one fixed forwarding policy.
pub struct Bridge {
    udp: Endpoint,
    https: Endpoint,
    policy: Policy,
}

/// Only the first `count` entries of the input batch are ready for `target`.
#[derive(Default)]
pub struct Output {
    /// Number of sealed datagrams at the start of the batch.
    pub count: usize,
    /// Transport destination for the sealed prefix.
    pub target: Option<PeerAddr>,
    /// HTTPS peer to refresh after authentication (SPEC §12.6).
    pub touched: Option<SocketAddr>,
    /// Protocol actions for the transport adapters, separate from the batch.
    pub control: Vec<Action>,
}

impl Bridge {
    /// Pair the validated responders without sharing any session state.
    pub fn new(udp: Endpoint, https: Endpoint, policy: Policy) -> Self {
        Self { udp, https, policy }
    }

    /// Advance both protocol clocks and return pending actions (SPEC §4).
    pub fn tick(&mut self, now: Duration, wall: Tai64n) -> Vec<Action> {
        let mut control = self.udp.tick(now, wall, &mut OsRng);
        control.extend(self.https.tick(now, wall, &mut OsRng));
        control
    }

    /// Return the next timer delay, limited to one second while idle.
    pub fn wake_after(&self, now: Duration) -> Duration {
        // A new handshake may schedule a deadline while both legs are idle.
        [self.udp.timer_deadline(now), self.https.timer_deadline(now)]
            .into_iter()
            .flatten()
            .map(|at| at.saturating_sub(now))
            .fold(Duration::from_secs(1), Duration::min)
    }

    /// Authenticate, authorize and reseal at most one burst (SPEC §§4–5).
    pub fn forward(
        &mut self,
        from_udp: bool,
        frames: &mut [Frame],
        now: Duration,
        wall: Tai64n,
    ) -> Output {
        let (source, target) = if from_udp {
            (&mut self.udp, &mut self.https)
        } else {
            (&mut self.https, &mut self.udp)
        };
        let mut output = Output::default();
        let mut kept = 0;
        let mut counters = [0; BURST];
        let mut previous = None;
        let mut run = 0;
        for index in 0..frames.len().min(BURST) {
            let (remote, data) = &mut frames[index];
            let src = if from_udp {
                PeerAddr::Udp(*remote)
            } else {
                PeerAddr::Https(*remote)
            };
            let Some(session) = source.data_target(now, src, data) else {
                // SPEC §6.5: handshakes, including v0.2 parts, stay on their
                // original leg. A valid Init produces a response.
                let actions = source.handle_datagram(now, wall, src, data, &mut OsRng);
                if !from_udp && !actions.is_empty() {
                    output.touched = Some(*remote);
                }
                output.control.extend(actions);
                continue;
            };
            let Ok((counter, ip)) = session.cipher.open_in_place(&session.header, data) else {
                continue; // open_in_place wiped the failed frame
            };
            // SPEC §5: only authenticated, non-replayed data may confirm or
            // move a session and refresh the HTTPS timeout (SPEC §12.6).
            if !source.commit_data(now, &session, counter, src, ip.is_empty()) {
                data.zeroize();
                continue;
            }
            if !from_udp {
                output.touched = Some(*remote);
            }
            if session.peer_id != PeerId(0)
                || ip.start != SEAL_HEADROOM
                || ip.is_empty()
                || !data
                    .get_mut(ip.clone())
                    .is_some_and(|packet| self.policy.forward(from_udp, packet))
            {
                data.zeroize();
                continue;
            }
            data.truncate(ip.end);
            frames.swap(kept, index);
            if from_udp {
                // SPEC §5: replay and roaming see arrival order. Only reorder
                // adjacent accepted messages from the same sender and session.
                if !previous.is_some_and(|(next, addr, cipher)| {
                    next == index && addr == src && Arc::ptr_eq(&cipher, &session.cipher)
                }) {
                    run = kept;
                }
                previous = Some((index + 1, src, session.cipher));
                counters[kept] = counter;
                // The common in-order path moves nothing. On inversion move
                // only frame handles, never copy or reallocate the plaintext.
                if run < kept && counter < counters[kept - 1] {
                    let pos = run + counters[run..kept].partition_point(|&n| n < counter);
                    counters[pos..=kept].rotate_right(1);
                    frames[pos..=kept].rotate_right(1);
                }
            }
            kept += 1;
        }

        if kept > 0 {
            let batch = &mut frames[..kept];
            let mut packets = [&[][..]; BURST];
            for (slot, (_, data)) in packets.iter_mut().zip(batch.iter()) {
                *slot = &data[SEAL_HEADROOM..];
            }
            // SPEC §4.5, §12.7: an unconfirmed or expired responder does
            // not queue data or initiate a connection.
            match target.prepare_send(now, wall, PeerId(0), &packets[..kept], &mut OsRng) {
                Ok(plan) => {
                    output.target = Some(plan.addr);
                    output.count = reseal(batch, plan);
                }
                Err(actions) => {
                    for (_, data) in batch {
                        data.zeroize();
                    }
                    output.control.extend(actions);
                }
            }
        }
        output
    }
}

// The IP payload starts at SEAL_HEADROOM on both legs. Reuse the received
// allocation unless different padding requires more space. Never reallocate
// a buffer containing plaintext: the old allocation would not be wiped.
fn reseal(frames: &mut [Frame], plan: PreparedSend) -> usize {
    let mut sent = 0;
    let mut slots = plan.slots.into_iter();
    for index in 0..frames.len() {
        let (_, data) = &mut frames[index];
        let Some((counter, padding)) = slots.next() else {
            data.zeroize();
            continue;
        };
        let packet = &data[SEAL_HEADROOM..];
        let sealed = if packet.len() + DATA_PACKET_OVERHEAD + padding <= data.capacity() {
            plan.cipher.seal_in_place(counter, data, padding).is_ok()
        } else {
            let mut other = Vec::new();
            let result = plan.cipher.seal(counter, packet, padding, &mut other);
            data.zeroize();
            *data = other;
            result.is_ok()
        };
        if sealed {
            frames.swap(sent, index);
            sent += 1;
        }
    }
    sent
}

#[cfg(test)]
pub(crate) mod tests;
