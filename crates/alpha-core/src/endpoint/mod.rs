//! Sans-IO protocol endpoint (`SPEC.md` v0.1.1, §4.5, §5, §6.5, §8).
//!
//! [`Endpoint`] performs no networking and reads no system clock. Callers feed
//! monotonic time (`now: Duration`), wall-clock time (`unix_now: Tai64n`), and
//! incoming events, and execute the returned [`Action`] list.

mod rate_limit;

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use rand_core::CryptoRngCore;

pub use crate::addr::PeerAddr;
use crate::constants::{
    DATA_PACKET_OVERHEAD, DEAD_PEER_SECS, DEFAULT_TUN_MTU, HANDSHAKE_CLOCK_SKEW_SECS,
    HANDSHAKE_RATE_LIMIT_PER_IP, HTTPS_FALLBACK_INIT_ATTEMPTS, KEEPALIVE_SECS,
    OLD_SESSION_GRACE_SECS, PASSIVE_KEEPALIVE_SECS, REJECT_AFTER_SECS, REKEY_AFTER_SECS,
    REKEY_ATTEMPT_TIME_SECS, REKEY_TIMEOUT_JITTER_MS, REKEY_TIMEOUT_SECS, X25519_KEY_LEN,
};
use crate::data::DATA_HEADER_LEN;
use crate::handshake::{
    respond, HandshakeResult, Initiator, PeerHandshakeState, StaticKeyPair, Tai64n,
};
use crate::obfs::{
    derive_obfs_key, unwrap_handshake, wrap_handshake, UnwrappedHandshake,
    MIN_WRAPPED_HANDSHAKE_LEN, MSG_TYPE_INIT, MSG_TYPE_RESP,
};
use crate::padding::{compute_padding_len, PaddingMode};
use crate::{AlphaError, ObfsKey, PresharedKey, RecvCipher, ReservedCounter, SendCipher, Session};

use rate_limit::HandshakeRateLimiter;

/// Default maximum number of outgoing IP packets queued during a handshake.
pub const DEFAULT_MAX_PENDING_QUEUE: usize = 1024;

/// Opaque identifier of a configured peer within an [`Endpoint`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PeerId(pub usize);

/// Endpoint role (`SPEC.md` §2, §6.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointRole {
    /// Initiator (client): accepts only `Resp` (`0x02`) handshake wrappers.
    Initiator,
    /// Responder (server): accepts only `Init` (`0x01`) handshake wrappers.
    Responder,
}

/// Configuration for an [`Endpoint`].
pub struct EndpointConfig {
    /// Role determining which handshake message type is accepted.
    pub role: EndpointRole,
    /// Local static X25519 key pair.
    pub local_static: StaticKeyPair,
    /// Tunnel MTU used to bound padded inner frames (`SPEC.md` §6.4).
    pub tun_mtu: u16,
    /// Padding mode for outgoing data and keepalive packets (`SPEC.md` §6.4).
    pub padding_mode: PaddingMode,
    /// Default keepalive interval in seconds (`SPEC.md` §5).
    pub keepalive_secs: u64,
    /// Maximum allowed clock skew for handshake timestamps (`SPEC.md` §4.4).
    pub clock_skew_secs: u64,
    /// Per-IP handshake rate limit (attempts/sec, burst = rate) (`SPEC.md` §8).
    pub rate_limit_per_sec: u32,
    /// Maximum queued IP packets per peer while awaiting a handshake.
    pub max_pending_queue: usize,
}

impl EndpointConfig {
    /// Creates a configuration with protocol defaults from `SPEC.md` §8.1.
    #[must_use]
    pub fn new(role: EndpointRole, local_static: StaticKeyPair) -> Self {
        Self {
            role,
            local_static,
            tun_mtu: DEFAULT_TUN_MTU,
            padding_mode: PaddingMode::default(),
            keepalive_secs: KEEPALIVE_SECS,
            clock_skew_secs: HANDSHAKE_CLOCK_SKEW_SECS,
            rate_limit_per_sec: HANDSHAKE_RATE_LIMIT_PER_IP,
            max_pending_queue: DEFAULT_MAX_PENDING_QUEUE,
        }
    }
}

/// Static configuration of a peer known to an [`Endpoint`].
pub struct PeerConfig {
    /// Peer's static X25519 public key.
    pub public_key: [u8; X25519_KEY_LEN],
    /// Optional 32-byte preshared key for post-quantum authentication.
    pub psk: Option<PresharedKey>,
    /// Initial remote address (typically set on clients, `SPEC.md` §12.5).
    pub endpoint: Option<PeerAddr>,
    /// Optional per-peer keepalive interval override in seconds.
    pub keepalive_secs: Option<u64>,
}

/// Output action produced by [`Endpoint`] event handlers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Send a datagram to `addr` over the transport `addr` names
    /// (`SPEC.md` §12.5).
    SendDatagram {
        /// Destination peer address.
        addr: PeerAddr,
        /// Ready-to-transmit obfuscated packet bytes.
        bytes: Vec<u8>,
    },
    /// Deliver a decrypted IP packet from `peer_id` to the TUN interface.
    DeliverIpPacket {
        /// Source peer.
        peer_id: PeerId,
        /// Decrypted IP packet payload.
        bytes: Vec<u8>,
    },
    /// Request the caller to invoke [`Endpoint::tick`] no later than `at`.
    ScheduleTick {
        /// Monotonic deadline.
        at: Duration,
    },
}

/// A batch of outgoing IP packets ready to be sealed outside the endpoint.
///
/// Produced by [`Endpoint::prepare_send`]. Each slot pairs a reserved send
/// counter with the padding length chosen for the packet at the same position
/// of the input batch. The caller seals each packet with
/// [`SendCipher::seal`] (possibly on another thread) and sends the result to
/// `addr`. Every reserved counter is used at most once, so nonces never
/// repeat (`SPEC.md` §5).
pub struct PreparedSend {
    /// Destination address of the peer.
    pub addr: PeerAddr,
    /// Stateless send half of the current session.
    pub cipher: Arc<SendCipher>,
    /// `(counter, padding_len)` for each input packet, in input order.
    pub slots: Vec<(ReservedCounter, usize)>,
}

/// Where an incoming data packet should be opened, found by
/// [`Endpoint::data_target`] without changing any endpoint state.
#[derive(Clone)]
pub struct DataTarget {
    /// Peer that owns the matching session.
    pub peer_id: PeerId,
    /// Local index of the matching session.
    pub local_index: u32,
    /// Stateless receive half of the matching session.
    pub cipher: Arc<RecvCipher>,
    /// Unmasked header of the packet this target was found for, to pass to
    /// [`RecvCipher::open_with_header`]. Not authenticated yet.
    pub header: [u8; DATA_HEADER_LEN],
}

struct SessionSlot {
    session: Session,
    created_at: Duration,
    promoted_at: Duration,
    last_sent: Duration,
    last_received: Duration,
}

impl SessionSlot {
    fn is_expired(&self, now: Duration) -> bool {
        now.saturating_sub(self.created_at) >= Duration::from_secs(REJECT_AFTER_SECS)
    }

    fn is_grace_expired(&self, now: Duration) -> bool {
        self.is_expired(now)
            || now.saturating_sub(self.promoted_at) >= Duration::from_secs(OLD_SESSION_GRACE_SECS)
    }

    fn needs_rekey(&self, now: Duration) -> bool {
        self.session.needs_rekey()
            || now.saturating_sub(self.created_at) >= Duration::from_secs(REKEY_AFTER_SECS)
    }
}

struct PendingHandshake {
    state: Initiator,
    started_at: Duration,
    next_retry_at: Duration,
    /// Init messages sent for this handshake so far (first try included).
    attempts: u32,
    /// Where Init goes when it is not the peer's current address: a probe
    /// of another transport (`SPEC.md` §12.8).
    via: Option<PeerAddr>,
}

/// Handshake state of one peer, for choosing a transport (`SPEC.md` §12.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeStatus {
    /// A confirmed session exists for sending data.
    pub has_session: bool,
    /// Init messages sent by the handshake in progress (0 if none).
    pub pending_attempts: u32,
    /// Destination of the handshake in progress when it probes an address
    /// other than the peer's current one.
    pub pending_via: Option<PeerAddr>,
}

struct Peer {
    public_key: [u8; X25519_KEY_LEN],
    psk: Option<PresharedKey>,
    addr: Option<PeerAddr>,
    keepalive_secs: u64,
    last_timestamp: Option<Tai64n>,
    current: Option<SessionSlot>,
    previous: Option<SessionSlot>,
    /// Responder-side session awaiting the first valid data packet from initiator
    /// (`SPEC.md` §4.5).
    unconfirmed: Option<SessionSlot>,
    pending_handshake: Option<PendingHandshake>,
    pending_queue: VecDeque<Vec<u8>>,
    /// Time of the first data packet (not keepalive) sent since the last
    /// valid packet received; the dead peer timer (`SPEC.md` §5).
    unanswered_sent_at: Option<Duration>,
    /// Time of the first data packet (not keepalive) received since the
    /// last data packet or keepalive sent; the passive keepalive timer
    /// (`SPEC.md` §5).
    unanswered_received_at: Option<Duration>,
}

impl Peer {
    /// Drops this peer's sessions that are past their lifetime (`SPEC.md`
    /// §4.5, §5). The per-packet paths call this for the one peer they
    /// touch; [`Endpoint::tick`] sweeps every peer.
    fn expire_sessions(&mut self, now: Duration) {
        if self.current.as_ref().is_some_and(|s| s.is_expired(now)) {
            self.current = None;
        }
        if self
            .previous
            .as_ref()
            .is_some_and(|s| s.is_grace_expired(now))
        {
            self.previous = None;
        }
        if self.unconfirmed.as_ref().is_some_and(|s| s.is_expired(now)) {
            self.unconfirmed = None;
        }
    }

    /// Records a data packet (or keepalive, `is_data = false`) sent to the
    /// peer: stops the passive keepalive timer and, for data, starts the
    /// dead peer timer unless it already runs (`SPEC.md` §5).
    fn note_sent(&mut self, now: Duration, is_data: bool) {
        self.unanswered_received_at = None;
        if is_data && self.unanswered_sent_at.is_none() {
            self.unanswered_sent_at = Some(now);
        }
    }

    /// Records a valid packet received from the peer (a data packet that
    /// passed AEAD and the replay window, or a valid Resp): stops the dead
    /// peer timer and, for data, starts the passive keepalive timer unless
    /// it already runs (`SPEC.md` §5).
    fn note_received(&mut self, now: Duration, is_data: bool) {
        self.unanswered_sent_at = None;
        if is_data && self.unanswered_received_at.is_none() {
            self.unanswered_received_at = Some(now);
        }
    }
}

/// Sans-IO Protocol Alpha endpoint managing peers, sessions, timers, and
/// incoming packet dispatch (`SPEC.md` §4.5, §5, §6.5, §8).
pub struct Endpoint {
    role: EndpointRole,
    local_static: StaticKeyPair,
    obfs_key: ObfsKey,
    tun_mtu: u16,
    padding_mode: PaddingMode,
    clock_skew_secs: u64,
    max_pending_queue: usize,
    peers: Vec<Peer>,
    by_pubkey: HashMap<[u8; X25519_KEY_LEN], PeerId>,
    by_addr: HashMap<PeerAddr, Vec<PeerId>>,
    rate_limiter: HandshakeRateLimiter,
}

impl Endpoint {
    /// Creates a new endpoint with the given configuration and peer list.
    ///
    /// For [`EndpointRole::Initiator`], `obfs_key` is derived from the first
    /// peer's static public key (the server). For [`EndpointRole::Responder`],
    /// `obfs_key` is derived from `local_static`.
    #[must_use]
    pub fn new(config: EndpointConfig, peer_configs: Vec<PeerConfig>) -> Self {
        let obfs_key = match config.role {
            EndpointRole::Responder => derive_obfs_key(&config.local_static.public_bytes()),
            EndpointRole::Initiator => peer_configs
                .first()
                .map(|p| derive_obfs_key(&p.public_key))
                .unwrap_or_else(|| derive_obfs_key(&config.local_static.public_bytes())),
        };

        let mut peers = Vec::with_capacity(peer_configs.len());
        let mut by_pubkey = HashMap::with_capacity(peer_configs.len());
        let mut by_addr: HashMap<PeerAddr, Vec<PeerId>> = HashMap::new();

        for (idx, pc) in peer_configs.into_iter().enumerate() {
            let id = PeerId(idx);
            by_pubkey.insert(pc.public_key, id);
            if let Some(addr) = pc.endpoint {
                by_addr.entry(addr).or_default().push(id);
            }
            peers.push(Peer {
                public_key: pc.public_key,
                psk: pc.psk,
                addr: pc.endpoint,
                keepalive_secs: pc.keepalive_secs.unwrap_or(config.keepalive_secs),
                last_timestamp: None,
                current: None,
                previous: None,
                unconfirmed: None,
                pending_handshake: None,
                pending_queue: VecDeque::new(),
                unanswered_sent_at: None,
                unanswered_received_at: None,
            });
        }

        Self {
            role: config.role,
            local_static: config.local_static,
            obfs_key,
            tun_mtu: config.tun_mtu,
            padding_mode: config.padding_mode,
            clock_skew_secs: config.clock_skew_secs,
            max_pending_queue: config.max_pending_queue,
            peers,
            by_pubkey,
            by_addr,
            rate_limiter: HandshakeRateLimiter::new(config.rate_limit_per_sec),
        }
    }

    /// Returns the number of configured peers.
    #[must_use]
    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// Returns the current known address of `peer_id`, if any (`SPEC.md` §12.5).
    #[must_use]
    pub fn peer_addr(&self, peer_id: PeerId) -> Option<PeerAddr> {
        self.peers.get(peer_id.0).and_then(|p| p.addr)
    }

    /// Returns the handshake state of `peer_id`, or `None` for an unknown
    /// peer. The client uses it to fall back from UDP to HTTPS after
    /// unanswered Init messages (`SPEC.md` §12.8).
    #[must_use]
    pub fn handshake_status(&self, now: Duration, peer_id: PeerId) -> Option<HandshakeStatus> {
        let peer = self.peers.get(peer_id.0)?;
        Some(HandshakeStatus {
            has_session: peer.current.as_ref().is_some_and(|s| !s.is_expired(now)),
            pending_attempts: peer.pending_handshake.as_ref().map_or(0, |ph| ph.attempts),
            pending_via: peer.pending_handshake.as_ref().and_then(|ph| ph.via),
        })
    }

    /// Moves `peer_id` to `addr` for everything sent from now on, as when
    /// the client switches transport (`SPEC.md` §12.8). Sessions are not
    /// touched: the caller starts a new handshake on the new transport.
    pub fn set_peer_addr(&mut self, peer_id: PeerId, addr: PeerAddr) {
        if peer_id.0 < self.peers.len() {
            self.update_peer_addr(peer_id, addr);
        }
    }

    /// Starts a new handshake with `peer_id` whose Init messages go to `via`
    /// instead of the peer's current address, replacing any handshake in
    /// progress. Data keeps flowing to the current address until a valid
    /// Resp arrives; the Resp then moves the peer to the address it came
    /// from, as any Resp does. Used to probe UDP while the tunnel runs over
    /// HTTPS (`SPEC.md` §12.8).
    ///
    /// When `via` differs from the current address the probe gives up after
    /// `HTTPS_FALLBACK_INIT_ATTEMPTS` unanswered Init messages, so it never
    /// holds back a rekey on the working transport for long.
    pub fn start_handshake_via(
        &mut self,
        now: Duration,
        unix_now: Tai64n,
        peer_id: PeerId,
        via: PeerAddr,
        rng: &mut impl CryptoRngCore,
    ) -> Vec<Action> {
        let mut actions = Vec::new();
        let Some(peer) = self.peers.get_mut(peer_id.0) else {
            return actions;
        };
        peer.pending_handshake = None;
        let via = (peer.addr != Some(via)).then_some(via);
        self.send_init(peer_id, now, now, 0, via, unix_now, rng, &mut actions);
        self.push_next_tick(now, &mut actions);
        actions
    }

    /// Processes an incoming datagram from `src_addr` strictly according to
    /// `SPEC.md` §6.5. `src_addr` carries the transport it arrived on
    /// (`SPEC.md` §12.5).
    ///
    /// Invalid packets, replays, and probes are dropped silently with zero
    /// `SendDatagram` actions (`SPEC.md` §6.6).
    pub fn handle_datagram(
        &mut self,
        now: Duration,
        unix_now: Tai64n,
        src_addr: PeerAddr,
        bytes: &[u8],
        rng: &mut impl CryptoRngCore,
    ) -> Vec<Action> {
        let mut actions = Vec::new();
        self.expire_sessions(now);

        if bytes.len() >= DATA_PACKET_OVERHEAD {
            // Step 1: Try peers already associated with `src_addr`.
            if let Some(peer_ids) = self.by_addr.get(&src_addr).cloned() {
                for peer_id in peer_ids {
                    if let Some(delivered) =
                        self.try_decrypt_for_peer(peer_id, now, src_addr, bytes)
                    {
                        if let Some(payload) = delivered {
                            actions.push(Action::DeliverIpPacket {
                                peer_id,
                                bytes: payload,
                            });
                        }
                        self.push_next_tick(now, &mut actions);
                        return actions;
                    }
                }
            }

            // Step 2: Roaming linear scan using `receiver_index` unmasking before AEAD
            // (`SPEC.md` §6.5, §9 #4).
            for idx in 0..self.peers.len() {
                let peer_id = PeerId(idx);
                if self.peer_matches_index(peer_id, bytes) {
                    if let Some(delivered) =
                        self.try_decrypt_for_peer(peer_id, now, src_addr, bytes)
                    {
                        if let Some(payload) = delivered {
                            actions.push(Action::DeliverIpPacket {
                                peer_id,
                                bytes: payload,
                            });
                        }
                        self.push_next_tick(now, &mut actions);
                        return actions;
                    }
                }
            }
        }

        // Step 3: Handshake wrapper (`SPEC.md` §6.5).
        if bytes.len() >= MIN_WRAPPED_HANDSHAKE_LEN {
            if let Ok(unwrapped) = unwrap_handshake(&self.obfs_key, bytes) {
                match (self.role, unwrapped) {
                    (EndpointRole::Responder, UnwrappedHandshake::Init(init_msg)) => {
                        // Rate limit checked AFTER unwrap and BEFORE X25519/ML-KEM (`SPEC.md` §6.5, §8),
                        // keyed by IP address regardless of transport (`SPEC.md` §12.5).
                        if self.rate_limiter.allow(src_addr.ip(), now) {
                            self.handle_init(
                                now,
                                unix_now,
                                src_addr,
                                init_msg.as_slice(),
                                rng,
                                &mut actions,
                            );
                        }
                    }
                    (EndpointRole::Initiator, UnwrappedHandshake::Resp(resp_msg)) => {
                        self.handle_resp(now, src_addr, resp_msg.as_slice(), rng, &mut actions);
                    }
                    (
                        _,
                        UnwrappedHandshake::Init2Part { .. } | UnwrappedHandshake::Resp2Part { .. },
                    ) => {
                        // Handshake v0.2 parts are handled in T-18.3.
                    }
                    _ => {
                        // Wrong message type for this role: silently drop.
                    }
                }
            }
        }

        // Step 4: Silently drop everything else.
        actions
    }

    /// Queues or encrypts an outgoing IP packet destined for `peer_id`.
    ///
    /// Initiates a handshake if no valid session exists, and triggers a
    /// background rekey when `REKEY_AFTER_SECS` or `RekeyRequired` is hit.
    pub fn send_ip_packet(
        &mut self,
        now: Duration,
        unix_now: Tai64n,
        peer_id: PeerId,
        ip_packet: &[u8],
        rng: &mut impl CryptoRngCore,
    ) -> Vec<Action> {
        let mut actions = Vec::new();
        self.expire_sessions(now);

        let Some(peer) = self.peers.get(peer_id.0) else {
            return actions;
        };
        if peer.addr.is_none() {
            return actions;
        }

        let needs_rekey = peer
            .current
            .as_ref()
            .is_some_and(|slot| slot.needs_rekey(now));
        let has_current = peer.current.is_some();

        if has_current {
            if let Some(action) = self.encrypt_for_peer(peer_id, now, ip_packet, rng) {
                actions.push(action);
                if needs_rekey && self.role == EndpointRole::Initiator {
                    self.maybe_start_handshake(peer_id, now, unix_now, rng, &mut actions);
                }
                self.push_next_tick(now, &mut actions);
                return actions;
            }
            // RekeyRequired hit on the current session: drop it and start fresh handshake.
            if let Some(p) = self.peers.get_mut(peer_id.0) {
                p.previous = p.current.take();
            }
        }

        // No usable session yet: queue packet (bounded) and initiate handshake on client.
        if let Some(p) = self.peers.get_mut(peer_id.0) {
            if p.pending_queue.len() >= self.max_pending_queue {
                let _ = p.pending_queue.pop_front();
            }
            p.pending_queue.push_back(ip_packet.to_vec());
        }
        if self.role == EndpointRole::Initiator {
            self.maybe_start_handshake(peer_id, now, unix_now, rng, &mut actions);
        }
        self.push_next_tick(now, &mut actions);
        actions
    }

    /// Prepares a batch of outgoing IP packets for `peer_id`.
    ///
    /// Fast path: when the peer has an address and a current session that is
    /// neither expired nor due for rekey, reserves one send counter per packet,
    /// picks padding for each packet and returns them with the session's send
    /// cipher, so sealing can happen without the endpoint.
    ///
    /// Otherwise returns `Err` with the actions that calling
    /// [`Endpoint::send_ip_packet`] for each packet in order would produce
    /// (queueing, handshake initiation, rekey).
    pub fn prepare_send(
        &mut self,
        now: Duration,
        unix_now: Tai64n,
        peer_id: PeerId,
        packets: &[&[u8]],
        rng: &mut impl CryptoRngCore,
    ) -> Result<PreparedSend, Vec<Action>> {
        // Only this peer: a sweep over every peer per batch would make the
        // send path O(peers) on a busy server. `tick` sweeps the rest.
        if let Some(peer) = self.peers.get_mut(peer_id.0) {
            peer.expire_sessions(now);
        }
        if let Some(prepared) = self.try_prepare_fast(now, peer_id, packets, rng) {
            return Ok(prepared);
        }
        let mut actions = Vec::new();
        for packet in packets {
            actions.extend(self.send_ip_packet(now, unix_now, peer_id, packet, rng));
        }
        Err(actions)
    }

    fn try_prepare_fast(
        &mut self,
        now: Duration,
        peer_id: PeerId,
        packets: &[&[u8]],
        rng: &mut impl CryptoRngCore,
    ) -> Option<PreparedSend> {
        let padding_mode = self.padding_mode;
        let tun_mtu = self.tun_mtu;
        let peer = self.peers.get_mut(peer_id.0)?;
        let addr = peer.addr?;
        let slot = peer.current.as_mut()?;
        if slot.is_expired(now) || slot.needs_rekey(now) {
            return None;
        }
        // Padding is chosen before reserving counters, so a padding error
        // leaves the counter untouched and the whole batch takes the slow path.
        let mut paddings = Vec::with_capacity(packets.len());
        for packet in packets {
            paddings.push(compute_padding_len(packet.len(), padding_mode, tun_mtu, rng).ok()?);
        }
        let reservation = slot.session.reserve_send_counters(packets.len()).ok()?;
        let cipher = slot.session.send_cipher();
        if !packets.is_empty() {
            slot.last_sent = now;
            peer.note_sent(now, true);
        }
        Some(PreparedSend {
            addr,
            cipher,
            slots: reservation.zip(paddings).collect(),
        })
    }

    /// Finds the session that should open an incoming data packet from `src`,
    /// without changing any state (`SPEC.md` §6.5).
    ///
    /// Peers associated with `src` are tried first, then all peers (roaming).
    /// Only the masked `receiver_index` is checked here; the caller must open
    /// the packet with `cipher` and then call [`Endpoint::commit_data`].
    /// Returns `None` when no session matches; the packet may then be a
    /// handshake message for [`Endpoint::handle_datagram`].
    #[must_use]
    pub fn data_target(&self, now: Duration, src: PeerAddr, packet: &[u8]) -> Option<DataTarget> {
        if packet.len() < DATA_PACKET_OVERHEAD {
            return None;
        }
        let check = |peer_id: PeerId| -> Option<DataTarget> {
            let peer = self.peers.get(peer_id.0)?;
            let current = peer.current.as_ref().filter(|s| !s.is_expired(now));
            let previous = peer.previous.as_ref().filter(|s| !s.is_grace_expired(now));
            let unconfirmed = peer.unconfirmed.as_ref().filter(|s| !s.is_expired(now));
            [current, previous, unconfirmed]
                .into_iter()
                .flatten()
                .find_map(|s| {
                    let cipher = s.session.recv_cipher();
                    let header = cipher.unmasked_header(packet)?;
                    Some(DataTarget {
                        peer_id,
                        local_index: s.session.local_index(),
                        cipher,
                        header,
                    })
                })
        };
        if let Some(peer_ids) = self.by_addr.get(&src) {
            if let Some(target) = peer_ids.iter().find_map(|&id| check(id)) {
                return Some(target);
            }
        }
        (0..self.peers.len()).find_map(|idx| check(PeerId(idx)))
    }

    /// Commits a data packet that was successfully opened with
    /// `target.cipher`: updates the replay window, receive time, unconfirmed
    /// session promotion, the dead peer and passive keepalive timers and the
    /// peer address (`SPEC.md` §4.5, §5, §6.5).
    ///
    /// `keepalive` is `true` when the opened inner frame carried no IP
    /// packet (`len = 0`, `SPEC.md` §5).
    ///
    /// Must be called only after AEAD succeeded. Returns `false` and changes
    /// nothing when the session is gone or `counter` is a replay; the packet
    /// must then be dropped.
    pub fn commit_data(
        &mut self,
        now: Duration,
        target: &DataTarget,
        counter: u64,
        src: PeerAddr,
        keepalive: bool,
    ) -> bool {
        let Some(peer) = self.peers.get_mut(target.peer_id.0) else {
            return false;
        };
        // Only the target peer: this runs for every received packet, and a
        // sweep over all peers would make it O(peers). `tick` sweeps the rest.
        peer.expire_sessions(now);
        let is_target = |slot: &Option<SessionSlot>| {
            slot.as_ref()
                .is_some_and(|s| s.session.opens_with(&target.cipher))
        };
        let established = if is_target(&peer.current) {
            peer.current.as_mut()
        } else if is_target(&peer.previous) {
            peer.previous.as_mut()
        } else {
            None
        };
        if let Some(slot) = established {
            if slot.session.commit_received(counter).is_err() {
                return false;
            }
            slot.last_received = now;
        } else if is_target(&peer.unconfirmed) {
            let Some(slot) = peer.unconfirmed.as_mut() else {
                return false;
            };
            if slot.session.commit_received(counter).is_err() {
                return false;
            }
            slot.last_received = now;
            slot.promoted_at = now;
            let confirmed = peer.unconfirmed.take();
            let mut old = peer.current.take();
            if let Some(prev) = &mut old {
                prev.promoted_at = now;
            }
            peer.previous = old;
            peer.current = confirmed;
        } else {
            return false;
        }
        peer.note_received(now, !keepalive);
        self.update_peer_addr(target.peer_id, src);
        true
    }

    /// Advances timers: expires old sessions, retries pending handshakes,
    /// starts a handshake when the peer looks dead, and emits keepalives
    /// (`SPEC.md` §4.5, §5).
    pub fn tick(
        &mut self,
        now: Duration,
        unix_now: Tai64n,
        rng: &mut impl CryptoRngCore,
    ) -> Vec<Action> {
        let mut actions = Vec::new();
        self.expire_sessions(now);
        self.rate_limiter.prune(now);

        for idx in 0..self.peers.len() {
            let peer_id = PeerId(idx);
            let retry_action = {
                let peer = &self.peers[idx];
                match &peer.pending_handshake {
                    Some(ph) if now >= ph.next_retry_at => {
                        let elapsed = now.saturating_sub(ph.started_at);
                        let probe_done =
                            ph.via.is_some() && ph.attempts >= HTTPS_FALLBACK_INIT_ATTEMPTS;
                        if probe_done || elapsed >= Duration::from_secs(REKEY_ATTEMPT_TIME_SECS) {
                            Some(false) // give up until new data arrives
                        } else {
                            Some(true) // retry with fresh ephemerals
                        }
                    }
                    _ => None,
                }
            };

            match retry_action {
                Some(false) => {
                    self.peers[idx].pending_handshake = None;
                }
                Some(true) => {
                    let (started_at, attempts, via) = self.peers[idx]
                        .pending_handshake
                        .as_ref()
                        .map_or((now, 0, None), |ph| (ph.started_at, ph.attempts, ph.via));
                    self.send_init(
                        peer_id,
                        now,
                        started_at,
                        attempts,
                        via,
                        unix_now,
                        rng,
                        &mut actions,
                    );
                }
                None => {}
            }

            // Dead peer: data sent and nothing valid received for
            // DEAD_PEER_SECS. The timer fires once; the next data packet
            // sent starts it again. Initiator only, and never over a
            // handshake in progress (`SPEC.md` §5).
            let dead_peer = self.peers[idx]
                .unanswered_sent_at
                .is_some_and(|at| now >= at + Duration::from_secs(DEAD_PEER_SECS));
            if dead_peer {
                self.peers[idx].unanswered_sent_at = None;
                if self.role == EndpointRole::Initiator {
                    self.maybe_start_handshake(peer_id, now, unix_now, rng, &mut actions);
                }
            }

            // Proactive rekey on initiator even when idle (keepalive-only session, `SPEC.md` §5).
            if self.role == EndpointRole::Initiator {
                let needs_rekey = self.peers[idx]
                    .current
                    .as_ref()
                    .is_some_and(|slot| slot.needs_rekey(now));
                if needs_rekey {
                    self.maybe_start_handshake(peer_id, now, unix_now, rng, &mut actions);
                }
            }

            // Passive keepalive: data received and nothing sent for
            // PASSIVE_KEEPALIVE_SECS, whatever the keepalive setting
            // (`SPEC.md` §5). The timer fires once even if no session can
            // carry the keepalive.
            let passive_due = self.peers[idx]
                .unanswered_received_at
                .is_some_and(|at| now >= at + Duration::from_secs(PASSIVE_KEEPALIVE_SECS));
            if passive_due {
                self.peers[idx].unanswered_received_at = None;
                if let Some(action) = self.encrypt_for_peer(peer_id, now, &[], rng) {
                    actions.push(action);
                }
            }

            // Keepalive for active confirmed sessions when idle.
            let should_keepalive = {
                let peer = &self.peers[idx];
                peer.addr.is_some()
                    && peer.keepalive_secs > 0
                    && peer.current.as_ref().is_some_and(|slot| {
                        now.saturating_sub(slot.last_sent)
                            >= Duration::from_secs(peer.keepalive_secs)
                    })
            };
            if should_keepalive {
                if let Some(action) = self.encrypt_for_peer(peer_id, now, &[], rng) {
                    actions.push(action);
                }
            }
        }

        self.push_next_tick(now, &mut actions);
        actions
    }

    fn handle_init(
        &mut self,
        now: Duration,
        unix_now: Tai64n,
        src_addr: PeerAddr,
        init_bytes: &[u8],
        rng: &mut impl CryptoRngCore,
        actions: &mut Vec<Action>,
    ) {
        let local_index = self.next_unique_index(rng);
        let by_pubkey = &self.by_pubkey;
        let peers = &self.peers;

        let Ok((resp_msg, result, accepted_ts)) = respond(
            &self.local_static,
            init_bytes,
            local_index,
            unix_now,
            self.clock_skew_secs,
            &mut *rng,
            |pub_key| {
                let &peer_id = by_pubkey.get(pub_key)?;
                let peer = peers.get(peer_id.0)?;
                Some(PeerHandshakeState {
                    psk: peer
                        .psk
                        .as_ref()
                        .map(|p| PresharedKey::from_bytes(*p.as_bytes())),
                    last_timestamp: peer.last_timestamp,
                    // Peers with ML-KEM keys are wired up in T-18.3 (`SPEC.md` §4.7.4).
                    pq_public_key: None,
                })
            },
        ) else {
            return;
        };

        let Some(&peer_id) = self.by_pubkey.get(&result.peer_static_pub) else {
            return;
        };

        let Ok(wrapped_resp) = wrap_handshake(&self.obfs_key, MSG_TYPE_RESP, &resp_msg, rng) else {
            return;
        };

        // Commit timestamp and unconfirmed session only after Resp is built (`SPEC.md` §4.4–4.5).
        let peer = &mut self.peers[peer_id.0];
        peer.last_timestamp = Some(accepted_ts);
        peer.unconfirmed = Some(SessionSlot {
            session: result.into_responder_session(),
            created_at: now,
            promoted_at: now,
            last_sent: now,
            last_received: now,
        });

        actions.push(Action::SendDatagram {
            addr: src_addr,
            bytes: wrapped_resp,
        });
    }

    fn handle_resp(
        &mut self,
        now: Duration,
        src_addr: PeerAddr,
        resp_bytes: &[u8],
        rng: &mut impl CryptoRngCore,
        actions: &mut Vec<Action>,
    ) {
        let mut matched: Option<(PeerId, HandshakeResult)> = None;

        for (idx, peer) in self.peers.iter().enumerate() {
            let Some(pending) = &peer.pending_handshake else {
                continue;
            };
            // `try_complete` never mutates or destroys `pending` on failure (`CLAUDE.md` §6.9).
            if let Ok(result) = pending.state.try_complete(&self.local_static, resp_bytes) {
                matched = Some((PeerId(idx), result));
                break;
            }
        }

        let Some((peer_id, result)) = matched else {
            return;
        };

        // Promote new session and update peer address.
        let slot = SessionSlot {
            session: result.into_initiator_session(),
            created_at: now,
            promoted_at: now,
            last_sent: now,
            last_received: now,
        };
        let queued: Vec<Vec<u8>> = {
            let peer = &mut self.peers[peer_id.0];
            peer.pending_handshake = None;
            // A valid Resp is a valid packet received (`SPEC.md` §5).
            peer.note_received(now, false);
            let mut old = peer.current.replace(slot);
            if let Some(prev) = &mut old {
                prev.promoted_at = now;
            }
            peer.previous = old;
            peer.pending_queue.drain(..).collect()
        };
        self.update_peer_addr(peer_id, src_addr);

        // Flush queued packets, or send immediate keepalive to confirm key (`SPEC.md` §4.5).
        if queued.is_empty() {
            if let Some(action) = self.encrypt_for_peer(peer_id, now, &[], rng) {
                actions.push(action);
            }
        } else {
            for pkt in queued {
                if let Some(action) = self.encrypt_for_peer(peer_id, now, &pkt, rng) {
                    actions.push(action);
                }
            }
        }
        self.push_next_tick(now, actions);
    }

    fn peer_matches_index(&self, peer_id: PeerId, packet: &[u8]) -> bool {
        let peer = &self.peers[peer_id.0];
        peer.current
            .as_ref()
            .is_some_and(|s| s.session.matches_receiver_index(packet))
            || peer
                .previous
                .as_ref()
                .is_some_and(|s| s.session.matches_receiver_index(packet))
            || peer
                .unconfirmed
                .as_ref()
                .is_some_and(|s| s.session.matches_receiver_index(packet))
    }

    /// Attempts decryption on `current`, `previous`, then `unconfirmed`.
    /// Returns `Some(Some(ip_bytes))` for data, `Some(None)` for keepalive, or `None` if rejected.
    fn try_decrypt_for_peer(
        &mut self,
        peer_id: PeerId,
        now: Duration,
        src_addr: PeerAddr,
        packet: &[u8],
    ) -> Option<Option<Vec<u8>>> {
        let mut plain = Vec::new();
        let accepted = {
            let peer = &mut self.peers[peer_id.0];
            if let Some(slot) = &mut peer.current {
                if !slot.is_expired(now) && slot.session.decrypt_packet(packet, &mut plain).is_ok()
                {
                    slot.last_received = now;
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        if accepted {
            return Some(self.accept_data(peer_id, now, src_addr, plain));
        }

        let accepted_prev = {
            let peer = &mut self.peers[peer_id.0];
            if let Some(slot) = &mut peer.previous {
                if !slot.is_expired(now) && slot.session.decrypt_packet(packet, &mut plain).is_ok()
                {
                    slot.last_received = now;
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        if accepted_prev {
            return Some(self.accept_data(peer_id, now, src_addr, plain));
        }

        let accepted_unconfirmed = {
            let peer = &mut self.peers[peer_id.0];
            if let Some(slot) = &mut peer.unconfirmed {
                if !slot.is_expired(now) && slot.session.decrypt_packet(packet, &mut plain).is_ok()
                {
                    slot.last_received = now;
                    slot.promoted_at = now;
                    let confirmed = peer.unconfirmed.take();
                    let mut old = peer.current.take();
                    if let Some(prev) = &mut old {
                        prev.promoted_at = now;
                    }
                    peer.previous = old;
                    peer.current = confirmed;
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        if accepted_unconfirmed {
            return Some(self.accept_data(peer_id, now, src_addr, plain));
        }

        None
    }

    /// Bookkeeping after a data packet passed AEAD and the replay window:
    /// timers (`SPEC.md` §5) and roaming. Returns the IP packet, or `None`
    /// for a keepalive.
    fn accept_data(
        &mut self,
        peer_id: PeerId,
        now: Duration,
        src_addr: PeerAddr,
        plain: Vec<u8>,
    ) -> Option<Vec<u8>> {
        let is_data = !plain.is_empty();
        self.peers[peer_id.0].note_received(now, is_data);
        self.update_peer_addr(peer_id, src_addr);
        is_data.then_some(plain)
    }

    fn encrypt_for_peer(
        &mut self,
        peer_id: PeerId,
        now: Duration,
        ip_packet: &[u8],
        rng: &mut impl CryptoRngCore,
    ) -> Option<Action> {
        let peer = &mut self.peers[peer_id.0];
        let addr = peer.addr?;
        let slot = peer.current.as_mut()?;
        if slot.is_expired(now) {
            return None;
        }

        let pad_len =
            compute_padding_len(ip_packet.len(), self.padding_mode, self.tun_mtu, rng).ok()?;
        let mut out = Vec::new();
        match slot.session.encrypt_packet(ip_packet, pad_len, &mut out) {
            Ok(_) => slot.last_sent = now,
            Err(AlphaError::RekeyRequired) => return None,
            Err(_) => return None,
        }
        peer.note_sent(now, !ip_packet.is_empty());
        Some(Action::SendDatagram { addr, bytes: out })
    }

    fn maybe_start_handshake(
        &mut self,
        peer_id: PeerId,
        now: Duration,
        unix_now: Tai64n,
        rng: &mut impl CryptoRngCore,
        actions: &mut Vec<Action>,
    ) {
        if self.peers[peer_id.0].pending_handshake.is_some() {
            return;
        }
        self.send_init(peer_id, now, now, 0, None, unix_now, rng, actions);
    }

    /// Sends a fresh Init; `attempts` counts the earlier Init messages of
    /// the same handshake, `via` overrides the destination (`SPEC.md` §12.8).
    #[allow(clippy::too_many_arguments)]
    fn send_init(
        &mut self,
        peer_id: PeerId,
        now: Duration,
        started_at: Duration,
        attempts: u32,
        via: Option<PeerAddr>,
        unix_now: Tai64n,
        rng: &mut impl CryptoRngCore,
        actions: &mut Vec<Action>,
    ) {
        let Some(addr) = via.or(self.peers[peer_id.0].addr) else {
            return;
        };
        let local_index = self.next_unique_index(rng);
        let peer = &self.peers[peer_id.0];
        let psk = peer
            .psk
            .as_ref()
            .map(|p| PresharedKey::from_bytes(*p.as_bytes()));
        let Ok((init_state, init_msg)) = Initiator::initiate(
            &self.local_static,
            peer.public_key,
            psk,
            local_index,
            unix_now,
            &mut *rng,
        ) else {
            return;
        };

        let Ok(wrapped_init) = wrap_handshake(&self.obfs_key, MSG_TYPE_INIT, &init_msg, rng) else {
            return;
        };

        let jitter_ms = u64::from(rng.next_u32()) % (REKEY_TIMEOUT_JITTER_MS + 1);
        let next_retry_at =
            now + Duration::from_secs(REKEY_TIMEOUT_SECS) + Duration::from_millis(jitter_ms);

        self.peers[peer_id.0].pending_handshake = Some(PendingHandshake {
            state: init_state,
            started_at,
            next_retry_at,
            attempts: attempts.saturating_add(1),
            via,
        });

        actions.push(Action::SendDatagram {
            addr,
            bytes: wrapped_init,
        });
    }

    fn update_peer_addr(&mut self, peer_id: PeerId, new_addr: PeerAddr) {
        let old_addr = self.peers[peer_id.0].addr;
        if old_addr == Some(new_addr) {
            return;
        }
        if let Some(old) = old_addr {
            if let Some(list) = self.by_addr.get_mut(&old) {
                list.retain(|&id| id != peer_id);
                if list.is_empty() {
                    self.by_addr.remove(&old);
                }
            }
        }
        self.peers[peer_id.0].addr = Some(new_addr);
        let entry = self.by_addr.entry(new_addr).or_default();
        if !entry.contains(&peer_id) {
            entry.push(peer_id);
        }
    }

    fn expire_sessions(&mut self, now: Duration) {
        for peer in &mut self.peers {
            peer.expire_sessions(now);
        }
    }

    fn next_unique_index(&self, rng: &mut impl CryptoRngCore) -> u32 {
        loop {
            let candidate = rng.next_u32();
            if !self.index_in_use(candidate) {
                return candidate;
            }
        }
    }

    fn index_in_use(&self, idx: u32) -> bool {
        self.peers.iter().any(|p| {
            p.current
                .as_ref()
                .is_some_and(|s| s.session.local_index() == idx)
                || p.previous
                    .as_ref()
                    .is_some_and(|s| s.session.local_index() == idx)
                || p.unconfirmed
                    .as_ref()
                    .is_some_and(|s| s.session.local_index() == idx)
                || p.pending_handshake
                    .as_ref()
                    .is_some_and(|ph| ph.state.local_index() == idx)
        })
    }

    fn push_next_tick(&self, now: Duration, actions: &mut Vec<Action>) {
        if let Some(at) = self.timer_deadline(now) {
            actions.push(Action::ScheduleTick { at });
        }
    }

    /// Returns the next moment [`Endpoint::tick`] must run (never earlier than
    /// `now`), or `None` when no timer is pending (`SPEC.md` §4.5, §5).
    #[must_use]
    pub fn timer_deadline(&self, now: Duration) -> Option<Duration> {
        let mut earliest: Option<Duration> = None;
        for peer in &self.peers {
            if let Some(at) = peer.unanswered_received_at {
                earliest = min_opt(earliest, at + Duration::from_secs(PASSIVE_KEEPALIVE_SECS));
            }
            if self.role == EndpointRole::Initiator {
                if let Some(at) = peer.unanswered_sent_at {
                    earliest = min_opt(earliest, at + Duration::from_secs(DEAD_PEER_SECS));
                }
            }
            if let Some(ph) = &peer.pending_handshake {
                earliest = min_opt(earliest, ph.next_retry_at);
            }
            if let Some(slot) = &peer.current {
                let reject_at = slot.created_at + Duration::from_secs(REJECT_AFTER_SECS);
                earliest = min_opt(earliest, reject_at);
                if self.role == EndpointRole::Initiator && peer.pending_handshake.is_none() {
                    let rekey_at = slot.created_at + Duration::from_secs(REKEY_AFTER_SECS);
                    earliest = min_opt(earliest, rekey_at);
                }
                if peer.keepalive_secs > 0 && peer.addr.is_some() {
                    let ka_at = slot.last_sent + Duration::from_secs(peer.keepalive_secs);
                    earliest = min_opt(earliest, ka_at);
                }
            }
            if let Some(slot) = &peer.previous {
                let reject_at = slot.created_at + Duration::from_secs(REJECT_AFTER_SECS);
                let grace_at = slot.promoted_at + Duration::from_secs(OLD_SESSION_GRACE_SECS);
                earliest = min_opt(earliest, reject_at.min(grace_at));
            }
            if let Some(slot) = &peer.unconfirmed {
                let reject_at = slot.created_at + Duration::from_secs(REJECT_AFTER_SECS);
                earliest = min_opt(earliest, reject_at);
            }
        }
        earliest.map(|at| at.max(now))
    }
}

fn min_opt(current: Option<Duration>, candidate: Duration) -> Option<Duration> {
    Some(current.map_or(candidate, |c| c.min(candidate)))
}
