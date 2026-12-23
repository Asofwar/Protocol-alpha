//! Transport choice on the client (`SPEC.md` §12.8).
//!
//! [`Supervisor`] is the decision logic only: it is fed the handshake state
//! of the server peer, its current address and the state of the HTTPS
//! connection once a second, and answers with [`SupervisorAction`]s. It does
//! no I/O and reads no clock, so every transition is unit-tested without a
//! TUN device or a network. [`Supervisor::drive`] applies one step to an
//! [`Endpoint`]; the Linux and Windows clients call it once a second and
//! carry out the rest (HTTPS on or off, sending the messages).

use std::net::SocketAddr;
use std::time::Duration;

use alpha_core::constants::{HTTPS_FALLBACK_INIT_ATTEMPTS, REJECT_AFTER_SECS, UDP_RETRY_SECS};
use alpha_core::endpoint::{Action, Endpoint, HandshakeStatus, PeerAddr, PeerId};
use alpha_core::Tai64n;
use rand_core::CryptoRngCore;
use serde::Deserialize;
use tracing::info;

/// How long the tunnel must work over UDP again before the HTTPS connection
/// is closed. Keeps the connection through the moment of the switch, when
/// messages may still arrive on it.
pub const HTTPS_CLOSE_GRACE: Duration = Duration::from_secs(5);

/// Interval between UDP probes while the tunnel runs over HTTPS
/// (`UDP_RETRY_SECS`, `SPEC.md` §12.8).
const UDP_RETRY: Duration = Duration::from_secs(UDP_RETRY_SECS);

/// Steps this far apart mean that the device slept in between and that the
/// server has closed the HTTPS connection: it keeps a silent tunnel for
/// `REJECT_AFTER_SECS`.
const LONG_SLEEP: Duration = Duration::from_secs(REJECT_AFTER_SECS);

/// Client transport mode, `transport` in a `[[peer]]` section
/// (`SPEC.md` §12.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportMode {
    /// UDP only; the HTTPS transport is never used.
    Udp,
    /// HTTPS only, from the start.
    Https,
    /// Start on UDP, fall back to HTTPS when Init goes unanswered, and probe
    /// UDP again every `UDP_RETRY_SECS` while on HTTPS.
    Auto,
}

/// What the supervisor sees on one step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SupervisorInput {
    /// Monotonic time of the step.
    pub now: Duration,
    /// Handshake state of the server peer.
    pub status: HandshakeStatus,
    /// The server peer's current address in the endpoint.
    pub peer_addr: Option<PeerAddr>,
    /// Server address of the live HTTPS connection, `None` while there is
    /// no connection.
    pub https_remote: Option<SocketAddr>,
}

/// What the caller must do after a step, in the order given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupervisorAction {
    /// Turn the HTTPS client on (it connects and keeps reconnecting).
    EnableHttps,
    /// Turn the HTTPS client off, closing its connection.
    DisableHttps,
    /// Replace the HTTPS connection by a new one at once: the device slept
    /// and the server has closed the old one, or it moved to another
    /// network.
    ReconnectHttps,
    /// Move the peer to `PeerAddr::Https(remote)`; when `handshake` is set,
    /// also start a handshake there (`Endpoint::start_handshake_via`).
    UseHttps {
        /// Server address of the live HTTPS connection.
        remote: SocketAddr,
        /// Start a new handshake on the new address.
        handshake: bool,
    },
    /// Probe UDP: start a handshake via `PeerAddr::Udp(addr)` while data
    /// keeps flowing over HTTPS (`SPEC.md` §12.8).
    ProbeUdp(SocketAddr),
}

/// What the caller must still do after [`Supervisor::drive`].
#[derive(Debug, Default)]
pub struct Driven {
    /// Turn the HTTPS client on (`true`) or off (`false`), in this order.
    pub https_toggles: Vec<bool>,
    /// Replace the HTTPS connection (`HttpsClient::reconnect`).
    pub reconnect_https: bool,
    /// The connection asked for by an earlier `reconnect_https` is up.
    pub https_replaced: bool,
    /// Messages to send (handshakes the step started), like the actions of
    /// any other `Endpoint` call.
    pub actions: Vec<Action>,
    /// The peer's address after the step.
    pub peer_addr: Option<PeerAddr>,
}

/// Client transport state machine (`SPEC.md` §12.8).
///
/// * `udp`: does nothing.
/// * `https`: keeps the HTTPS client on and the peer on the address of the
///   live connection.
/// * `auto`: on UDP, once the handshake has sent
///   `HTTPS_FALLBACK_INIT_ATTEMPTS` Init messages without an answer (a
///   first handshake, or a rekey or dead peer handshake of a live session
///   alike, `SPEC.md` §5), turns HTTPS on and, when connected, moves the peer there with a new
///   handshake. On HTTPS, every `UDP_RETRY_SECS` with no handshake in
///   progress, probes UDP; the endpoint moves the peer back to UDP when the
///   probe's Resp arrives. Back on UDP with a session for
///   [`HTTPS_CLOSE_GRACE`], turns HTTPS off.
#[derive(Debug, Clone)]
pub struct Supervisor {
    mode: TransportMode,
    udp_endpoint: Option<SocketAddr>,
    https_enabled: bool,
    /// Fallback to HTTPS decided, waiting for the connection.
    fallback: bool,
    /// When the next UDP probe is due while on HTTPS.
    next_udp_probe: Option<Duration>,
    /// Last usable path reported to the operator, separate from TUN setup.
    ready_addr: Option<PeerAddr>,
    /// Since when the tunnel has worked over UDP with HTTPS still on.
    udp_ok_since: Option<Duration>,
    /// Time of the previous step.
    last_step: Option<Duration>,
    /// The computer moved to another network since the previous step.
    moved: bool,
    /// The HTTPS connection is being replaced after a sleep or a move: an
    /// Init sent before went into the dead one.
    replacing: bool,
    /// The last step found the new connection up.
    replaced: bool,
}

impl Supervisor {
    /// Creates the supervisor. `udp_endpoint` is the server's UDP address
    /// from the config; `auto` needs it for probing.
    #[must_use]
    pub fn new(mode: TransportMode, udp_endpoint: Option<SocketAddr>) -> Self {
        Self {
            mode,
            udp_endpoint,
            https_enabled: false,
            fallback: false,
            next_udp_probe: None,
            ready_addr: None,
            udp_ok_since: None,
            last_step: None,
            moved: false,
            replacing: false,
            replaced: false,
        }
    }

    /// The configured mode.
    #[must_use]
    pub fn mode(&self) -> TransportMode {
        self.mode
    }

    /// Whether the supervisor has the HTTPS client turned on.
    #[must_use]
    pub fn https_enabled(&self) -> bool {
        self.https_enabled
    }

    /// Tells the supervisor that the computer is on another network, where
    /// the HTTPS connection of the old one is dead; the next step replaces it.
    pub fn network_changed(&mut self) {
        self.moved = true;
    }

    /// One step of the state machine; call about once a second. `now` must
    /// count the time the device sleeps ([`crate::clock::TunnelClock`]).
    pub fn step(&mut self, input: &SupervisorInput) -> Vec<SupervisorAction> {
        let slept = self
            .last_step
            .replace(input.now)
            .is_some_and(|last| input.now.saturating_sub(last) >= LONG_SLEEP);
        let moved = std::mem::take(&mut self.moved);
        self.replaced = false;
        if (slept || moved) && self.https_enabled {
            // `input` still shows the dead connection; act on the next step.
            self.replacing = true;
            return vec![SupervisorAction::ReconnectHttps];
        }
        let mut out = Vec::new();
        match self.mode {
            TransportMode::Udp => {}
            TransportMode::Https => {
                self.enable(&mut out);
                self.follow_connection(input, &mut out);
            }
            TransportMode::Auto => {
                if matches!(input.peer_addr, Some(PeerAddr::Https(_))) {
                    self.step_on_https(input, &mut out);
                } else {
                    self.step_on_udp(input, &mut out);
                }
            }
        }
        out
    }

    /// Runs one [`step`](Self::step) for `peer` of `endpoint` and applies
    /// its address moves and handshakes to the endpoint (`SPEC.md` §12.8).
    /// `https_remote` is the server address of the live HTTPS connection.
    /// Returns `None` for an unknown peer. Logs carry modes and addresses
    /// only.
    pub fn drive(
        &mut self,
        endpoint: &mut Endpoint,
        peer: PeerId,
        now: Duration,
        unix_now: Tai64n,
        https_remote: Option<SocketAddr>,
        rng: &mut impl CryptoRngCore,
    ) -> Option<Driven> {
        let status = endpoint.handshake_status(now, peer)?;
        let input = SupervisorInput {
            now,
            status,
            peer_addr: endpoint.peer_addr(peer),
            https_remote,
        };
        let ready = input.peer_addr.filter(|addr| {
            status.has_session
                && match addr {
                    PeerAddr::Udp(_) => true,
                    PeerAddr::Https(remote) => Some(*remote) == https_remote,
                }
        });
        if ready != self.ready_addr {
            self.ready_addr = ready;
            if let Some(addr) = ready {
                info!(%addr, "tunnel session ready");
            } else {
                info!("tunnel session unavailable");
            }
        }
        let mut out = Driven::default();
        for action in self.step(&input) {
            match action {
                SupervisorAction::EnableHttps => {
                    info!(mode = ?self.mode, "enabling HTTPS transport");
                    out.https_toggles.push(true);
                }
                SupervisorAction::DisableHttps => {
                    info!("tunnel works over UDP again, closing HTTPS transport");
                    out.https_toggles.push(false);
                }
                SupervisorAction::ReconnectHttps => {
                    info!("the device slept or moved, replacing the HTTPS connection");
                    out.reconnect_https = true;
                }
                SupervisorAction::UseHttps { remote, handshake } => {
                    info!(%remote, handshake, "moving tunnel to HTTPS transport");
                    let addr = PeerAddr::Https(remote);
                    endpoint.set_peer_addr(peer, addr);
                    if handshake {
                        out.actions
                            .extend(endpoint.start_handshake_via(now, unix_now, peer, addr, rng));
                    }
                }
                SupervisorAction::ProbeUdp(udp) => {
                    info!(%udp, "probing UDP transport");
                    out.actions.extend(endpoint.start_handshake_via(
                        now,
                        unix_now,
                        peer,
                        PeerAddr::Udp(udp),
                        rng,
                    ));
                }
            }
        }
        out.https_replaced = self.replaced;
        out.peer_addr = endpoint.peer_addr(peer);
        Some(out)
    }

    fn enable(&mut self, out: &mut Vec<SupervisorAction>) {
        if !self.https_enabled {
            self.https_enabled = true;
            out.push(SupervisorAction::EnableHttps);
        }
    }

    /// Keeps the peer on the address of the live HTTPS connection: after a
    /// reconnection to another server address the peer follows it
    /// (`SPEC.md` §12.5). A handshake is started only when there is no
    /// session and none in progress; otherwise the session roams. After a
    /// sleep or a move one in progress is started anew: its Init was lost
    /// with the old connection. Returns whether a handshake is started.
    fn follow_connection(
        &mut self,
        input: &SupervisorInput,
        out: &mut Vec<SupervisorAction>,
    ) -> bool {
        let Some(remote) = input.https_remote else {
            return false;
        };
        let replaced = std::mem::take(&mut self.replacing);
        self.replaced = replaced;
        let handshake =
            !input.status.has_session && (replaced || input.status.pending_attempts == 0);
        let moved = input.peer_addr != Some(PeerAddr::Https(remote));
        if moved || (replaced && handshake) {
            out.push(SupervisorAction::UseHttps { remote, handshake });
            return handshake;
        }
        false
    }

    fn step_on_https(&mut self, input: &SupervisorInput, out: &mut Vec<SupervisorAction>) {
        self.udp_ok_since = None;
        self.fallback = false;
        self.enable(out);
        if self.follow_connection(input, out) {
            // A probe now would replace that handshake.
            return;
        }

        let Some(udp) = self.udp_endpoint else { return };
        let due = *self.next_udp_probe.get_or_insert(input.now + UDP_RETRY);
        // Never probe over a handshake in progress: it would replace it
        // (a rekey on HTTPS, or a probe that is still waiting for Resp).
        if input.now >= due && input.status.pending_attempts == 0 {
            out.push(SupervisorAction::ProbeUdp(udp));
            self.next_udp_probe = Some(input.now + UDP_RETRY);
        }
    }

    fn step_on_udp(&mut self, input: &SupervisorInput, out: &mut Vec<SupervisorAction>) {
        self.next_udp_probe = None;
        self.replacing = false;
        let st = &input.status;

        // SPEC §12.8: two unanswered UDP Init messages mean UDP is blocked,
        // also when they are a rekey of a session that is still valid
        // (otherwise a block in mid-session waits for REJECT_AFTER_SECS).
        let stalled =
            st.pending_attempts >= HTTPS_FALLBACK_INIT_ATTEMPTS && st.pending_via.is_none();
        if st.has_session && !stalled {
            self.fallback = false;
            if self.https_enabled {
                let since = *self.udp_ok_since.get_or_insert(input.now);
                if input.now.saturating_sub(since) >= HTTPS_CLOSE_GRACE {
                    self.https_enabled = false;
                    self.udp_ok_since = None;
                    out.push(SupervisorAction::DisableHttps);
                }
            }
            return;
        }

        self.udp_ok_since = None;
        if stalled {
            // Latched: the endpoint may give up the UDP handshake before
            // the HTTPS connection is up.
            self.fallback = true;
        }
        if self.fallback {
            self.enable(out);
            if let Some(remote) = input.https_remote {
                self.fallback = false;
                self.next_udp_probe = Some(input.now + UDP_RETRY);
                out.push(SupervisorAction::UseHttps {
                    remote,
                    handshake: true,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UDP: &str = "203.0.113.1:51820";
    const HTTPS: &str = "203.0.113.1:443";
    const HTTPS2: &str = "203.0.113.2:443";

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    fn status(has_session: bool, pending_attempts: u32, via: Option<PeerAddr>) -> HandshakeStatus {
        HandshakeStatus {
            has_session,
            session_started_at: has_session.then_some(Duration::ZERO),
            pending_attempts,
            pending_via: via,
        }
    }

    fn input(
        now: u64,
        st: HandshakeStatus,
        peer_addr: Option<PeerAddr>,
        remote: Option<&str>,
    ) -> SupervisorInput {
        SupervisorInput {
            now: secs(now),
            status: st,
            peer_addr,
            https_remote: remote.map(sa),
        }
    }

    fn on_udp() -> Option<PeerAddr> {
        Some(PeerAddr::Udp(sa(UDP)))
    }

    fn on_https() -> Option<PeerAddr> {
        Some(PeerAddr::Https(sa(HTTPS)))
    }

    fn auto() -> Supervisor {
        Supervisor::new(TransportMode::Auto, Some(sa(UDP)))
    }

    /// Drives `auto` from a failing UDP handshake to a session on HTTPS.
    fn auto_on_https() -> Supervisor {
        let mut sup = auto();
        sup.step(&input(5, status(false, 2, None), on_udp(), None));
        let acts = sup.step(&input(6, status(false, 2, None), on_udp(), Some(HTTPS)));
        assert_eq!(
            acts,
            vec![SupervisorAction::UseHttps {
                remote: sa(HTTPS),
                handshake: true
            }]
        );
        sup
    }

    #[test]
    fn mode_deserializes_lowercase() {
        #[derive(Deserialize)]
        struct W {
            t: TransportMode,
        }
        for (s, m) in [
            ("udp", TransportMode::Udp),
            ("https", TransportMode::Https),
            ("auto", TransportMode::Auto),
        ] {
            let w: W = toml::from_str(&format!("t = \"{s}\"")).unwrap();
            assert_eq!(w.t, m);
        }
        assert!(toml::from_str::<W>("t = \"HTTPS\"").is_err());
        assert!(toml::from_str::<W>("t = \"tcp\"").is_err());
    }

    #[test]
    fn udp_mode_never_acts() {
        let mut sup = Supervisor::new(TransportMode::Udp, Some(sa(UDP)));
        for now in 0..1000 {
            let st = status(false, 5, None);
            assert!(sup.step(&input(now, st, on_udp(), Some(HTTPS))).is_empty());
        }
        assert!(!sup.https_enabled());
    }

    #[test]
    fn https_mode_enables_at_once_and_handshakes_when_connected() {
        let mut sup = Supervisor::new(TransportMode::Https, None);
        let acts = sup.step(&input(0, status(false, 0, None), None, None));
        assert_eq!(acts, vec![SupervisorAction::EnableHttps]);
        // Not connected yet: nothing more.
        assert!(sup
            .step(&input(1, status(false, 0, None), None, None))
            .is_empty());
        let acts = sup.step(&input(2, status(false, 0, None), None, Some(HTTPS)));
        assert_eq!(
            acts,
            vec![SupervisorAction::UseHttps {
                remote: sa(HTTPS),
                handshake: true
            }]
        );
        // Settled: peer on the connection's address.
        assert!(sup
            .step(&input(3, status(false, 1, None), on_https(), Some(HTTPS)))
            .is_empty());
        assert!(sup
            .step(&input(4, status(true, 0, None), on_https(), Some(HTTPS)))
            .is_empty());
    }

    /// The server closed the connection while the client slept
    /// (`REJECT_AFTER_SECS`), but the client's TCP does not know it yet.
    #[test]
    fn long_sleep_replaces_the_https_connection_and_handshakes_there() {
        let use_https = |handshake| SupervisorAction::UseHttps {
            remote: sa(HTTPS),
            handshake,
        };
        for mode in [TransportMode::Https, TransportMode::Auto] {
            let mut sup = match mode {
                TransportMode::Auto => auto_on_https(),
                _ => Supervisor::new(TransportMode::Https, None),
            };
            sup.step(&input(7, status(true, 0, None), on_https(), Some(HTTPS)));
            // The session expired and an Init already went into the dead
            // connection.
            let acts = sup.step(&input(607, status(false, 1, None), on_https(), Some(HTTPS)));
            assert_eq!(acts, vec![SupervisorAction::ReconnectHttps], "{mode:?}");
            assert!(sup
                .step(&input(608, status(false, 1, None), on_https(), None))
                .is_empty());
            // Connected: a new Init right away, not after the retry timer.
            let acts = sup.step(&input(609, status(false, 1, None), on_https(), Some(HTTPS)));
            assert_eq!(acts, vec![use_https(true)], "{mode:?}");
            assert!(sup
                .step(&input(610, status(false, 1, None), on_https(), Some(HTTPS)))
                .is_empty());
        }
    }

    /// The connection of the old network is dead: a new one at once, without
    /// a handshake while the session lives (it roams, `SPEC.md` §12.5).
    #[test]
    fn network_change_replaces_the_https_connection() {
        for mode in [TransportMode::Https, TransportMode::Auto] {
            let mut sup = match mode {
                TransportMode::Auto => auto_on_https(),
                _ => Supervisor::new(TransportMode::Https, None),
            };
            sup.step(&input(7, status(true, 0, None), on_https(), Some(HTTPS)));
            sup.network_changed();
            let acts = sup.step(&input(8, status(true, 0, None), on_https(), Some(HTTPS)));
            assert_eq!(acts, vec![SupervisorAction::ReconnectHttps], "{mode:?}");
            for (now, remote) in [(9, None), (10, Some(HTTPS)), (11, Some(HTTPS))] {
                let acts = sup.step(&input(now, status(true, 0, None), on_https(), remote));
                assert!(acts.is_empty(), "{mode:?}: {acts:?}");
            }
        }
    }

    #[test]
    fn negative_network_change_on_udp_leaves_https_alone() {
        let mut sup = auto();
        sup.step(&input(0, status(true, 0, None), on_udp(), None));
        sup.network_changed();
        let acts = sup.step(&input(1, status(true, 0, None), on_udp(), None));
        assert!(acts.is_empty(), "{acts:?}");
        // Nor does it cut a connection that is opened later.
        sup.step(&input(2, status(false, 2, None), on_udp(), None));
        let acts = sup.step(&input(3, status(false, 2, None), on_udp(), Some(HTTPS)));
        assert!(!acts.contains(&SupervisorAction::ReconnectHttps));
    }

    #[test]
    fn negative_short_sleep_keeps_the_https_connection() {
        let mut sup = Supervisor::new(TransportMode::Https, None);
        sup.step(&input(0, status(true, 0, None), on_https(), Some(HTTPS)));
        let acts = sup.step(&input(179, status(true, 0, None), on_https(), Some(HTTPS)));
        assert!(acts.is_empty(), "{acts:?}");
    }

    #[test]
    fn negative_sleep_on_udp_does_not_open_https() {
        let mut sup = auto();
        sup.step(&input(0, status(true, 0, None), on_udp(), None));
        let acts = sup.step(&input(600, status(false, 0, None), on_udp(), None));
        assert!(acts.is_empty(), "{acts:?}");
    }

    /// A UDP probe due since the sleep must not replace the Init that just
    /// went out over HTTPS: where UDP is blocked nothing would answer it.
    #[test]
    fn negative_no_udp_probe_in_the_step_that_starts_an_https_handshake() {
        let mut sup = auto_on_https();
        sup.step(&input(7, status(true, 0, None), on_https(), Some(HTTPS)));
        sup.step(&input(607, status(false, 0, None), on_https(), Some(HTTPS)));
        let acts = sup.step(&input(608, status(false, 0, None), on_https(), Some(HTTPS)));
        assert_eq!(
            acts,
            vec![SupervisorAction::UseHttps {
                remote: sa(HTTPS),
                handshake: true
            }]
        );
    }

    #[test]
    fn https_mode_follows_reconnect_to_new_remote_without_new_handshake() {
        let mut sup = Supervisor::new(TransportMode::Https, None);
        sup.step(&input(0, status(true, 0, None), on_https(), Some(HTTPS)));
        // Disconnected: nothing to do, the client reconnects by itself.
        assert!(sup
            .step(&input(1, status(true, 0, None), on_https(), None))
            .is_empty());
        // Same remote after reconnecting: nothing to do either.
        assert!(sup
            .step(&input(2, status(true, 0, None), on_https(), Some(HTTPS)))
            .is_empty());
        // Another server address: the session roams there.
        let acts = sup.step(&input(3, status(true, 0, None), on_https(), Some(HTTPS2)));
        assert_eq!(
            acts,
            vec![SupervisorAction::UseHttps {
                remote: sa(HTTPS2),
                handshake: false
            }]
        );
        // A handshake in progress keeps going: its retries follow the address.
        let on_https2 = Some(PeerAddr::Https(sa(HTTPS2)));
        let acts = sup.step(&input(4, status(false, 2, None), on_https2, Some(HTTPS)));
        assert_eq!(
            acts,
            vec![SupervisorAction::UseHttps {
                remote: sa(HTTPS),
                handshake: false
            }]
        );
    }

    #[test]
    fn negative_https_mode_never_probes_udp_or_disables() {
        let mut sup = Supervisor::new(TransportMode::Https, Some(sa(UDP)));
        sup.step(&input(0, status(true, 0, None), on_https(), Some(HTTPS)));
        for now in 1..2000 {
            assert!(sup
                .step(&input(now, status(true, 0, None), on_https(), Some(HTTPS)))
                .is_empty());
        }
        assert!(sup.https_enabled());
    }

    #[test]
    fn auto_falls_back_after_two_unanswered_inits() {
        let mut sup = auto();
        assert!(sup
            .step(&input(0, status(false, 1, None), on_udp(), None))
            .is_empty());
        let acts = sup.step(&input(5, status(false, 2, None), on_udp(), None));
        assert_eq!(acts, vec![SupervisorAction::EnableHttps]);
        // Still connecting: the UDP handshake keeps retrying meanwhile.
        assert!(sup
            .step(&input(6, status(false, 3, None), on_udp(), None))
            .is_empty());
        let acts = sup.step(&input(7, status(false, 3, None), on_udp(), Some(HTTPS)));
        assert_eq!(
            acts,
            vec![SupervisorAction::UseHttps {
                remote: sa(HTTPS),
                handshake: true
            }]
        );
        assert!(sup.https_enabled());
    }

    #[test]
    fn negative_auto_no_fallback_before_two_attempts() {
        let mut sup = auto();
        for now in 0..100 {
            assert!(sup
                .step(&input(now, status(false, 1, None), on_udp(), Some(HTTPS)))
                .is_empty());
            assert!(sup
                .step(&input(now, status(false, 0, None), on_udp(), Some(HTTPS)))
                .is_empty());
        }
        assert!(!sup.https_enabled());
    }

    #[test]
    fn auto_falls_back_on_unanswered_rekey_with_live_session() {
        let mut sup = auto();
        // One unanswered rekey Init: the session still works, nothing to do.
        assert!(sup
            .step(&input(0, status(true, 1, None), on_udp(), None))
            .is_empty());
        // The second one goes unanswered too: UDP is blocked mid-session.
        assert_eq!(
            sup.step(&input(5, status(true, 2, None), on_udp(), None)),
            vec![SupervisorAction::EnableHttps]
        );
        assert_eq!(
            sup.step(&input(6, status(true, 2, None), on_udp(), Some(HTTPS))),
            vec![SupervisorAction::UseHttps {
                remote: sa(HTTPS),
                handshake: true
            }]
        );
    }

    #[test]
    fn negative_auto_rekey_answered_before_https_connects_stays_on_udp() {
        let mut sup = auto();
        assert_eq!(
            sup.step(&input(5, status(true, 2, None), on_udp(), None)),
            vec![SupervisorAction::EnableHttps]
        );
        // The rekey succeeded over UDP after all: no move to HTTPS, and the
        // idle HTTPS client closes after the grace period.
        assert!(sup
            .step(&input(6, status(true, 0, None), on_udp(), Some(HTTPS)))
            .is_empty());
        assert_eq!(
            sup.step(&input(12, status(true, 0, None), on_udp(), Some(HTTPS))),
            vec![SupervisorAction::DisableHttps]
        );
    }

    #[test]
    fn negative_auto_no_fallback_while_probing_elsewhere() {
        let mut sup = auto();
        // A handshake that probes another address is not a UDP failure.
        let via = Some(PeerAddr::Https(sa(HTTPS)));
        assert!(sup
            .step(&input(1, status(false, 2, via), on_udp(), None))
            .is_empty());
        assert!(!sup.https_enabled());
    }

    #[test]
    fn auto_fallback_is_latched_until_connected() {
        let mut sup = auto();
        sup.step(&input(5, status(false, 2, None), on_udp(), None));
        // The endpoint gave the UDP handshake up before HTTPS connected.
        assert!(sup
            .step(&input(90, status(false, 0, None), on_udp(), None))
            .is_empty());
        let acts = sup.step(&input(91, status(false, 0, None), on_udp(), Some(HTTPS)));
        assert_eq!(
            acts,
            vec![SupervisorAction::UseHttps {
                remote: sa(HTTPS),
                handshake: true
            }]
        );
    }

    #[test]
    fn auto_udp_recovers_before_https_connects_then_closes_after_grace() {
        let mut sup = auto();
        sup.step(&input(5, status(false, 2, None), on_udp(), None));
        assert!(sup.https_enabled());
        // The UDP handshake succeeded after all.
        assert!(sup
            .step(&input(6, status(true, 0, None), on_udp(), Some(HTTPS)))
            .is_empty());
        assert!(sup
            .step(&input(10, status(true, 0, None), on_udp(), Some(HTTPS)))
            .is_empty());
        let acts = sup.step(&input(11, status(true, 0, None), on_udp(), Some(HTTPS)));
        assert_eq!(acts, vec![SupervisorAction::DisableHttps]);
        assert!(!sup.https_enabled());
        // The fallback decision was dropped with the UDP session.
        assert!(sup
            .step(&input(12, status(false, 0, None), on_udp(), None))
            .is_empty());
    }

    #[test]
    fn auto_probes_udp_every_retry_interval_on_https() {
        let mut sup = auto_on_https();
        // Switched at t=6: the first probe is due at 306.
        for now in 7..306 {
            assert!(
                sup.step(&input(now, status(true, 0, None), on_https(), Some(HTTPS)))
                    .is_empty(),
                "early probe at {now}"
            );
        }
        let acts = sup.step(&input(306, status(true, 0, None), on_https(), Some(HTTPS)));
        assert_eq!(acts, vec![SupervisorAction::ProbeUdp(sa(UDP))]);
        // The probe is in flight, then the endpoint gives it up.
        let probing = status(true, 1, Some(PeerAddr::Udp(sa(UDP))));
        assert!(sup
            .step(&input(307, probing, on_https(), Some(HTTPS)))
            .is_empty());
        for now in 320..606 {
            assert!(sup
                .step(&input(now, status(true, 0, None), on_https(), Some(HTTPS)))
                .is_empty());
        }
        let acts = sup.step(&input(606, status(true, 0, None), on_https(), Some(HTTPS)));
        assert_eq!(acts, vec![SupervisorAction::ProbeUdp(sa(UDP))]);
    }

    #[test]
    fn negative_auto_no_udp_probe_while_handshake_pending() {
        let mut sup = auto_on_https();
        // The HTTPS handshake is still running when the probe is due (306).
        for now in 7..400 {
            assert!(sup
                .step(&input(now, status(false, 2, None), on_https(), Some(HTTPS)))
                .is_empty());
        }
        // A rekey on HTTPS is in progress.
        assert!(sup
            .step(&input(400, status(true, 1, None), on_https(), Some(HTTPS)))
            .is_empty());
        // Nothing pending any more: the overdue probe goes out once.
        let acts = sup.step(&input(401, status(true, 0, None), on_https(), Some(HTTPS)));
        assert_eq!(acts, vec![SupervisorAction::ProbeUdp(sa(UDP))]);
        assert!(sup
            .step(&input(402, status(true, 0, None), on_https(), Some(HTTPS)))
            .is_empty());
    }

    #[test]
    fn auto_successful_probe_returns_to_udp_and_closes_https_after_grace() {
        let mut sup = auto_on_https();
        for now in 7..=306 {
            sup.step(&input(now, status(true, 0, None), on_https(), Some(HTTPS)));
        }
        // The probe's Resp moved the peer to UDP with a new session.
        for now in 307..312 {
            assert!(sup
                .step(&input(now, status(true, 0, None), on_udp(), Some(HTTPS)))
                .is_empty());
        }
        let acts = sup.step(&input(312, status(true, 0, None), on_udp(), Some(HTTPS)));
        assert_eq!(acts, vec![SupervisorAction::DisableHttps]);
        assert!(sup
            .step(&input(313, status(true, 0, None), on_udp(), None))
            .is_empty());
    }

    #[test]
    fn negative_auto_no_flapping() {
        let mut sup = auto_on_https();
        // On HTTPS with a working session: no fallback logic re-fires, no
        // second switch, no probes before the interval.
        for now in 7..300 {
            assert!(sup
                .step(&input(now, status(true, 0, None), on_https(), Some(HTTPS)))
                .is_empty());
        }
        // Back on UDP, the session drops during the grace period: HTTPS
        // stays on, and nothing happens until two Inits go unanswered.
        let mut sup = auto_on_https();
        sup.step(&input(306, status(true, 0, None), on_https(), Some(HTTPS)));
        assert!(sup
            .step(&input(307, status(true, 0, None), on_udp(), Some(HTTPS)))
            .is_empty());
        assert!(sup
            .step(&input(309, status(false, 1, None), on_udp(), Some(HTTPS)))
            .is_empty());
        assert!(sup
            .step(&input(320, status(true, 0, None), on_udp(), Some(HTTPS)))
            .is_empty());
        assert!(sup.https_enabled(), "grace restarts after a gap");
        let acts = sup.step(&input(325, status(true, 0, None), on_udp(), Some(HTTPS)));
        assert_eq!(acts, vec![SupervisorAction::DisableHttps]);
    }

    #[test]
    fn auto_on_https_follows_new_remote() {
        let mut sup = auto_on_https();
        let acts = sup.step(&input(7, status(true, 0, None), on_https(), Some(HTTPS2)));
        assert_eq!(
            acts,
            vec![SupervisorAction::UseHttps {
                remote: sa(HTTPS2),
                handshake: false
            }]
        );
    }

    #[test]
    fn negative_auto_without_udp_endpoint_never_probes() {
        let mut sup = Supervisor::new(TransportMode::Auto, None);
        sup.step(&input(0, status(false, 2, None), None, Some(HTTPS)));
        for now in 1..1000 {
            let acts = sup.step(&input(now, status(true, 0, None), on_https(), Some(HTTPS)));
            assert!(!acts
                .iter()
                .any(|a| matches!(a, SupervisorAction::ProbeUdp(_))));
        }
    }
}

/// The supervisor driving two real [`alpha_core::Endpoint`]s over a
/// simulated network where UDP can be blocked (`SPEC.md` §12.8).
#[cfg(test)]
mod sim_tests {
    use super::*;
    use alpha_core::constants::{REJECT_AFTER_SECS, REKEY_AFTER_SECS, REKEY_TIMEOUT_SECS};
    use alpha_core::endpoint::{
        Action, Endpoint, EndpointConfig, EndpointRole, PeerConfig, PeerId,
    };
    use alpha_core::handshake::{StaticKeyPair, Tai64n};
    use rand_core::OsRng;

    const C_UDP: &str = "192.0.2.10:40000";
    const C_TCP: &str = "192.0.2.10:50000";
    const S_UDP: &str = "203.0.113.1:51820";
    const S_TCP: &str = "203.0.113.1:443";

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn unix_at(now: Duration) -> Tai64n {
        Tai64n::from_unix(1_700_000_000 + now.as_secs(), now.subsec_nanos()).unwrap()
    }

    struct Net {
        client: Endpoint,
        server: Endpoint,
        sup: Supervisor,
        udp_blocked: bool,
        /// The HTTPS client is on and its connection is up.
        https_up: bool,
        /// The client sends one data packet every second (one-way traffic;
        /// the server answers only with keepalives, `SPEC.md` §5).
        send_data: bool,
        /// Data packets the server delivered, with the transport.
        delivered_udp: usize,
        delivered_https: usize,
        now: Duration,
    }

    impl Net {
        fn new(mode: TransportMode) -> Self {
            let client_static = StaticKeyPair::generate(&mut OsRng);
            let server_static = StaticKeyPair::generate(&mut OsRng);
            let client_pub = client_static.public_bytes();
            let server_pub = server_static.public_bytes();
            let endpoint = match mode {
                TransportMode::Https => None,
                _ => Some(PeerAddr::Udp(sa(S_UDP))),
            };
            let client = Endpoint::new(
                EndpointConfig::new(EndpointRole::Initiator, client_static),
                vec![PeerConfig {
                    public_key: server_pub,
                    psk: None,
                    endpoint,
                    keepalive_secs: None,
                }],
            );
            let server = Endpoint::new(
                EndpointConfig::new(EndpointRole::Responder, server_static),
                vec![PeerConfig {
                    public_key: client_pub,
                    psk: None,
                    endpoint: None,
                    keepalive_secs: None,
                }],
            );
            Self {
                client,
                server,
                sup: Supervisor::new(mode, Some(sa(S_UDP))),
                udp_blocked: false,
                https_up: false,
                send_data: true,
                delivered_udp: 0,
                delivered_https: 0,
                now: Duration::ZERO,
            }
        }

        /// Carries messages both ways until nothing is in flight.
        fn deliver(&mut self, from_client: Vec<Action>) {
            let mut to_server = from_client;
            for _ in 0..16 {
                let mut to_client = Vec::new();
                for action in to_server.drain(..) {
                    let Action::SendDatagram { addr, bytes } = action else {
                        continue;
                    };
                    let src = match addr {
                        PeerAddr::Udp(_) if self.udp_blocked => continue,
                        PeerAddr::Https(_) if !self.https_up => continue,
                        PeerAddr::Udp(_) => PeerAddr::Udp(sa(C_UDP)),
                        PeerAddr::Https(_) => PeerAddr::Https(sa(C_TCP)),
                    };
                    let now = self.now;
                    for a in self
                        .server
                        .handle_datagram(now, unix_at(now), src, &bytes, &mut OsRng)
                    {
                        match a {
                            Action::DeliverIpPacket { .. } if src.is_udp() => {
                                self.delivered_udp += 1;
                            }
                            Action::DeliverIpPacket { .. } => self.delivered_https += 1,
                            other => to_client.push(other),
                        }
                    }
                }
                for action in to_client {
                    let Action::SendDatagram { addr, bytes } = action else {
                        continue;
                    };
                    let src = match addr {
                        PeerAddr::Udp(_) if self.udp_blocked => continue,
                        PeerAddr::Https(_) if !self.https_up => continue,
                        PeerAddr::Udp(_) => PeerAddr::Udp(sa(S_UDP)),
                        PeerAddr::Https(_) => PeerAddr::Https(sa(S_TCP)),
                    };
                    let now = self.now;
                    to_server.extend(self.client.handle_datagram(
                        now,
                        unix_at(now),
                        src,
                        &bytes,
                        &mut OsRng,
                    ));
                }
                if to_server.is_empty() {
                    return;
                }
            }
        }

        /// Carries messages the server sent on its own (keepalives) to the
        /// client, and everything that follows.
        fn deliver_from_server(&mut self, from_server: Vec<Action>) {
            let mut to_server = Vec::new();
            for action in from_server {
                let Action::SendDatagram { addr, bytes } = action else {
                    continue;
                };
                let src = match addr {
                    PeerAddr::Udp(_) if self.udp_blocked => continue,
                    PeerAddr::Https(_) if !self.https_up => continue,
                    PeerAddr::Udp(_) => PeerAddr::Udp(sa(S_UDP)),
                    PeerAddr::Https(_) => PeerAddr::Https(sa(S_TCP)),
                };
                let now = self.now;
                to_server.extend(self.client.handle_datagram(
                    now,
                    unix_at(now),
                    src,
                    &bytes,
                    &mut OsRng,
                ));
            }
            self.deliver(to_server);
        }

        /// One simulated second: a data packet, timers, one supervisor step.
        fn second(&mut self) {
            self.now += Duration::from_secs(1);
            let now = self.now;
            let mut out = Vec::new();
            if self.send_data {
                out.extend(self.client.send_ip_packet(
                    now,
                    unix_at(now),
                    PeerId(0),
                    b"data",
                    &mut OsRng,
                ));
            }
            out.extend(self.client.tick(now, unix_at(now), &mut OsRng));
            self.deliver(out);
            let server_out = self.server.tick(now, unix_at(now), &mut OsRng);
            self.deliver_from_server(server_out);

            let https_remote = self.https_up.then(|| sa(S_TCP));
            let driven = self
                .sup
                .drive(
                    &mut self.client,
                    PeerId(0),
                    now,
                    unix_at(now),
                    https_remote,
                    &mut OsRng,
                )
                .unwrap();
            assert_eq!(driven.peer_addr, self.client.peer_addr(PeerId(0)));
            // The connection comes up by the next step.
            for on in driven.https_toggles {
                self.https_up = on;
            }
            let out = driven.actions;
            self.deliver(out);
        }

        fn run(&mut self, secs: u64) {
            for _ in 0..secs {
                self.second();
            }
        }

        fn on_udp(&self) -> bool {
            self.client.peer_addr(PeerId(0)) == Some(PeerAddr::Udp(sa(S_UDP)))
        }

        fn on_https(&self) -> bool {
            self.client.peer_addr(PeerId(0)) == Some(PeerAddr::Https(sa(S_TCP)))
        }
    }

    #[test]
    fn auto_stays_on_udp_when_udp_works() {
        let mut net = Net::new(TransportMode::Auto);
        net.run(700);
        assert!(net.on_udp());
        assert!(!net.sup.https_enabled());
        assert_eq!(net.delivered_https, 0);
        assert!(net.delivered_udp > 650);
    }

    #[test]
    fn auto_full_cycle_udp_blocked_then_unblocked_then_blocked_again() {
        let mut net = Net::new(TransportMode::Auto);
        net.udp_blocked = true;
        net.run(30);
        assert!(net.on_https(), "fell back to HTTPS");
        assert!(net.sup.https_enabled());
        assert!(net.delivered_https > 0);
        assert_eq!(net.delivered_udp, 0);
        let fell_back_by = net.now;

        // UDP comes back; the next probe (UDP_RETRY_SECS after the switch)
        // moves the tunnel back, and HTTPS closes after the grace period.
        net.udp_blocked = false;
        net.run(UDP_RETRY_SECS - fell_back_by.as_secs() - 5);
        assert!(net.on_https(), "no probe before UDP_RETRY_SECS");
        net.run(30);
        assert!(net.on_udp(), "probe moved the tunnel to UDP");
        assert!(!net.sup.https_enabled());
        let udp_before = net.delivered_udp;
        net.run(10);
        assert!(net.delivered_udp >= udp_before + 9);

        // Blocked again: the tunnel needs a new handshake (the session
        // expires or a rekey goes unanswered), then falls back again.
        net.udp_blocked = true;
        net.run(400);
        assert!(net.on_https(), "fell back again");
        assert!(net.sup.https_enabled());
    }

    /// Runs until the client is on HTTPS, at most `limit` seconds, and
    /// returns the moment of the switch.
    #[test]
    fn negative_drive_unknown_peer_does_nothing() {
        let mut net = Net::new(TransportMode::Https);
        let now = Duration::from_secs(1);
        let driven = net.sup.drive(
            &mut net.client,
            PeerId(7),
            now,
            unix_at(now),
            Some(sa(S_TCP)),
            &mut OsRng,
        );
        assert!(driven.is_none());
        assert_eq!(net.client.peer_addr(PeerId(0)), None);
    }

    #[test]
    fn drive_https_mode_enables_then_moves_peer_and_handshakes() {
        let mut net = Net::new(TransportMode::Https);
        let now = Duration::from_secs(1);
        let first = net
            .sup
            .drive(
                &mut net.client,
                PeerId(0),
                now,
                unix_at(now),
                None,
                &mut OsRng,
            )
            .unwrap();
        assert_eq!(first.https_toggles, vec![true]);
        assert!(first.actions.is_empty());
        assert_eq!(first.peer_addr, None);

        let now = Duration::from_secs(2);
        let second = net
            .sup
            .drive(
                &mut net.client,
                PeerId(0),
                now,
                unix_at(now),
                Some(sa(S_TCP)),
                &mut OsRng,
            )
            .unwrap();
        assert!(second.https_toggles.is_empty());
        assert_eq!(second.peer_addr, Some(PeerAddr::Https(sa(S_TCP))));
        assert!(second.actions.iter().any(|a| matches!(
            a,
            Action::SendDatagram { addr: PeerAddr::Https(dst), .. } if *dst == sa(S_TCP)
        )));
    }

    fn run_until_https(net: &mut Net, limit: u64) -> Option<Duration> {
        for _ in 0..limit {
            net.second();
            if net.on_https() {
                return Some(net.now);
            }
        }
        None
    }

    #[test]
    fn auto_udp_blocked_mid_session_falls_back_within_25s() {
        let mut net = Net::new(TransportMode::Auto);
        net.run(30);
        assert!(net.on_udp());
        assert_eq!(net.delivered_https, 0);
        net.udp_blocked = true;
        // Data goes unanswered: the dead peer rule (SPEC §5) starts a
        // handshake at most DEAD_PEER_SECS later, the second Init follows
        // REKEY_TIMEOUT_SECS after it, then the switch (SPEC §12.8). No
        // waiting for the rekey at REKEY_AFTER_SECS.
        let switched = run_until_https(&mut net, 60).expect("fell back to HTTPS");
        let took = switched - Duration::from_secs(30);
        assert!(took <= Duration::from_secs(25), "took {took:?}");
        assert!(
            took >= Duration::from_secs(REKEY_TIMEOUT_SECS),
            "two Inits are needed, took {took:?}"
        );
        let before = net.delivered_https;
        net.run(10);
        assert!(net.delivered_https >= before + 9, "data flows over HTTPS");
    }

    #[test]
    fn auto_idle_tunnel_blocked_mid_session_falls_back_at_rekey() {
        let mut net = Net::new(TransportMode::Auto);
        net.run(30);
        assert!(net.on_udp());
        // Keepalives only: the dead peer rule does not apply (SPEC §5), so
        // the block shows at the rekey (REKEY_AFTER_SECS after the first
        // handshake at 1 s), which must not wait for the session to expire
        // at REJECT_AFTER_SECS.
        net.send_data = false;
        // The last data packets are answered by a passive keepalive first.
        net.run(15);
        net.udp_blocked = true;
        let switched = run_until_https(&mut net, 200).expect("fell back to HTTPS");
        assert!(
            switched > Duration::from_secs(REKEY_AFTER_SECS),
            "switched at {switched:?}"
        );
        assert!(switched < Duration::from_secs(REJECT_AFTER_SECS));
    }

    #[test]
    fn negative_auto_one_way_data_on_udp_needs_no_extra_handshake() {
        let mut net = Net::new(TransportMode::Auto);
        // One-way data for less than REKEY_AFTER_SECS: the server's passive
        // keepalives (SPEC §5) keep the dead peer rule quiet.
        net.run(REKEY_AFTER_SECS - 5);
        assert!(net.on_udp());
        assert_eq!(
            net.client
                .handshake_status(net.now, PeerId(0))
                .unwrap()
                .pending_attempts,
            0
        );
        assert!(!net.sup.https_enabled());
    }

    #[test]
    fn negative_auto_udp_blocked_probe_fails_and_tunnel_stays_on_https() {
        let mut net = Net::new(TransportMode::Auto);
        net.udp_blocked = true;
        net.run(30);
        assert!(net.on_https());
        let before = net.delivered_https;
        // Several probe rounds fail; data keeps flowing over HTTPS all along.
        net.run(1000);
        assert!(net.on_https());
        assert!(net.sup.https_enabled());
        assert!(
            net.delivered_https >= before + 990,
            "data lost during probes"
        );
    }

    #[test]
    fn https_mode_never_touches_udp() {
        let mut net = Net::new(TransportMode::Https);
        net.run(700);
        assert!(net.on_https());
        assert_eq!(net.delivered_udp, 0);
        assert!(net.delivered_https > 650);
    }

    // Hold one data packet just before the next supervisor step. It must
    // remain deliverable without changing the path selected by that step.
    fn delay_across_switch(net: &mut Net, dst: PeerAddr, src: PeerAddr, fast: bool) {
        let sent = net.now + Duration::from_millis(990);
        let mut bytes = net
            .server
            .send_ip_packet(sent, unix_at(sent), PeerId(0), b"before", &mut OsRng)
            .into_iter()
            .find_map(|action| match action {
                Action::SendDatagram { addr, bytes } if addr == dst => Some(bytes),
                _ => None,
            })
            .expect("data on the old path");
        net.second();
        let now = net.now + Duration::from_millis(5);
        let current = net.client.peer_addr(PeerId(0)).unwrap();
        assert_ne!(current, src);
        if fast {
            let target = net.client.data_target(now, src, &bytes).unwrap();
            let (ctr, range) = target
                .cipher
                .open_in_place(&target.header, &mut bytes)
                .unwrap();
            assert_eq!(&bytes[range], b"before");
            assert!(net.client.commit_data(now, &target, ctr, src, false));
        } else {
            let actions = net
                .client
                .handle_datagram(now, unix_at(now), src, &bytes, &mut OsRng);
            assert!(actions
                .iter()
                .any(|a| matches!(a, Action::DeliverIpPacket { .. })));
        }
        assert_eq!(net.client.peer_addr(PeerId(0)), Some(current));
    }

    #[test]
    fn late_https_data_does_not_undo_a_successful_udp_probe() {
        for fast in [false, true] {
            let mut net = Net::new(TransportMode::Auto);
            net.udp_blocked = true;
            net.run(30);
            assert!(net.on_https());
            net.udp_blocked = false;
            let due = net.sup.next_udp_probe.unwrap();
            while net.now + Duration::from_secs(1) < due {
                net.second();
            }
            delay_across_switch(
                &mut net,
                PeerAddr::Https(sa(C_TCP)),
                PeerAddr::Https(sa(S_TCP)),
                fast,
            );
            assert!(net.on_udp());
            let before = net.delivered_udp;
            net.run(20);
            assert!(net.on_udp() && net.delivered_udp > before);
            assert_eq!(
                net.server.peer_addr(PeerId(0)),
                Some(PeerAddr::Udp(sa(C_UDP)))
            );
        }
    }

    #[test]
    fn late_udp_data_does_not_undo_https_fallback() {
        for fast in [false, true] {
            let mut net = Net::new(TransportMode::Auto);
            net.run(5);
            net.udp_blocked = true;
            for _ in 0..35 {
                net.second();
                if net.https_up {
                    break;
                }
            }
            assert!(net.https_up && net.on_udp());
            delay_across_switch(
                &mut net,
                PeerAddr::Udp(sa(C_UDP)),
                PeerAddr::Udp(sa(S_UDP)),
                fast,
            );
            assert!(net.on_https());
            let before = net.delivered_https;
            net.run(10);
            assert!(net.on_https() && net.delivered_https > before);
        }
    }

    #[test]
    fn auto_falls_back_within_25s_when_a_download_stalls() {
        let mut net = Net::new(TransportMode::Auto);
        net.run(5);
        assert!(net.on_udp());
        net.send_data = false;
        for _ in 0..12 {
            let data = net.server.send_ip_packet(
                net.now,
                unix_at(net.now),
                PeerId(0),
                b"download",
                &mut OsRng,
            );
            net.deliver_from_server(data);
            net.second();
        }
        net.udp_blocked = true;
        run_until_https(&mut net, 25).expect("download failed to switch to HTTPS");
        net.send_data = true;
        net.run(5);
        assert!(net.delivered_https > 0);
    }

    #[test]
    fn https_delivers_the_first_packet_sent_before_connect() {
        for (mode, seconds) in [(TransportMode::Https, 4), (TransportMode::Auto, 12)] {
            let mut net = Net::new(mode);
            net.udp_blocked = true;
            net.send_data = false;
            let first = net.client.send_ip_packet(
                net.now,
                unix_at(net.now),
                PeerId(0),
                b"one-shot",
                &mut OsRng,
            );
            net.deliver(first);
            assert_eq!(net.sup.ready_addr, None);
            net.run(seconds);
            assert_eq!(net.delivered_udp, 0);
            assert_eq!(net.delivered_https, 1);
            assert_eq!(net.sup.ready_addr, Some(PeerAddr::Https(sa(S_TCP))));
        }
    }

    #[test]
    fn udp_does_not_replay_queued_packets_after_a_long_outage() {
        let mut net = Net::new(TransportMode::Udp);
        net.udp_blocked = true;
        net.send_data = false;
        let first =
            net.client
                .send_ip_packet(net.now, unix_at(net.now), PeerId(0), b"before", &mut OsRng);
        net.deliver(first);
        net.run(100);
        assert_eq!(
            net.client
                .handshake_status(net.now, PeerId(0))
                .unwrap()
                .pending_attempts,
            0
        );
        net.now += Duration::from_secs(3600);
        net.udp_blocked = false;
        let after =
            net.client
                .send_ip_packet(net.now, unix_at(net.now), PeerId(0), b"after", &mut OsRng);
        net.deliver(after);
        assert_eq!(net.delivered_udp, 1);
    }
}
