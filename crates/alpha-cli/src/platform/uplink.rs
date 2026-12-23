//! Keeps the routes to the server outside the tunnel working when the
//! computer moves to another network (`ROADMAP.md` T-24.4).
//!
//! A full tunnel leads all traffic into the tunnel except a host route to
//! each server through the gateway of the moment. On another Wi-Fi that
//! gateway is gone, and the tunnel's own packets would go into the tunnel.
//! A thread asks the system once a second which source address it would use
//! towards each server: this sends nothing and needs no privileges. When the
//! answer changes, or is an address of the tunnel, the platform's
//! [`Router`] looks for the gateway again and replaces the route.
//!
//! The same thread looks up an HTTPS server name that had no address when
//! the tunnel started (T-24.7): the answers need routes too.

// Built and tested everywhere like `macos_net`; run by the desktop clients.
#![cfg_attr(
    not(any(target_os = "linux", target_os = "macos", target_os = "windows")),
    allow(dead_code)
)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::{mpsc, Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use alpha_cli::client::Control;
use alpha_cli::clock::TunnelClock;
use alpha_cli::transport::https_client::LateAddrs;
use ipnet::IpNet;
use tracing::{debug, info, warn};

/// How often the source addresses are read.
const PERIOD: Duration = Duration::from_secs(1);

/// Longest wait between two looks for a gateway while no server has a
/// working route: how late a tunnel may notice that the network is back.
const RETRY_OFFLINE: Duration = Duration::from_secs(5);

/// The same while some server is reachable outside the tunnel: another one
/// may stay unreachable for good (IPv6 on an IPv4-only network).
const RETRY_PARTIAL: Duration = Duration::from_secs(60);

/// Readings in a row without a way to any server after which the computer
/// counts as offline; a change of the network often takes one or two.
const OFFLINE_READINGS: u32 = 3;

/// Longest wait between two lookups of the HTTPS server name.
const RETRY_LOOKUP: Duration = Duration::from_secs(60);

/// The error type of the platform runners.
type Error = Box<dyn std::error::Error>;

/// How a platform finds and changes the route to a server.
pub(crate) trait Router: Send + 'static {
    /// One route, comparable with the one in place.
    type Route: PartialEq + Send + 'static;

    /// The route to `server` outside the tunnel on the current network,
    /// `None` without one (no network, or none of this IP family).
    fn outside(&self, server: IpAddr) -> Result<Option<Self::Route>, Error>;

    /// Installs the route to a server that has none yet.
    fn add(&mut self, route: &Self::Route) -> Result<(), Error>;

    /// Installs `new` in place of `old`, which the system may have removed.
    fn replace(&mut self, old: &Self::Route, new: &Self::Route) -> Result<(), Error>;
}

/// What the watch needs to know about the tunnel.
pub(crate) struct Tunnel<'a> {
    /// Addresses of the interface.
    pub(crate) addresses: &'a [IpNet],
    /// `allowed_ips` of the peers.
    pub(crate) allowed: &'a [Vec<IpNet>],
    /// Addresses of the servers.
    pub(crate) servers: &'a [IpAddr],
    /// The HTTPS server name to look up, if it had no address.
    pub(crate) late: Option<LateAddrs>,
}

/// What the watch tells the tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Uplink {
    /// No network of the computer leads to a server.
    Offline,
    /// The tunnel can work on another network now, or again.
    Moved,
}

impl Uplink {
    /// Passes the news on to the tunnel of `control`.
    pub(crate) fn tell(self, control: &Control) {
        match self {
            Self::Offline => control.offline(),
            Self::Moved => control.network_changed(),
        }
    }
}

/// The thread that watches the network; stops when dropped. It must be
/// dropped before the routes are removed.
pub(crate) struct UplinkWatch {
    stop: Arc<(Mutex<bool>, Condvar)>,
    thread: Option<JoinHandle<()>>,
}

impl UplinkWatch {
    /// Watches the way to the servers of `tunnel`. `installed` are the
    /// routes that were added for it. `stalled` tells that the server does
    /// not answer, `report` is called with every change of the network.
    pub(crate) fn start<R: Router>(
        router: R,
        tunnel: Tunnel<'_>,
        installed: &[R::Route],
        stalled: impl Fn() -> bool + Send + 'static,
        report: impl Fn(Uplink) + Send + 'static,
    ) -> std::io::Result<Self> {
        let stop = Arc::new((Mutex::new(false), Condvar::new()));
        let servers = managed(&router, tunnel.servers, installed);
        let thread = if servers.is_empty() {
            None
        } else {
            let stop = Arc::clone(&stop);
            let reach = Reach {
                own: tunnel.addresses.iter().map(IpNet::addr).collect(),
                covered: tunnel.allowed.iter().flatten().copied().collect(),
            };
            let late = tunnel.late.map(Lookup::new);
            let body = move || run(router, servers, reach, late, &stalled, &report, &stop);
            Some(
                thread::Builder::new()
                    .name("alpha-uplink".into())
                    .spawn(body)?,
            )
        };
        Ok(Self { stop, thread })
    }
}

impl Drop for UplinkWatch {
    fn drop(&mut self) {
        let (stopping, wake) = &*self.stop;
        *stopping.lock().unwrap_or_else(PoisonError::into_inner) = true;
        wake.notify_all();
        if let Some(thread) = self.thread.take() {
            if thread.join().is_err() {
                warn!("the network watch had stopped");
            }
        }
    }
}

/// A server and the route to it that the watch keeps up to date, if any:
/// without one the system or the user decides how it is reached.
type Server<R> = (IpAddr, Option<<R as Router>::Route>);

/// Pairs `servers` with the routes to them. A server whose route from
/// `router` is not among the `installed` ones has none of ours, or one that
/// was chosen by rules `router` does not know (policy routing, another VPN).
/// It is left alone: a new route could send the traffic around that VPN.
fn managed<R: Router>(router: &R, servers: &[IpAddr], installed: &[R::Route]) -> Vec<Server<R>> {
    let ours = |server: &IpAddr| {
        let route = router.outside(*server).ok()??;
        installed.contains(&route).then_some(route)
    };
    servers.iter().map(|ip| (*ip, ours(ip))).collect()
}

/// Which addresses the tunnel has and takes.
struct Reach {
    /// Addresses of the interface.
    own: Vec<IpAddr>,
    /// Prefixes routed into the tunnel.
    covered: Vec<IpNet>,
}

/// Routes the `answers` of a late lookup around the tunnel. Returns the
/// addresses that can be reached outside it; new servers go to `servers`.
fn admit<R: Router>(
    router: &mut R,
    servers: &mut Vec<Server<R>>,
    reach: &Reach,
    mut answers: Vec<SocketAddr>,
) -> Vec<SocketAddr> {
    answers.retain(|addr| {
        let ip = addr.ip();
        if !servers.iter().any(|(known, _)| *known == ip) {
            let mut route = None;
            if reach.covered.iter().any(|prefix| prefix.contains(&ip)) {
                route = router.outside(ip).ok().flatten();
            }
            // Fails if the user has a route to the address: then that one
            // is used and left alone.
            route = route.filter(|route| match router.add(route) {
                Ok(()) => true,
                Err(err) => {
                    warn!(server = %ip, %err, "cannot add the route to the server");
                    false
                }
            });
            servers.push((ip, route));
        }
        source_to(ip).is_some_and(|source| !reach.own.contains(&source))
    });
    answers
}

/// Looks a server name up until it has an answer.
struct Lookup {
    late: LateAddrs,
    resolve: fn(&str, u16) -> Vec<SocketAddr>,
    /// The lookup that is running.
    answer: Option<mpsc::Receiver<Vec<SocketAddr>>>,
    due: Duration,
    delay: Duration,
}

impl Lookup {
    fn new(late: LateAddrs) -> Self {
        Self {
            late,
            resolve: |host, port| {
                let found = (host, port).to_socket_addrs();
                found.map(Iterator::collect).unwrap_or_default()
            },
            answer: None,
            due: Duration::ZERO,
            delay: PERIOD,
        }
    }

    /// Starts a lookup when it is due and returns the answers of a finished
    /// one, empty if there is none. Never waits: without a network a lookup
    /// takes many seconds.
    fn poll(&mut self, now: Duration) -> Vec<SocketAddr> {
        if let Some(answer) = &self.answer {
            let found = match answer.try_recv() {
                Ok(found) => found,
                Err(mpsc::TryRecvError::Empty) => return Vec::new(),
                Err(mpsc::TryRecvError::Disconnected) => Vec::new(),
            };
            self.answer = None;
            self.due = now + self.delay;
            self.delay = self.delay.saturating_mul(2).min(RETRY_LOOKUP);
            return found;
        }
        if now >= self.due {
            let (tx, answer) = mpsc::channel();
            let (resolve, host, port) = (self.resolve, self.late.host.clone(), self.late.port);
            let lookup = thread::Builder::new().name("alpha-dns".into());
            if lookup.spawn(move || tx.send(resolve(&host, port))).is_ok() {
                self.answer = Some(answer);
            }
        }
        Vec::new()
    }

    /// Another network may have other DNS servers: ask again soon.
    fn hurry(&mut self, now: Duration) {
        self.due = now;
        self.delay = PERIOD;
    }
}

/// Waits one [`PERIOD`]; `false` once the watch is asked to stop.
fn wait(stop: &(Mutex<bool>, Condvar)) -> bool {
    let (stopping, wake) = stop;
    let guard = stopping.lock().unwrap_or_else(PoisonError::into_inner);
    let (stopping, _) = wake
        .wait_timeout_while(guard, PERIOD, |stopping| !*stopping)
        .unwrap_or_else(PoisonError::into_inner);
    !*stopping
}

fn run<R: Router>(
    mut router: R,
    mut servers: Vec<Server<R>>,
    reach: Reach,
    mut late: Option<Lookup>,
    stalled: &dyn Fn() -> bool,
    report: &dyn Fn(Uplink),
    stop: &(Mutex<bool>, Condvar),
) {
    let read = |servers: &[Server<R>]| -> Vec<Option<IpAddr>> {
        servers.iter().map(|(ip, _)| source_to(*ip)).collect()
    };
    let clock = TunnelClock::new();
    let mut state = Sources::new(reach.own.clone(), read(&servers));
    while wait(stop) {
        let now = clock.now();
        if let Some(lookup) = &mut late {
            let answers = lookup.poll(now);
            if !answers.is_empty() {
                let usable = admit(&mut router, &mut servers, &reach, answers);
                state = Sources::new(reach.own.clone(), read(&servers));
                if !usable.is_empty() {
                    info!(addresses = usable.len(), "found the HTTPS server");
                    // The client may have ended already.
                    let _ = lookup.late.found.send(usable);
                    late = None;
                }
            }
        }
        let look = state.step(now, read(&servers), stalled());
        let mut changed = false;
        if look != Look::Rest {
            changed = refresh(&mut router, &mut servers, look == Look::Reinstall);
            state.reread(read(&servers));
        }
        if state.moved(changed) {
            info!("the network changed, the server is reachable outside the tunnel");
            report(Uplink::Moved);
            if let Some(lookup) = &mut late {
                lookup.hurry(now);
            }
        }
        if state.went_offline() {
            info!("no network leads to the server");
            report(Uplink::Offline);
        }
    }
}

/// The source address the system would send from to reach `server`; nothing
/// is sent. `None`: no route at all.
fn source_to(server: IpAddr) -> Option<IpAddr> {
    let any: IpAddr = match server {
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let socket = UdpSocket::bind((any, 0)).ok()?;
    // The port does not matter to the choice of the route.
    socket.connect((server, 443)).ok()?;
    Some(socket.local_addr().ok()?.ip())
}

/// Points the route to every server at the current network. `reinstall`:
/// some do not work, so they are added again even if they look the same
/// (the system drops the routes of a link that went down). Returns whether
/// a different route was installed.
fn refresh<R: Router>(router: &mut R, servers: &mut [Server<R>], reinstall: bool) -> bool {
    let mut changed = false;
    for (server, route) in servers {
        let Some(current) = route else { continue };
        let wanted = match router.outside(*server) {
            Ok(Some(route)) => route,
            Ok(None) => continue,
            Err(err) => {
                debug!(%server, %err, "cannot look up the route to the server");
                continue;
            }
        };
        let different = wanted != *current;
        if !different && !reinstall {
            continue;
        }
        match router.replace(current, &wanted) {
            Ok(()) => {
                changed |= different;
                *current = wanted;
            }
            Err(err) => warn!(%server, %err, "cannot replace the route to the server"),
        }
    }
    changed
}

/// What to do with the routes after a reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Look {
    /// Nothing.
    Rest,
    /// Look for the gateway and replace a route that differs.
    Compare,
    /// The same, and add routes again that look right: some do not work.
    Reinstall,
}

/// Decides from the source addresses towards the servers when to look for
/// the gateway again. Pure logic: no clock and no system calls.
struct Sources {
    tunnel: Vec<IpAddr>,
    last: Vec<Option<IpAddr>>,
    /// The addresses outside the tunnel that the tunnel was last told of.
    outside: Vec<Option<IpAddr>>,
    /// Readings in a row without a way to any server.
    gone: u32,
    due: Duration,
    delay: Duration,
}

impl Sources {
    fn new(tunnel: Vec<IpAddr>, first: Vec<Option<IpAddr>>) -> Self {
        let mut this = Self {
            tunnel,
            last: first,
            outside: Vec::new(),
            gone: 0,
            due: Duration::ZERO,
            delay: PERIOD,
        };
        this.outside = this.outside_now();
        this
    }

    /// The last reading without the addresses of the tunnel.
    fn outside_now(&self) -> Vec<Option<IpAddr>> {
        let usable = |ip: &IpAddr| !self.tunnel.contains(ip);
        self.last.iter().map(|ip| ip.filter(usable)).collect()
    }

    /// Takes the reading at `now`. `stalled`: the server does not answer.
    fn step(&mut self, now: Duration, seen: Vec<Option<IpAddr>>, stalled: bool) -> Look {
        let news = seen != self.last;
        self.last = seen;
        let outside = self.outside_now();
        let lost = outside.iter().any(Option::is_none);
        if news {
            self.delay = PERIOD;
        } else if !lost && !stalled {
            self.delay = PERIOD;
            self.due = now;
            return Look::Rest;
        } else if now < self.due {
            return Look::Rest;
        } else {
            let longest = if outside.iter().all(Option::is_none) {
                RETRY_OFFLINE
            } else {
                RETRY_PARTIAL
            };
            self.delay = self.delay.saturating_mul(2).min(longest);
        }
        self.due = now + self.delay;
        if lost {
            Look::Reinstall
        } else {
            Look::Compare
        }
    }

    /// Takes a reading made right after the routes were refreshed.
    fn reread(&mut self, seen: Vec<Option<IpAddr>>) {
        self.last = seen;
    }

    /// True if the tunnel must be told: a server became reachable outside
    /// the tunnel, or is reached from another address or (`changed`)
    /// through another gateway.
    fn moved(&mut self, changed: bool) -> bool {
        let outside = self.outside_now();
        let news = outside
            .iter()
            .zip(&self.outside)
            .any(|(now, before)| now.is_some() && now != before);
        let reachable = outside.iter().any(Option::is_some);
        self.outside = outside;
        news || (changed && reachable)
    }

    /// True once when no server can be reached outside the tunnel any more.
    /// Called after every reading.
    fn went_offline(&mut self) -> bool {
        let outside = self.outside_now();
        if outside.is_empty() || outside.iter().any(Option::is_some) {
            self.gone = 0;
            return false;
        }
        self.gone = self.gone.saturating_add(1);
        self.gone == OFFLINE_READINGS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOME: &str = "192.168.1.2";
    const CAFE: &str = "192.168.2.2";
    const TUNNEL: &str = "10.77.0.2";

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn at(text: &str) -> Vec<Option<IpAddr>> {
        vec![Some(ip(text))]
    }

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    fn sources(first: Vec<Option<IpAddr>>) -> Sources {
        Sources::new(vec![ip(TUNNEL)], first)
    }

    #[test]
    fn negative_a_steady_network_costs_nothing() {
        let mut state = sources(at(HOME));
        for now in 1..1000 {
            assert_eq!(state.step(secs(now), at(HOME), false), Look::Rest);
            assert!(!state.moved(false));
        }
    }

    #[test]
    fn offline_is_reported_once_and_not_for_a_short_gap() {
        let mut state = sources(at(HOME));
        let mut read = |seen: Vec<Option<IpAddr>>| {
            state.reread(seen);
            state.went_offline()
        };
        // Two readings without a network are a change of the Wi-Fi.
        assert!(!read(vec![None]));
        assert!(!read(at(TUNNEL)));
        assert!(!read(at(CAFE)));
        let reported: Vec<bool> = (0..6).map(|_| read(vec![None])).collect();
        assert_eq!(reported, [false, false, true, false, false, false]);
        // Back, and gone again.
        assert!(!read(at(HOME)));
        assert_eq!((0..4).filter(|_| read(vec![None])).count(), 1);
    }

    #[test]
    fn negative_one_reachable_server_is_not_offline() {
        let mut state = Sources::new(vec![ip(TUNNEL)], vec![Some(ip(HOME)), None]);
        assert!((0..10).all(|_| !state.went_offline()));
        // Nor is a tunnel that has no server to watch.
        let mut state = Sources::new(vec![ip(TUNNEL)], Vec::new());
        assert!((0..10).all(|_| !state.went_offline()));
    }

    #[test]
    fn another_wifi_is_followed_and_reported_once() {
        let mut state = sources(at(HOME));
        // The link went down, the system dropped the route to the server.
        assert_eq!(state.step(secs(1), at(TUNNEL), false), Look::Reinstall);
        state.reread(at(TUNNEL));
        assert!(!state.moved(false), "nothing works yet");
        // Still offline: retried, but not in a rush.
        let looks = (2..62)
            .filter(|&now| state.step(secs(now), at(TUNNEL), false) != Look::Rest)
            .count();
        assert!((12..=16).contains(&looks), "{looks} looks in a minute");
        // The new network is there and the refresh installed a route.
        let now = (62..=67)
            .find(|&now| state.step(secs(now), at(TUNNEL), false) == Look::Reinstall)
            .expect("no look within 5 s");
        state.reread(at(CAFE));
        assert!(state.moved(true));
        assert_eq!(state.step(secs(now + 1), at(CAFE), false), Look::Rest);
        assert!(!state.moved(false));
    }

    #[test]
    fn a_new_address_on_a_working_route_is_reported() {
        let mut state = sources(at(HOME));
        assert_eq!(state.step(secs(1), at(CAFE), false), Look::Compare);
        state.reread(at(CAFE));
        assert!(state.moved(false));
    }

    #[test]
    fn return_to_the_same_network_is_reported() {
        let mut state = sources(at(HOME));
        assert_eq!(state.step(secs(1), vec![None], false), Look::Reinstall);
        assert!(!state.moved(false));
        assert_eq!(state.step(secs(2), at(HOME), false), Look::Compare);
        assert!(state.moved(false));
    }

    /// The same own address on a network with another gateway: only the
    /// silence of the server shows it.
    #[test]
    fn a_silent_server_makes_it_look_for_another_gateway() {
        let mut state = sources(at(HOME));
        assert_eq!(state.step(secs(1), at(HOME), true), Look::Compare);
        state.reread(at(HOME));
        assert!(!state.moved(false), "the same gateway is no move");
        let looks = (2..602)
            .filter(|&now| state.step(secs(now), at(HOME), true) != Look::Rest)
            .count();
        assert!((10..=16).contains(&looks), "{looks} looks in 10 minutes");
        assert!(state.moved(true), "another gateway is one");
    }

    #[test]
    fn negative_an_unreachable_family_does_not_hide_or_flood() {
        let dual = |v4: &str| vec![Some(ip(v4)), Some(ip("fd77::2"))];
        let mut state = Sources::new(vec![ip(TUNNEL), ip("fd77::2")], dual(HOME));
        let looks = (1..601)
            .filter(|&now| state.step(secs(now), dual(HOME), false) != Look::Rest)
            .count();
        assert!(looks <= 16, "{looks} looks in 10 minutes");
        assert!(!state.moved(false));
        assert_eq!(state.step(secs(601), dual(CAFE), false), Look::Reinstall);
        assert!(state.moved(false));
    }

    /// Routes as plain words; `gateway` is the network of the moment.
    struct FakeRouter {
        gateway: Option<&'static str>,
        broken: bool,
        calls: Vec<String>,
    }

    impl Router for FakeRouter {
        type Route = String;

        fn outside(&self, server: IpAddr) -> Result<Option<String>, Error> {
            Ok(self.gateway.map(|gw| format!("{server} via {gw}")))
        }

        fn add(&mut self, route: &String) -> Result<(), Error> {
            self.calls.push(format!("+ {route}"));
            if self.broken {
                return Err("refused".into());
            }
            Ok(())
        }

        fn replace(&mut self, old: &String, new: &String) -> Result<(), Error> {
            self.calls.push(format!("{old} -> {new}"));
            if self.broken {
                return Err("refused".into());
            }
            Ok(())
        }
    }

    #[test]
    fn refresh_replaces_only_what_is_needed() {
        let server = ip("203.0.113.10");
        let mut router = FakeRouter {
            gateway: Some("gw1"),
            broken: false,
            calls: Vec::new(),
        };
        let mut routes = vec![(server, Some("203.0.113.10 via gw1".to_owned()))];
        assert!(!refresh(&mut router, &mut routes, false));
        assert!(router.calls.is_empty());
        // The system dropped the route, the gateway is the same.
        assert!(!refresh(&mut router, &mut routes, true));
        assert_eq!(router.calls.len(), 1);
        // No network: the last known route stays.
        router.gateway = None;
        assert!(!refresh(&mut router, &mut routes, true));
        assert_eq!(router.calls.len(), 1);
        router.gateway = Some("gw2");
        assert!(refresh(&mut router, &mut routes, false));
        assert_eq!(routes[0].1.as_deref(), Some("203.0.113.10 via gw2"));
        assert_eq!(
            router.calls[1],
            "203.0.113.10 via gw1 -> 203.0.113.10 via gw2"
        );
    }

    #[test]
    fn negative_a_refused_route_is_tried_again() {
        let mut router = FakeRouter {
            gateway: Some("gw2"),
            broken: true,
            calls: Vec::new(),
        };
        let mut routes = vec![(ip("203.0.113.10"), Some("203.0.113.10 via gw1".to_owned()))];
        assert!(!refresh(&mut router, &mut routes, false));
        router.broken = false;
        assert!(refresh(&mut router, &mut routes, false));
        assert_eq!(router.calls.len(), 2);
    }

    /// Another VPN's policy routing chose the way to the second server, and
    /// the user the way to the third.
    #[test]
    fn negative_routes_chosen_by_others_are_left_alone() {
        let [ours, vpn, users] = ["203.0.113.1", "203.0.113.2", "203.0.113.3"].map(ip);
        let mut router = FakeRouter {
            gateway: Some("gw1"),
            broken: false,
            calls: Vec::new(),
        };
        let installed = ["203.0.113.1 via gw1", "203.0.113.2 dev wg0"].map(str::to_owned);
        let mut servers = managed(&router, &[ours, vpn, users], &installed);
        router.gateway = Some("gw2");
        assert!(refresh(&mut router, &mut servers, true));
        assert_eq!(router.calls, ["203.0.113.1 via gw1 -> 203.0.113.1 via gw2"]);
    }

    fn reach(own: &[&str], covered: &[&str]) -> Reach {
        Reach {
            own: own.iter().map(|text| ip(text)).collect(),
            covered: covered.iter().map(|text| text.parse().unwrap()).collect(),
        }
    }

    /// Loopback addresses stand for servers that the system can reach.
    #[test]
    fn late_answers_get_routes_around_the_tunnel() {
        let mut router = FakeRouter {
            gateway: Some("gw1"),
            broken: false,
            calls: Vec::new(),
        };
        let answers: Vec<SocketAddr> = ["127.0.0.1:443", "127.0.0.2:443"]
            .map(|addr| addr.parse().unwrap())
            .to_vec();
        // The first is the UDP server too and has its route.
        let mut servers = vec![(ip("127.0.0.1"), None)];
        let full = reach(&[TUNNEL], &["0.0.0.0/0"]);
        let usable = admit(&mut router, &mut servers, &full, answers.clone());
        assert_eq!(usable, answers);
        assert_eq!(router.calls, ["+ 127.0.0.2 via gw1"]);
        // From now on the watch keeps the route up to date.
        router.gateway = Some("gw2");
        assert!(refresh(&mut router, &mut servers, false));

        // A split tunnel that does not take the address needs no route.
        router.calls.clear();
        let split = reach(&[TUNNEL], &["10.77.0.0/24"]);
        let usable = admit(&mut router, &mut Vec::new(), &split, answers.clone());
        assert_eq!(usable, answers);
        assert!(router.calls.is_empty());
    }

    /// Without a route the connection would go into the tunnel.
    #[test]
    fn negative_an_answer_that_leads_into_the_tunnel_is_not_used() {
        let mut router = FakeRouter {
            gateway: None,
            broken: false,
            calls: Vec::new(),
        };
        let answers = vec!["127.0.0.1:443".parse().unwrap()];
        let full = reach(&["127.0.0.1"], &["0.0.0.0/0"]);
        for _ in 0..2 {
            assert!(admit(&mut router, &mut Vec::new(), &full, answers.clone()).is_empty());
            // Nor does a refused route help.
            (router.gateway, router.broken) = (Some("gw1"), true);
        }
    }

    #[test]
    fn lookup_repeats_until_the_name_has_an_address() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static LOOKUPS: AtomicUsize = AtomicUsize::new(0);
        let (found, _keep) = tokio::sync::watch::channel(Vec::new());
        let mut lookup = Lookup::new(LateAddrs {
            host: "vpn.example".to_owned(),
            port: 443,
            found,
        });
        lookup.resolve = |host, port| {
            assert_eq!((host, port), ("vpn.example", 443));
            match LOOKUPS.fetch_add(1, Ordering::SeqCst) {
                0..=8 => Vec::new(),
                _ => vec![SocketAddr::from(([203, 0, 113, 10], 443))],
            }
        };
        // Waits for the lookup thread, at an unchanged protocol time.
        let mut poll = |now: u64, runs: bool| {
            let mut found = lookup.poll(secs(now));
            while found.is_empty() && lookup.answer.is_some() {
                assert!(runs, "a lookup at {now}");
                thread::yield_now();
                found = lookup.poll(secs(now));
            }
            found
        };
        let mut at = 0;
        for wait in [1, 2, 4, 8, 16, 32, 60, 60, 60] {
            assert!(poll(at, true).is_empty());
            assert!(poll(at + wait - 1, false).is_empty());
            at += wait;
        }
        let found = poll(at, true);
        assert_eq!(found, [SocketAddr::from(([203, 0, 113, 10], 443))]);
        assert_eq!(LOOKUPS.load(Ordering::SeqCst), 10);
    }

    #[test]
    fn source_of_a_local_server_is_local() {
        assert_eq!(source_to(ip("127.0.0.1")), Some(ip("127.0.0.1")));
    }

    #[test]
    fn watch_stops_promptly_and_without_servers_starts_no_thread() {
        let router = || FakeRouter {
            gateway: None,
            broken: false,
            calls: Vec::new(),
        };
        let start = |servers: &[IpAddr]| {
            let tunnel = Tunnel {
                addresses: &[],
                allowed: &[],
                servers,
                late: None,
            };
            UplinkWatch::start(router(), tunnel, &[], || false, |_| {}).unwrap()
        };
        assert!(start(&[]).thread.is_none());
        let watch = start(&[ip("127.0.0.1")]);
        assert!(watch.thread.is_some());
        let started = std::time::Instant::now();
        drop(watch);
        assert!(started.elapsed() < Duration::from_millis(900));
    }
}
