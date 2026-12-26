//! Rules that turn the tunnel on and off by network (`ROADMAP.md` T-28.2).
//!
//! The rules of the Android app (`apps/autotunnel`) for a computer: the same
//! patterns, choice of the tunnel, hold after a manual change and delay
//! before a stop. Mobile data and sign-in pages are left out, the desktop
//! has no settings for them. Pure logic: no clock and no system calls.

use std::collections::HashSet;
use std::time::Duration;

/// The network the computer uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Network {
    /// A wired network.
    Ethernet,
    /// Wi-Fi, or another network whose name is not known.
    Wifi {
        /// Its name, `None` if unknown.
        ssid: Option<String>,
        /// Address of the access point, `aa:bb:cc:dd:ee:ff`.
        bssid: Option<String>,
    },
}

/// The user's settings. Entries of `trusted_wifi` and of the tunnels are
/// names or access point addresses; with `use_wildcards` they may hold `*`,
/// `?`, a leading `!` (never this network) and `\` before a literal character.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rules {
    /// Off: nothing is started or stopped.
    pub enabled: bool,
    /// Keep a tunnel up on Wi-Fi that is not trusted.
    pub on_wifi: bool,
    /// Keep a tunnel up on a wired network.
    pub on_ethernet: bool,
    /// No tunnel on these networks.
    pub trusted_wifi: Vec<String>,
    /// Trusted names taken as they are, never as patterns or addresses.
    pub exact_wifi: Vec<String>,
    /// Entries may be patterns.
    pub use_wildcards: bool,
    /// Stop the tunnel without a network.
    pub stop_on_no_network: bool,
    /// How long a trusted Wi-Fi must last before the tunnel stops.
    pub wifi_stop_delay: Duration,
    /// Id of the tunnel for every network without one of its own; the first
    /// tunnel if missing.
    pub default_tunnel: Option<String>,
    /// Id of the tunnel for untrusted Wi-Fi.
    pub wifi_tunnel: Option<String>,
    /// Id of the tunnel for a wired network.
    pub ethernet_tunnel: Option<String>,
    /// The tunnels in the order of the list.
    pub tunnels: Vec<TunnelRule>,
}

/// A tunnel that the rules can start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelRule {
    /// Its id in the settings.
    pub id: String,
    /// The name it runs under.
    pub name: String,
    /// Wi-Fi entries on which this tunnel is the one to start.
    pub wifi: Vec<String>,
}

/// What the rules want done.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Start the tunnel with this id in place of any other.
    Start(String),
    /// Stop the tunnel.
    Stop,
}

enum Target<'a> {
    On(&'a TunnelRule),
    Off { trusted: bool },
    Keep,
}

impl Rules {
    fn target(&self, network: Option<&Network>) -> Target<'_> {
        if !self.enabled {
            return Target::Keep;
        }
        let off = Target::Off { trusted: false };
        match network {
            None if self.stop_on_no_network => off,
            None => Target::Keep,
            Some(Network::Ethernet) if self.on_ethernet => self.start(&self.ethernet_tunnel),
            Some(Network::Ethernet) => off,
            Some(Network::Wifi { ssid, bssid }) => {
                let place = Place {
                    ssid: ssid.as_deref().filter(|s| !s.is_empty()),
                    bssid: bssid.as_deref().filter(|s| !s.is_empty()),
                };
                if self.trusts(place) {
                    return Target::Off { trusted: true };
                }
                if !self.on_wifi {
                    return off;
                }
                match self.mapped(place) {
                    Some(tunnel) => Target::On(tunnel),
                    None => self.start(&self.wifi_tunnel),
                }
            }
        }
    }

    /// A known address can establish trust without a name unless an exception needs it.
    fn trusts(&self, place: Place<'_>) -> bool {
        let list = self.patterns(&self.trusted_wifi);
        if excluded(&list, place) {
            return false;
        }
        let exact = place
            .ssid
            .is_some_and(|ssid| self.exact_wifi.iter().any(|e| e == ssid));
        exact || list.iter().any(|p| !p.negated && p.matches(place))
    }

    /// The tunnel whose entry names the place best; the first of equals.
    fn mapped(&self, place: Place<'_>) -> Option<&TunnelRule> {
        let mut best: Option<(&TunnelRule, Rank)> = None;
        for tunnel in &self.tunnels {
            let list = self.patterns(&tunnel.wifi);
            if excluded(&list, place) {
                continue;
            }
            let rank = list
                .iter()
                .filter(|p| !p.negated && p.matches(place))
                .map(Pattern::rank)
                .max();
            if let Some(rank) = rank {
                if best.is_none_or(|(_, top)| rank > top) {
                    best = Some((tunnel, rank));
                }
            }
        }
        best.map(|(tunnel, _)| tunnel)
    }

    fn start(&self, preferred: &Option<String>) -> Target<'_> {
        let find = |id: &Option<String>| {
            let id = id.as_ref()?;
            self.tunnels.iter().find(|t| &t.id == id)
        };
        find(preferred)
            .or_else(|| find(&self.default_tunnel))
            .or_else(|| self.tunnels.first())
            .map_or(Target::Off { trusted: false }, Target::On)
    }

    fn patterns(&self, entries: &[String]) -> Vec<Pattern> {
        entries
            .iter()
            .filter_map(|e| Pattern::parse(e.trim(), self.use_wildcards))
            .collect()
    }

    /// What makes `network` another one than before. The access point counts
    /// only if some entry names one.
    fn identity(&self, network: Option<&Network>) -> Option<Network> {
        let mut identity = network?.clone();
        if let Network::Wifi { bssid, .. } = &mut identity {
            let mut lists = self.tunnels.iter().map(|t| &t.wifi);
            let uses = |list: &Vec<String>| self.patterns(list).iter().any(|p| p.is_bssid);
            if !uses(&self.trusted_wifi) && !lists.any(uses) {
                *bssid = None;
            }
        }
        Some(identity)
    }
}

/// True if a `!` entry matches or cannot be checked.
fn excluded(list: &[Pattern], place: Place<'_>) -> bool {
    list.iter().any(|p| p.negated && p.matches(place))
}

#[derive(Clone, Copy)]
struct Place<'a> {
    ssid: Option<&'a str>,
    bssid: Option<&'a str>,
}

/// How closely an entry names a network; the greatest wins: without
/// wildcards first, an address before a name, then the longer pattern.
type Rank = (bool, bool, usize);

#[derive(Debug, PartialEq, Eq)]
enum Token {
    Literal(char),
    AnyChar,
    AnyRun,
}

/// One entry of a list.
#[derive(Debug)]
struct Pattern {
    negated: bool,
    is_bssid: bool,
    tokens: Vec<Token>,
}

impl Pattern {
    /// `None` for an entry that can never match.
    fn parse(raw: &str, wildcards: bool) -> Option<Self> {
        let (negated, body) = match raw.strip_prefix('!') {
            Some(body) if wildcards => (true, body),
            _ => (false, raw),
        };
        if body.is_empty() {
            return None;
        }
        let lower = body.to_ascii_lowercase();
        let is_bssid = is_address(&lower) || (wildcards && is_address_pattern(&lower));
        let body = if is_bssid { &lower } else { body };
        let tokens = if wildcards {
            tokenize(body)
        } else {
            body.chars().map(Token::Literal).collect()
        };
        Some(Self {
            negated,
            is_bssid,
            tokens,
        })
    }

    fn matches(&self, place: Place<'_>) -> bool {
        let subject = if self.is_bssid {
            place.bssid
        } else {
            place.ssid
        };
        // Missing information neither establishes a match nor clears an exception.
        subject.map_or(self.negated, |s| glob(&self.tokens, s))
    }

    fn rank(&self) -> Rank {
        let exact = self.tokens.iter().all(|t| matches!(t, Token::Literal(_)));
        (exact, self.is_bssid, self.tokens.len())
    }
}

/// `aa:bb:cc:dd:ee:ff`, in lower case.
fn is_address(text: &str) -> bool {
    let mut pairs = 0;
    text.split(':').all(|pair| {
        pairs += 1;
        pair.len() == 2 && pair.bytes().all(|b| b.is_ascii_hexdigit())
    }) && pairs == 6
}

/// Part of an address with wildcards, such as `aa:bb:cc:*`.
fn is_address_pattern(text: &str) -> bool {
    text.bytes().filter(|&b| b == b':').count() >= 2
        && text
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || matches!(b, b':' | b'*' | b'?'))
}

fn tokenize(body: &str) -> Vec<Token> {
    let mut out = Vec::with_capacity(body.len());
    let mut chars = body.chars();
    while let Some(c) = chars.next() {
        match c {
            // A lone `\` at the end stands for itself.
            '\\' => out.push(Token::Literal(chars.next().unwrap_or('\\'))),
            '*' if out.last() == Some(&Token::AnyRun) => {}
            '*' => out.push(Token::AnyRun),
            '?' => out.push(Token::AnyChar),
            c => out.push(Token::Literal(c)),
        }
    }
    out
}

/// Goes back to the last `*` only, so a hostile name costs little.
fn glob(tokens: &[Token], text: &str) -> bool {
    let text: Vec<char> = text.chars().collect();
    let (mut t, mut i) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while let Some(c) = text.get(i) {
        let step = match tokens.get(t) {
            Some(Token::AnyRun) => {
                star = Some((t, i));
                t += 1;
                continue;
            }
            Some(Token::AnyChar) => true,
            Some(Token::Literal(l)) => l == c,
            None => false,
        };
        if step {
            t += 1;
            i += 1;
        } else if let Some((at, from)) = star {
            star = Some((at, from + 1));
            t = at + 1;
            i = from + 1;
        } else {
            return false;
        }
    }
    tokens
        .get(t..)
        .is_some_and(|rest| rest.iter().all(|t| *t == Token::AnyRun))
}

/// The rules at work: what they last saw and what the user did since. Times
/// are readings of any clock that only goes forward.
#[derive(Debug, Default)]
pub struct Engine {
    rules: Rules,
    /// `None` until the network is known: nothing is decided before.
    network: Option<Option<Network>>,
    /// Name of the tunnel that runs.
    running: Option<String>,
    /// The network on which the user started or stopped a tunnel by hand: the
    /// rules wait for another one.
    held: Option<Option<Network>>,
    /// A stop on the trusted network, and when it is due.
    stop: Option<(Option<Network>, Duration)>,
    retry: bool,
}

impl Engine {
    /// The rules in force.
    #[must_use]
    pub fn rules(&self) -> &Rules {
        &self.rules
    }

    /// The network as last reported.
    #[must_use]
    pub fn network(&self) -> Option<&Network> {
        self.network.as_ref()?.as_ref()
    }

    /// True until the first network list and when `network` is another one.
    #[must_use]
    pub fn is_news(&self, network: &Option<Network>) -> bool {
        self.network.as_ref() != Some(network)
    }

    /// True while a manual change holds the rules off.
    #[must_use]
    pub fn is_held(&self) -> bool {
        self.held.is_some()
    }

    /// The tunnel `running` runs now, whoever started it. Decides nothing.
    pub fn set_running(&mut self, running: Option<String>) {
        self.running = running;
    }

    /// The computer is on `network` now.
    pub fn network_changed(&mut self, now: Duration, network: Option<Network>) -> Option<Action> {
        let first = self.network.is_none();
        let identity = self.rules.identity(network.as_ref());
        self.network = Some(network);
        if let Some(held) = &mut self.held {
            if first {
                // The user was faster than the first look at the network.
                *held = identity;
            } else if identity.is_some() && identity != *held {
                // No network is a pause, not another network.
                self.held = None;
            }
        }
        self.evaluate(now)
    }

    /// The user changed the settings. Turning the rules on ends a hold.
    pub fn rules_changed(&mut self, now: Duration, rules: Rules) -> Option<Action> {
        if rules.enabled && !self.rules.enabled {
            self.held = None;
        }
        self.rules = rules;
        self.evaluate(now)
    }

    /// The user started the tunnel `running` by hand, or stopped it.
    pub fn manual(&mut self, running: Option<String>) {
        self.running = running;
        self.stop = None;
        self.retry = false;
        if self.rules.enabled {
            self.held = Some(self.rules.identity(self.network()));
        }
    }

    /// The last action failed: [`Engine::poll`] tries again.
    pub fn failed(&mut self) {
        self.retry = true;
    }

    /// Time has passed: what is due now.
    pub fn poll(&mut self, now: Duration) -> Option<Action> {
        let due = self.stop.as_ref().is_some_and(|(_, at)| now >= *at);
        if due || self.retry {
            self.evaluate(now)
        } else {
            None
        }
    }

    fn evaluate(&mut self, now: Duration) -> Option<Action> {
        self.retry = false;
        let stop = self.stop.take();
        let network = self.network.as_ref()?.as_ref();
        if self.held.is_some() {
            return None;
        }
        match self.rules.target(network) {
            Target::Keep => None,
            Target::On(tunnel) => {
                if self.running.as_ref() == Some(&tunnel.name) {
                    return None;
                }
                let id = tunnel.id.clone();
                self.running = Some(tunnel.name.clone());
                Some(Action::Start(id))
            }
            Target::Off { trusted } => {
                self.running.as_ref()?;
                if trusted {
                    let identity = self.rules.identity(network);
                    // Another trusted network starts a wait of its own.
                    let at = match stop {
                        Some((before, at)) if before == identity => at,
                        _ => now.saturating_add(self.rules.wifi_stop_delay),
                    };
                    if now < at {
                        self.stop = Some((identity, at));
                        return None;
                    }
                }
                self.running = None;
                Some(Action::Stop)
            }
        }
    }
}

/// Checks what the rest relies on: every tunnel can be told from the others.
pub(super) fn check_tunnels(tunnels: &[TunnelRule]) -> Result<(), &'static str> {
    let mut seen = HashSet::new();
    let ok = tunnels
        .iter()
        .all(|t| !t.id.is_empty() && seen.insert(&t.id));
    ok.then_some(()).ok_or("bad tunnel id")
}

#[cfg(test)]
mod tests;
