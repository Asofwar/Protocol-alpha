//! Pure helpers of the macOS client (`ROADMAP.md` T-15): interface names,
//! the arguments of `ifconfig` and `route`, the parsing of `route -n get`
//! and the choice of routes. Nothing here runs a command, so the tests run
//! on every OS; the runner itself is `macos.rs`.
//!
//! Command output is external input: it is parsed without panics, and every
//! value taken from it is checked before it goes into another command
//! (`CLAUDE.md` §6.7).

#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;

/// Longest interface name macOS accepts (`IFNAMSIZ` is 16 with the NUL).
const MAX_IFNAME_LEN: usize = 15;

/// Routes that cover all of IPv4 without replacing the default route.
const SPLIT_DEFAULT_V4: [&str; 2] = ["0.0.0.0/1", "128.0.0.0/1"];

/// Routes that cover all of IPv6 without replacing the default route.
const SPLIT_DEFAULT_V6: [&str; 2] = ["::/1", "8000::/1"];

/// DNS settings of the tunnel in the dynamic store of macOS. A key of our
/// own: the settings of the network services stay as they are, and nothing
/// of it survives a restart.
const DNS_KEY: &str = "State:/Network/Service/io.github.asofwar.protocolalpha/DNS";

/// Input of `scutil` that sends the lookups of every name to `dns`, then
/// shows the stored settings (see [`dns_is_set`]). The empty match domain
/// covers all names.
pub(crate) fn dns_set_script(dns: &[IpAddr]) -> String {
    let servers: Vec<String> = dns.iter().map(IpAddr::to_string).collect();
    format!(
        "d.init\n\
         d.add ServerAddresses * {}\n\
         d.add SupplementalMatchDomains * \"\"\n\
         set {DNS_KEY}\n\
         show {DNS_KEY}\n\
         quit\n",
        servers.join(" ")
    )
}

/// Input of `scutil` that takes the settings of [`dns_set_script`] back.
pub(crate) fn dns_remove_script() -> String {
    format!("remove {DNS_KEY}\nquit\n")
}

/// True if the answer to [`dns_set_script`] shows all of `dns` as stored.
/// The exit status of `scutil` is 0 even when it was refused.
pub(crate) fn dns_is_set(output: &str, dns: &[IpAddr]) -> bool {
    let stored: Vec<IpAddr> = output
        .lines()
        .filter_map(|line| line.split_once(" : ")?.1.trim().parse().ok())
        .collect();
    dns.iter().all(|server| stored.contains(server))
}

/// IP family of an address or a route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Family {
    /// IPv4.
    V4,
    /// IPv6.
    V6,
}

impl Family {
    /// Family of a prefix.
    pub(crate) fn of_net(net: &IpNet) -> Self {
        match net {
            IpNet::V4(_) => Self::V4,
            IpNet::V6(_) => Self::V6,
        }
    }

    /// Family of an address.
    pub(crate) fn of_addr(addr: &IpAddr) -> Self {
        match addr {
            IpAddr::V4(_) => Self::V4,
            IpAddr::V6(_) => Self::V6,
        }
    }

    /// The `route` modifier that selects the family.
    fn route_flag(self) -> &'static str {
        match self {
            Self::V4 => "-inet",
            Self::V6 => "-inet6",
        }
    }

    /// Name for logs and errors.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::V4 => "IPv4",
            Self::V6 => "IPv6",
        }
    }

    /// The two halves that send the whole family into the tunnel and stay
    /// more specific than the host's default route.
    pub(crate) fn split_default(self) -> [&'static str; 2] {
        match self {
            Self::V4 => SPLIT_DEFAULT_V4,
            Self::V6 => SPLIT_DEFAULT_V6,
        }
    }
}

/// Checks the `--interface` name of `alpha up` and `alpha down`, by the same
/// rules as on Linux and Windows. It names the PID file, so it never holds
/// a path separator.
pub(crate) fn validate_ifname(ifname: &str) -> Result<(), &'static str> {
    if ifname.is_empty()
        || ifname.len() > MAX_IFNAME_LEN
        || !ifname
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("invalid interface name");
    }
    Ok(())
}

/// True for a utun name that tun-rs can open: `utun` and a unit number
/// without sign or leading zero, at most 65535.
pub(crate) fn is_utun_name(name: &str) -> bool {
    let Some(unit) = name.strip_prefix("utun") else {
        return false;
    };
    !unit.is_empty()
        && unit.bytes().all(|b| b.is_ascii_digit())
        && (unit == "0" || !unit.starts_with('0'))
        && unit.parse::<u16>().is_ok()
}

/// The utun to ask for: the requested name if it is one (`utunN`),
/// otherwise `None` and the kernel takes the next free unit. Any other
/// name (the default `alpha0`) only names the PID file.
pub(crate) fn requested_utun(ifname: &str) -> Option<&str> {
    is_utun_name(ifname).then_some(ifname)
}

/// `ifconfig` arguments that add `addr` to the utun interface.
///
/// utun is point-to-point, so an IPv4 address needs a destination; as in
/// `wg-quick` it is the address itself. The kernel adds no route for the
/// prefix of an IPv4 address on such an interface; see [`plan_routes`].
pub(crate) fn ifconfig_address_args(utun: &str, addr: &IpNet) -> Vec<String> {
    match addr {
        IpNet::V4(net) => vec![
            utun.to_owned(),
            "inet".to_owned(),
            net.to_string(),
            net.addr().to_string(),
            "alias".to_owned(),
        ],
        IpNet::V6(net) => vec![
            utun.to_owned(),
            "inet6".to_owned(),
            net.to_string(),
            "alias".to_owned(),
        ],
    }
}

/// A full tunnel of one family: `0.0.0.0/0` or `::/0` in `allowed_ips`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FullTunnel {
    /// Family of the tunnel.
    pub(crate) family: Family,
    /// Server addresses of this family that need a route around the tunnel
    /// through the original default route.
    pub(crate) bypass: Vec<IpAddr>,
}

/// The routes of a tunnel, in the order they are installed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct RoutePlan {
    /// Full tunnels: host routes to the servers, then the split halves.
    pub(crate) full: Vec<FullTunnel>,
    /// Other prefixes routed into the interface: the networks of the
    /// interface addresses (Linux and Windows add these with the address)
    /// and, on a client, the other `allowed_ips`. Canonical, no duplicates.
    pub(crate) prefixes: Vec<IpNet>,
}

/// Chooses the routes of a tunnel. A server (`client == false`) only gets
/// the networks of its addresses, as on Linux and Windows.
pub(crate) fn plan_routes(
    client: bool,
    addresses: &[IpNet],
    allowed: &[Vec<IpNet>],
    servers: &[IpAddr],
) -> RoutePlan {
    let mut plan = RoutePlan::default();
    let mut push = |prefix: IpNet| {
        let prefix = prefix.trunc();
        if !plan.prefixes.contains(&prefix) {
            plan.prefixes.push(prefix);
        }
    };
    for addr in addresses {
        // A host address needs no network route; a /0 address would
        // replace the default route, so it gets none either.
        if addr.prefix_len() != 0 && addr.prefix_len() < addr.max_prefix_len() {
            push(*addr);
        }
    }
    if client {
        for prefix in allowed.iter().flatten() {
            if prefix.prefix_len() != 0 {
                push(*prefix);
            }
        }
        for family in [Family::V4, Family::V6] {
            let full = allowed
                .iter()
                .flatten()
                .any(|p| p.prefix_len() == 0 && Family::of_net(p) == family);
            if full {
                plan.full.push(FullTunnel {
                    family,
                    bypass: servers
                        .iter()
                        .copied()
                        .filter(|s| Family::of_addr(s) == family)
                        .collect(),
                });
            }
        }
    }
    plan
}

/// A route as the `route` arguments that add it and those that delete it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RouteArgs {
    /// Arguments of `route` that add the route.
    pub(crate) add: Vec<String>,
    /// Arguments of `route` that delete it again.
    pub(crate) delete: Vec<String>,
    /// Arguments of `route` that delete whatever leads to the same address,
    /// run before `add`: a killed service leaves its route to the server
    /// behind. `None` for routes that go with the interface.
    pub(crate) clear: Option<Vec<String>>,
}

impl RouteArgs {
    fn new(spec: Vec<String>) -> Self {
        Self {
            add: route_args("add", &spec),
            delete: route_args("delete", &spec),
            clear: None,
        }
    }
}

/// `route -n <cmd> <spec>`.
fn route_args(cmd: &str, spec: &[String]) -> Vec<String> {
    ["-n".to_owned(), cmd.to_owned()]
        .into_iter()
        .chain(spec.iter().cloned())
        .collect()
}

/// Route of `dest` (`net/len`) straight into the utun interface.
pub(crate) fn interface_route(family: Family, dest: &str, utun: &str) -> RouteArgs {
    RouteArgs::new(vec![
        family.route_flag().to_owned(),
        dest.to_owned(),
        "-interface".to_owned(),
        utun.to_owned(),
    ])
}

/// Host route to a server through the original default route, so that the
/// tunnel's own packets do not loop into the tunnel.
pub(crate) fn bypass_route(
    server: IpAddr,
    default: &DefaultRoute,
) -> Result<RouteArgs, &'static str> {
    let family = Family::of_addr(&server);
    if family != default.family {
        return Err("server address and default route are of different families");
    }
    let mut spec = vec![
        family.route_flag().to_owned(),
        "-host".to_owned(),
        server.to_string(),
    ];
    // Without a gateway `route` deletes the one there is.
    let clear = route_args("delete", &spec);
    match &default.gateway {
        Some(gateway) => spec.push(gateway.clone()),
        None => {
            spec.push("-interface".to_owned());
            spec.push(default.interface.clone());
        }
    }
    Ok(RouteArgs {
        clear: Some(clear),
        ..RouteArgs::new(spec)
    })
}

/// `route` arguments that print the default route of `family`.
pub(crate) fn route_get_default_args(family: Family) -> Vec<String> {
    vec![
        "-n".to_owned(),
        "get".to_owned(),
        family.route_flag().to_owned(),
        "default".to_owned(),
    ]
}

/// `route` arguments that print the route the host uses for `prefix`.
pub(crate) fn route_get_args(prefix: &IpNet) -> Vec<String> {
    vec![
        "-n".to_owned(),
        "get".to_owned(),
        Family::of_net(prefix).route_flag().to_owned(),
        prefix.to_string(),
    ]
}

/// The original default route of one family, from `route -n get default`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DefaultRoute {
    /// Family of the route.
    pub(crate) family: Family,
    /// Next hop, a checked address; an IPv6 link-local one carries its
    /// scope (`fe80::1%en0`). `None` when the default route goes straight
    /// into an interface (PPP, another VPN's utun).
    pub(crate) gateway: Option<String>,
    /// Interface of the route, a checked name.
    pub(crate) interface: String,
}

/// Fields of `route -n get` output, as printed.
#[derive(Debug, Default)]
struct RouteGetFields<'a> {
    destination: Option<&'a str>,
    mask: Option<&'a str>,
    gateway: Option<&'a str>,
    interface: Option<&'a str>,
}

/// Splits `route -n get` output into its `key: value` lines; the first
/// line of each key wins and unknown lines are skipped.
fn route_get_fields(text: &str) -> RouteGetFields<'_> {
    let mut fields = RouteGetFields::default();
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let slot = match key.trim() {
            "destination" => &mut fields.destination,
            "mask" => &mut fields.mask,
            "gateway" => &mut fields.gateway,
            "interface" => &mut fields.interface,
            _ => continue,
        };
        if slot.is_none() {
            *slot = Some(value.trim());
        }
    }
    fields
}

/// True for an interface name as macOS prints it (`en0`, `utun3`,
/// `bridge100`): it cannot be read as an option or a path.
fn is_ifname(name: &str) -> bool {
    name.len() <= MAX_IFNAME_LEN
        && name.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
        && name.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// True for the way `route` prints the destination or mask of a default route.
fn is_default_word(value: &str, family: Family) -> bool {
    value == "default"
        || match family {
            Family::V4 => value == "0.0.0.0",
            Family::V6 => value == "::",
        }
}

/// Parses `route -n get [-inet6] default`.
///
/// Fails on output without a valid interface, on a route that is not the
/// default one and on a gateway that is neither an address of `family` nor
/// a link (`link#N`, an interface route).
pub(crate) fn parse_default_route(
    text: &str,
    family: Family,
) -> Result<DefaultRoute, &'static str> {
    let fields = route_get_fields(text);
    let is_default = |value: Option<&str>| value.is_none_or(|v| is_default_word(v, family));
    if !is_default(fields.destination) || !is_default(fields.mask) {
        return Err("`route -n get default` printed a route that is not the default one");
    }
    let interface = fields
        .interface
        .filter(|name| is_ifname(name))
        .ok_or("`route -n get default` printed no valid interface")?;
    let gateway = match fields.gateway {
        None => None,
        Some(link) if link.starts_with("link#") => None,
        Some(gateway) => Some(parse_gateway(gateway, family, interface)?),
    };
    Ok(DefaultRoute {
        family,
        gateway,
        interface: interface.to_owned(),
    })
}

/// `netstat` arguments that print the routing table of `family`.
pub(crate) fn netstat_args(family: Family) -> [&'static str; 3] {
    let family = match family {
        Family::V4 => "inet",
        Family::V6 => "inet6",
    };
    ["-nr", "-f", family]
}

/// The default route of `family` outside the tunnel `utun`, from
/// `netstat -nr`: while a full tunnel runs, `route -n get default` may
/// answer with the half that leads into it. The first default route is the
/// one macOS uses; those of single interfaces (flag `I`) are for programs
/// that ask for the interface by name.
pub(crate) fn parse_netstat_default(
    text: &str,
    family: Family,
    utun: &str,
) -> Option<DefaultRoute> {
    // Its place depends on the macOS version: older ones print `Refs` and
    // `Use` before it.
    let mut netif = None;
    text.lines().find_map(|line| {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.first() == Some(&"Destination") {
            netif = cols.iter().position(|name| *name == "Netif");
            return None;
        }
        let ["default", gateway, flags, ..] = cols.as_slice() else {
            return None;
        };
        let interface = *cols.get(netif?)?;
        if flags.contains('I') || interface == utun || !is_ifname(interface) {
            return None;
        }
        let gateway = if gateway.starts_with("link#") {
            None
        } else {
            Some(parse_gateway(gateway, family, interface).ok()?)
        };
        Some(DefaultRoute {
            family,
            gateway,
            interface: interface.to_owned(),
        })
    })
}

/// Checks a gateway of `family` and prints it back in canonical form. An
/// IPv6 link-local gateway without a scope gets `interface` as its scope.
fn parse_gateway(gateway: &str, family: Family, interface: &str) -> Result<String, &'static str> {
    const BAD: &str = "`route -n get default` printed an invalid gateway";
    match family {
        Family::V4 => gateway
            .parse::<Ipv4Addr>()
            .map(|addr| addr.to_string())
            .map_err(|_| BAD),
        Family::V6 => {
            let (addr, scope) = match gateway.split_once('%') {
                Some((addr, scope)) => (addr, Some(scope)),
                None => (gateway, None),
            };
            let addr = addr.parse::<Ipv6Addr>().map_err(|_| BAD)?;
            let scope = match scope {
                Some(scope) if is_ifname(scope) => Some(scope),
                Some(_) => return Err(BAD),
                None if addr.is_unicast_link_local() => Some(interface),
                None => None,
            };
            Ok(match scope {
                Some(scope) => format!("{addr}%{scope}"),
                None => addr.to_string(),
            })
        }
    }
}

/// Interface of the route that `route -n get <prefix>` printed, if valid.
pub(crate) fn route_interface(text: &str) -> Option<&str> {
    route_get_fields(text)
        .interface
        .filter(|name| is_ifname(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `route -n get default` on a Mac on Wi-Fi.
    const DEFAULT_V4: &str = "   route to: default
destination: default
       mask: default
    gateway: 192.168.1.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
 recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire
       0         0         0         0         0         0      1500         0
";

    /// `route -n get -inet6 default` with a link-local router.
    const DEFAULT_V6: &str = "   route to: ::
destination: ::
       mask: default
    gateway: fe80::1%en0
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
 recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire
       0         0         0         0         0         0      1500         0
";

    /// A default route straight into an interface, as over PPP or behind
    /// another VPN: there is no gateway line.
    const DEFAULT_PPP: &str = "   route to: default
destination: default
       mask: default
  interface: ppp0
      flags: <UP,DONE,STATIC,PRCLONING>
 recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire
       0         0         0         0         0         0      1280         0
";

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn default_route_v4_with_gateway() {
        assert_eq!(
            parse_default_route(DEFAULT_V4, Family::V4),
            Ok(DefaultRoute {
                family: Family::V4,
                gateway: Some("192.168.1.1".to_owned()),
                interface: "en0".to_owned(),
            })
        );
    }

    #[test]
    fn default_route_v6_keeps_the_scope_of_a_link_local_gateway() {
        let route = parse_default_route(DEFAULT_V6, Family::V6).unwrap();
        assert_eq!(route.gateway.as_deref(), Some("fe80::1%en0"));
        assert_eq!(route.interface, "en0");

        // Without a scope, the interface of the route becomes it.
        let bare = DEFAULT_V6.replace("fe80::1%en0", "fe80::1");
        let route = parse_default_route(&bare, Family::V6).unwrap();
        assert_eq!(route.gateway.as_deref(), Some("fe80::1%en0"));

        // A global router needs none.
        let global = DEFAULT_V6.replace("fe80::1%en0", "2001:db8::1");
        let route = parse_default_route(&global, Family::V6).unwrap();
        assert_eq!(route.gateway.as_deref(), Some("2001:db8::1"));
    }

    #[test]
    fn default_route_without_gateway_goes_through_the_interface() {
        let route = parse_default_route(DEFAULT_PPP, Family::V4).unwrap();
        assert_eq!(route.gateway, None);
        assert_eq!(route.interface, "ppp0");

        let link = DEFAULT_PPP.replace(
            "  interface: ppp0",
            "    gateway: link#14\n  interface: utun4",
        );
        let route = parse_default_route(&link, Family::V4).unwrap();
        assert_eq!(route.gateway, None);
        assert_eq!(route.interface, "utun4");
    }

    #[test]
    fn negative_default_route_without_route_or_with_garbage() {
        for text in [
            "",
            "route: writing to routing socket: not in table\n",
            "garbage\n\0\u{fffd}::::\n",
            // A gateway but no interface.
            "destination: default\n    gateway: 192.168.1.1\n",
        ] {
            assert!(parse_default_route(text, Family::V4).is_err(), "{text:?}");
            assert!(parse_default_route(text, Family::V6).is_err(), "{text:?}");
        }
    }

    #[test]
    fn negative_default_route_refuses_values_that_could_become_options() {
        for (from, to) in [
            ("gateway: 192.168.1.1", "gateway: -blackhole"),
            ("gateway: 192.168.1.1", "gateway: 192.168.1"),
            ("gateway: 192.168.1.1", "gateway: fe80::1%en0"),
            ("gateway: 192.168.1.1", "gateway: 192.168.1.1 -ifscope en1"),
            ("interface: en0", "interface: -interface"),
            ("interface: en0", "interface: ../../etc"),
            ("interface: en0", "interface: en0 lo0"),
            ("interface: en0", "interface: averyveryverylongname0"),
            ("interface: en0", "interface:"),
        ] {
            let text = DEFAULT_V4.replace(from, to);
            assert!(parse_default_route(&text, Family::V4).is_err(), "{to}");
        }
        for (from, to) in [
            ("fe80::1%en0", "fe80::1%-en0"),
            ("fe80::1%en0", "fe80::1%"),
            ("fe80::1%en0", "192.168.1.1"),
            ("fe80::1%en0", "fe80::zz"),
        ] {
            let text = DEFAULT_V6.replace(from, to);
            assert!(parse_default_route(&text, Family::V6).is_err(), "{to}");
        }
    }

    #[test]
    fn negative_default_route_refuses_a_more_specific_route() {
        let half = DEFAULT_V4.replace("mask: default", "mask: 128.0.0.0");
        assert!(parse_default_route(&half, Family::V4).is_err());
        let other = DEFAULT_V4.replace("destination: default", "destination: 10.0.0.0");
        assert!(parse_default_route(&other, Family::V4).is_err());
        // The family of the query decides what a default route looks like.
        assert!(parse_default_route(DEFAULT_V6, Family::V4).is_err());
    }

    #[test]
    fn route_get_parsing_never_panics_on_truncated_output() {
        for text in [DEFAULT_V4, DEFAULT_V6, DEFAULT_PPP] {
            for (end, _) in text.char_indices() {
                for family in [Family::V4, Family::V6] {
                    let _ = parse_default_route(&text[..end], family);
                }
                let _ = route_interface(&text[..end]);
            }
        }
    }

    #[test]
    fn route_interface_reads_the_interface_line() {
        let routed = "   route to: 10.77.0.0\ndestination: 10.77.0.0\n       mask: 255.255.255.0\n  interface: utun5\n";
        assert_eq!(route_interface(routed), Some("utun5"));
        assert_eq!(route_interface(DEFAULT_V6), Some("en0"));
        assert_eq!(route_interface(""), None);
        assert_eq!(route_interface("  interface: -q\n"), None);
    }

    #[test]
    fn bypass_route_goes_through_the_original_gateway() {
        let v4 = parse_default_route(DEFAULT_V4, Family::V4).unwrap();
        let route = bypass_route(ip("203.0.113.10"), &v4).unwrap();
        assert_eq!(
            route.add.join(" "),
            "-n add -inet -host 203.0.113.10 192.168.1.1"
        );
        assert_eq!(
            route.delete.join(" "),
            "-n delete -inet -host 203.0.113.10 192.168.1.1"
        );

        let v6 = parse_default_route(DEFAULT_V6, Family::V6).unwrap();
        let route = bypass_route(ip("2001:db8::10"), &v6).unwrap();
        assert_eq!(
            route.add.join(" "),
            "-n add -inet6 -host 2001:db8::10 fe80::1%en0"
        );

        let ppp = parse_default_route(DEFAULT_PPP, Family::V4).unwrap();
        let route = bypass_route(ip("203.0.113.10"), &ppp).unwrap();
        assert_eq!(
            route.add.join(" "),
            "-n add -inet -host 203.0.113.10 -interface ppp0"
        );

        assert!(bypass_route(ip("2001:db8::10"), &v4).is_err());
    }

    /// A service that was killed leaves the route to its server behind,
    /// maybe through the gateway of another network.
    #[test]
    fn only_a_route_to_a_server_replaces_a_leftover() {
        let v4 = parse_default_route(DEFAULT_V4, Family::V4).unwrap();
        let v6 = parse_default_route(DEFAULT_V6, Family::V6).unwrap();
        let clear = |route: RouteArgs| route.clear.map(|args| args.join(" "));
        assert_eq!(
            clear(bypass_route(ip("203.0.113.10"), &v4).unwrap()).as_deref(),
            Some("-n delete -inet -host 203.0.113.10")
        );
        assert_eq!(
            clear(bypass_route(ip("2001:db8::10"), &v6).unwrap()).as_deref(),
            Some("-n delete -inet6 -host 2001:db8::10")
        );
        assert_eq!(
            clear(interface_route(Family::V4, "0.0.0.0/1", "utun5")),
            None
        );
    }

    #[test]
    fn interface_and_get_routes() {
        let route = interface_route(Family::V4, "0.0.0.0/1", "utun5");
        assert_eq!(
            route.add.join(" "),
            "-n add -inet 0.0.0.0/1 -interface utun5"
        );
        assert_eq!(
            route.delete.join(" "),
            "-n delete -inet 0.0.0.0/1 -interface utun5"
        );
        let route = interface_route(Family::V6, "8000::/1", "utun5");
        assert_eq!(
            route.add.join(" "),
            "-n add -inet6 8000::/1 -interface utun5"
        );

        assert_eq!(
            route_get_default_args(Family::V6).join(" "),
            "-n get -inet6 default"
        );
        assert_eq!(
            route_get_args(&net("10.77.0.0/24")).join(" "),
            "-n get -inet 10.77.0.0/24"
        );
        assert_eq!(Family::V4.split_default(), ["0.0.0.0/1", "128.0.0.0/1"]);
        assert_eq!(Family::V6.split_default(), ["::/1", "8000::/1"]);
    }

    #[test]
    fn ifconfig_gives_ipv4_a_point_to_point_destination() {
        assert_eq!(
            ifconfig_address_args("utun5", &net("10.77.0.2/24")).join(" "),
            "utun5 inet 10.77.0.2/24 10.77.0.2 alias"
        );
        assert_eq!(
            ifconfig_address_args("utun5", &net("fd00::2/64")).join(" "),
            "utun5 inet6 fd00::2/64 alias"
        );
    }

    #[test]
    fn full_tunnel_client_plan() {
        let plan = plan_routes(
            true,
            &[net("10.77.0.2/32"), net("fd00::2/128")],
            &[vec![net("0.0.0.0/0"), net("::/0"), net("10.77.0.0/24")]],
            &[ip("203.0.113.10"), ip("2001:db8::10"), ip("198.51.100.7")],
        );
        assert_eq!(
            plan.full,
            vec![
                FullTunnel {
                    family: Family::V4,
                    bypass: vec![ip("203.0.113.10"), ip("198.51.100.7")],
                },
                FullTunnel {
                    family: Family::V6,
                    bypass: vec![ip("2001:db8::10")],
                },
            ]
        );
        // Host addresses add no route; /0 is split, not routed as is.
        assert_eq!(plan.prefixes, vec![net("10.77.0.0/24")]);
    }

    #[test]
    fn split_tunnel_client_plan_merges_address_networks() {
        let plan = plan_routes(
            true,
            &[net("10.77.0.2/24"), net("fd00::2/64")],
            &[
                vec![net("10.77.0.0/24"), net("192.168.50.9/24")],
                vec![net("fd00::/64"), net("10.10.0.0/16")],
            ],
            &[ip("203.0.113.10")],
        );
        assert!(plan.full.is_empty());
        assert_eq!(
            plan.prefixes,
            vec![
                net("10.77.0.0/24"),
                net("fd00::/64"),
                net("192.168.50.0/24"),
                net("10.10.0.0/16"),
            ]
        );
    }

    #[test]
    fn server_plan_only_routes_address_networks() {
        let plan = plan_routes(
            false,
            &[net("10.77.0.1/24"), net("0.0.0.0/0")],
            &[vec![net("10.77.0.2/32")], vec![net("0.0.0.0/0")]],
            &[],
        );
        assert!(plan.full.is_empty());
        assert_eq!(plan.prefixes, vec![net("10.77.0.0/24")]);
    }

    #[test]
    fn full_tunnel_without_servers_of_the_family_needs_no_bypass() {
        let plan = plan_routes(
            true,
            &[net("10.77.0.2/32")],
            &[vec![net("::/0")]],
            &[ip("203.0.113.10")],
        );
        assert_eq!(
            plan.full,
            vec![FullTunnel {
                family: Family::V6,
                bypass: vec![],
            }]
        );
    }

    /// `netstat -nr -f inet` with a full tunnel on `utun4`: Wi-Fi first,
    /// then the default route of the Ethernet interface.
    const NETSTAT_V4: &str = "Routing tables\n\n\
Internet:\n\
Destination        Gateway            Flags               Netif Expire\n\
0/1                utun4              USc                 utun4\n\
default            192.168.2.1        UGScg                 en0\n\
default            10.0.0.1           UGScIg                en7\n\
127                127.0.0.1          UCS                   lo0\n\
128.0/1            utun4              USc                 utun4\n\
203.0.113.10       192.168.1.1        UGHS                  en0\n";

    #[test]
    fn netstat_default_route_outside_the_tunnel() {
        let default = |family, gateway: Option<&str>, interface: &str| {
            Some(DefaultRoute {
                family,
                gateway: gateway.map(str::to_owned),
                interface: interface.to_owned(),
            })
        };
        assert_eq!(
            parse_netstat_default(NETSTAT_V4, Family::V4, "utun4"),
            default(Family::V4, Some("192.168.2.1"), "en0")
        );
        // Before macOS 10.15.
        let old =
            "Destination        Gateway            Flags        Refs      Use   Netif Expire\n\
                   default            192.168.2.1        UGSc           91        0     en0\n";
        assert_eq!(
            parse_netstat_default(old, Family::V4, "utun4"),
            default(Family::V4, Some("192.168.2.1"), "en0")
        );
        let v6 = "Destination        Gateway            Flags               Netif Expire\n\
                  default            fe80::%utun0       UGcIg               utun0\n\
                  default            fe80::1%en0        UGcg                  en0\n";
        assert_eq!(
            parse_netstat_default(v6, Family::V6, "utun4"),
            default(Family::V6, Some("fe80::1%en0"), "en0")
        );
        let ppp = "Destination        Gateway            Flags               Netif Expire\n\
                   default            link#18            UCSg                 ppp0\n";
        assert_eq!(
            parse_netstat_default(ppp, Family::V4, "utun4"),
            default(Family::V4, None, "ppp0")
        );
    }

    #[test]
    fn negative_netstat_without_a_usable_default_route() {
        let header = "Destination        Gateway            Flags               Netif Expire\n";
        for rows in [
            "",
            "default\n",
            "default 192.168.2.1 UGSc\n",
            "default 192.168.2.1 UGScI en0\n",
            "default utun4 USc utun4\n",
            "default 192.168.2.1 UGSc utun4\n",
            "default -host UGSc en0\n",
            "default 192.168.2.1 UGSc -en0\n",
            "0/1 192.168.2.1 UGSc en0\n",
        ] {
            let text = format!("{header}{rows}");
            assert_eq!(
                parse_netstat_default(&text, Family::V4, "utun4"),
                None,
                "{rows}"
            );
        }
        // Without the header the interface column is not known.
        let row = "default 192.168.2.1 UGSc en0\n";
        assert_eq!(parse_netstat_default(row, Family::V4, "utun4"), None);
    }

    #[test]
    fn the_tunnel_dns_answers_every_name() {
        let dns = ["1.1.1.1", "2606:4700:4700::1111"].map(|ip| ip.parse().unwrap());
        assert_eq!(
            dns_set_script(&dns),
            "d.init\n\
             d.add ServerAddresses * 1.1.1.1 2606:4700:4700::1111\n\
             d.add SupplementalMatchDomains * \"\"\n\
             set State:/Network/Service/io.github.asofwar.protocolalpha/DNS\n\
             show State:/Network/Service/io.github.asofwar.protocolalpha/DNS\n\
             quit\n"
        );
        assert_eq!(
            dns_remove_script(),
            "remove State:/Network/Service/io.github.asofwar.protocolalpha/DNS\nquit\n"
        );
    }

    /// `scutil` exits with 0 whatever happens; only its answer tells.
    #[test]
    fn dns_is_set_when_scutil_shows_every_server() {
        let dns = ["1.1.1.1", "9.9.9.9"].map(|ip| ip.parse().unwrap());
        let shown = "<dictionary> {\n  ServerAddresses : <array> {\n    0 : 1.1.1.1\n    \
                     1 : 9.9.9.9\n  }\n  SupplementalMatchDomains : <array> {\n    0 : \n  }\n}\n";
        assert!(dns_is_set(shown, &dns));
        assert!(!dns_is_set(
            "<dictionary> {\n  ServerAddresses : <array> {\n    0 : 1.1.1.10\n  }\n}\n",
            &dns
        ));
        for refused in ["", "  Permission denied\n  No such key\n"] {
            assert!(!dns_is_set(refused, &dns), "{refused}");
        }
    }

    #[test]
    fn utun_names() {
        for name in ["utun0", "utun7", "utun123", "utun65535"] {
            assert!(is_utun_name(name), "{name}");
            assert_eq!(requested_utun(name), Some(name));
        }
        for name in [
            "alpha0",
            "utun",
            "utun-1",
            "utun+1",
            "utun07",
            "utun65536",
            "utunx",
            "Utun1",
            "tun0",
        ] {
            assert!(!is_utun_name(name), "{name}");
            assert_eq!(requested_utun(name), None);
        }
    }

    #[test]
    fn interface_name_validation() {
        for name in ["alpha0", "utun9", "my-vpn_1"] {
            assert!(validate_ifname(name).is_ok(), "{name}");
        }
        for name in ["", "../x", "a/b", "a b", "alpha0123456789x", "é"] {
            assert!(validate_ifname(name).is_err(), "{name}");
        }
    }
}
