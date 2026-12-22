//! Pure helpers of the Windows client: the `netsh` arguments that set the
//! DNS servers of the tunnel adapter (`ROADMAP.md` T-20.4), and the choice
//! of routes with the `netsh` and `route` arguments that install them
//! (T-24.1). Nothing here runs a command, so the tests run on every OS; the
//! runner is `windows.rs`.

#![cfg_attr(not(target_os = "windows"), allow(dead_code))]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;

/// A route as the command that adds it and the arguments that delete it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RouteCommand {
    /// `netsh` or `route`.
    pub(crate) program: &'static str,
    /// Arguments that add the route.
    pub(crate) add: Vec<String>,
    /// Arguments that delete it again.
    pub(crate) delete: Vec<String>,
    /// Arguments of `route` that delete whatever leads to the same address,
    /// run before `add`: a killed service leaves its route to the server
    /// behind. `None` for routes that go with the adapter.
    pub(crate) clear: Option<Vec<String>>,
}

/// Keeps a route of `netsh` out of the settings that survive a restart (its
/// default): the gateway may be another one by then.
const UNTIL_RESTART: &str = "store=active";

impl RouteCommand {
    /// `prefix` straight into the tunnel adapter `ifname`.
    fn into_tunnel(prefix: &str, v6: bool, ifname: &str) -> Self {
        let args = |verb: &str| {
            [
                "interface",
                if v6 { "ipv6" } else { "ipv4" },
                verb,
                "route",
                prefix,
                ifname,
                UNTIL_RESTART,
            ]
            .map(str::to_owned)
            .to_vec()
        };
        Self {
            program: "netsh",
            add: args("add"),
            delete: args("delete"),
            clear: None,
        }
    }

    /// The server's IPv4 address through the host's own gateway.
    fn bypass_v4(server: Ipv4Addr, gateway: Ipv4Addr) -> Self {
        let host = server.to_string();
        let delete = vec!["DELETE".to_owned(), host.clone()];
        Self {
            program: "route",
            add: vec![
                "ADD".to_owned(),
                host,
                "MASK".to_owned(),
                "255.255.255.255".to_owned(),
                gateway.to_string(),
            ],
            delete: delete.clone(),
            clear: Some(delete),
        }
    }

    /// The server's IPv6 address through the physical interface `if_index`
    /// and its gateway. The interface must be named: the gateway is usually
    /// link-local (`fe80::1`), valid only on that interface.
    fn bypass_v6(server: Ipv6Addr, (gateway, if_index): (Ipv6Addr, u32)) -> Self {
        let args = |verb: &str| {
            vec![
                "interface".to_owned(),
                "ipv6".to_owned(),
                verb.to_owned(),
                "route".to_owned(),
                format!("prefix={server}/128"),
                format!("interface={if_index}"),
                format!("nexthop={gateway}"),
                UNTIL_RESTART.to_owned(),
            ]
        };
        Self {
            program: "netsh",
            add: args("add"),
            delete: args("delete"),
            // `route` finds it whatever its gateway and interface are.
            clear: Some(vec!["DELETE".to_owned(), format!("{server}/128")]),
        }
    }
}

/// The route to `server` around the tunnel through the host's own default
/// gateway of its family, `None` without one. The same route as in
/// [`plan_client_routes`].
pub(crate) fn bypass_route(
    server: IpAddr,
    gateway_v4: impl FnOnce() -> Option<Ipv4Addr>,
    gateway_v6: impl FnOnce() -> Option<(Ipv6Addr, u32)>,
) -> Option<RouteCommand> {
    match server {
        IpAddr::V4(ip) => gateway_v4().map(|gateway| RouteCommand::bypass_v4(ip, gateway)),
        IpAddr::V6(ip) => gateway_v6().map(|gateway| RouteCommand::bypass_v6(ip, gateway)),
    }
}

/// Chooses the routes of a client, in the order they are installed: for a
/// full tunnel of a family (`0.0.0.0/0`, `::/0`) the servers of that family
/// around the tunnel and the two halves into it (they leave the host's
/// default route alone), then the other `allowed` prefixes.
///
/// `gateway_v4` and `gateway_v6` find the host's own default route. A
/// gateway is looked up, and required, only for a server of its family: on
/// a network without IPv6 `::/0` still goes into the tunnel.
pub(crate) fn plan_client_routes(
    ifname: &str,
    allowed: &[Vec<IpNet>],
    servers: &[IpAddr],
    gateway_v4: impl FnOnce() -> Option<Ipv4Addr>,
    gateway_v6: impl FnOnce() -> Option<(Ipv6Addr, u32)>,
) -> Result<Vec<RouteCommand>, &'static str> {
    let full = |v6: bool| {
        allowed
            .iter()
            .flatten()
            .any(|p| p.prefix_len() == 0 && matches!(p, IpNet::V6(_)) == v6)
    };
    let v4: Vec<Ipv4Addr> = servers
        .iter()
        .filter_map(|ip| match ip {
            IpAddr::V4(ip) => Some(*ip),
            IpAddr::V6(_) => None,
        })
        .collect();
    let v6: Vec<Ipv6Addr> = servers
        .iter()
        .filter_map(|ip| match ip {
            IpAddr::V4(_) => None,
            IpAddr::V6(ip) => Some(*ip),
        })
        .collect();
    let mut routes = Vec::new();
    if full(false) {
        if !v4.is_empty() {
            let gateway = gateway_v4()
                .ok_or("full tunnel 0.0.0.0/0 requested, but no IPv4 default gateway found")?;
            routes.extend(v4.iter().map(|ip| RouteCommand::bypass_v4(*ip, gateway)));
        }
        for half in ["0.0.0.0/1", "128.0.0.0/1"] {
            routes.push(RouteCommand::into_tunnel(half, false, ifname));
        }
    }
    if full(true) {
        if !v6.is_empty() {
            let gateway = gateway_v6()
                .ok_or("full tunnel ::/0 requested, but no IPv6 default gateway found")?;
            routes.extend(v6.iter().map(|ip| RouteCommand::bypass_v6(*ip, gateway)));
        }
        for half in ["::/1", "8000::/1"] {
            routes.push(RouteCommand::into_tunnel(half, true, ifname));
        }
    }
    for prefix in allowed.iter().flatten().filter(|p| p.prefix_len() != 0) {
        let v6 = matches!(prefix, IpNet::V6(_));
        routes.push(RouteCommand::into_tunnel(&prefix.to_string(), v6, ifname));
    }
    Ok(routes)
}

/// The gateway of the host's IPv4 default route with the lowest metric,
/// the one Windows itself uses, from the active routes of
/// `route PRINT 0.0.0.0`: `Destination Netmask Gateway Interface Metric`.
/// Routes without a gateway address (`On-link`) and the persistent routes,
/// which have no interface column, are skipped.
pub(crate) fn parse_default_gateway_v4(text: &str) -> Option<Ipv4Addr> {
    text.lines()
        .filter_map(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            match cols.as_slice() {
                ["0.0.0.0", "0.0.0.0", gateway, interface, metric] => {
                    interface.parse::<Ipv4Addr>().ok()?;
                    Some((metric.parse::<u32>().ok()?, gateway.parse().ok()?))
                }
                _ => None,
            }
        })
        .min_by_key(|(metric, _)| *metric)
        .map(|(_, gateway)| gateway)
}

/// The gateway and interface index of the host's IPv6 default route, from
/// `netsh interface ipv6 show route`:
/// `Publish Type Met Prefix Idx Gateway/Interface Name`. A default route
/// whose last column is an interface name (on-link) has no gateway and is
/// skipped.
pub(crate) fn parse_default_gateway_v6(text: &str) -> Option<(Ipv6Addr, u32)> {
    text.lines().find_map(|line| {
        let cols: Vec<&str> = line.split_whitespace().collect();
        match cols.as_slice() {
            [_, _, _, "::/0", idx, gw, ..] => Some((gw.parse().ok()?, idx.parse().ok()?)),
            _ => None,
        }
    })
}

/// Rule of the tunnel in the Name Resolution Policy Table of Windows. The
/// name is fixed: a service that was killed leaves the rule behind, and the
/// next one finds it.
const NRPT_RULE: &str = "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters\\\
                         DnsPolicyConfig\\{6f1b8a52-8b0e-4f0c-9d57-2f6c1c7a40de}";

/// Rules of a group policy; while this key exists, Windows ignores
/// [`NRPT_RULE`].
pub(crate) const NRPT_GROUP_POLICY: &str =
    "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient\\DnsPolicyConfig";

/// Arguments of the `reg` calls that send the lookups of every name to
/// `dns`. Without the rule Windows asks the DNS servers of all adapters at
/// once and takes the first answer, so the names also go around the tunnel.
/// The values are those of the Group Policy NRPT extension ([MS-GPNRPT]):
/// `.` covers all names, option 8 stands for plain DNS servers.
pub(crate) fn nrpt_add_args(dns: &[IpAddr]) -> [Vec<String>; 4] {
    let servers: Vec<String> = dns.iter().map(IpAddr::to_string).collect();
    let value = |name: &str, kind: &str, data: &str| {
        ["add", NRPT_RULE, "/v", name, "/t", kind, "/d", data, "/f"].map(str::to_owned)
    };
    [
        value("Name", "REG_MULTI_SZ", ".").to_vec(),
        value("GenericDNSServers", "REG_SZ", &servers.join(";")).to_vec(),
        value("ConfigOptions", "REG_DWORD", "8").to_vec(),
        value("Version", "REG_DWORD", "2").to_vec(),
    ]
}

/// Arguments of the `reg` call that removes the rule of [`nrpt_add_args`].
pub(crate) fn nrpt_delete_args() -> Vec<String> {
    ["delete", NRPT_RULE, "/f"].map(str::to_owned).to_vec()
}

/// One `netsh` call of [`dns_commands`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DnsCommand {
    /// Arguments of `netsh`.
    pub(crate) args: Vec<String>,
    /// True for a call that only clears a family without servers: its
    /// failure (no IPv6 on the adapter) is not an error.
    pub(crate) clears: bool,
}

/// `netsh` calls that leave the adapter `ifname` with exactly the DNS
/// servers `dns`, in order. Per family the first server replaces whatever
/// the adapter had (Windows keeps the settings of an adapter by its GUID,
/// so an earlier tunnel may have left some) and the others are added after
/// it; a family without servers is cleared. `validate=no`: the servers are
/// only reachable once the tunnel is up.
///
/// `ifname` must be checked by the caller (ASCII letters, digits, `-`,
/// `_`); no shell is involved either way.
pub(crate) fn dns_commands(ifname: &str, dns: &[IpAddr]) -> Vec<DnsCommand> {
    let mut out = Vec::new();
    for (family, is_family) in [
        ("ipv4", IpAddr::is_ipv4 as fn(&IpAddr) -> bool),
        ("ipv6", IpAddr::is_ipv6),
    ] {
        let mut servers = dns.iter().filter(|ip| is_family(ip));
        let base = |verb: &str| {
            vec![
                "interface".to_owned(),
                family.to_owned(),
                verb.to_owned(),
                "dnsservers".to_owned(),
                format!("name={ifname}"),
            ]
        };
        let Some(first) = servers.next() else {
            let mut args = base("set");
            args.extend(
                ["source=static", "address=none", "validate=no"]
                    .iter()
                    .map(|s| (*s).to_owned()),
            );
            out.push(DnsCommand { args, clears: true });
            continue;
        };
        let mut args = base("set");
        args.extend([
            "source=static".to_owned(),
            format!("address={first}"),
            "register=none".to_owned(),
            "validate=no".to_owned(),
        ]);
        out.push(DnsCommand {
            args,
            clears: false,
        });
        for (index, server) in servers.enumerate() {
            let mut args = base("add");
            args.extend([
                format!("address={server}"),
                format!("index={}", index + 2),
                "validate=no".to_owned(),
            ]);
            out.push(DnsCommand {
                args,
                clears: false,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ips(list: &[&str]) -> Vec<IpAddr> {
        list.iter().map(|s| s.parse().expect("ip")).collect()
    }

    const ROUTES_V6: &str = "\r
Publish  Type      Met  Prefix                    Idx  Gateway/Interface Name\r
-------  --------  ---  ------------------------  ---  ------------------------\r
No       System    256  ::/0                       21  alpha0\r
No       Manual    256  ::/0                       12  fe80::1\r
No       System    256  ::1/128                     1  Loopback Pseudo-Interface 1\r
";

    /// `route PRINT 0.0.0.0` of a PC on Ethernet and Wi-Fi with a persistent
    /// default route left over from another network.
    const ROUTES_V4: &str = "\r
IPv4 Route Table\r
===========================================================================\r
Active Routes:\r
Network Destination        Netmask          Gateway       Interface  Metric\r
          0.0.0.0          0.0.0.0      192.168.8.1    192.168.8.50     50\r
          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.23     25\r
===========================================================================\r
Persistent Routes:\r
  Network Address          Netmask  Gateway Address  Metric\r
          0.0.0.0          0.0.0.0         10.0.0.1       1\r
===========================================================================\r
";

    /// The same of a Russian Windows, in its console code page (866).
    const ROUTES_V4_RU: &[u8] = b"\r\n\
IPv4 \xe2\xa0\xa1\xab\xa8\xe6\xa0 \xac\xa0\xe0\xe8\xe0\xe3\xe2\xa0\r\n\
===========================================================================\r\n\
\x80\xaa\xe2\xa8\xa2\xad\xeb\xa5 \xac\xa0\xe0\xe8\xe0\xe3\xe2\xeb:\r\n\
\x91\xa5\xe2\xa5\xa2\xae\xa9 \xa0\xa4\xe0\xa5\xe1           \x8c\xa0\xe1\xaa\xa0 \xe1\xa5\xe2\xa8      \x80\xa4\xe0\xa5\xe1 \xe8\xab\xee\xa7\xa0       \x88\xad\xe2\xa5\xe0\xe4\xa5\xa9\xe1  \x8c\xa5\xe2\xe0\xa8\xaa\xa0\r\n\
\x20         0.0.0.0          0.0.0.0         On-link       10.64.12.3     30\r\n\
\x20         0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.23     25\r\n\
===========================================================================\r\n\
\x8f\xae\xe1\xe2\xae\xef\xad\xad\xeb\xa5 \xac\xa0\xe0\xe8\xe0\xe3\xe2\xeb:\r\n\
\x20 \x91\xa5\xe2\xa5\xa2\xae\xa9 \xa0\xa4\xe0\xa5\xe1            \x8c\xa0\xe1\xaa\xa0    \x80\xa4\xe0\xa5\xe1 \xe8\xab\xee\xa7\xa0      \x8c\xa5\xe2\xe0\xa8\xaa\xa0\r\n\
\x20         0.0.0.0          0.0.0.0         10.0.0.1       1\r\n\
===========================================================================\r\n";

    fn nets(list: &[&str]) -> Vec<Vec<IpNet>> {
        vec![list.iter().map(|s| s.parse().expect("prefix")).collect()]
    }

    fn adds(routes: &[RouteCommand]) -> Vec<String> {
        routes
            .iter()
            .map(|r| format!("{} {}", r.program, r.add.join(" ")))
            .collect()
    }

    #[test]
    fn full_tunnel_without_a_server_of_its_family_needs_no_gateway() {
        // `::/0` on a network without IPv6, as in every profile of the
        // server panel: IPv6 goes into the tunnel, and only the IPv4 server
        // needs a route around it.
        let routes = plan_client_routes(
            "alpha0",
            &nets(&["0.0.0.0/0", "::/0"]),
            &ips(&["203.0.113.10"]),
            || Some(Ipv4Addr::new(192, 168, 1, 1)),
            || None,
        )
        .expect("no IPv6 gateway needed");
        assert_eq!(
            adds(&routes),
            [
                "route ADD 203.0.113.10 MASK 255.255.255.255 192.168.1.1",
                "netsh interface ipv4 add route 0.0.0.0/1 alpha0 store=active",
                "netsh interface ipv4 add route 128.0.0.0/1 alpha0 store=active",
                "netsh interface ipv6 add route ::/1 alpha0 store=active",
                "netsh interface ipv6 add route 8000::/1 alpha0 store=active",
            ]
        );
    }

    #[test]
    fn full_tunnel_routes_every_server_around_itself() {
        let routes = plan_client_routes(
            "alpha0",
            &nets(&["0.0.0.0/0", "::/0", "10.77.0.0/24"]),
            &ips(&["203.0.113.10", "2001:db8::10"]),
            || Some(Ipv4Addr::new(192, 168, 1, 1)),
            || Some(("fe80::1".parse().unwrap(), 12)),
        )
        .expect("both gateways exist");
        assert_eq!(
            adds(&routes),
            [
                "route ADD 203.0.113.10 MASK 255.255.255.255 192.168.1.1",
                "netsh interface ipv4 add route 0.0.0.0/1 alpha0 store=active",
                "netsh interface ipv4 add route 128.0.0.0/1 alpha0 store=active",
                "netsh interface ipv6 add route prefix=2001:db8::10/128 interface=12 nexthop=fe80::1 store=active",
                "netsh interface ipv6 add route ::/1 alpha0 store=active",
                "netsh interface ipv6 add route 8000::/1 alpha0 store=active",
                "netsh interface ipv4 add route 10.77.0.0/24 alpha0 store=active",
            ]
        );
        let deletes: Vec<String> = routes.iter().map(|r| r.delete.join(" ")).collect();
        assert_eq!(deletes[0], "DELETE 203.0.113.10");
        assert_eq!(
            deletes[3],
            "interface ipv6 delete route prefix=2001:db8::10/128 interface=12 nexthop=fe80::1 store=active"
        );
        assert_eq!(
            deletes[4],
            "interface ipv6 delete route ::/1 alpha0 store=active"
        );
    }

    /// A service that was killed leaves the route to its server behind, maybe
    /// through the gateway of another network.
    #[test]
    fn only_a_route_to_a_server_replaces_a_leftover() {
        let routes = plan_client_routes(
            "alpha0",
            &nets(&["0.0.0.0/0", "::/0", "10.77.0.0/24"]),
            &ips(&["203.0.113.10", "2001:db8::10"]),
            || Some(Ipv4Addr::new(192, 168, 1, 1)),
            || Some(("fe80::1".parse().unwrap(), 12)),
        )
        .expect("both gateways exist");
        let clears: Vec<String> = routes
            .iter()
            .filter_map(|r| r.clear.as_ref())
            .map(|args| args.join(" "))
            .collect();
        assert_eq!(clears, ["DELETE 203.0.113.10", "DELETE 2001:db8::10/128"]);
    }

    /// The watch recognises its routes by comparing them with the plan.
    #[test]
    fn route_to_one_server_is_the_one_of_the_plan() {
        let servers = ips(&["203.0.113.10", "2001:db8::1"]);
        let v4 = || Some(Ipv4Addr::new(192, 168, 1, 1));
        let v6 = || Some(("fe80::1".parse().expect("ip"), 12));
        let allowed = nets(&["0.0.0.0/0", "::/0"]);
        let plan = plan_client_routes("alpha0", &allowed, &servers, v4, v6).expect("plan");
        for server in &servers {
            let route = bypass_route(*server, v4, v6).expect("route");
            assert!(plan.contains(&route), "{route:?}");
            assert_eq!(bypass_route(*server, || None, || None), None);
        }
    }

    #[test]
    fn negative_a_server_without_a_gateway_of_its_family_is_an_error() {
        for (server, family) in [("203.0.113.10", "IPv4"), ("2001:db8::10", "IPv6")] {
            let err = plan_client_routes(
                "alpha0",
                &nets(&["0.0.0.0/0", "::/0"]),
                &ips(&[server]),
                || None,
                || None,
            )
            .expect_err("the server would be routed into its own tunnel");
            assert!(err.contains(family), "{err}");
        }
    }

    #[test]
    fn split_tunnel_looks_for_no_gateway() {
        let routes = plan_client_routes(
            "alpha0",
            &nets(&["10.77.0.0/24", "fd77::/64"]),
            &ips(&["203.0.113.10"]),
            || panic!("not needed"),
            || panic!("not needed"),
        )
        .expect("no gateway needed");
        assert_eq!(
            adds(&routes),
            [
                "netsh interface ipv4 add route 10.77.0.0/24 alpha0 store=active",
                "netsh interface ipv6 add route fd77::/64 alpha0 store=active",
            ]
        );
    }

    #[test]
    fn default_gateway_v4_is_the_active_route_with_the_lowest_metric() {
        assert_eq!(
            parse_default_gateway_v4(ROUTES_V4),
            Some(Ipv4Addr::new(192, 168, 1, 1))
        );
    }

    #[test]
    fn default_gateway_v4_is_found_on_a_russian_windows() {
        let text = String::from_utf8_lossy(ROUTES_V4_RU);
        assert_eq!(
            parse_default_gateway_v4(&text),
            Some(Ipv4Addr::new(192, 168, 1, 1))
        );
    }

    #[test]
    fn negative_default_gateway_v4_skips_on_link_and_garbage() {
        for text in [
            "",
            // A modem or PPPoE link: a default route without a gateway.
            "0.0.0.0 0.0.0.0 On-link 10.64.12.3 281\n",
            "0.0.0.0 0.0.0.0 192.168.1.1 192.168.1.23 many\n",
            "0.0.0.0 0.0.0.0 192.168.1.1\n",
            "0.0.0.0 128.0.0.0 10.77.0.1 10.77.0.2 5\n",
        ] {
            assert_eq!(parse_default_gateway_v4(text), None, "{text:?}");
        }
        assert_eq!(
            parse_default_gateway_v4(
                "0.0.0.0 0.0.0.0 On-link 10.64.12.3 5\n0.0.0.0 0.0.0.0 192.168.1.1 192.168.1.23 25\n"
            ),
            Some(Ipv4Addr::new(192, 168, 1, 1))
        );
    }

    #[test]
    fn default_gateway_v6_takes_gateway_and_interface_index() {
        assert_eq!(
            parse_default_gateway_v6(ROUTES_V6),
            Some(("fe80::1".parse().unwrap(), 12))
        );
    }

    #[test]
    fn negative_default_gateway_v6_skips_on_link_and_garbage() {
        for text in [
            "",
            "No System 256 ::/0 21 alpha0\n",
            "No Manual 256 ::/0 x fe80::1\n",
            "No Manual 256 ::1/128 1 fe80::1\n",
        ] {
            assert_eq!(parse_default_gateway_v6(text), None, "{text:?}");
        }
    }

    fn lines(cmds: &[DnsCommand]) -> Vec<String> {
        cmds.iter().map(|c| c.args.join(" ")).collect()
    }

    #[test]
    fn dns_servers_per_family_in_order() {
        let cmds = dns_commands(
            "alpha-gui",
            &ips(&["1.1.1.1", "2606:4700:4700::1111", "9.9.9.9", "8.8.8.8"]),
        );
        assert_eq!(
            lines(&cmds),
            [
                "interface ipv4 set dnsservers name=alpha-gui source=static address=1.1.1.1 register=none validate=no",
                "interface ipv4 add dnsservers name=alpha-gui address=9.9.9.9 index=2 validate=no",
                "interface ipv4 add dnsservers name=alpha-gui address=8.8.8.8 index=3 validate=no",
                "interface ipv6 set dnsservers name=alpha-gui source=static address=2606:4700:4700::1111 register=none validate=no",
            ]
        );
        assert!(cmds.iter().all(|c| !c.clears));
    }

    #[test]
    fn family_without_servers_is_cleared() {
        let cmds = dns_commands("alpha-gui", &ips(&["10.77.0.1"]));
        assert_eq!(
            lines(&cmds),
            [
                "interface ipv4 set dnsservers name=alpha-gui source=static address=10.77.0.1 register=none validate=no",
                "interface ipv6 set dnsservers name=alpha-gui source=static address=none validate=no",
            ]
        );
        assert_eq!(
            cmds.iter().map(|c| c.clears).collect::<Vec<_>>(),
            [false, true]
        );
    }

    /// One rule for the root of the name space: Windows asks only the DNS
    /// servers of the tunnel, not those of the other adapters.
    #[test]
    fn nrpt_rule_sends_every_name_to_the_tunnel_dns() {
        let key = "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters\\\
                   DnsPolicyConfig\\{6f1b8a52-8b0e-4f0c-9d57-2f6c1c7a40de}";
        let args: Vec<String> = nrpt_add_args(&ips(&["1.1.1.1", "2606:4700:4700::1111"]))
            .iter()
            .map(|args| args.join(" "))
            .collect();
        assert_eq!(
            args,
            [
                format!("add {key} /v Name /t REG_MULTI_SZ /d . /f"),
                format!(
                    "add {key} /v GenericDNSServers /t REG_SZ /d 1.1.1.1;2606:4700:4700::1111 /f"
                ),
                format!("add {key} /v ConfigOptions /t REG_DWORD /d 8 /f"),
                format!("add {key} /v Version /t REG_DWORD /d 2 /f"),
            ]
        );
        assert_eq!(nrpt_delete_args().join(" "), format!("delete {key} /f"));
    }

    #[test]
    fn no_dns_clears_both_families() {
        let cmds = dns_commands("alpha-gui", &[]);
        assert_eq!(cmds.len(), 2);
        assert!(cmds.iter().all(|c| c.clears));
        assert!(cmds
            .iter()
            .all(|c| c.args.contains(&"address=none".to_owned())));
    }
}
