//! Pure helpers of the Windows client: the `netsh` arguments that set the
//! DNS servers of the tunnel adapter (`ROADMAP.md` T-20.4). Nothing here
//! runs a command, so the tests run on every OS; the runner is
//! `windows.rs`.

#![cfg_attr(not(target_os = "windows"), allow(dead_code))]

use std::net::IpAddr;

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
