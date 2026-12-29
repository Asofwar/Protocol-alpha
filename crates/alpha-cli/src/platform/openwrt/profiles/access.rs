//! Plan changes to the configured source allowlists and one optional LAN rule.
//! Return nothing to the caller until the complete firewall snapshot passes validation.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};

use ipnet::Ipv4Net;
use serde_json::{Map, Value};

use super::super::settings::flag;
use super::{linux, prefixes, Result};

fn identifier(value: &Value) -> Result<&str> {
    value
        .as_str()
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
        .ok_or_else(|| "invalid firewall identifier".into())
}

fn enabled(row: &Value) -> Result<bool> {
    match row.get("enabled") {
        None => Ok(true),
        Some(Value::Bool(b)) => Ok(*b),
        Some(Value::String(s)) if !s.is_empty() => flag(row, "enabled", true),
        _ => Err("invalid firewall enabled flag".into()),
    }
}

fn zone<'a>(rows: &'a Map<String, Value>, name: &str) -> Result<&'a Value> {
    let mut matches = rows
        .values()
        .filter(|r| r[".type"] == "zone" && r["name"] == name);
    let row = matches.next().ok_or("firewall zone not found")?;
    if matches.next().is_some() || !enabled(row)? {
        return Err("expected one active firewall zone".into());
    }
    Ok(row)
}

fn named_rule<'a>(rows: &'a Map<String, Value>, key: &str) -> Result<&'a Value> {
    let row = rows.get(key).ok_or("firewall rule not found")?;
    if row[".type"] != "rule"
        || row.get(".anonymous").is_some_and(|v| v != false)
        || row.get(".name").is_some_and(|v| v != key)
        || !enabled(row)?
    {
        return Err("expected an active named firewall rule".into());
    }
    Ok(row)
}

fn check_lan(rows: &Map<String, Value>, src: &str, lan: &str, address: Ipv4Addr) -> Result<()> {
    for row in rows.values() {
        if (row["src"] != src && row["src"] != "*")
            || (row["dest"] != lan && row["dest"] != "*")
            || row["family"] == "ipv6"
            || !enabled(row)?
        {
            continue;
        }
        if row[".type"] == "rule"
            && row["target"]
                .as_str()
                .is_some_and(|s| s.eq_ignore_ascii_case("ACCEPT"))
        {
            // Only ignore rules provably limited to other clients. Absence of
            // src_ip, negated selectors and unsupported syntax are not safe.
            if let Ok(nets) = prefixes(row, "src_ip") {
                if !nets.is_empty() && !nets.iter().any(|net| net.contains(&IpAddr::V4(address))) {
                    continue;
                }
            }
        } else if row[".type"] != "forwarding" {
            continue;
        }
        return Err("existing firewall policy may already allow LAN access".into());
    }
    Ok(())
}

fn check_hosts(row: &Value, address: Ipv4Addr, revoke: bool) -> Result<()> {
    let list = row["src_ip"]
        .as_array()
        .ok_or("expected a firewall source list")?;
    let mut hosts = HashSet::new();
    for item in list {
        let host = item
            .as_str()
            .ok_or("expected an IPv4 source")?
            .parse::<Ipv4Addr>()?;
        if host.is_unspecified() || !hosts.insert(host) {
            return Err("invalid or duplicate firewall source".into());
        }
    }
    // Removing the final host removes the UCI option and opens the rule to everyone.
    if hosts.len() <= usize::from(revoke) || hosts.contains(&address) != revoke {
        return Err("empty or conflicting firewall source list".into());
    }
    Ok(())
}

pub(super) fn plan(
    settings: &Value,
    firewall: &Value,
    interface: &str,
    id: &str,
    address: Ipv4Addr,
    home: bool,
    revoke: bool,
) -> Result<Vec<(&'static str, String)>> {
    linux::validate_ifname(interface)?;
    if !id
        .strip_prefix("ap")
        .is_some_and(|s| s.len() == 16 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        || address.is_unspecified()
        || address.is_broadcast()
        || address.is_multicast()
    {
        return Err("invalid profile ID or IPv4 address".into());
    }
    let rows = firewall.as_object().ok_or("invalid firewall snapshot")?;
    let src = identifier(&settings["zone"])?;
    let lan = identifier(&settings["lan_zone"])?;
    let source = zone(rows, src)?;
    if src == lan
        || source.get("device").is_some()
        || source.get("subnet").is_some()
        || !(source["network"] == interface
            || source["network"]
                .as_array()
                .is_some_and(|v| v.len() == 1 && v[0] == interface))
        || !["input", "forward"]
            .iter()
            .all(|k| matches!(source[*k].as_str(), Some("REJECT" | "DROP")))
    {
        return Err("expected a dedicated restricted firewall zone".into());
    }
    zone(rows, lan)?;
    let label = format!("Alpha-{interface}-{id}");
    for (key, row) in rows {
        if row[".type"] == "zone"
            && row["name"] != src
            && (row["network"]
                .as_str()
                .is_some_and(|s| s.split_ascii_whitespace().any(|v| v == interface))
                || row["network"]
                    .as_array()
                    .is_some_and(|nets| nets.iter().any(|v| v == interface)))
            && enabled(row)?
        {
            return Err("profile interface belongs to another zone".into());
        }
        if key != id && row[".type"] == "rule" && row["name"] == label {
            return Err("profile firewall rule name already exists".into());
        }
    }
    if !(home && revoke) && rows.contains_key(id) {
        return Err("profile firewall section already exists".into());
    }
    if !revoke {
        check_lan(rows, src, lan, address)?;
    }

    let rules = settings["source_rule"]
        .as_array()
        .filter(|v| !v.is_empty())
        .ok_or("missing firewall source rules")?;
    let mut seen = HashSet::new();
    let mut ops = Vec::new();
    for value in rules {
        let key = identifier(value)?;
        let row = named_rule(rows, key)?;
        if !seen.insert(key)
            || key == id
            || row["src"] != src
            || row["family"] != "ipv4"
            || row["target"] != "ACCEPT"
            || row["dest"] == lan
            || row["dest"] == src
            || row.get("dest").is_some_and(|v| identifier(v).is_err())
        {
            return Err("invalid firewall source rule".into());
        }
        check_hosts(row, address, revoke)?;
        ops.push((
            if revoke { "del_list" } else { "add_list" },
            format!("firewall.{key}.src_ip={address}"),
        ));
    }
    if !home {
        return Ok(ops);
    }

    let net = settings["lan_subnet"]
        .as_str()
        .ok_or("missing LAN subnet")?
        .parse::<Ipv4Net>()?;
    if net.addr() != net.network()
        || !net.network().is_private()
        || !net.broadcast().is_private()
        || net.contains(&address)
    {
        return Err("expected a separate private IPv4 LAN subnet".into());
    }
    let fields = [
        ("name", label),
        ("src", src.to_owned()),
        ("src_ip", address.to_string()),
        ("dest", lan.to_owned()),
        ("dest_ip", net.to_string()),
        ("family", "ipv4".to_owned()),
        ("proto", "all".to_owned()),
        ("target", "ACCEPT".to_owned()),
    ];
    let section = format!("firewall.{id}");
    if revoke {
        let row = named_rule(rows, id)?;
        let options = row.as_object().ok_or("invalid LAN rule")?;
        if options.keys().filter(|k| !k.starts_with('.')).count() != fields.len()
            || fields
                .iter()
                .any(|(k, v)| row[*k].as_str() != Some(v.as_str()))
        {
            return Err("refusing to delete a modified LAN rule".into());
        }
        ops.push(("delete", section));
    } else {
        ops.push(("set", format!("{section}=rule")));
        for (key, value) in fields {
            ops.push(("set", format!("{section}.{key}={value}")));
        }
    }
    Ok(ops)
}

#[cfg(test)]
mod tests;
