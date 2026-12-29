//! Translate only the whitelisted UCI options. Never interpret a UCI string as TOML.

use std::collections::HashSet;
use std::net::IpAddr;

use ipnet::IpNet;
use serde_json::{json, Value};

use super::{ubus, Link, Path, PathBuf, Result, Vault};
use crate::config::{validate_config, Config, HttpsFileConfig, InterfaceConfig, PeerFileConfig};
use alpha_cli::transport::select::TransportMode;

pub(super) fn load(name: &str, vault: &Vault<'_>) -> Result<(Config, Link)> {
    let response = ubus("uci", "get", &json!({"config":"network", "section":name}))?;
    let interface = &response["values"];
    let mut peers = Vec::new();
    if interface["role"] == "server" {
        let kind = format!("alpha_{name}");
        let response = ubus("uci", "get", &json!({"config":"network", "type":kind}))?;
        if let Some(values) = response["values"].as_object() {
            peers.extend(values.values().filter(|p| p[".type"] == kind).cloned());
            peers.sort_by_key(|p| p[".index"].as_u64());
        }
    }
    let (cfg, link) = from_uci(vault, interface, &peers)?;
    if link.uplink.as_deref() == Some(name) {
        return Err("the uplink must be a different network".into());
    }
    if let Some(https) = &cfg.https {
        super::vault::check_secret(&https.key_file)?;
    }
    Ok((cfg, link))
}

pub(super) fn text<'a>(data: &'a Value, key: &str) -> Option<&'a str> {
    data[key].as_str().filter(|s| !s.is_empty())
}

pub(super) fn flag(data: &Value, key: &str, default: bool) -> Result<bool> {
    match text(data, key) {
        Some("1" | "true" | "yes" | "on") => Ok(true),
        Some("0" | "false" | "no" | "off") => Ok(false),
        None => Ok(default),
        _ => Err(format!("invalid {key}").into()),
    }
}

pub(super) fn prefixes(data: &Value, key: &str) -> Result<Vec<IpNet>> {
    let strings: Vec<String> = match &data[key] {
        Value::String(s) => vec![s.clone()],
        value => serde_json::from_value(value.clone()).map_err(|_| format!("missing {key}"))?,
    };
    strings
        .iter()
        .map(|s| {
            s.parse::<IpNet>()
                .or_else(|_| s.parse::<IpAddr>().map(IpNet::from))
                .map_err(|_| format!("invalid {key}").into())
        })
        .collect()
}

pub(super) fn tls_file(name: &str) -> Result<PathBuf> {
    if name.is_empty()
        || name.starts_with('.')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err("expected a TLS filename in /etc/alpha/tls".into());
    }
    Ok(Path::new("/etc/alpha/tls").join(name))
}

pub(super) fn secret_path(vault: &Vault<'_>, data: &Value) -> Result<Option<String>> {
    text(data, "path_id")
        .map(|id| {
            let path = zeroize::Zeroizing::new(std::fs::read_to_string(vault.file("path", id)?)?);
            Ok(path.trim_end().to_owned())
        })
        .transpose()
}

fn peer(vault: &Vault<'_>, data: &Value, client: bool) -> Result<PeerFileConfig> {
    let mut p = PeerFileConfig {
        public_key: text(data, "public_key")
            .ok_or("missing peer public key")?
            .to_owned(),
        pq_public_key: text(data, "pq_public_key").map(str::to_owned),
        psk_file: text(data, "psk_id")
            .map(|s| vault.file("psk", s))
            .transpose()?,
        allowed_ips: prefixes(data, "allowed_ips")?,
        keepalive: text(data, "keepalive").map(str::parse).transpose()?,
        endpoint: None,
        https_endpoint: None,
        https_path: None,
        https_ca_file: None,
        https_ca_der: None,
        transport: None,
        https_framing: None,
        https_tcp_bbr: None,
    };
    if client {
        p.transport = text(data, "transport")
            .map(|s| serde_json::from_value(json!(s)))
            .transpose()?;
        if p.transport != Some(TransportMode::Https) {
            p.endpoint = text(data, "endpoint").map(str::parse).transpose()?;
        }
        if p.transport != Some(TransportMode::Udp) {
            p.https_endpoint = text(data, "https_endpoint")
                .map(|s| s.to_owned().try_into())
                .transpose()?;
            p.https_path = secret_path(vault, data)?;
            p.https_ca_file = text(data, "ca_file").map(tls_file).transpose()?;
            // Only an absent option may select the default trust roots.
            // validate_config checks the DER and rejects a simultaneous ca_file.
            if let Some(ca) = data.get("https_ca_der") {
                p.https_ca_der = Some(ca.as_str().ok_or("invalid https_ca_der")?.to_owned());
            }
            p.https_framing = text(data, "https_framing")
                .map(|s| serde_json::from_value(json!(s)))
                .transpose()?;
            if p.https_endpoint.is_some() && text(data, "https_tcp_bbr").is_some() {
                p.https_tcp_bbr = Some(flag(data, "https_tcp_bbr", false)?);
            }
        }
        if p.effective_transport() == TransportMode::Udp && p.endpoint.is_none() {
            return Err("missing UDP endpoint".into());
        }
    } else if data.get("https_ca_der").is_some() {
        return Err("https_ca_der is a client option".into());
    }
    Ok(p)
}

// Only the primary peer can start a flow. The secondary peer is reachable
// on the same host, with a separate public identity and no netifd route.
fn transit_peer(
    vault: &Vault<'_>,
    data: &Value,
    cfg: &mut Config,
) -> Result<Option<std::net::Ipv4Addr>> {
    if [
        "transit_port",
        "transit_public_key",
        "transit_pq_public_key",
    ]
    .iter()
    .all(|key| data.get(*key).is_none())
    {
        return Ok(None);
    }
    let [primary] = cfg.peers.as_slice() else {
        return Err("transit requires one primary client peer".into());
    };
    let [IpNet::V4(addr)] = cfg.interface.address.as_slice() else {
        return Err("transit requires a single IPv4 host".into());
    };
    let local = addr.addr();
    if addr.prefix_len() != 32
        || local.is_unspecified()
        || local.is_broadcast()
        || local.is_loopback()
        || local.is_multicast()
        || cfg.interface.listen_port.is_some()
        || cfg.interface.udp_source_port.is_none()
        || primary.effective_transport() != TransportMode::Udp
        || primary.pq_public_key.is_none()
        || primary.psk_file.is_some()
        || !matches!(primary.allowed_ips.as_slice(),
            [IpNet::V4(net)] if net.addr().is_unspecified() && net.prefix_len() == 0)
        || flag(data, "route_allowed_ips", true)?
        || flag(data, "defaultroute", true)?
    {
        return Err("invalid transit client, address or routing policy".into());
    }
    let Some(std::net::SocketAddr::V4(mut endpoint)) = primary.endpoint else {
        return Err("transit requires an IPv4 endpoint".into());
    };
    let port: u16 = text(data, "transit_port")
        .ok_or("missing transit port")?
        .parse()?;
    if port == endpoint.port() {
        return Err("transit port must be distinct".into());
    }
    endpoint.set_port(port);
    let peer = peer(
        vault,
        &json!({
            "transport":"udp", "endpoint":endpoint.to_string(), "allowed_ips":["0.0.0.0/0"],
            "keepalive":"5",
            "public_key":text(data,"transit_public_key").ok_or("missing transit public key")?,
            "pq_public_key":text(data,"transit_pq_public_key").ok_or("missing transit PQ key")?,
        }),
        true,
    )?;
    if peer.pq_public_key.as_deref().map(str::trim)
        == primary.pq_public_key.as_deref().map(str::trim)
    {
        return Err("transit requires a distinct post-quantum public key".into());
    }
    // Fail the netifd configuration check before it starts a supervised
    // process with the router's own identity as one of the servers.
    let local_key = vault.public(text(data, "key_id").ok_or("missing key_id")?)?;
    let local_pq = vault.public(text(data, "pq_id").ok_or("missing pq_id")?)?;
    if [primary, &peer].iter().any(|remote| {
        remote.public_key.trim() == local_key
            || remote.pq_public_key.as_deref().map(str::trim) == Some(local_pq.as_str())
    }) {
        return Err("transit requires remote server keys".into());
    }
    cfg.peers.push(peer);
    Ok(Some(local))
}

pub(super) fn from_uci(
    vault: &Vault<'_>,
    data: &Value,
    sections: &[Value],
) -> Result<(Config, Link)> {
    if data["proto"] != "alpha" {
        return Err("not an alpha interface".into());
    }
    let server = match text(data, "role") {
        Some("server") => true,
        Some("client") | None => false,
        _ => return Err("invalid interface role".into()),
    };
    let interface = InterfaceConfig {
        private_key_file: vault.file("x25519", text(data, "key_id").ok_or("missing key_id")?)?,
        pq_private_key_file: text(data, "pq_id")
            .map(|id| vault.file("pq", id))
            .transpose()?,
        address: prefixes(data, "addresses")?,
        listen_port: if server {
            Some(text(data, "listen_port").unwrap_or("51820").parse()?)
        } else {
            None
        },
        udp_source_port: match data.get("udp_source_port") {
            None => None,
            Some(_) if server || text(data, "listen_port").is_some() => {
                return Err("udp_source_port conflicts with listen_port".into());
            }
            Some(port) => Some(
                port.as_str()
                    .and_then(|s| s.parse().ok())
                    .ok_or("invalid udp_source_port")?,
            ),
        },
        mtu: text(data, "mtu").map(str::parse).transpose()?,
        padding: text(data, "padding")
            .map(|s| serde_json::from_value(json!(s)))
            .transpose()?,
    };
    let mut peers = Vec::new();
    let mut names = Vec::new();
    if server {
        for s in sections {
            if !flag(s, "disabled", false)? {
                peers.push(peer(vault, s, false)?);
                names.push(
                    text(s, "description")
                        .unwrap_or("")
                        .chars()
                        .take(64)
                        .collect(),
                );
            }
        }
    } else {
        peers.push(peer(vault, data, true)?);
        names.push(String::new());
    }
    if peers.is_empty() {
        return Err("no enabled peers".into());
    }
    let https = if server && flag(data, "tls", false)? {
        Some(HttpsFileConfig {
            listen: text(data, "https_listen").map(str::parse).transpose()?,
            cert_file: tls_file(text(data, "cert_file").ok_or("missing TLS certificate")?)?,
            key_file: tls_file(text(data, "key_file").ok_or("missing TLS key")?)?,
            site_dir: None,
            path: secret_path(vault, data)?,
            http2: Some(flag(data, "http2", true)?),
            tcp_bbr: flag(data, "tcp_bbr", false)?,
        })
    } else {
        None
    };
    let mut cfg = Config {
        interface,
        peers,
        https,
    };
    let mut unique = HashSet::new();
    for prefix in cfg.peers.iter().flat_map(|p| &p.allowed_ips) {
        if !unique.insert(prefix.trunc()) {
            return Err("duplicate allowed prefix".into());
        }
    }
    let transit = transit_peer(vault, data, &mut cfg)?;
    validate_config(&cfg)?;
    if transit.is_some() {
        names.push("Transit".into());
    }
    let uplink = text(data, "tunlink").filter(|_| !server);
    if let Some(name) = uplink {
        super::linux::validate_ifname(name)?;
    }
    let link = Link {
        names,
        transit,
        default_route: flag(data, "defaultroute", true)?,
        routes: flag(data, "route_allowed_ips", true)?,
        uplink: uplink.map(str::to_owned),
    };
    Ok((cfg, link))
}

impl Link {
    /// The native notify_proto schema uses strings for masks. netifd owns
    /// the lifecycle of addresses, routes, DNS and firewall zone membership.
    pub(super) fn update(&self, name: &str, cfg: &Config) -> Value {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for addr in &cfg.interface.address {
            let list = if addr.addr().is_ipv4() {
                &mut v4
            } else {
                &mut v6
            };
            list.push(json!({"ipaddr":addr.addr(), "mask":addr.prefix_len().to_string()}));
        }
        let mut routes = Vec::new();
        let mut routes6 = Vec::new();
        if self.routes {
            for net in cfg.peers.iter().flat_map(|p| &p.allowed_ips) {
                let list = if net.addr().is_ipv4() {
                    &mut routes
                } else {
                    &mut routes6
                };
                if net.prefix_len() != 0 {
                    list.push(
                        json!({"target":net.network(),"netmask":net.prefix_len().to_string()}),
                    );
                } else if self.default_route {
                    // As on Linux, keep the WAN default route installed.
                    let halves = if net.addr().is_ipv4() {
                        ["0.0.0.0", "128.0.0.0"]
                    } else {
                        ["::", "8000::"]
                    };
                    for target in halves {
                        list.push(json!({"target":target,"netmask":"1"}));
                    }
                }
            }
        }
        json!({"action":0,"interface":name,"ifname":name,"link-up":true,
            "ipaddr":v4,"ip6addr":v6,"routes":routes,"routes6":routes6,
            "data":{"peers":cfg.peers.len(),"server":cfg.interface.listen_port.is_some()}})
    }
}
