//! Provisioning and typed, single-link invitations. One listener per trust
//! boundary. The exit dials its predecessor and only installs client routes.
use std::{
    fs,
    io::Read,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    process::Command,
};

use alpha_cli::{config, keys};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use clap::{Args, ValueEnum};
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{agent, atomic, bounded, certificate, checked, save_json, tokens, Result, PORT};

const MAX_INVITE: usize = 4000;
const MAX_HOP: u8 = 8;

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub(super) enum Role {
    Server,
    Entry,
    Relay,
    Exit,
}

impl Role {
    pub(super) fn users(self) -> bool {
        matches!(self, Self::Server | Self::Entry)
    }
    pub(super) fn downstream(self) -> bool {
        matches!(self, Self::Entry | Self::Relay)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub(super) enum Link {
    Https,
    Udp,
}

#[derive(Args)]
pub(super) struct Options {
    #[arg(long)]
    role: Role,
    /// Public numeric endpoint for apps, UDP.
    #[arg(long)]
    endpoint: Option<SocketAddr>,
    /// Public numeric endpoint dialled by the following node.
    #[arg(long)]
    next: Option<SocketAddr>,
    #[arg(long, value_enum, default_value = "https")]
    link: Link,
    /// A distinct entry listener for an optional direct backup exit.
    #[arg(long)]
    reserve: Option<SocketAddr>,
    /// Reserve a TLS listener alongside an initially UDP link.
    #[arg(long)]
    dual: bool,
    #[arg(long, default_value = "10.84.0.0/24")]
    pool: Ipv4Net,
    #[arg(long, default_value = "1.1.1.1")]
    dns: Ipv4Addr,
    #[arg(long, default_value = "")]
    pub(super) domain: String,
}

#[derive(Deserialize, Serialize)]
pub(super) struct Public {
    pub(super) key: String,
    pub(super) pq: String,
}

#[derive(Deserialize, Serialize)]
pub(super) struct Node {
    pub(super) role: Role,
    pub(super) pool: Ipv4Net,
    pub(super) dns: Ipv4Addr,
    pub(super) endpoint: Option<SocketAddr>,
    pub(super) server: Option<Public>,
    pub(super) next: Option<SocketAddr>,
    pub(super) link: Link,
    pub(super) domain: String,
}

impl Node {
    pub(super) fn ipv4(&self, slot: u8) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.pool.network()) + u32::from(slot))
    }
    pub(super) fn ipv6(&self, slot: u8) -> Ipv6Addr {
        let [a, b, c, _] = self.pool.network().octets();
        Ipv6Addr::new(
            0xfd61,
            0x6c70,
            0x6861,
            u16::from_be_bytes([a, b]),
            u16::from(c),
            0,
            0,
            u16::from(slot),
        )
    }
    pub(super) fn subnet6(&self) -> String {
        format!("{}/80", self.ipv6(0))
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Invitation {
    endpoint: SocketAddr,
    pool: Ipv4Net,
    hop: u8,
    server: Public,
    key: Zeroizing<String>,
    pq: Zeroizing<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    start_udp: bool,
    ca: Option<String>,
}

pub(super) fn endpoint_ok(addr: SocketAddr) -> bool {
    let ip = addr.ip();
    addr.port() >= 1024
        && !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && !matches!(addr, SocketAddr::V6(v) if v.scope_id() != 0 || v.ip().to_ipv4_mapped().is_some() || v.ip().is_unicast_link_local())
        && !matches!(ip, IpAddr::V4(v) if v.is_broadcast() || v.is_link_local())
}

pub(super) fn valid_domain(name: &str) -> bool {
    name.is_empty()
        || (name.len() <= 253
            && name.contains('.')
            && name
                .rsplit('.')
                .next()
                .is_some_and(|s| s.bytes().any(|b| b.is_ascii_lowercase()))
            && name.split('.').all(|s| {
                !s.is_empty()
                    && s.len() <= 63
                    && !s.starts_with('-')
                    && !s.ends_with('-')
                    && s.bytes()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
            }))
}

/// The panel's address: a domain, or `domain:port` when the tunnel over
/// HTTPS takes port 443 of the domain and the panel has a port of its own.
pub(super) fn split_address(address: &str) -> (&str, Option<u16>) {
    match address.split_once(':') {
        Some((host, port)) => (host, port.parse().ok()),
        None => (address, None),
    }
}

/// Ports from 1024 up that browsers refuse to open: the "bad ports" of the
/// Fetch standard. `deploy/setup.sh` has the same list.
fn blocked_by_browsers(port: u16) -> bool {
    matches!(
        port,
        1719 | 1720 | 1723 | 2049 | 3659 | 4045 | 4190 | 5060 | 5061 | 6000 | 6566 | 6665
            ..=6669 | 6679 | 6697 | 10080
    )
}

pub(super) fn valid_address(address: &str) -> bool {
    let (host, port) = split_address(address);
    valid_domain(host)
        && match port {
            // Only the canonical form: browsers send no other one.
            Some(port) => {
                !host.is_empty()
                    && port >= 1024
                    && port != PORT
                    && !blocked_by_browsers(port)
                    && address == format!("{host}:{port}")
            }
            None => address == host,
        }
}

/// Settings of Caddy, which serves the panel and gets the certificate. They
/// name no authority: which ones Caddy asks by itself depends on its version,
/// and with a list of our own it would forget a certificate from another one.
/// Caddy may first try the check of the domain on port 443, where the tunnel
/// is, and then passes the one on port 80.
pub(super) fn caddyfile(address: &str) -> String {
    let (host, port) = split_address(address);
    let (global, redirect) = match port {
        Some(port) => (
            format!("\thttps_port {port}\n\tauto_https disable_redirects\n"),
            // The site on port 443 does not name its server, so neither does
            // the way to it. Caddy's own redirect would.
            "http:// {\n\theader -Server\n\tredir https://{host}{uri} 308\n}\n",
        ),
        None => (String::new(), ""),
    };
    format!(
        "{{\n\tadmin off\n{global}}}\n{redirect}{host} {{\n\treverse_proxy 127.0.0.1:{PORT}\n}}\n"
    )
}

/// Give port 443 to the tunnel and `port` to the panel, or port 443 back to
/// the panel. Works on a private copy of the node's files.
pub(super) fn move_panel(dir: &Path, port: Option<u16>) -> Result<()> {
    let mut node: Node = super::read_json(&dir.join("node.json"))?;
    let (host, _) = split_address(&node.domain);
    if host.is_empty() {
        return Err("the panel has no domain".into());
    }
    let address = port.map_or_else(|| host.to_owned(), |port| format!("{host}:{port}"));
    let reserve = match fs::read_to_string(dir.join("reserve/port")) {
        Ok(text) => Some(text.trim().parse::<u16>()?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    let taken = [
        node.endpoint.map(|e| e.port()),
        node.next.map(|e| e.port()),
        reserve,
    ];
    if !valid_address(&address) || (port.is_some() && taken.contains(&port)) {
        return Err("this port cannot serve the panel".into());
    }
    node.domain = address;
    let list = fs::read_to_string(dir.join("services"))?;
    let mut services = Vec::new();
    for name in list.lines().filter(|name| *name != certificate::SERVICE) {
        if port.is_some() && name == "alpha-managed@pa-users" {
            services.push(certificate::SERVICE);
        }
        services.push(name);
    }
    save_json(&dir.join("node.json"), &node)?;
    panel(dir, &node)?;
    agent::relocate(dir, &node)?;
    atomic(
        &dir.join("services"),
        format!("{}\n", services.join("\n")).as_bytes(),
    )
}

fn panel(dir: &Path, node: &Node) -> Result<()> {
    atomic(&dir.join("domain"), node.domain.as_bytes())?;
    if !node.domain.is_empty() {
        atomic(&dir.join("Caddyfile"), caddyfile(&node.domain).as_bytes())?;
    }
    Ok(())
}

pub(super) fn valid_pool(pool: Ipv4Net) -> bool {
    pool.addr() == pool.network()
        && pool.prefix_len() == 24
        && pool.addr().is_private()
        && !pool.addr().octets().starts_with(&[10, 253])
}

pub(super) fn check_invite(data: &[u8], node: &Node, expected: u8) -> Result<()> {
    let invitation = read_invitation(data)?;
    if invitation.hop != expected || invitation.pool != node.pool {
        return Err("wrong invitation".into());
    }
    Ok(())
}

pub(super) fn take_invite(dir: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let path = dir.join("next.invite");
    let data = bounded(fs::File::open(&path)?, MAX_INVITE + 1)?;
    read_invitation(data.as_slice())?;
    fs::remove_file(path)?;
    fs::File::open(dir)?.sync_all()?;
    Ok(data)
}

fn read_invitation(input: impl Read) -> Result<Invitation> {
    let raw = bounded(input, MAX_INVITE + 2)?;
    let code = std::str::from_utf8(&raw)?
        .trim()
        .strip_prefix("pa1.")
        .ok_or("invalid invitation")?;
    let json = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(code)
            .map_err(|_| "invalid invitation")?,
    );
    let item: Invitation = serde_json::from_slice(&json).map_err(|_| "invalid invitation")?;
    if (item.start_udp && item.ca.is_none())
        || !valid_pool(item.pool)
        || (!(1..=MAX_HOP).contains(&item.hop)
            && !(item.hop == super::observation::RESERVE && item.ca.is_some() && !item.start_udp))
        || !endpoint_ok(item.endpoint)
        || matches!(item.endpoint.ip(),IpAddr::V4(ip) if item.pool.contains(&ip) || ip.octets().starts_with(&[10,253]))
        || keys::parse_private_key_b64(&item.key).is_err()
        || keys::parse_pq_private_key_b64(&item.pq).is_err()
        || keys::parse_public_key_b64(&item.server.key).is_err()
        || keys::parse_pq_public_key_b64(&item.server.pq).is_err()
        || item.ca.as_ref().is_some_and(|cert| {
            !cert.starts_with("-----BEGIN CERTIFICATE-----\n")
                || !cert.trim_end().ends_with("-----END CERTIFICATE-----")
                || cert.matches("BEGIN").count() != 1
        })
    {
        return Err("invalid invitation".into());
    }
    Ok(item)
}

fn pair(dir: &Path, name: &str) -> Result<Public> {
    let key = keys::generate_private_key_b64();
    let pq = keys::generate_pq_private_key_b64();
    keys::write_secret_file(&dir.join(format!("{name}.key")), &key)?;
    keys::write_secret_file(&dir.join(format!("{name}.pq")), &pq)?;
    Ok(Public {
        key: keys::derive_public_key_b64(&key)?,
        pq: keys::derive_pq_public_key_b64(&pq)?,
    })
}

pub(super) fn interface(dir: &Path, name: &str, addresses: &str, port: Option<u16>) -> String {
    let root = dir.display();
    let listen = port.map_or_else(String::new, |p| format!("listen_port = {p}\n"));
    let mtu = if port.is_some() { "mtu = 1380\n" } else { "" };
    format!("[interface]\nprivate_key_file = \"{root}/{name}.key\"\npq_private_key_file = \"{root}/{name}.pq\"\n{listen}address = [{addresses}]\n{mtu}padding = \"bucket\"\n")
}

pub(super) fn peer(keys: &Public, prefixes: &str) -> String {
    format!(
        "\n[[peer]]\npublic_key = \"{}\"\npq_public_key = \"{}\"\nallowed_ips = [{prefixes}]\n",
        keys.key.trim(),
        keys.pq.trim()
    )
}

pub(super) fn tunnel(dir: &Path, name: &str, body: &str) -> Result<()> {
    let mut cfg = config::parse_and_validate_config(body)?;
    if name == super::USERS {
        // Its service writes the certificate before the tunnel starts.
        cfg.https = None;
    }
    config::check_config_files(&cfg)?;
    atomic(&dir.join(format!("{name}.toml")), body.as_bytes())
}

fn upstream(dir: &Path, node: &Node, from: &Invitation) -> Result<()> {
    keys::write_secret_file(&dir.join("pa-up.key"), from.key.trim())?;
    keys::write_secret_file(&dir.join("pa-up.pq"), from.pq.trim())?;
    let hop = from.hop;
    let mut body = interface(dir, "pa-up", &format!("\"10.253.{hop}.2/32\""), None);
    body += &peer(
        &from.server,
        &format!(
            "\"{}\", \"{}\", \"10.253.{hop}.1/32\"",
            node.pool,
            node.subnet6()
        ),
    );
    let endpoint = from.endpoint;
    body += "keepalive = 20\n";
    let udp = format!("{body}transport = \"udp\"\nendpoint = \"{endpoint}\"\n");
    tunnel(dir, "pa-up-udp", &udp)?;
    if let Some(ca) = &from.ca {
        let path = dir.join("upstream.pem");
        atomic(&path, ca.as_bytes())?;
        body += &format!("transport = \"https\"\nhttps_endpoint = \"{endpoint}\"\nhttps_ca_file = \"{}\"\nhttps_framing = \"h2\"\n",path.display());
        tunnel(dir, "pa-up-tcp", &body)?;
    }
    let selected = if from.start_udp || from.ca.is_none() {
        &udp
    } else {
        &body
    };
    tunnel(dir, "pa-up", selected)
}

// The disposable CA signs just this link's IP certificate. Only its public
// certificate travels with the invitation. No public DNS or ACME needed. A
// scanner sees the certificate, so nothing in it names this program.
fn link_certificate(dir: &Path, ip: IpAddr) -> Result<String> {
    let openssl = |args: &[&str]| checked(Command::new("openssl").current_dir(dir).args(args));
    let ca = dir.join("link-ca.key");
    openssl(&[
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-days",
        "3651",
        "-subj",
        "/CN=Root CA",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign",
        "-keyout",
        "link-ca.key",
        "-out",
        "link-ca.pem",
    ])?;
    openssl(&[
        "req",
        "-new",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-subj",
        &format!("/CN={ip}"),
        "-keyout",
        "link.key",
        "-out",
        "link.csr",
    ])?;
    atomic(&dir.join("link.ext"),format!("basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:{ip}\n").as_bytes())?;
    openssl(&[
        "x509",
        "-req",
        "-in",
        "link.csr",
        "-CA",
        "link-ca.pem",
        "-CAkey",
        "link-ca.key",
        "-days",
        "3650",
        "-extfile",
        "link.ext",
        "-out",
        "link.pem",
    ])?;
    fs::remove_file(ca)?;
    fs::remove_file(dir.join("link.csr"))?;
    fs::remove_file(dir.join("link.ext"))?;
    Ok(fs::read_to_string(dir.join("link-ca.pem"))?)
}

fn downstream(
    dir: &Path,
    node: &Node,
    endpoint: SocketAddr,
    hop: u8,
    dual: bool,
) -> Result<Zeroizing<String>> {
    let server = pair(dir, "pa-down")?;
    let key = keys::generate_private_key_b64();
    let pq = keys::generate_pq_private_key_b64();
    let client = Public {
        key: keys::derive_public_key_b64(&key)?,
        pq: keys::derive_pq_public_key_b64(&pq)?,
    };
    let mut body = interface(
        dir,
        "pa-down",
        &format!("\"10.253.{hop}.1/30\""),
        Some(endpoint.port()),
    );
    let standby = hop == super::observation::RESERVE;
    let ca = if node.link == Link::Https || dual || standby {
        let pem = link_certificate(dir, endpoint.ip())?;
        let root = dir.display();
        let any = if endpoint.is_ipv4() {
            "0.0.0.0"
        } else {
            "[::]"
        };
        body += &format!("\n[https]\nlisten = \"{any}:{}\"\ncert_file = \"{root}/link.pem\"\nkey_file = \"{root}/link.key\"\n",endpoint.port());
        Some(pem)
    } else {
        None
    };
    // The responder never installs these defaults on the host. Return
    // packets from the following hop retain their Internet source IPs.
    body += &peer(&client, "\"0.0.0.0/0\", \"::/0\"");
    tunnel(dir, "pa-down", &body)?;
    let invite = Invitation {
        endpoint,
        pool: node.pool,
        hop,
        server,
        key,
        pq,
        start_udp: dual && node.link == Link::Udp,
        ca,
    };
    let json = Zeroizing::new(serde_json::to_vec(&invite)?);
    let mut token = Zeroizing::new(String::with_capacity(MAX_INVITE));
    token.push_str("pa1.");
    URL_SAFE_NO_PAD.encode_string(&json, &mut token);
    if token.len() > MAX_INVITE {
        return Err("invitation exceeds terminal capacity".into());
    }
    Ok(token)
}

pub(super) fn create(
    dir: &Path,
    opts: Options,
    input: impl Read,
) -> Result<Option<Zeroizing<String>>> {
    let Options {
        role,
        endpoint,
        next,
        link,
        reserve,
        dual,
        pool,
        dns,
        domain,
    } = opts;
    if dir.read_dir()?.next().is_some() {
        return Err("node directory must be empty".into());
    }
    let parent = if role.users() {
        None
    } else {
        Some(read_invitation(input)?)
    };
    let pool = parent.as_ref().map_or(pool, |i| i.pool);
    let hop = parent.as_ref().map_or(1, |i| i.hop + 1);
    let web = split_address(&domain).1;
    if role.users() != endpoint.is_some() || role.downstream() != next.is_some()
        || !valid_address(&domain) || (!role.users() && !domain.is_empty())
        || !valid_pool(pool) || pool.contains(&dns) || dns.is_unspecified() || dns.is_loopback()
        || dns.is_multicast() || dns.is_broadcast() || dns.is_link_local() || dns.is_private()
        || [endpoint,next,reserve].into_iter().flatten().any(|ep| !endpoint_ok(ep)
            || matches!(ep.ip(), IpAddr::V4(ip) if pool.contains(&ip) || ip.octets().starts_with(&[10,253]))
            || ep.port() == PORT)
        || reserve.is_some_and(|r|role!=Role::Entry || [endpoint,next].into_iter().flatten().any(|ep|ep.port()==r.port()))
        || endpoint.zip(next).is_some_and(|(a,b)| a.port()==b.port())
        || (web.is_some() && [endpoint,next,reserve].into_iter().flatten().any(|ep| Some(ep.port()) == web))
        || (next.is_some() && hop > MAX_HOP) {
        return Err("invalid role, endpoint, subnet, DNS or domain".into());
    }
    let server = if role.users() {
        Some(pair(dir, super::USERS)?)
    } else {
        None
    };
    let node = Node {
        role,
        pool,
        dns,
        endpoint,
        server,
        next,
        link,
        domain,
    };
    if let Some(i) = &parent {
        upstream(dir, &node, i)?;
    }
    let invitation = next
        .map(|addr| downstream(dir, &node, addr, hop, dual))
        .transpose()?;
    if let Some(addr) = reserve {
        let root = dir.join("reserve");
        fs::create_dir(&root)?;
        let ticket = downstream(&root, &node, addr, super::observation::RESERVE, false)?;
        atomic(&root.join("next.invite"), ticket.as_bytes())?;
        atomic(&root.join("port"), format!("{}\n", addr.port()).as_bytes())?;
    }
    save_json(&dir.join("node.json"), &node)?;
    if role.users() {
        tokens(dir)?;
        agent::initialize(dir, &node)?;
        panel(dir, &node)?;
    }
    // Only validated scalar values enter the shell helper. Never source a file
    // containing user names, domains, arbitrary shell words or keys.
    let mode = match role {
        Role::Server => "server",
        Role::Entry => "entry",
        Role::Relay => "relay",
        Role::Exit => "exit",
    };
    let prev = parent.as_ref().map_or(0, |p| p.hop);
    let port = next.map_or(0, |n| n.port());
    let blocked_udp = if link == Link::Https { port } else { 0 };
    let blocked_tcp = if dual && link == Link::Udp { port } else { 0 };
    atomic(
        &dir.join("network"),
        format!(
            "{mode} {pool} {} {prev} {blocked_udp} {blocked_tcp}\n",
            node.subnet6()
        )
        .as_bytes(),
    )?;
    atomic(&dir.join("probe"), b"off\n")?;
    atomic(&dir.join("direct.nft"), sets(&[], &[]).as_bytes())?;
    Ok(invitation)
}

pub(super) fn sets(v4: &[Ipv4Net], v6: &[ipnet::Ipv6Net]) -> String {
    fn set(name: &str, kind: &str, networks: &[impl ToString]) -> String {
        let elements = if networks.is_empty() {
            String::new()
        } else {
            format!(
                "elements = {{ {} }}",
                networks
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        };
        format!("set {name} {{\ntype {kind}\nflags interval\nauto-merge\n{elements}\n}}\n")
    }
    set("direct4", "ipv4_addr", v4) + &set("direct6", "ipv6_addr", v6)
}

fn allocation(ip: Ipv4Addr, count: u32) -> Result<ipnet::Ipv4Subnets> {
    let offset = count.checked_sub(1).ok_or("empty allocation")?;
    let end = u32::from(ip)
        .checked_add(offset)
        .ok_or("allocation overflow")?;
    Ok(ipnet::Ipv4Subnets::new(ip, Ipv4Addr::from(end), 0))
}

/// Accept explicit CIDRs or a complete RIPE delegated stats snapshot.
/// Never interpolate raw source lines in nft. Counts are not always powers of two.
pub(super) fn prefixes(reader: impl Read) -> Result<String> {
    let raw = bounded(reader, 32 * 1024 * 1024)?;
    let text = std::str::from_utf8(&raw)?;
    let mut rows = text
        .lines()
        .map(|s| s.split('#').next().unwrap_or_default().trim())
        .filter(|line| !line.is_empty())
        .peekable();
    let expected = if rows
        .peek()
        .is_some_and(|s| s.starts_with("2|ripencc|") || s.starts_with("2.3|ripencc|"))
    {
        Some(
            rows.next()
                .and_then(|s| s.split('|').nth(3))
                .ok_or("missing record count")?
                .parse::<usize>()?,
        )
    } else {
        None
    };
    let mut count = 0;
    let (mut v4, mut v6) = (Vec::<Ipv4Net>::new(), Vec::<ipnet::Ipv6Net>::new());
    for line in rows {
        if expected.is_some() {
            if line.ends_with("|summary") {
                continue;
            }
            count += 1;
            let fields: Vec<_> = line.split('|').take(7).collect();
            match fields.as_slice() {
                ["ripencc", "RU", "ipv4", ip, n, _, "allocated" | "assigned"] => {
                    v4.extend(allocation(ip.parse()?, n.parse()?)?)
                }
                ["ripencc", "RU", "ipv6", ip, n, _, "allocated" | "assigned"] => {
                    v6.push(ipnet::Ipv6Net::new(ip.parse()?, n.parse()?)?)
                }
                ["ripencc", _, _, _, _, _, _] => {}
                _ => return Err("invalid allocation record".into()),
            }
        } else {
            match line.parse::<ipnet::IpNet>()? {
                ipnet::IpNet::V4(net) => v4.push(net),
                ipnet::IpNet::V6(net) => v6.push(net),
            }
        }
        if v4.len() + v6.len() > 65536 {
            return Err("too many routes".into());
        }
    }
    if (v4.is_empty() && v6.is_empty())
        || expected.is_some_and(|total| count != total || v4.is_empty() || v6.is_empty())
    {
        return Err("empty or incomplete prefix list".into());
    }
    if v4.iter().any(|n| {
        n.prefix_len() < 8
            || n.addr() != n.network()
            || n.addr().is_private()
            || n.addr().is_loopback()
            || n.addr().is_multicast()
            || n.addr().is_link_local()
            || n.addr().is_unspecified()
            || n.addr().is_broadcast()
    }) || v6.iter().any(|n| {
        n.prefix_len() < 8 || n.addr() != n.network() || (n.addr().segments()[0] & 0xe000) != 0x2000
    }) {
        return Err("expected public IPv4 or IPv6 CIDRs".into());
    }
    Ok(sets(
        &Ipv4Net::aggregate(&v4),
        &ipnet::Ipv6Net::aggregate(&v6),
    ))
}

#[cfg(test)]
pub(super) fn sample(role: Role) -> Options {
    Options {
        role,
        endpoint: role.users().then(|| "192.0.2.2:30100".parse().unwrap()),
        next: role
            .downstream()
            .then(|| "[2001:db8::1]:8443".parse().unwrap()),
        reserve: None,
        dual: false,
        link: Link::Udp,
        pool: "10.84.0.0/24".parse().unwrap(),
        dns: Ipv4Addr::new(1, 1, 1, 1),
        domain: String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::Temp;
    use super::*;

    #[test]
    fn consume_only_a_valid_invitation_once() {
        let entry = Temp::new();
        let invite = create(&entry.0, sample(Role::Entry), &[][..])
            .unwrap()
            .unwrap();
        let path = entry.0.join("next.invite");
        atomic(&path, b"invalid").unwrap();
        assert!(take_invite(&entry.0).is_err());
        assert!(path.exists());
        atomic(&path, invite.as_bytes()).unwrap();
        let received = take_invite(&entry.0).unwrap();
        assert!(received.as_slice() == invite.as_bytes());
        assert!(!path.exists());
        assert!(take_invite(&entry.0).is_err());
    }

    #[test]
    fn the_panel_address_is_a_domain_with_an_optional_port() {
        for good in ["", "panel.example.org", "panel.example.org:8443"] {
            assert!(valid_address(good), "{good}");
        }
        for bad in [
            ":8443",
            "panel.example.org:",
            "panel.example.org:443",
            "panel.example.org:08443",
            "panel.example.org:+8443",
            "panel.example.org:8787",
            "panel.example.org:65536",
            "panel.example.org:8443:1",
            "panel.example.org:8443/",
            "192.0.2.1:8443",
            // Browsers do not open these.
            "panel.example.org:5060",
            "panel.example.org:6000",
            "panel.example.org:6667",
            "panel.example.org:10080",
        ] {
            assert!(!valid_address(bad), "{bad}");
        }
        assert_eq!(
            split_address("panel.example.org:8443"),
            ("panel.example.org", Some(8443))
        );
        assert_eq!(
            split_address("panel.example.org"),
            ("panel.example.org", None)
        );
    }

    #[test]
    fn the_tunnel_takes_port_443_when_the_panel_has_its_own() {
        let node = |address: &str, port: u16| {
            let tmp = Temp::new();
            let mut opts = sample(Role::Entry);
            opts.domain = address.into();
            opts.endpoint = Some(SocketAddr::new("192.0.2.2".parse().unwrap(), port));
            create(&tmp.0, opts, &[][..]).map(|_| tmp)
        };
        let old = node("panel.example.org", 30100).unwrap();
        let text = |dir: &Temp, name: &str| fs::read_to_string(dir.0.join(name)).unwrap();
        assert_eq!(
            text(&old, "Caddyfile"),
            "{\n\tadmin off\n}\npanel.example.org {\n\treverse_proxy 127.0.0.1:8787\n}\n"
        );
        assert!(!text(&old, "pa-users.toml").contains("[https]"));

        let new = node("panel.example.org:9443", 30100).unwrap();
        assert_eq!(text(&new, "domain"), "panel.example.org:9443");
        let site = text(&new, "Caddyfile");
        assert!(site.contains("\thttps_port 9443\n") && site.contains("\npanel.example.org {\n"));
        // Port 80 leads to the site on 443, which does not name Caddy.
        assert!(site.contains("\tauto_https disable_redirects\n"));
        assert!(
            site.contains("\nhttp:// {\n\theader -Server\n\tredir https://{host}{uri} 308\n}\n")
        );
        // Naming an authority would drop the others, and with them a
        // certificate that the panel already has.
        assert!(!site.contains("issuer"));
        let https = config::parse_and_validate_config(&text(&new, "pa-users.toml"))
            .unwrap()
            .https
            .unwrap();
        assert_eq!(https.effective_listen(), "[::]:443".parse().unwrap());
        assert_eq!(https.cert_file, Path::new(certificate::FILE));
        assert_eq!(https.key_file, Path::new(certificate::FILE));

        // Ports of the clients (HTTP/3 of the panel) and of the next server.
        assert!(node("panel.example.org:30100", 30100).is_err());
        assert!(node("panel.example.org:8443", 30100).is_err());
    }

    #[test]
    fn the_panel_moves_between_443_and_its_own_port() {
        let tmp = Temp::new();
        let mut opts = sample(Role::Entry);
        opts.domain = "panel.example.org".into();
        opts.reserve = Some("192.0.2.2:9444".parse().unwrap());
        create(&tmp.0, opts, &[][..]).unwrap();
        let services = "alpha-network\nalpha-managed@pa-down\nalpha-managed@pa-users\nalpha-tls\n";
        fs::write(tmp.0.join("services"), services).unwrap();
        let read = || {
            [
                "node.json",
                "domain",
                "Caddyfile",
                "pa-users.toml",
                "services",
            ]
            .map(|name| fs::read_to_string(tmp.0.join(name)).unwrap())
            .map(|text| text.replace(&tmp.0.display().to_string(), super::super::ROOT))
        };
        let before = read();
        for taken in [443, 8787, 30100, 8443, 9444] {
            assert!(move_panel(&tmp.0, Some(taken)).is_err(), "{taken}");
            assert_eq!(read(), before);
        }
        move_panel(&tmp.0, Some(9443)).unwrap();
        let [node, domain, site, users, list] = read();
        assert!(node.contains("panel.example.org:9443") && domain == "panel.example.org:9443");
        assert!(site.contains("https_port 9443") && users.contains("[https]"));
        assert_eq!(
            list,
            services.replace(
                "alpha-managed@pa-users",
                "alpha-certificate\nalpha-managed@pa-users"
            )
        );
        move_panel(&tmp.0, Some(9445)).unwrap();
        assert_eq!(read()[4], list);
        move_panel(&tmp.0, None).unwrap();
        assert_eq!(read(), before);

        // Without a domain there is no certificate to serve.
        let bare = Temp::new();
        create(&bare.0, sample(Role::Server), &[][..]).unwrap();
        fs::write(bare.0.join("services"), services).unwrap();
        assert!(move_panel(&bare.0, Some(9443)).is_err());
    }

    #[test]
    fn invites_only_install_narrow_return_routes() {
        let entry = Temp::new();
        let middle = Temp::new();
        let exit = Temp::new();
        let invite = create(&entry.0, sample(Role::Entry), &[][..])
            .unwrap()
            .unwrap();
        let node: Node = super::super::read_json(&entry.0.join("node.json")).unwrap();
        assert!(check_invite(invite.as_bytes(), &node, 1).is_ok());
        assert!(check_invite(invite.as_bytes(), &node, 2).is_err());
        assert!(create(&middle.0, sample(Role::Relay), &invite.as_bytes()[..250]).is_err());
        let next = create(&middle.0, sample(Role::Relay), invite.as_bytes())
            .unwrap()
            .unwrap();
        assert!(create(&exit.0, sample(Role::Exit), next.as_bytes())
            .unwrap()
            .is_none());
        for (dir, hop) in [(&middle.0, 1), (&exit.0, 2)] {
            let up = config::load_and_check_config(&dir.join("pa-up.toml")).unwrap();
            assert!(up.interface.listen_port.is_none());
            assert_eq!(up.peers.len(), 1);
            assert!(up.peers[0].allowed_ips.iter().all(|p| p.prefix_len() >= 24));
            assert!(up.peers[0]
                .allowed_ips
                .iter()
                .any(|p| p.to_string() == format!("10.253.{hop}.1/32")));
        }
        assert!(!exit.0.join("clients.json").exists());
        assert!(create(&entry.0, sample(Role::Entry), &[][..]).is_err());
        assert!(read_invitation(&[0u8; MAX_INVITE + 3][..]).is_err());
    }

    #[test]
    fn reserve_is_a_separate_tls_exit_and_never_an_extra_hop() {
        let entry = Temp::new();
        let mut opts = sample(Role::Entry);
        opts.reserve = Some("[2001:db8::1]:8443".parse().unwrap());
        assert!(create(&entry.0, opts, &[][..]).is_err());
        let mut opts = sample(Role::Entry);
        opts.reserve = Some("[2001:db8::1]:9443".parse().unwrap());
        let primary = create(&entry.0, opts, &[][..]).unwrap().unwrap();
        let dir = entry.0.join("reserve");
        let ticket = take_invite(&dir).unwrap();
        let standby = read_invitation(&ticket[..]).unwrap();
        let normal = read_invitation(primary.as_bytes()).unwrap();
        assert_ne!(normal.server.key, standby.server.key);
        assert_eq!(standby.hop, super::super::observation::RESERVE);
        let exit = Temp::new();
        assert!(create(&exit.0, sample(Role::Relay), &ticket[..]).is_err());
        create(&exit.0, sample(Role::Exit), &ticket[..]).unwrap();
        let up = config::load_and_check_config(&exit.0.join("pa-up.toml")).unwrap();
        assert!(up.peers[0].https_ca_file.is_some());
        assert!(fs::read_to_string(dir.join("pa-down.toml"))
            .unwrap()
            .contains("10.253.9.1/30"));
    }

    #[test]
    fn domain_endpoints_and_pool_cannot_inject_config() {
        for invalid in [
            "*.example.org",
            "node",
            "abc.com/",
            "1.1.1.1",
            "x.com {\n}",
            ".com",
            "a..org",
            "x-.org",
        ] {
            assert!(!valid_domain(invalid));
        }
        assert!(valid_domain("alpha.test.example"));
        assert!(!endpoint_ok("127.0.0.1:8000".parse().unwrap()));
        assert!(!endpoint_ok("[::ffff:7f00:1]:8000".parse().unwrap()));
        assert!(!valid_pool("10.253.1.0/24".parse().unwrap()));
        assert!(!valid_pool("192.168.1.1/24".parse().unwrap()));
        assert!(!valid_pool("0.0.0.0/0".parse().unwrap()));
        assert!(valid_pool("172.31.2.0/24".parse().unwrap()));
    }

    #[test]
    fn prefixes_are_data_only() {
        for invalid in [
            "1.2.3.0/24 }\nflush ruleset",
            "",
            "0.0.0.0/0",
            "127.0.0.0/8",
            "10.0.0.0/16",
            "1.2.3.4/24",
        ] {
            assert!(prefixes(invalid.as_bytes()).is_err());
        }
        assert!(prefixes(&b"# test\n203.0.113.0/24\n203.0.113.0/24"[..])
            .unwrap()
            .contains("elements = { 203.0.113.0/24 }"));
        let ranges=b"2|ripencc|1|3|a|b|+0100\nripencc|RU|ipv4|62.122.208.0|1280|date|allocated\nripencc|NO|ipv4|192.0.2.0|256|date|assigned\nripencc|RU|ipv6|2001:db8::|32|date|assigned";
        let out = prefixes(&ranges[..]).unwrap();
        assert!(
            out.contains("62.122.208.0/22, 62.122.212.0/24")
                && out.contains("2001:db8::/32")
                && !out.contains("192.0.2")
        );
        assert!(prefixes(&ranges[..80]).is_err());
        assert!(allocation(Ipv4Addr::BROADCAST, 5).is_err());
    }

    #[test]
    fn initial_udp_keeps_the_pinned_tcp_profile_but_blocks_its_port() {
        let entry = Temp::new();
        let exit = Temp::new();
        let mut opts = sample(Role::Entry);
        opts.dual = true;
        let invite = create(&entry.0, opts, &[][..]).unwrap().unwrap();
        assert!(invite.len() <= MAX_INVITE);
        assert!(fs::read_to_string(entry.0.join("network"))
            .unwrap()
            .ends_with(" 0 8443\n"));
        create(&exit.0, sample(Role::Exit), invite.as_bytes()).unwrap();
        let load = |name: &str| config::load_and_check_config(&exit.0.join(name)).unwrap();
        let tcp = load("pa-up-tcp.toml");
        let udp = load("pa-up-udp.toml");
        let active = load("pa-up.toml");
        assert!(tcp.peers[0].https_ca_file.is_some());
        assert!(tcp.peers[0].endpoint.is_none());
        assert!(udp.interface.mtu.is_none());
        assert!(active.peers[0].endpoint.is_some());
        assert_eq!(active.peers[0].endpoint, udp.peers[0].endpoint);
        assert_eq!(tcp.peers[0].allowed_ips, udp.peers[0].allowed_ips);
    }

    #[test]
    fn https_link_over_ipv6() {
        let entry = Temp::new();
        let exit = Temp::new();
        let mut opts = sample(Role::Entry);
        opts.link = Link::Https;
        let token = create(&entry.0, opts, &[][..]).unwrap().unwrap();
        assert!(token.len() <= MAX_INVITE);
        create(&exit.0, sample(Role::Exit), token.as_bytes()).unwrap();
        let cfg = config::load_and_check_config(&exit.0.join("pa-up.toml")).unwrap();
        assert!(cfg.peers[0].https_ca_file.is_some() && cfg.peers[0].endpoint.is_none());
        assert!(!entry.0.join("link-ca.key").exists());
    }

    /// Anyone who connects to the port of a link reads its certificate.
    #[test]
    fn the_certificate_of_a_link_does_not_name_the_program() {
        let shown = |dir: &Path| {
            let out = Command::new("openssl")
                .current_dir(dir)
                .args(["x509", "-in", "link.pem", "-noout"])
                .args(["-subject", "-issuer", "-serial", "-nameopt", "RFC2253"])
                .output()
                .unwrap();
            assert!(out.status.success());
            String::from_utf8(out.stdout).unwrap()
        };
        let ip: IpAddr = "203.0.113.5".parse().unwrap();
        let (one, two) = (Temp::new(), Temp::new());
        link_certificate(&one.0, ip).unwrap();
        link_certificate(&two.0, ip).unwrap();
        let (one, two) = (shown(&one.0), shown(&two.0));
        assert!(!one.to_lowercase().contains("alpha"), "{one}");
        assert!(one.contains("subject=CN=203.0.113.5"), "{one}");
        // The serial number is random, as it is everywhere else.
        assert_ne!(one, two);
    }
}
