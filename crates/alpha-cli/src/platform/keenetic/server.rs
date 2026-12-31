//! Server provisioning uses the same profile and key generators as the apps.
//! Only a client's public keys stay on the router after enrollment.

use std::{
    fs::File,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
};

use alpha_cli::{
    config::{self, InterfaceConfig, PeerFileConfig},
    keys,
    profile::{self, PeerView, Profile, ProfileView},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use ipnet::Ipv4Net;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{
    store::{self, Entry, Source, Store},
    Config, Result,
};

#[derive(Debug, clap::Args, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Settings {
    /// Server tunnel address with a private IPv4 subnet.
    #[arg(long)]
    pub address: Ipv4Net,
    /// UDP address including the external port as clients will see it.
    #[arg(long)]
    pub endpoint: SocketAddr,
    /// Local UDP port. Defaults to the external port.
    #[arg(long)]
    pub port: Option<u16>,
    /// IPv4 resolver to include in new profiles.
    #[arg(long)]
    pub dns: Option<Ipv4Addr>,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Server {
    pub settings: Settings,
    pub peers: Vec<Peer>,
    #[serde(default)]
    pub tls: Option<Tls>,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Tls {
    pub endpoint: String,
    pub private_ca: bool,
}

impl Tls {
    // The caller selects only a numbered profile, never a certificate path.
    fn files(dir: &Path) -> Result<std::path::PathBuf> {
        let slot = dir
            .file_name()
            .and_then(|s| s.to_str())
            .and_then(|s| s.strip_prefix("slot-"))
            .ok_or("missing server slot")?
            .parse::<u8>()?;
        let base = dir
            .parent()
            .ok_or("missing store")?
            .join(format!("tls-{slot}"));
        store::check_private(&base, true)?;
        Ok(base)
    }

    fn root(&self, dir: &Path) -> Result<Option<String>> {
        if !self.private_ca {
            return Ok(None);
        }
        let path = Self::files(dir)?.join("ca.der");
        store::check_private(&path, false)?;
        let cert = std::fs::read(path)?;
        if cert.len() > 12 * 1024 {
            return Err("CA too large".into());
        }
        let b64 = STANDARD.encode(&cert);
        rustls::RootCertStore::empty().add(cert.into())?;
        Ok(Some(b64))
    }

    fn config(&self, dir: &Path) -> Result<config::HttpsFileConfig> {
        let ep = config::HttpsEndpoint::try_from(self.endpoint.clone())?;
        let base = Self::files(dir)?;
        let cert_file = base.join("fullchain.pem");
        let key_file = base.join("tls.key");
        store::check_private(&cert_file, false)?;
        store::check_private(&key_file, false)?;
        self.root(dir)?;
        let ip = if ep.host.contains(':') {
            IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
        } else {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        };
        Ok(config::HttpsFileConfig {
            listen: Some(SocketAddr::new(ip, ep.port)),
            cert_file,
            key_file,
            site_dir: None,
            path: None,
            http2: Some(true),
            tcp_bbr: false,
        })
    }
}

#[derive(Serialize, Deserialize)]
pub(super) struct Peer {
    pub id: String,
    pub name: String,
    pub ip: Ipv4Addr,
    public_key: String,
    pq_public_key: String,
}

impl Settings {
    fn validate(&self) -> Result<()> {
        let a = self.address;
        if !a.network().is_private()
            || !a.broadcast().is_private()
            || a.prefix_len() > 30
            || a.addr() == a.network()
            || a.addr() == a.broadcast()
        {
            return Err("choose a host in a private IPv4 subnet with room for clients".into());
        }
        let ip = self.endpoint.ip();
        if self.endpoint.port() == 0
            || matches!(self.port, Some(0))
            || ip.is_unspecified()
            || ip.is_multicast()
            || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast() || a.contains(&v4))
        {
            return Err("expected a reachable UDP address outside the tunnel subnet".into());
        }
        if self
            .dns
            .is_some_and(|d| d.is_unspecified() || d.is_multicast() || d.is_broadcast())
        {
            return Err("invalid resolver address".into());
        }
        Ok(())
    }

    pub(super) fn create(self, store: &Store, slot: u8, name: &str) -> Result<()> {
        self.validate()?;
        let server = Server {
            settings: self,
            peers: Vec::new(),
            tls: None,
        };
        store.create(slot, name, Source::Server(server), |dir| {
            keys::write_secret_file(&dir.join("key"), &keys::generate_private_key_b64())?;
            keys::write_secret_file(&dir.join("pq"), &keys::generate_pq_private_key_b64())?;
            Ok(())
        })
    }
}

impl Entry {
    pub fn server(&mut self) -> Result<&mut Server> {
        match &mut self.source {
            Source::Server(s) => Ok(s),
            Source::Client { .. } => Err("select a server".into()),
        }
    }
}

pub(super) fn lease(dir: &Path) -> Result<File> {
    store::check_private(dir, true)?;
    let lock = File::open(dir)?;
    lock.try_lock()
        .map_err(|_| "stop the saved profile before editing it")?;
    Ok(lock)
}

pub(super) fn change(
    root: &Path,
    slot: u8,
    edit: impl FnOnce(&mut Server, &Path) -> Result<()>,
) -> Result<()> {
    let _store = Store::open(root)?;
    let dir = store::directory(root, slot)?;
    let _lease = lease(&dir)?;
    let mut entry = Entry::load(&dir)?;
    edit(entry.server()?, &dir)?;
    entry.config(&dir)?;
    entry.save(&dir)
}

impl Server {
    pub fn config(&self, dir: &Path) -> Result<Config> {
        self.settings.validate()?;
        let s = &self.settings;
        for file in ["key", "pq"] {
            store::check_private(&dir.join(file), false)?;
        }
        let config = Config {
            interface: InterfaceConfig {
                private_key_file: dir.join("key"),
                pq_private_key_file: Some(dir.join("pq")),
                listen_port: Some(s.port.unwrap_or_else(|| s.endpoint.port())),
                udp_source_port: None,
                address: vec![s.address.into()],
                mtu: None,
                padding: None,
            },
            peers: self
                .peers
                .iter()
                .map(|peer| PeerFileConfig {
                    public_key: peer.public_key.clone(),
                    pq_public_key: Some(peer.pq_public_key.clone()),
                    allowed_ips: vec![IpAddr::V4(peer.ip).into()],
                    endpoint: None,
                    psk_file: None,
                    keepalive: None,
                    transport: None,
                    https_endpoint: None,
                    https_path: None,
                    https_ca_der: None,
                    https_ca_file: None,
                    https_framing: None,
                    https_tcp_bbr: None,
                })
                .collect(),
            https: self.tls.as_ref().map(|tls| tls.config(dir)).transpose()?,
        };
        config::validate_config(&config)?;
        config::check_config_files(&config)?;
        Ok(config)
    }

    pub fn issue(&mut self, dir: &Path, name: &str, transport: &str) -> Result<Zeroizing<String>> {
        let tls = match transport {
            "udp" => None,
            "auto" | "https" => Some(self.tls.as_ref().ok_or("enable HTTPS first")?),
            _ => return Err("invalid transport".into()),
        };
        let name = store::label(name)?;
        if self.peers.iter().any(|p| p.name == name) {
            return Err("client name is already in use".into());
        }
        let s = &self.settings;
        let ip = s
            .address
            .hosts()
            .find(|&ip| ip != s.address.addr() && !self.peers.iter().any(|p| p.ip == ip))
            .ok_or("the server subnet is full")?;
        let key = profile::generate_private_key();
        let pq = profile::generate_pq_private_key();
        let view = ProfileView {
            addresses: vec![IpAddr::V4(ip).into()],
            dns: s.dns.map(IpAddr::V4).into_iter().collect(),
            mtu: None,
            padding: None,
            included_apps: vec![],
            excluded_apps: vec![],
            peer: PeerView {
                public_key: profile::public_key_of(&store::read_key(dir, "key")?)?,
                pq_public_key: Some(profile::pq_public_key_of(&store::read_key(dir, "pq")?)?),
                endpoint: (transport != "https").then_some(s.endpoint),
                allowed_ips: vec!["0.0.0.0/0".parse()?],
                transport: Some(transport.into()),
                keepalive: Some(25),
                https_path: None,
                https_ca_der: if let Some(tls) = tls {
                    tls.root(dir)?
                } else {
                    None
                },
                https_endpoint: tls.map(|t| t.endpoint.clone()),
            },
        };
        let toml = Profile::new(view, &*key, None, Some(pq.as_bytes()))?.to_toml()?;
        self.peers.push(Peer {
            name,
            ip,
            id: format!("{:016x}", OsRng.next_u64()),
            public_key: profile::public_key_of(&*key)?,
            pq_public_key: profile::pq_public_key_of(pq.as_bytes())?,
        });
        Ok(toml)
    }

    pub fn revoke(&mut self, id: &str) -> Result<()> {
        let i = self
            .peers
            .iter()
            .position(|p| p.id == id)
            .ok_or("client ID not found")?;
        self.peers.remove(i);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    /// A private store that exists only during the test.
    struct Lab(std::path::PathBuf);

    impl Lab {
        fn new() -> Self {
            let name = format!("alpha-keenetic-{:016x}", OsRng.next_u64());
            Self(std::env::temp_dir().join(name))
        }

        fn server(&self, address: &str) -> (std::path::PathBuf, Entry) {
            settings(address, "192.0.2.1:27141")
                .create(&Store::open(&self.0).unwrap(), 1, "Home")
                .unwrap();
            let dir = store::directory(&self.0, 1).unwrap();
            let entry = Entry::load(&dir).unwrap();
            (dir, entry)
        }
    }

    impl Drop for Lab {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn settings(address: &str, endpoint: &str) -> Settings {
        Settings {
            address: address.parse().unwrap(),
            endpoint: endpoint.parse().unwrap(),
            port: None,
            dns: None,
        }
    }

    fn issue(entry: &mut Entry, dir: &Path, name: &str) -> Result<Zeroizing<String>> {
        entry.server()?.issue(dir, name, "udp")
    }

    fn addresses(entry: &mut Entry) -> Vec<String> {
        let peers = &entry.server().unwrap().peers;
        peers.iter().map(|p| p.ip.to_string()).collect()
    }

    #[test]
    fn accepts_private_subnets_with_a_reachable_endpoint() {
        for (address, endpoint) in [
            ("10.76.0.1/24", "192.0.2.1:27141"),
            ("192.168.77.1/30", "[2001:db8::1]:27141"),
        ] {
            settings(address, endpoint).validate().unwrap();
        }
    }

    #[test]
    fn negative_refuses_unusable_subnets_endpoints_ports_and_resolvers() {
        for address in [
            "192.0.2.1/24",   // Not a private subnet.
            "10.0.0.1/7",     // Reaches past the private range.
            "10.76.0.1/31",   // No room for a client.
            "10.76.0.0/24",   // The network address.
            "10.76.0.255/24", // The broadcast address.
        ] {
            let checked = settings(address, "192.0.2.1:27141").validate();
            assert!(checked.is_err(), "{address}");
        }
        for endpoint in [
            "192.0.2.1:0",
            "0.0.0.0:27141",
            "[::]:27141",
            "224.0.0.1:27141",
            "255.255.255.255:27141",
            "10.76.0.9:27141", // Inside the tunnel.
        ] {
            let checked = settings("10.76.0.1/24", endpoint).validate();
            assert!(checked.is_err(), "{endpoint}");
        }
        let mut zero_port = settings("10.76.0.1/24", "192.0.2.1:27141");
        zero_port.port = Some(0);
        assert!(zero_port.validate().is_err());
        for dns in ["0.0.0.0", "224.0.0.1", "255.255.255.255"] {
            let mut bad = settings("10.76.0.1/24", "192.0.2.1:27141");
            bad.dns = Some(dns.parse().unwrap());
            assert!(bad.validate().is_err(), "{dns}");
        }
    }

    #[test]
    fn issues_unique_clients_until_the_subnet_is_full_and_reuses_revoked_addresses() {
        let lab = Lab::new();
        let (dir, mut entry) = lab.server("10.76.0.1/29");
        for name in ["a", "b", "c", "d", "e"] {
            issue(&mut entry, &dir, name).unwrap();
        }
        let issued = addresses(&mut entry);
        assert_eq!(issued.first().unwrap(), "10.76.0.2");
        assert_eq!(issued.last().unwrap(), "10.76.0.6");
        assert!(issue(&mut entry, &dir, "f").is_err());

        let server = entry.server().unwrap();
        let old = server.peers[2].id.clone();
        server.revoke(&old).unwrap();
        assert!(issue(&mut entry, &dir, "a").is_err());
        assert_eq!(addresses(&mut entry).len(), 4);
        issue(&mut entry, &dir, "f").unwrap();
        assert_eq!(addresses(&mut entry).last().unwrap(), "10.76.0.4");

        // The old ID must not revoke the client that took over its address.
        assert!(entry.server().unwrap().revoke(&old).is_err());
        assert!(entry.server().unwrap().revoke("").is_err());
        assert_eq!(addresses(&mut entry).len(), 5);
        assert_eq!(entry.config(&dir).unwrap().peers.len(), 5);
    }

    #[test]
    fn stored_server_never_holds_the_private_keys_of_a_client() {
        let lab = Lab::new();
        let (dir, mut entry) = lab.server("10.76.0.1/24");
        let toml = issue(&mut entry, &dir, "Phone").unwrap();
        entry.save(&dir).unwrap();
        let stored = std::fs::read_to_string(dir.join("profile.json")).unwrap();
        let secrets: Vec<_> = toml
            .lines()
            .filter_map(|line| line.split_once(" = "))
            .filter(|(key, _)| key.ends_with("private_key"))
            .map(|(_, value)| value.trim_matches('"'))
            .collect();
        assert_eq!(secrets.len(), 2);
        // Do not print the keys when one of these checks fails.
        assert!(secrets.iter().all(|s| s.len() > 40 && !stored.contains(s)));
        assert!(!stored.contains("private_key"));

        let peers = &Entry::load(&dir).unwrap().config(&dir).unwrap().peers;
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].allowed_ips[0].to_string(), "10.76.0.2/32");
    }

    #[test]
    fn negative_https_needs_private_certificate_files_and_a_known_transport() {
        let lab = Lab::new();
        let (dir, mut entry) = lab.server("10.76.0.1/24");
        for transport in ["https", "auto", "tcp", ""] {
            let server = entry.server().unwrap();
            assert!(
                server.issue(&dir, "Phone", transport).is_err(),
                "{transport}"
            );
        }
        assert!(addresses(&mut entry).is_empty());

        entry.server().unwrap().tls = Some(Tls {
            endpoint: "alpha.example.org:8443".into(),
            private_ca: true,
        });
        // Neither the directory nor the files exist yet.
        assert!(entry.config(&dir).is_err());
        let files = lab.0.join("tls-1");
        std::fs::create_dir(&files).unwrap();
        for (mode, file) in [(0o755, "ca.der"), (0o700, "ca.der")] {
            std::fs::set_permissions(&files, std::fs::Permissions::from_mode(mode)).unwrap();
            let _ = keys::write_secret_file(&files.join(file), "not a certificate");
            let server = entry.server().unwrap();
            assert!(server.issue(&dir, "Phone", "https").is_err(), "{mode:o}");
        }
        assert!(addresses(&mut entry).is_empty());
        // UDP clients do not depend on the certificate.
        issue(&mut entry, &dir, "Phone").unwrap();
    }
}
