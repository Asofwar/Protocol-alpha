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
