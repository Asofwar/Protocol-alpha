//! Pin the endpoints and the sole TLS trust anchor before opening sockets.

use std::fs::File;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use alpha_cli::client::ClientError;
use alpha_cli::config::valid_ws_path;
use alpha_cli::transport::https_client::{
    client_tls_config_with_roots, HttpsClientSettings, HttpsFraming,
};
use clap::Parser;
use nix::fcntl::{open, openat, OFlag};
use nix::sys::stat::Mode;
use rustls::pki_types::{pem::PemObject, CertificateDer, ServerName};
use zeroize::Zeroizing;

/// Forward opaque Alpha datagrams between a single UDP peer and a fixed HTTP/2 exit.
#[derive(Parser)]
#[command(name = "alpha-relay", version)]
pub(super) struct Args {
    #[command(flatten)]
    pub buffers: alpha_cli::udp_family::TransitBuffers,
    /// Specific local UDP address and port.
    #[arg(long)]
    pub udp_bind: SocketAddr,
    /// Only accepted source and only destination on the UDP leg (IP:port).
    #[arg(long)]
    pub udp_peer: SocketAddr,
    /// Fixed exit address ([IPv6]:port), including on reconnect.
    #[arg(long)]
    pub https_peer: SocketAddr,
    /// Certificate name or IP literal. Never used for DNS resolution.
    #[arg(long)]
    pub tls_name: String,
    /// File containing one trusted PEM certificate (0600 or 0400).
    #[arg(long)]
    pub ca_file: PathBuf,
    /// File containing the server's HTTPS path on one line (0600 or 0400).
    #[arg(long)]
    pub path_file: PathBuf,
    /// Request BBR on this connection only.
    #[arg(long)]
    pub tcp_bbr: bool,
    /// Write cumulative JSON counters to stderr every 1..=3600 seconds (off by default).
    #[arg(long, value_name = "SECONDS", value_parser = clap::value_parser!(u64).range(1..=3600))]
    pub stats_interval_secs: Option<u64>,
}

impl Args {
    pub(super) fn settings(&self) -> Result<HttpsClientSettings, ClientError> {
        for addr in [self.udp_bind, self.udp_peer, self.https_peer] {
            let ip = addr.ip();
            if addr.port() == 0
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip == IpAddr::V4(Ipv4Addr::BROADCAST)
                || ip.to_canonical() != ip
            {
                return Err("expected unicast addresses with nonzero ports".into());
            }
        }
        if self.udp_bind == self.udp_peer || self.udp_bind.is_ipv6() != self.udp_peer.is_ipv6() {
            return Err("expected distinct UDP endpoints of the same address family".into());
        }
        if !self.https_peer.is_ipv6() {
            return Err("expected an IPv6 HTTPS endpoint".into());
        }
        ServerName::try_from(self.tls_name.as_str()).map_err(|_| "invalid TLS name")?;
        let text = protected_file(&self.path_file)?;
        let path = text
            .strip_suffix("\r\n")
            .or_else(|| text.strip_suffix('\n'))
            .unwrap_or(&text);
        if !valid_ws_path(path) {
            return Err("invalid HTTPS path file".into());
        }
        // SPEC §12.2: trust just this exit. The PEM reader on its own would
        // skip unrelated sections and silently accept a bundle.
        let pem = protected_file(&self.ca_file)?;
        let pem = pem.trim_ascii();
        let bad = "expected one PEM certificate";
        if pem
            .strip_prefix("-----BEGIN CERTIFICATE-----")
            .and_then(|body| body.strip_suffix("-----END CERTIFICATE-----"))
            .is_none_or(|body| body.contains('-'))
        {
            return Err(bad.into());
        }
        let cert = CertificateDer::from_pem_slice(pem.as_bytes()).map_err(|_| bad)?;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).map_err(|_| bad)?;
        Ok(HttpsClientSettings {
            host: self.tls_name.clone(),
            port: self.https_peer.port(),
            addrs: vec![self.https_peer],
            late_addrs: None,
            ws_path: path.to_owned(),
            tls: client_tls_config_with_roots(roots),
            framing: HttpsFraming::H2,
            tcp_bbr: self.tcp_bbr,
        })
    }
}

fn protected_file(path: &Path) -> Result<Zeroizing<String>, ClientError> {
    let flags = OFlag::O_RDONLY | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let dir = File::from(open(parent, flags | OFlag::O_DIRECTORY, Mode::empty())?);
    let uid = nix::unistd::geteuid().as_raw();
    let meta = dir.metadata()?;
    if (meta.uid() != uid && meta.uid() != 0) || meta.mode() & 0o022 != 0 {
        return Err("untrusted relay files directory".into());
    }
    let name = path.file_name().ok_or("missing relay file name")?;
    let file = File::from(openat(&dir, name, flags, Mode::empty())?);
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != uid || !matches!(meta.mode() & 0o7777, 0o600 | 0o400) {
        return Err("relay files must be owner-only regular files (0600 or 0400)".into());
    }
    const LIMIT: u64 = 20 * 1024;
    let mut data = Zeroizing::new(String::new());
    if file.take(LIMIT + 1).read_to_string(&mut data)? > LIMIT as usize {
        return Err("relay file too large".into());
    }
    Ok(data)
}
