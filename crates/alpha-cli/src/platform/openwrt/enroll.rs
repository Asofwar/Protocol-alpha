//! Build a single app profile without persisting the client's private keys.

use std::fs::File;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use alpha_cli::profile::{self, PeerView, Profile, ProfileView};
use base64::{engine::general_purpose::STANDARD, Engine};
use nix::fcntl::{open, openat, OFlag};
use nix::sys::stat::Mode;
use rustls::pki_types::{pem::PemObject, CertificateDer};
use zeroize::Zeroizing;

use super::settings::{flag, secret_path, text, tls_file};
use super::{Result, Value, Vault};

#[cfg(test)]
mod tests;

/// Only the two public keys belong in the router's peer settings.
#[derive(serde::Serialize)]
pub(super) struct Issued {
    pub(super) public_key: String,
    pub(super) pq_public_key: Option<String>,
    pub(super) profile: Zeroizing<String>,
}

// Missing and malformed options must not both mean "use public roots".
fn option<'a>(data: &'a Value, key: &str) -> Result<Option<&'a str>> {
    data.get(key)
        .map(|_| text(data, key).ok_or_else(|| "invalid profile option".into()))
        .transpose()
}

// The caller supplies a validated filename under /etc/alpha/tls. Open
// relative to the directory descriptor and reject links at both levels.
fn read_ca(path: &Path) -> Result<String> {
    let flags = OFlag::O_RDONLY | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK;
    let dir = File::from(open(
        path.parent().ok_or("missing TLS directory")?,
        flags | OFlag::O_DIRECTORY,
        Mode::empty(),
    )?);
    let file = File::from(openat(
        &dir,
        path.file_name().ok_or("missing CA file")?,
        flags,
        Mode::empty(),
    )?);
    let info = file.metadata()?;
    if !info.is_file() {
        return Err("expected a regular CA file".into());
    }
    for meta in [dir.metadata()?, info] {
        if meta.uid() != nix::unistd::geteuid().as_raw() || meta.mode() & 0o022 != 0 {
            return Err("untrusted CA file or directory".into());
        }
    }
    // Allow room for PEM headers and line endings around the base64
    // certificate. Profile::new enforces the DER limit from SPEC §12.2.
    const LIMIT: u64 = 20 * 1024;
    let mut pem = Zeroizing::new(String::new());
    if file.take(LIMIT + 1).read_to_string(&mut pem)? > LIMIT as usize {
        return Err("CA file too large".into());
    }
    let bad = "expected one PEM certificate";
    let pem = pem.trim_ascii();
    // The PEM decoder would otherwise skip unrelated or extra sections.
    if pem
        .strip_prefix("-----BEGIN CERTIFICATE-----")
        .and_then(|body| body.strip_suffix("-----END CERTIFICATE-----"))
        .is_none_or(|body| body.contains('-'))
    {
        return Err(bad.into());
    }
    let der = CertificateDer::from_pem_slice(pem.as_bytes()).map_err(|_| bad)?;
    Ok(STANDARD.encode(der))
}

/// Issue a fresh profile for an already allocated IPv4 client address.
pub(super) fn issue(
    vault: &Vault<'_>,
    server: &Value,
    settings: &Value,
    address: Ipv4Addr,
    transport: &str,
) -> Result<Issued> {
    issue_with(vault, server, settings, address, transport, tls_file)
}

fn issue_with(
    vault: &Vault<'_>,
    server: &Value,
    settings: &Value,
    address: Ipv4Addr,
    transport: &str,
    ca_path: impl FnOnce(&str) -> Result<PathBuf>,
) -> Result<Issued> {
    if server["proto"] != "alpha" || server["role"] != "server" {
        return Err("expected an Alpha server".into());
    }
    if !matches!(transport, "udp" | "https" | "auto") {
        return Err("invalid transport".into());
    }
    let dns = text(settings, "dns")
        .ok_or("missing DNS server")?
        .parse::<Ipv4Addr>()?;
    let mut peer = PeerView {
        public_key: vault.public(text(server, "key_id").ok_or("missing server key")?)?,
        pq_public_key: option(server, "pq_id")?
            .map(|id| vault.public(id))
            .transpose()?,
        endpoint: option(settings, "endpoint")?.map(str::parse).transpose()?,
        https_endpoint: None,
        https_path: None,
        https_ca_der: None,
        transport: Some(transport.to_owned()),
        allowed_ips: vec!["0.0.0.0/0".parse()?],
        keepalive: Some(25),
    };
    if transport != "udp" {
        if !flag(server, "tls", false)? {
            return Err("server HTTPS is disabled".into());
        }
        peer.https_endpoint = Some(
            text(settings, "https_endpoint")
                .ok_or("missing HTTPS endpoint")?
                .to_owned(),
        );
        if option(server, "path_id")?.is_some() {
            peer.https_path = secret_path(vault, server)?;
        }
        if let Some(name) = option(settings, "ca_file")? {
            peer.https_ca_der = Some(read_ca(&ca_path(name)?)?);
        }
    }

    // SPEC §4.7.4: the ML-KEM exchange requires keys on both sides.
    let key = profile::generate_private_key();
    let pq = peer
        .pq_public_key
        .as_ref()
        .map(|_| profile::generate_pq_private_key());
    let client = Profile::new(
        ProfileView {
            addresses: vec![IpAddr::V4(address).into()],
            dns: vec![IpAddr::V4(dns)],
            mtu: option(server, "mtu")?.map(str::parse).transpose()?,
            padding: option(server, "padding")?.map(str::to_owned),
            included_apps: vec![],
            excluded_apps: vec![],
            peer,
        },
        &*key,
        None,
        pq.as_ref().map(|seed| seed.as_bytes().as_slice()),
    )?;
    Ok(Issued {
        public_key: profile::public_key_of(&*key)?,
        pq_public_key: client
            .pq_private_key_bytes()
            .map(|seed| profile::pq_public_key_of(seed))
            .transpose()?,
        profile: client.to_toml()?,
    })
}
