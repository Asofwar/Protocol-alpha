//! Immutable key files: a pending UCI change must never overwrite a live key.

use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};

use alpha_cli::profile::Profile;
use base64::{engine::general_purpose::STANDARD, Engine};
use rand_core::{OsRng, RngCore};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use super::{Path, PathBuf, Result};
use crate::config::valid_ws_path;
use crate::keys::{
    derive_pq_public_key_b64, derive_public_key_b64, generate_pq_private_key_b64,
    generate_private_key_b64, generate_psk_b64, parse_psk_b64, write_secret_file,
};

pub(super) struct Vault<'a>(pub(super) &'a Path);

fn check_private(path: &Path, directory: bool) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    let expected = if directory {
        meta.is_dir()
    } else {
        meta.is_file()
    };
    if !expected || meta.uid() != nix::unistd::geteuid().as_raw() || meta.mode() & 0o077 != 0 {
        return Err(
            "expected a private directory (0700) or file (0600) owned by the service".into(),
        );
    }
    Ok(())
}

pub(super) fn check_secret(path: &Path) -> Result<()> {
    check_private(path, false)
}

pub(super) fn private_dir(path: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)?;
    check_private(path, true)
}

impl Vault<'_> {
    pub(super) fn file(&self, kind: &str, id: &str) -> Result<PathBuf> {
        let valid = id.split_once('-').is_some_and(|(prefix, suffix)| {
            prefix == kind && suffix.len() == 16 && suffix.bytes().all(|b| b.is_ascii_hexdigit())
        });
        if !valid || !matches!(kind, "x25519" | "pq" | "psk" | "path") {
            return Err("invalid key reference".into());
        }
        check_private(self.0, true)?;
        let path = self.0.join(id);
        check_secret(&path)?;
        Ok(path)
    }

    pub(super) fn public(&self, id: &str) -> Result<String> {
        let (kind, _) = id.split_once('-').ok_or("invalid key reference")?;
        let derive = match kind {
            "x25519" => derive_public_key_b64,
            "pq" => derive_pq_public_key_b64,
            _ => return Err("not a key pair".into()),
        };
        let secret = Zeroizing::new(fs::read_to_string(self.file(kind, id)?)?);
        Ok(derive(&secret)?)
    }

    pub(super) fn store(&self, kind: &str, value: &str) -> Result<String> {
        let generated;
        let secret = if value.is_empty() {
            generated = match kind {
                "x25519" => generate_private_key_b64(),
                "pq" => generate_pq_private_key_b64(),
                "psk" => generate_psk_b64(),
                _ => return Err("missing secret".into()),
            };
            generated.as_str()
        } else {
            match kind {
                "x25519" => {
                    derive_public_key_b64(value)?;
                }
                "pq" => {
                    derive_pq_public_key_b64(value)?;
                }
                "psk" => {
                    parse_psk_b64(value)?;
                }
                "path" if value.len() <= 1024 && valid_ws_path(value) => (),
                _ => return Err("invalid secret".into()),
            }
            value
        };
        private_dir(self.0)?;
        let id = format!("{kind}-{:016x}", OsRng.next_u64());
        write_secret_file(&self.0.join(&id), secret)?;
        Ok(id)
    }

    /// Return only public UCI fields. App allowlists cannot be applied on a router.
    pub(super) fn import(&self, text: &str) -> Result<Value> {
        let profile = Profile::from_toml(text)?;
        let view = profile.view();
        if !view.included_apps.is_empty() || !view.excluded_apps.is_empty() {
            return Err("app filters are not supported".into());
        }
        let peer = &view.peer;
        let cfg = profile.to_config()?;
        let transport = match cfg.peers.first().ok_or("no peer")?.effective_transport() {
            alpha_cli::transport::select::TransportMode::Udp => "udp",
            alpha_cli::transport::select::TransportMode::Https => "https",
            alpha_cli::transport::select::TransportMode::Auto => "auto",
        };
        if transport == "udp" && peer.endpoint.is_none() {
            return Err("missing UDP endpoint".into());
        }
        let save =
            |kind: &str, bytes: &[u8]| self.store(kind, &Zeroizing::new(STANDARD.encode(bytes)));
        let mut fields = json!({
            "proto":"alpha", "role":"client", "transport":transport,
            "addresses":view.addresses, "dns":view.dns, "mtu":view.mtu,
            "padding":view.padding, "allowed_ips":peer.allowed_ips, "keepalive":peer.keepalive,
            "public_key":peer.public_key, "pq_public_key":peer.pq_public_key,
            "endpoint":peer.endpoint, "https_endpoint":peer.https_endpoint
        });
        if let Some(der) = &peer.https_ca_der {
            fields["https_ca_der"] = json!(der);
        }
        if let Some(path) = &peer.https_path {
            fields["path_id"] = json!(self.store("path", path)?);
        }
        fields["key_id"] = json!(save("x25519", profile.private_key_bytes())?);
        if let Some(bytes) = profile.pq_private_key_bytes() {
            fields["pq_id"] = json!(save("pq", bytes)?);
        }
        if let Some(bytes) = profile.psk_bytes() {
            fields["psk_id"] = json!(save("psk", bytes)?);
        }
        Ok(fields)
    }
}
