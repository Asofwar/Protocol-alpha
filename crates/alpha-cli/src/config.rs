//! TOML configuration parsing and validation (`ROADMAP.md` T-06).
//!
//! Inline secret keys (`private_key`, `psk`) are forbidden via
//! `#[serde(deny_unknown_fields)]`: keys must always be referenced by file path.

use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use alpha_core::constants::{DEFAULT_TUN_MTU, KEEPALIVE_SECS, X25519_KEY_LEN};
use alpha_core::PaddingMode;
use ipnet::IpNet;
use serde::Deserialize;

use crate::keys::{parse_public_key_b64, read_private_key_file, read_psk_file, KeyError};

/// Minimum accepted tunnel MTU in configuration.
const MIN_TUN_MTU: u16 = 576;

/// Errors returned when parsing or validating a TOML configuration file.
#[derive(Debug)]
pub enum ConfigError {
    /// Failed to read configuration file.
    Io(std::io::Error),
    /// Invalid TOML syntax or unknown field (including forbidden inline keys).
    Parse(String),
    /// Semantic validation failure.
    Validation(String),
    /// Referenced key file could not be read or parsed.
    Key(KeyError),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "failed to read config: {err}"),
            Self::Parse(msg) => write!(f, "invalid config: {msg}"),
            Self::Validation(msg) => write!(f, "config validation error: {msg}"),
            Self::Key(err) => write!(f, "key error: {err}"),
        }
    }
}

impl std::error::Error for ConfigError {}

impl From<std::io::Error> for ConfigError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<KeyError> for ConfigError {
    fn from(err: KeyError) -> Self {
        Self::Key(err)
    }
}

/// Padding mode representation in TOML (`SPEC.md` §6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum PaddingConfig {
    /// No padding.
    None,
    /// Round up to `PAD_BUCKET` (128 bytes).
    #[default]
    Bucket,
    /// Random padding `0..=PAD_RANDOM_MAX` (128 bytes).
    Random,
}

impl From<PaddingConfig> for PaddingMode {
    fn from(cfg: PaddingConfig) -> Self {
        match cfg {
            PaddingConfig::None => Self::None,
            PaddingConfig::Bucket => Self::default(),
            PaddingConfig::Random => Self::default_random(),
        }
    }
}

/// Top-level TOML configuration file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Local TUN and listener settings.
    pub interface: InterfaceConfig,
    /// Authorized peer entries.
    #[serde(default, rename = "peer")]
    pub peers: Vec<PeerFileConfig>,
}

/// `[interface]` section of the configuration file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterfaceConfig {
    /// Path to the file holding the base64-encoded private X25519 key.
    pub private_key_file: PathBuf,
    /// UDP port to listen on (server only).
    pub listen_port: Option<u16>,
    /// IP addresses/prefixes assigned to the TUN interface.
    pub address: Vec<IpNet>,
    /// Tunnel MTU (defaults to `1380`).
    pub mtu: Option<u16>,
    /// Data packet padding mode (`none | bucket | random`, defaults to `bucket`).
    pub padding: Option<PaddingConfig>,
}

/// `[[peer]]` section of the configuration file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerFileConfig {
    /// Base64-encoded static X25519 public key of the peer.
    pub public_key: String,
    /// Optional path to a file holding the base64-encoded 32-byte PSK.
    pub psk_file: Option<PathBuf>,
    /// Allowed IP prefixes routed through this peer.
    pub allowed_ips: Vec<IpNet>,
    /// Remote UDP socket address of the peer (client only).
    pub endpoint: Option<SocketAddr>,
    /// Keepalive interval in seconds (defaults to `25`).
    pub keepalive: Option<u64>,
}

impl InterfaceConfig {
    /// Returns the effective tunnel MTU.
    #[must_use]
    pub fn effective_mtu(&self) -> u16 {
        self.mtu.unwrap_or(DEFAULT_TUN_MTU)
    }

    /// Returns the effective padding mode.
    #[must_use]
    pub fn effective_padding(&self) -> PaddingMode {
        self.padding.unwrap_or_default().into()
    }
}

impl PeerFileConfig {
    /// Returns the effective keepalive interval in seconds.
    #[must_use]
    pub fn effective_keepalive(&self) -> u64 {
        self.keepalive.unwrap_or(KEEPALIVE_SECS)
    }
}

/// Parses and semantically validates a TOML configuration string without
/// reading referenced key files.
pub fn parse_and_validate_config(toml_str: &str) -> Result<Config, ConfigError> {
    let config: Config = toml::from_str(toml_str).map_err(|e| ConfigError::Parse(e.to_string()))?;

    if config.interface.private_key_file.as_os_str().is_empty() {
        return Err(ConfigError::Validation(
            "interface.private_key_file must not be empty".to_owned(),
        ));
    }
    if config.interface.address.is_empty() {
        return Err(ConfigError::Validation(
            "interface.address must contain at least one address".to_owned(),
        ));
    }
    if let Some(port) = config.interface.listen_port {
        if port == 0 {
            return Err(ConfigError::Validation(
                "interface.listen_port must be greater than 0".to_owned(),
            ));
        }
    }
    let mtu = config.interface.effective_mtu();
    if mtu < MIN_TUN_MTU {
        return Err(ConfigError::Validation(format!(
            "interface.mtu must be at least {MIN_TUN_MTU}"
        )));
    }

    let mut seen_keys: HashSet<[u8; X25519_KEY_LEN]> = HashSet::new();
    for (idx, peer) in config.peers.iter().enumerate() {
        let pub_bytes = parse_public_key_b64(&peer.public_key)
            .map_err(|e| ConfigError::Validation(format!("peer[{idx}].public_key: {e}")))?;
        if !seen_keys.insert(pub_bytes) {
            return Err(ConfigError::Validation(format!(
                "peer[{idx}].public_key duplicates an earlier peer"
            )));
        }
        if peer.allowed_ips.is_empty() {
            return Err(ConfigError::Validation(format!(
                "peer[{idx}].allowed_ips must contain at least one prefix"
            )));
        }
        if let Some(endpoint) = peer.endpoint {
            if endpoint.port() == 0 {
                return Err(ConfigError::Validation(format!(
                    "peer[{idx}].endpoint port must be greater than 0"
                )));
            }
        }
        let _ = peer.effective_keepalive();
        if let Some(psk_path) = &peer.psk_file {
            if psk_path.as_os_str().is_empty() {
                return Err(ConfigError::Validation(format!(
                    "peer[{idx}].psk_file must not be empty"
                )));
            }
        }
    }

    Ok(config)
}

/// Loads a TOML config from `path`, validates it, and verifies that all
/// referenced key files exist and contain valid 32-byte base64 keys.
pub fn load_and_check_config(path: &Path) -> Result<Config, ConfigError> {
    let text = fs::read_to_string(path)?;
    let config = parse_and_validate_config(&text)?;

    // Validate key files without keeping secrets longer than needed.
    let _ = read_private_key_file(&config.interface.private_key_file)?;
    for peer in &config.peers {
        if let Some(psk_path) = &peer.psk_file {
            let _ = read_psk_file(psk_path)?;
        }
    }

    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;

    fn sample_pub(byte: u8) -> String {
        STANDARD.encode([byte; 32])
    }

    #[test]
    fn valid_server_config_parses() {
        let pk = sample_pub(0x11);
        let toml = format!(
            r#"
[interface]
private_key_file = "/etc/alpha/server.key"
listen_port = 51820
address = ["10.77.0.1/24"]
mtu = 1380
padding = "bucket"

[[peer]]
public_key = "{pk}"
psk_file = "/etc/alpha/client1.psk"
allowed_ips = ["10.77.0.2/32"]
keepalive = 25
"#
        );
        let cfg = parse_and_validate_config(&toml).unwrap();
        assert_eq!(cfg.interface.listen_port, Some(51820));
        assert_eq!(cfg.interface.effective_mtu(), 1380);
        assert_eq!(cfg.interface.effective_padding(), PaddingMode::default());
        assert_eq!(cfg.peers.len(), 1);
        assert_eq!(cfg.peers[0].effective_keepalive(), 25);
    }

    #[test]
    fn valid_client_config_defaults() {
        let pk = sample_pub(0x22);
        let toml = format!(
            r#"
[interface]
private_key_file = "/etc/alpha/client.key"
address = ["10.77.0.2/32"]

[[peer]]
public_key = "{pk}"
allowed_ips = ["0.0.0.0/0"]
endpoint = "203.0.113.10:51820"
"#
        );
        let cfg = parse_and_validate_config(&toml).unwrap();
        assert_eq!(cfg.interface.listen_port, None);
        assert_eq!(cfg.interface.effective_mtu(), DEFAULT_TUN_MTU);
        assert_eq!(cfg.interface.effective_padding(), PaddingMode::default());
        assert_eq!(cfg.peers[0].effective_keepalive(), KEEPALIVE_SECS);
    }

    #[test]
    fn negative_inline_private_key_rejected() {
        let pk = sample_pub(0x33);
        let toml = format!(
            r#"
[interface]
private_key = "{pk}"
address = ["10.77.0.1/24"]
"#
        );
        assert!(parse_and_validate_config(&toml).is_err());
    }

    #[test]
    fn negative_inline_psk_rejected() {
        let pk = sample_pub(0x33);
        let psk = sample_pub(0x44);
        let toml = format!(
            r#"
[interface]
private_key_file = "/etc/alpha/server.key"
address = ["10.77.0.1/24"]

[[peer]]
public_key = "{pk}"
psk = "{psk}"
allowed_ips = ["10.77.0.2/32"]
"#
        );
        assert!(parse_and_validate_config(&toml).is_err());
    }

    #[test]
    fn negative_duplicate_peer_empty_fields_and_bad_mtu() {
        let pk = sample_pub(0x55);

        let dup = format!(
            r#"
[interface]
private_key_file = "/etc/alpha/server.key"
address = ["10.77.0.1/24"]

[[peer]]
public_key = "{pk}"
allowed_ips = ["10.77.0.2/32"]

[[peer]]
public_key = "{pk}"
allowed_ips = ["10.77.0.3/32"]
"#
        );
        assert!(parse_and_validate_config(&dup).is_err());

        let no_addr = r#"
[interface]
private_key_file = "/etc/alpha/server.key"
address = []
"#;
        assert!(parse_and_validate_config(no_addr).is_err());

        let bad_mtu = r#"
[interface]
private_key_file = "/etc/alpha/server.key"
address = ["10.77.0.1/24"]
mtu = 100
"#;
        assert!(parse_and_validate_config(bad_mtu).is_err());

        let bad_padding = r#"
[interface]
private_key_file = "/etc/alpha/server.key"
address = ["10.77.0.1/24"]
padding = "invalid"
"#;
        assert!(parse_and_validate_config(bad_padding).is_err());
    }
}
