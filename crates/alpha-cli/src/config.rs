//! TOML configuration parsing and validation (`ROADMAP.md` T-06).
//!
//! Inline secret keys (`private_key`, `psk`) are forbidden via
//! `#[serde(deny_unknown_fields)]`: keys must always be referenced by file path.

use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use crate::profile::redact_quoted;
use crate::transport::https_client::HttpsFraming;
use crate::transport::select::TransportMode;
use alpha_core::constants::{
    DATA_PACKET_OVERHEAD, DEFAULT_TUN_MTU, KEEPALIVE_SECS, MAX_WS_MESSAGE, X25519_KEY_LEN,
};
use alpha_core::PaddingMode;
use ipnet::IpNet;
use serde::Deserialize;

use crate::keys::{
    parse_pq_public_key_b64, parse_public_key_b64, read_pq_private_key_file, read_private_key_file,
    read_psk_file, KeyError,
};
use alpha_core::PqPublicKey;

/// Minimum accepted tunnel MTU in configuration.
pub(crate) const MIN_TUN_MTU: u16 = 576;

/// Largest UDP payload over IPv4 (65535 - 20 - 8 bytes).
const MAX_UDP_PAYLOAD: usize = 65_507;

/// Largest tunnel MTU whose data packets fit one UDP datagram: a packet
/// carries at most `mtu + 2` bytes of inner frame (`SPEC.md` §6.4) plus the
/// header and tag (§5).
pub const MAX_TUN_MTU: u16 = max_mtu_for(MAX_UDP_PAYLOAD);

/// Largest tunnel MTU with the HTTPS transport: each data packet travels as
/// one WebSocket message or HTTP/2 record of at most `MAX_WS_MESSAGE` bytes
/// (`SPEC.md` §12.4); a longer one closes the connection.
pub const MAX_HTTPS_TUN_MTU: u16 = max_mtu_for(MAX_WS_MESSAGE);

/// The largest MTU whose data packets are at most `limit` bytes long.
const fn max_mtu_for(limit: usize) -> u16 {
    let mtu = limit - DATA_PACKET_OVERHEAD;
    assert!(mtu <= u16::MAX as usize);
    #[allow(clippy::cast_possible_truncation)] // checked just above
    let mtu = mtu as u16;
    mtu
}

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
    /// Optional HTTPS transport listener (server only, `SPEC.md` §12).
    pub https: Option<HttpsFileConfig>,
}

/// `[https]` section: the server side of the HTTPS transport (`SPEC.md` §12).
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpsFileConfig {
    /// TCP address to listen on (defaults to `0.0.0.0:443`).
    pub listen: Option<SocketAddr>,
    /// PEM certificate chain for the server's domain.
    pub cert_file: PathBuf,
    /// PEM private key of the certificate.
    pub key_file: PathBuf,
    /// Directory of the decoy static site; a built-in page is used if unset
    /// (`SPEC.md` §12.6). Only the Linux server reads it.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub site_dir: Option<PathBuf>,
    /// Secret WebSocket path overriding the one derived from the server key
    /// (`SPEC.md` §12.3). Must start with `/`. The HTTP/2 tunnel stream uses
    /// the same path.
    pub path: Option<String>,
    /// Serve HTTP/2 besides HTTP/1.1: ALPN `h2, http/1.1`, the decoy site
    /// and the tunnel stream over HTTP/2 (`SPEC.md` §12.2, §12.4). Defaults
    /// to `true`; `false` offers only `http/1.1` and the WebSocket.
    pub http2: Option<bool>,
    /// Request BBR on the Linux HTTPS listener only. Keep the system
    /// default when omitted or when the kernel does not support it.
    #[serde(default)]
    pub tcp_bbr: bool,
}

// The listener's tunnel path is secret (SPEC.md §12.3).
impl fmt::Debug for HttpsFileConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpsFileConfig")
            .field("listen", &self.listen)
            .field("http2", &self.http2)
            .field("tcp_bbr", &self.tcp_bbr)
            .finish_non_exhaustive()
    }
}

impl HttpsFileConfig {
    /// Default HTTPS listen address (`SPEC.md` §12.2).
    pub const DEFAULT_LISTEN: SocketAddr =
        SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 443);

    /// Default of `http2`: on, so clients in `https_framing = "auto"` get
    /// HTTP/2 and the server answers ALPN like a common web server.
    pub const DEFAULT_HTTP2: bool = true;

    /// Returns the effective listen address.
    #[must_use]
    pub fn effective_listen(&self) -> SocketAddr {
        self.listen.unwrap_or(Self::DEFAULT_LISTEN)
    }

    /// Returns whether the server also serves HTTP/2 (`SPEC.md` §12.2).
    /// Only the Linux server reads it.
    #[must_use]
    pub fn effective_http2(&self) -> bool {
        self.http2.unwrap_or(Self::DEFAULT_HTTP2)
    }
}

/// `[interface]` section of the configuration file.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterfaceConfig {
    /// Path to the file holding the base64-encoded private X25519 key.
    pub private_key_file: PathBuf,
    /// Path to the file holding the base64-encoded 64-byte seed of the static
    /// ML-KEM-768 key (`SPEC.md` §3, §4.7). With it, peers that have
    /// `pq_public_key` use the post-quantum handshake v0.2 (§4.7.4).
    pub pq_private_key_file: Option<PathBuf>,
    /// UDP port to listen on (server only).
    pub listen_port: Option<u16>,
    /// Fixed local UDP source port (client only). Omit to let the OS choose.
    pub udp_source_port: Option<u16>,
    /// IP addresses/prefixes assigned to the TUN interface.
    pub address: Vec<IpNet>,
    /// Tunnel MTU (defaults to `1380`).
    pub mtu: Option<u16>,
    /// Data packet padding mode (`none | bucket | random`, defaults to `bucket`).
    pub padding: Option<PaddingConfig>,
}

/// `[[peer]]` section of the configuration file.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerFileConfig {
    /// Base64-encoded static X25519 public key of the peer.
    pub public_key: String,
    /// Base64-encoded static ML-KEM-768 public key of the peer (1184 bytes,
    /// `SPEC.md` §4.7). Needs `interface.pq_private_key_file`; the handshake
    /// with this peer is then always v0.2 (`SPEC.md` §4.7.4).
    pub pq_public_key: Option<String>,
    /// Optional path to a file holding the base64-encoded 32-byte PSK.
    pub psk_file: Option<PathBuf>,
    /// Allowed IP prefixes routed through this peer.
    pub allowed_ips: Vec<IpNet>,
    /// Remote UDP socket address of the peer (client only).
    pub endpoint: Option<SocketAddr>,
    /// Keepalive interval in seconds (defaults to `25`).
    pub keepalive: Option<u64>,
    /// Server address of the HTTPS transport (client only, `SPEC.md` §12):
    /// `host[:port]`, where `host` is a DNS name, an IPv4 address or a
    /// bracketed IPv6 address; the port defaults to 443.
    pub https_endpoint: Option<HttpsEndpoint>,
    /// Secret path of the WebSocket and the HTTP/2 tunnel stream overriding
    /// the one derived from the server's public key (`SPEC.md` §12.3); must
    /// match the server's `https.path`.
    pub https_path: Option<String>,
    /// PEM file of extra trusted root certificates for the HTTPS transport
    /// (client only): an own CA or a test certificate. They are added to the
    /// `webpki-roots` anchors (`SPEC.md` §12.2); certificate and name checks
    /// stay as they are.
    pub https_ca_file: Option<PathBuf>,
    /// A single base64 DER trust anchor for this server (SPEC §12.2).
    /// Replaces the public roots and cannot be combined with a CA file.
    pub https_ca_der: Option<String>,
    /// Transport mode `udp | https | auto` (`SPEC.md` §12.8). Defaults to
    /// `auto` when both `endpoint` and `https_endpoint` are set, to `https`
    /// when only `https_endpoint` is, and to `udp` otherwise.
    pub transport: Option<TransportMode>,
    /// Framing inside TLS `auto | h2 | websocket` (`SPEC.md` §12.2, §12.4,
    /// §12.8): `auto` (the default) uses HTTP/2 if the server picks ALPN
    /// `h2` and the WebSocket otherwise, `h2` requires HTTP/2, `websocket`
    /// offers only `http/1.1`. Needs `https_endpoint`.
    pub https_framing: Option<HttpsFraming>,
    /// Request BBR for this client's HTTPS connections on Linux. Requires
    /// `https_endpoint`. Absent or false keeps the system TCP default.
    pub https_tcp_bbr: Option<bool>,
}

// Omit both the custom path and the key that determines its default.
impl fmt::Debug for PeerFileConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerFileConfig")
            .field("transport", &self.transport)
            .field("https_framing", &self.https_framing)
            .field("https_tcp_bbr", &self.https_tcp_bbr)
            .finish_non_exhaustive()
    }
}

/// Default TCP port of the HTTPS transport (`SPEC.md` §12.2).
const DEFAULT_HTTPS_PORT: u16 = 443;

/// Longest DNS name accepted in `https_endpoint`.
const MAX_DNS_NAME_LEN: usize = 253;

/// Parsed `https_endpoint` of a `[[peer]]` section.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct HttpsEndpoint {
    /// DNS name or IP address (IPv6 without brackets): TLS SNI, certificate
    /// name and HTTP `Host`.
    pub host: String,
    /// TCP port.
    pub port: u16,
}

impl TryFrom<String> for HttpsEndpoint {
    type Error = String;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        let bad = || {
            "https_endpoint must be host[:port] with a DNS name, an IPv4 address \
             or a bracketed IPv6 address"
                .to_owned()
        };
        let (host, port) = if let Ok(addr) = text.parse::<SocketAddr>() {
            (addr.ip().to_string(), addr.port())
        } else if let Ok(ip) = text.parse::<IpAddr>() {
            (ip.to_string(), DEFAULT_HTTPS_PORT)
        } else if let Some(inner) = text.strip_prefix('[').and_then(|t| t.strip_suffix(']')) {
            let ip = inner.parse::<std::net::Ipv6Addr>().map_err(|_| bad())?;
            (ip.to_string(), DEFAULT_HTTPS_PORT)
        } else {
            let (name, port) = match text.rsplit_once(':') {
                Some((name, port)) => (name, port.parse::<u16>().map_err(|_| bad())?),
                None => (text.as_str(), DEFAULT_HTTPS_PORT),
            };
            let valid_name = !name.is_empty()
                && name.len() <= MAX_DNS_NAME_LEN
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
                && rustls::pki_types::ServerName::try_from(name).is_ok();
            if !valid_name {
                return Err(bad());
            }
            (name.to_owned(), port)
        };
        if port == 0 {
            return Err("https_endpoint port must be greater than 0".to_owned());
        }
        Ok(Self { host, port })
    }
}

/// Checks a secret WebSocket path from the config (`SPEC.md` §12.3).
pub fn valid_ws_path(path: &str) -> bool {
    path.len() > 1
        && path.starts_with('/')
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/-_.~".contains(&b))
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

// Limit decoding before allocating for a certificate from an imported profile.
// DER must contain one complete trust anchor, never a PEM bundle.
fn profile_root(data: &str) -> Result<rustls::RootCertStore, &'static str> {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;

    const MAX_CA_BASE64: usize = 16 * 1024;
    const BAD: &str = "https_ca_der must contain one base64 DER certificate";
    if data.len() > MAX_CA_BASE64 {
        return Err(BAD);
    }
    let der = STANDARD.decode(data).map_err(|_| BAD)?;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der.into()).map_err(|_| BAD)?;
    Ok(roots)
}

impl PeerFileConfig {
    /// TLS policy shared by the tunnel and `alpha diagnose` (SPEC §12.2).
    /// An invalid private anchor must never fall back to public trust.
    pub fn tls_config(&self) -> Result<std::sync::Arc<rustls::ClientConfig>, ConfigError> {
        use crate::transport::https_client::{
            client_tls_config, client_tls_config_with_ca_file, client_tls_config_with_roots,
        };
        match (&self.https_ca_file, &self.https_ca_der) {
            (None, None) => Ok(client_tls_config()),
            (Some(path), None) => client_tls_config_with_ca_file(path)
                .map_err(|e| ConfigError::Validation(format!("https_ca_file: {e}"))),
            (None, Some(der)) => profile_root(der)
                .map(client_tls_config_with_roots)
                .map_err(|msg| ConfigError::Validation(msg.into())),
            (Some(_), Some(_)) => Err(ConfigError::Validation(
                "https_ca_file conflicts with https_ca_der".into(),
            )),
        }
    }

    /// Returns the effective keepalive interval in seconds.
    #[must_use]
    pub fn effective_keepalive(&self) -> u64 {
        self.keepalive.unwrap_or(KEEPALIVE_SECS)
    }

    /// Returns the effective framing of the HTTPS transport (`SPEC.md`
    /// §12.8): `auto` unless `https_framing` says otherwise.
    #[must_use]
    pub fn effective_https_framing(&self) -> HttpsFraming {
        self.https_framing.unwrap_or_default()
    }

    /// Returns the effective transport mode (`SPEC.md` §12.8).
    #[must_use]
    pub fn effective_transport(&self) -> TransportMode {
        self.transport
            .unwrap_or(match (&self.https_endpoint, self.endpoint) {
                (Some(_), Some(_)) => TransportMode::Auto,
                (Some(_), None) => TransportMode::Https,
                (None, _) => TransportMode::Udp,
            })
    }
}

/// Parses and semantically validates a TOML configuration string without
/// reading referenced key files.
pub fn parse_and_validate_config(toml_str: &str) -> Result<Config, ConfigError> {
    let config: Config = toml::from_str(toml_str).map_err(|e| {
        // The full TOML error quotes the offending line, which may hold a key
        // written into the config by mistake, and errors end up in logs.
        let line = e.span().map_or(1, |at| {
            1 + toml_str
                .bytes()
                .take(at.start)
                .filter(|&b| b == b'\n')
                .count()
        });
        ConfigError::Parse(format!("line {line}: {}", redact_quoted(e.message())))
    })?;
    validate_config(&config)?;
    Ok(config)
}

/// Checks the semantic rules of a parsed configuration without reading the
/// referenced key files. Other config front ends (the Android profile,
/// `ROADMAP.md` T-16) build a [`Config`] and run the same rules.
pub fn validate_config(config: &Config) -> Result<(), ConfigError> {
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
    if let Some(port) = config.interface.udp_source_port {
        if port == 0 {
            return Err(ConfigError::Validation(
                "interface.udp_source_port must be greater than 0".to_owned(),
            ));
        }
        if config.interface.listen_port.is_some() {
            return Err(ConfigError::Validation(
                "interface.udp_source_port conflicts with interface.listen_port".to_owned(),
            ));
        }
        if !config.peers.iter().any(|peer| {
            peer.endpoint.is_some() && peer.effective_transport() != TransportMode::Https
        }) {
            return Err(ConfigError::Validation(
                "interface.udp_source_port requires a peer using UDP".to_owned(),
            ));
        }
    }
    let mtu = config.interface.effective_mtu();
    if mtu < MIN_TUN_MTU {
        return Err(ConfigError::Validation(format!(
            "interface.mtu must be at least {MIN_TUN_MTU}"
        )));
    }
    if mtu > MAX_TUN_MTU {
        return Err(ConfigError::Validation(format!(
            "interface.mtu must be at most {MAX_TUN_MTU}: a data packet must fit one UDP datagram"
        )));
    }
    if mtu > MAX_HTTPS_TUN_MTU && uses_https_transport(config) {
        return Err(ConfigError::Validation(format!(
            "interface.mtu must be at most {MAX_HTTPS_TUN_MTU} with the HTTPS transport: \
             a data packet must fit one message of {MAX_WS_MESSAGE} bytes"
        )));
    }

    if let Some(https) = &config.https {
        if config.interface.listen_port.is_none() {
            return Err(ConfigError::Validation(
                "[https] is a server setting and needs interface.listen_port".to_owned(),
            ));
        }
        if https.effective_listen().port() == 0 {
            return Err(ConfigError::Validation(
                "https.listen port must be greater than 0".to_owned(),
            ));
        }
        if https.cert_file.as_os_str().is_empty() || https.key_file.as_os_str().is_empty() {
            return Err(ConfigError::Validation(
                "https.cert_file and https.key_file must not be empty".to_owned(),
            ));
        }
        if let Some(path) = &https.path {
            if !valid_ws_path(path) {
                return Err(ConfigError::Validation(
                    "https.path must start with '/' and use only letters, digits and -_.~/"
                        .to_owned(),
                ));
            }
        }
    }

    if let Some(path) = &config.interface.pq_private_key_file {
        if path.as_os_str().is_empty() {
            return Err(ConfigError::Validation(
                "interface.pq_private_key_file must not be empty".to_owned(),
            ));
        }
    }

    let mut seen_keys: HashSet<[u8; X25519_KEY_LEN]> = HashSet::new();
    for (idx, peer) in config.peers.iter().enumerate() {
        if let Some(pq) = &peer.pq_public_key {
            parse_pq_public_key_b64(pq)
                .map_err(|e| ConfigError::Validation(format!("peer[{idx}].pq_public_key: {e}")))?;
            // With the ML-KEM key on one side only the handshake never
            // succeeds, or silently stays classic (`SPEC.md` §4.7.4).
            if config.interface.pq_private_key_file.is_none() {
                return Err(ConfigError::Validation(format!(
                    "peer[{idx}].pq_public_key needs interface.pq_private_key_file \
                     (generate one with `alpha genpqkey`)"
                )));
            }
        }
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
        validate_peer_transport(idx, peer, config.interface.listen_port.is_some())?;
        if let Some(psk_path) = &peer.psk_file {
            if psk_path.as_os_str().is_empty() {
                return Err(ConfigError::Validation(format!(
                    "peer[{idx}].psk_file must not be empty"
                )));
            }
        }
    }

    let https_peers = config
        .peers
        .iter()
        .filter(|p| p.https_endpoint.is_some())
        .count();
    if https_peers > 1 {
        return Err(ConfigError::Validation(
            "at most one peer may have https_endpoint".to_owned(),
        ));
    }

    Ok(())
}

/// The ML-KEM public key of each peer, in config order (`None` for peers
/// without `pq_public_key`), for [`alpha_core::Endpoint::set_peer_pq_public_key`]
/// (`SPEC.md` §4.7.4).
pub fn peer_pq_public_keys(config: &Config) -> Result<Vec<Option<PqPublicKey>>, ConfigError> {
    config
        .peers
        .iter()
        .enumerate()
        .map(|(idx, peer)| {
            peer.pq_public_key
                .as_deref()
                .map(parse_pq_public_key_b64)
                .transpose()
                .map_err(|e| ConfigError::Validation(format!("peer[{idx}].pq_public_key: {e}")))
        })
        .collect()
}

/// Whether this side carries data over the HTTPS transport: a server with
/// `[https]`, or a client with a peer that may fall back to or use HTTPS.
fn uses_https_transport(config: &Config) -> bool {
    config.https.is_some()
        || config.peers.iter().any(|peer| {
            peer.https_endpoint.is_some() && peer.effective_transport() != TransportMode::Udp
        })
}

/// Checks the HTTPS transport settings of one `[[peer]]` (`SPEC.md` §12.8).
fn validate_peer_transport(
    idx: usize,
    peer: &PeerFileConfig,
    is_server: bool,
) -> Result<(), ConfigError> {
    let err = |msg: &str| Err(ConfigError::Validation(format!("peer[{idx}].{msg}")));
    let uses_https = peer.https_endpoint.is_some()
        || peer.https_path.is_some()
        || peer.https_ca_file.is_some()
        || peer.https_ca_der.is_some()
        || peer.https_framing.is_some()
        || peer.https_tcp_bbr.is_some()
        || peer.transport.is_some_and(|t| t != TransportMode::Udp);
    if is_server && uses_https {
        return err(
            "https_endpoint, https_path, https_ca_file, https_ca_der, https_framing, https_tcp_bbr and transport \
             are client settings; the server uses [https]",
        );
    }
    if peer.https_path.is_some() && peer.https_endpoint.is_none() {
        return err("https_path needs https_endpoint");
    }
    if peer.https_framing.is_some() && peer.https_endpoint.is_none() {
        return err("https_framing needs https_endpoint");
    }
    if peer.https_tcp_bbr.is_some() && peer.https_endpoint.is_none() {
        return err("https_tcp_bbr needs https_endpoint");
    }
    if let Some(path) = &peer.https_path {
        if !valid_ws_path(path) {
            return err("https_path must start with '/' and use only letters, digits and -_.~/");
        }
    }
    if let Some(der) = &peer.https_ca_der {
        if peer.https_endpoint.is_none() {
            return err("https_ca_der needs https_endpoint");
        }
        if peer.https_ca_file.is_some() {
            return err("https_ca_file conflicts with https_ca_der");
        }
        if let Err(msg) = profile_root(der) {
            return err(msg);
        }
    }
    if let Some(ca) = &peer.https_ca_file {
        if peer.https_endpoint.is_none() {
            return err("https_ca_file needs https_endpoint");
        }
        if ca.as_os_str().is_empty() {
            return err("https_ca_file must not be empty");
        }
    }
    match peer.effective_transport() {
        TransportMode::Udp => {}
        TransportMode::Https => {
            if peer.https_endpoint.is_none() {
                return err("transport = \"https\" needs https_endpoint");
            }
        }
        TransportMode::Auto => {
            if peer.https_endpoint.is_none() || peer.endpoint.is_none() {
                return err("transport = \"auto\" needs both endpoint and https_endpoint");
            }
        }
    }
    Ok(())
}

/// Loads a TOML config from `path`, validates it, and verifies that all
/// referenced key files exist and contain valid 32-byte base64 keys.
pub fn load_and_check_config(path: &Path) -> Result<Config, ConfigError> {
    let text = fs::read_to_string(path)?;
    let config = parse_and_validate_config(&text)?;
    check_config_files(&config)?;
    Ok(config)
}

/// Checks key files, certificates and CA roots for an already validated config.
pub fn check_config_files(config: &Config) -> Result<(), ConfigError> {
    // Validate key files without keeping secrets longer than needed.
    let _ = read_private_key_file(&config.interface.private_key_file)?;
    if let Some(path) = &config.interface.pq_private_key_file {
        let _ = read_pq_private_key_file(path)?;
    }
    for (idx, peer) in config.peers.iter().enumerate() {
        if let Some(psk_path) = &peer.psk_file {
            let _ = read_psk_file(psk_path)?;
        }
        if let Some(ca) = &peer.https_ca_file {
            crate::transport::https_client::client_tls_config_with_ca_file(ca)
                .map_err(|e| ConfigError::Validation(format!("peer[{idx}].https_ca_file: {e}")))?;
        }
    }
    if let Some(https) = &config.https {
        crate::transport::https::server_tls_config(&https.cert_file, &https.key_file)
            .map_err(|e| ConfigError::Validation(format!("https: {e}")))?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_errors_name_the_line_but_never_show_a_key() {
        let key = STANDARD.encode([0x5A; 32]);
        for (line, text) in [
            // The profile of an app, given to `alpha up` by mistake.
            (2, format!("[interface]\nprivate_key = \"{key}\"\n")),
            (3, format!("[interface]\n\npsk = \"{key}\"\n")),
            // A key pasted into the wrong field.
            (2, format!("[interface]\nmtu = \"{key}\"\n")),
            (2, format!("[interface]\nprivate_key_file = {key}\n")),
            (2, format!("[interface]\npadding = \"{key}\"\n")),
            (2, format!("[[peer]]\ntransport = \"{key}\"\n")),
        ] {
            let error = parse_and_validate_config(&text).unwrap_err().to_string();
            assert!(!error.contains(&key[..8]), "{error}");
            assert!(
                error.starts_with(&format!("invalid config: line {line}: ")),
                "{error}"
            );
        }
    }

    fn https_config(extra_interface: &str, https: &str) -> Result<Config, ConfigError> {
        parse_and_validate_config(&format!(
            "[interface]\nprivate_key_file = \"/k\"\naddress = [\"10.0.0.1/24\"]\n{extra_interface}\n[https]\n{https}\n"
        ))
    }

    /// A client config with `mtu` and these `[[peer]]` transport lines.
    fn client_with_mtu(mtu: u16, peer_transport: &str) -> Result<Config, ConfigError> {
        let pk = STANDARD.encode([0x22; 32]);
        parse_and_validate_config(&format!(
            "[interface]\nprivate_key_file = \"/k\"\naddress = [\"10.0.0.2/32\"]\nmtu = {mtu}\n\
             [[peer]]\npublic_key = \"{pk}\"\nallowed_ips = [\"0.0.0.0/0\"]\n\
             endpoint = \"203.0.113.10:51820\"\n{peer_transport}\n"
        ))
    }

    #[test]
    fn mtu_bounds_follow_the_message_limits() {
        // mtu + 30 bytes of header, tag and length prefix (SPEC §5, §6.4).
        assert_eq!(MAX_HTTPS_TUN_MTU, 2018);
        assert_eq!(MAX_TUN_MTU, 65_477);
    }

    #[test]
    fn large_mtu_is_fine_without_https() {
        assert!(client_with_mtu(9000, "").is_ok());
        assert!(client_with_mtu(MAX_TUN_MTU, "").is_ok());
        // HTTPS is configured but never used.
        assert!(client_with_mtu(
            9000,
            "https_endpoint = \"vpn.example.com\"\ntransport = \"udp\""
        )
        .is_ok());
    }

    #[test]
    fn negative_mtu_above_one_udp_datagram() {
        let err = client_with_mtu(MAX_TUN_MTU + 1, "")
            .unwrap_err()
            .to_string();
        assert!(err.contains("must be at most 65477"), "{err}");
    }

    #[test]
    fn negative_mtu_too_large_for_the_https_transport() {
        for transport in ["auto", "https"] {
            let lines =
                format!("https_endpoint = \"vpn.example.com\"\ntransport = \"{transport}\"");
            assert!(
                client_with_mtu(MAX_HTTPS_TUN_MTU, &lines).is_ok(),
                "{transport}"
            );
            let err = client_with_mtu(MAX_HTTPS_TUN_MTU + 1, &lines)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("at most 2018 with the HTTPS transport"),
                "{transport}: {err}"
            );
        }
        // The default transport with https_endpoint uses HTTPS too.
        let lines = "https_endpoint = \"vpn.example.com\"";
        assert!(client_with_mtu(MAX_HTTPS_TUN_MTU + 1, lines).is_err());
        // A server with [https].
        let https = "cert_file = \"/c\"\nkey_file = \"/k2\"";
        assert!(https_config("listen_port = 51820\nmtu = 2018", https).is_ok());
        let err = https_config("listen_port = 51820\nmtu = 2019", https)
            .unwrap_err()
            .to_string();
        assert!(err.contains("with the HTTPS transport"), "{err}");
    }

    #[test]
    fn debug_hides_https_path_in_server_config() {
        let cfg = https_config(
            "listen_port = 51820",
            "cert_file = \"/c.pem\"\nkey_file = \"/k.pem\"\npath = \"/test-server-path\"",
        )
        .unwrap();
        let https = cfg.https.as_ref().unwrap();
        let path = https.path.as_deref().unwrap();
        for value in [&cfg as &dyn fmt::Debug, https] {
            assert!(!format!("{value:?}").contains(path));
            assert!(!format!("{value:#?}").contains(path));
        }
    }

    #[test]
    fn https_section_parses_with_defaults() {
        let cfg = https_config(
            "listen_port = 51820",
            "cert_file = \"/c.pem\"\nkey_file = \"/k.pem\"",
        )
        .unwrap();
        let https = cfg.https.unwrap();
        assert_eq!(https.effective_listen(), "0.0.0.0:443".parse().unwrap());
        assert!(https.site_dir.is_none() && https.path.is_none());
        // HTTP/2 is on unless the config turns it off.
        assert!(https.http2.is_none() && https.effective_http2());
        assert!(!https.tcp_bbr);
    }

    #[test]
    fn https_tcp_bbr_is_an_opt_in_server_flag() {
        let files = "cert_file = \"/c.pem\"\nkey_file = \"/k.pem\"";
        let server = "listen_port = 51820";
        let parse = |value: &str| {
            https_config(server, &format!("{files}\ntcp_bbr = {value}"))
                .map(|cfg| cfg.https.unwrap().tcp_bbr)
        };
        assert!(parse("true").unwrap());
        assert!(!parse("false").unwrap());
        assert!(parse("1").is_err());
        assert!(https_config("", &format!("{files}\ntcp_bbr = true")).is_err());
    }

    #[test]
    fn https_http2_setting() {
        let files = "cert_file = \"/c.pem\"\nkey_file = \"/k.pem\"";
        let server = "listen_port = 51820";
        let http2 = |value: &str| {
            https_config(server, &format!("{files}\nhttp2 = {value}"))
                .map(|cfg| cfg.https.map(|h| h.effective_http2()))
        };
        assert_eq!(http2("false").unwrap(), Some(false));
        assert_eq!(http2("true").unwrap(), Some(true));
    }

    #[test]
    fn negative_https_http2_rejects_non_bool() {
        let files = "cert_file = \"/c.pem\"\nkey_file = \"/k.pem\"";
        let server = "listen_port = 51820";
        for bad in ["\"yes\"", "\"true\"", "1", "\"h2\""] {
            assert!(
                https_config(server, &format!("{files}\nhttp2 = {bad}")).is_err(),
                "accepted http2 = {bad}"
            );
        }
        // Still a server-only section.
        assert!(https_config("", &format!("{files}\nhttp2 = false")).is_err());
    }

    #[test]
    fn negative_https_section_rejects_bad_values() {
        let files = "cert_file = \"/c.pem\"\nkey_file = \"/k.pem\"";
        // Client configs have no listen_port: [https] is server-only.
        assert!(https_config("", files).is_err());
        let server = "listen_port = 51820";
        assert!(https_config(server, &format!("{files}\nlisten = \"0.0.0.0:0\"")).is_err());
        assert!(https_config(server, &format!("{files}\npath = \"nope\"")).is_err());
        assert!(https_config(server, &format!("{files}\npath = \"/\"")).is_err());
        assert!(https_config(server, &format!("{files}\npath = \"/a?b\"")).is_err());
        assert!(https_config(server, &format!("{files}\nunknown = 1")).is_err());
        assert!(https_config(server, &format!("{files}\npath = \"/x-Y_1\"")).is_ok());
    }
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;

    /// A client config with one peer and extra `[[peer]]` lines.
    fn client_peer(extra: &str) -> Result<Config, ConfigError> {
        let pk = sample_pub(0x66);
        parse_and_validate_config(&format!(
            "[interface]\nprivate_key_file = \"/k\"\naddress = [\"10.77.0.2/32\"]\n\n\
             [[peer]]\npublic_key = \"{pk}\"\nallowed_ips = [\"0.0.0.0/0\"]\n{extra}\n"
        ))
    }

    fn https_ep(text: &str) -> Result<HttpsEndpoint, String> {
        HttpsEndpoint::try_from(text.to_owned())
    }

    #[test]
    fn https_endpoint_forms() {
        let ep = |host: &str, port| HttpsEndpoint {
            host: host.to_owned(),
            port,
        };
        assert_eq!(https_ep("vpn.example.com"), Ok(ep("vpn.example.com", 443)));
        assert_eq!(
            https_ep("vpn.example.com:8443"),
            Ok(ep("vpn.example.com", 8443))
        );
        assert_eq!(https_ep("203.0.113.1"), Ok(ep("203.0.113.1", 443)));
        assert_eq!(https_ep("203.0.113.1:444"), Ok(ep("203.0.113.1", 444)));
        assert_eq!(https_ep("[2001:db8::1]:8443"), Ok(ep("2001:db8::1", 8443)));
        assert_eq!(https_ep("[2001:db8::1]"), Ok(ep("2001:db8::1", 443)));
        assert_eq!(https_ep("2001:db8::1"), Ok(ep("2001:db8::1", 443)));
    }

    #[test]
    fn negative_https_endpoint_rejects_bad_forms() {
        for bad in [
            "",
            ":443",
            "host:",
            "host:0",
            "host:65536",
            "host:-1",
            "a:b:c",
            "bad host",
            "host/path",
            "https://host",
            "[2001:db8::1",
            "[not-ip]:443",
            "203.0.113.1:0",
            "[::1]:0",
            "ho_st",
        ] {
            assert!(https_ep(bad).is_err(), "accepted {bad:?}");
        }
        let long = format!("{}.com", "a".repeat(MAX_DNS_NAME_LEN));
        assert!(https_ep(&long).is_err());
    }

    #[test]
    fn peer_transport_defaults() {
        let udp_only = client_peer("endpoint = \"203.0.113.1:51820\"").unwrap();
        assert_eq!(udp_only.peers[0].effective_transport(), TransportMode::Udp);

        let both =
            client_peer("endpoint = \"203.0.113.1:51820\"\nhttps_endpoint = \"vpn.example.com\"")
                .unwrap();
        let peer = &both.peers[0];
        assert_eq!(peer.effective_transport(), TransportMode::Auto);
        assert_eq!(
            peer.https_endpoint,
            Some(HttpsEndpoint {
                host: "vpn.example.com".to_owned(),
                port: 443
            })
        );
        assert!(peer.https_path.is_none());

        let https_only = client_peer("https_endpoint = \"vpn.example.com:8443\"").unwrap();
        assert_eq!(
            https_only.peers[0].effective_transport(),
            TransportMode::Https
        );
    }

    #[test]
    fn peer_transport_explicit_modes_and_path() {
        let cfg = client_peer(
            "endpoint = \"203.0.113.1:51820\"\nhttps_endpoint = \"vpn.example.com\"\n\
             https_path = \"/s3cr-et_.~\"\ntransport = \"https\"",
        )
        .unwrap();
        assert_eq!(cfg.peers[0].effective_transport(), TransportMode::Https);
        assert_eq!(cfg.peers[0].https_path.as_deref(), Some("/s3cr-et_.~"));

        // UDP may be forced while the HTTPS address stays in the config.
        let cfg = client_peer(
            "endpoint = \"203.0.113.1:51820\"\nhttps_endpoint = \"vpn.example.com\"\n\
             transport = \"udp\"",
        )
        .unwrap();
        assert_eq!(cfg.peers[0].effective_transport(), TransportMode::Udp);
    }

    #[test]
    fn negative_peer_transport_rejects_inconsistent_settings() {
        let udp = "endpoint = \"203.0.113.1:51820\"";
        let https = "https_endpoint = \"vpn.example.com\"";
        for bad in [
            // A mode that needs an HTTPS address without one.
            format!("{udp}\ntransport = \"https\""),
            format!("{udp}\ntransport = \"auto\""),
            "transport = \"https\"".to_owned(),
            // auto starts on UDP, so it needs the UDP endpoint too.
            format!("{https}\ntransport = \"auto\""),
            // A path without an HTTPS address, or a malformed path.
            format!("{udp}\nhttps_path = \"/x\""),
            format!("{https}\nhttps_path = \"x\""),
            format!("{https}\nhttps_path = \"/\""),
            format!("{https}\nhttps_path = \"/a?b\""),
            // Unknown mode and malformed address are parse errors.
            format!("{https}\ntransport = \"tcp\""),
            "https_endpoint = \"bad host:443\"".to_owned(),
            "https_endpoint = \"vpn.example.com:0\"".to_owned(),
        ] {
            assert!(client_peer(&bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn https_tcp_bbr_requires_a_client_https_endpoint() {
        let https = r#"https_endpoint = "[2001:db8::1]:443""#;
        for v in ["true", "false"] {
            client_peer(&format!("{https}\nhttps_tcp_bbr = {v}")).unwrap();
            assert!(client_peer(&format!(
                "endpoint = \"203.0.113.1:51820\"\nhttps_tcp_bbr = {v}"
            ))
            .is_err());
        }
        for bad in ["1", "\"true\"", "\"bbr\""] {
            assert!(client_peer(&format!("{https}\nhttps_tcp_bbr = {bad}")).is_err());
        }
    }

    #[test]
    fn https_framing_defaults_to_auto() {
        let cfg =
            client_peer("endpoint = \"203.0.113.1:51820\"\nhttps_endpoint = \"vpn.example.com\"")
                .unwrap();
        assert!(cfg.peers[0].https_framing.is_none());
        assert_eq!(cfg.peers[0].effective_https_framing(), HttpsFraming::Auto);
        // A UDP-only peer has no HTTPS transport; the default is harmless.
        let cfg = client_peer("endpoint = \"203.0.113.1:51820\"").unwrap();
        assert_eq!(cfg.peers[0].effective_https_framing(), HttpsFraming::Auto);
    }

    #[test]
    fn https_framing_explicit_values() {
        for (text, want) in [
            ("auto", HttpsFraming::Auto),
            ("h2", HttpsFraming::H2),
            ("websocket", HttpsFraming::WebSocket),
        ] {
            let cfg = client_peer(&format!(
                "endpoint = \"203.0.113.1:51820\"\nhttps_endpoint = \"vpn.example.com\"\n\
                 https_framing = \"{text}\""
            ))
            .unwrap();
            assert_eq!(cfg.peers[0].https_framing, Some(want), "{text}");
            assert_eq!(cfg.peers[0].effective_https_framing(), want, "{text}");
        }
        // Allowed with every transport mode that has an HTTPS address.
        let cfg = client_peer(
            "https_endpoint = \"vpn.example.com\"\ntransport = \"https\"\n\
             https_framing = \"websocket\"",
        )
        .unwrap();
        assert_eq!(
            cfg.peers[0].effective_https_framing(),
            HttpsFraming::WebSocket
        );
    }

    #[test]
    fn negative_https_framing_rejects_bad_settings() {
        let https = "https_endpoint = \"vpn.example.com\"";
        for bad in [
            // Unknown names are parse errors; names are lowercase.
            format!("{https}\nhttps_framing = \"http2\""),
            format!("{https}\nhttps_framing = \"ws\""),
            format!("{https}\nhttps_framing = \"H2\""),
            format!("{https}\nhttps_framing = \"WebSocket\""),
            format!("{https}\nhttps_framing = \"\""),
            format!("{https}\nhttps_framing = true"),
            // Only meaningful with an HTTPS address.
            "endpoint = \"203.0.113.1:51820\"\nhttps_framing = \"h2\"".to_owned(),
            "endpoint = \"203.0.113.1:51820\"\nhttps_framing = \"auto\"".to_owned(),
        ] {
            assert!(client_peer(&bad).is_err(), "accepted {bad:?}");
        }
        let err = client_peer("endpoint = \"203.0.113.1:51820\"\nhttps_framing = \"h2\"")
            .unwrap_err()
            .to_string();
        assert!(err.contains("https_framing needs https_endpoint"), "{err}");
    }

    #[test]
    fn https_ca_der_is_a_single_client_anchor() {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let der = ck.cert.der();
        let ca = STANDARD.encode(der);
        assert_eq!(profile_root(&ca).unwrap().len(), 1);
        let peer = format!("https_endpoint = \"127.0.0.1:8443\"\nhttps_ca_der = \"{ca}\"");
        let cfg = client_peer(&peer).unwrap();
        assert!(!format!("{:?}", cfg.peers[0]).contains(&ca));
        for invalid in [
            format!("endpoint = \"127.0.0.1:80\"\nhttps_ca_der = \"{ca}\""),
            format!("{peer}\nhttps_ca_file = \"/ca.pem\""),
            "https_endpoint = \"127.0.0.1\"\nhttps_ca_der = \"\"".to_owned(),
            "https_endpoint = \"127.0.0.1\"\nhttps_ca_der = \"!!\"".to_owned(),
            "https_endpoint = \"127.0.0.1\"\nhttps_ca_der = \"QUJD\"".to_owned(),
            peer.replace(&ca, &STANDARD.encode([der.as_ref(), der.as_ref()].concat())),
            peer.replace(&ca, &STANDARD.encode([der.as_ref(), &[0xff]].concat())),
            peer.replace(&ca, &"A".repeat(16 * 1024 + 1)),
        ] {
            let error = client_peer(&invalid).unwrap_err().to_string();
            assert!(error.contains("https_ca_der"));
            assert!(!error.contains(&ca));
        }
    }

    #[test]
    fn https_ca_file_parses() {
        let cfg = client_peer(
            "endpoint = \"203.0.113.1:51820\"\nhttps_endpoint = \"vpn.example.com\"\n\
             https_ca_file = \"/etc/alpha/ca.pem\"",
        )
        .unwrap();
        assert_eq!(
            cfg.peers[0].https_ca_file.as_deref(),
            Some(Path::new("/etc/alpha/ca.pem"))
        );
        let cfg = client_peer("https_endpoint = \"vpn.example.com\"").unwrap();
        assert!(cfg.peers[0].https_ca_file.is_none());
    }

    #[test]
    fn negative_https_ca_file_rejects_bad_settings() {
        for bad in [
            // Only meaningful with an HTTPS address.
            "endpoint = \"203.0.113.1:51820\"\nhttps_ca_file = \"/ca.pem\"",
            "https_endpoint = \"vpn.example.com\"\nhttps_ca_file = \"\"",
        ] {
            assert!(client_peer(bad).is_err(), "accepted {bad:?}");
        }
        // A server peer never uses it.
        let pk = sample_pub(0x78);
        let toml = format!(
            "[interface]\nprivate_key_file = \"/k\"\nlisten_port = 51820\n\
             address = [\"10.77.0.1/24\"]\n\n[[peer]]\npublic_key = \"{pk}\"\n\
             allowed_ips = [\"10.77.0.2/32\"]\nhttps_ca_file = \"/ca.pem\"\n"
        );
        assert!(parse_and_validate_config(&toml).is_err());
    }

    /// `load_and_check_config` reads the CA file: a real certificate passes,
    /// a missing or non-certificate file fails.
    #[test]
    fn https_ca_file_is_checked_on_load() {
        let dir = std::env::temp_dir().join(format!(
            "alpha-config-ca-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        let key = dir.join("cli.key");
        crate::keys::write_secret_file(&key, &crate::keys::generate_private_key_b64()).unwrap();
        let ck = rcgen::generate_simple_self_signed(vec!["vpn.example.com".to_string()]).unwrap();
        let good = dir.join("ca.pem");
        fs::write(&good, ck.cert.pem()).unwrap();
        let not_cert = dir.join("key.pem");
        fs::write(&not_cert, ck.signing_key.serialize_pem()).unwrap();
        let pk = sample_pub(0x79);
        let write_cfg = |ca: &Path| {
            let path = dir.join("cli.toml");
            fs::write(
                &path,
                format!(
                    "[interface]\nprivate_key_file = {key:?}\naddress = [\"10.77.0.2/32\"]\n\n\
                     [[peer]]\npublic_key = \"{pk}\"\nallowed_ips = [\"10.77.0.1/32\"]\n\
                     endpoint = \"203.0.113.1:51820\"\nhttps_endpoint = \"vpn.example.com\"\n\
                     https_ca_file = {ca:?}\n"
                ),
            )
            .unwrap();
            path
        };
        let ok = load_and_check_config(&write_cfg(&good));
        let missing = load_and_check_config(&write_cfg(&dir.join("missing.pem")));
        let bad = load_and_check_config(&write_cfg(&not_cert));
        let _ = fs::remove_dir_all(&dir);
        assert!(ok.is_ok(), "{:?}", ok.err());
        assert!(matches!(missing, Err(ConfigError::Validation(_))));
        assert!(matches!(bad, Err(ConfigError::Validation(_))));
    }

    #[test]
    fn negative_https_peer_settings_rejected_on_server() {
        let pk = sample_pub(0x77);
        for extra in [
            "https_endpoint = \"vpn.example.com\"",
            "transport = \"https\"",
            "transport = \"auto\"",
            "https_framing = \"h2\"",
            "https_framing = \"websocket\"",
            "https_tcp_bbr = true",
            "https_tcp_bbr = false",
        ] {
            let toml = format!(
                "[interface]\nprivate_key_file = \"/k\"\nlisten_port = 51820\n\
                 address = [\"10.77.0.1/24\"]\n\n[[peer]]\npublic_key = \"{pk}\"\n\
                 allowed_ips = [\"10.77.0.2/32\"]\n{extra}\n"
            );
            let err = parse_and_validate_config(&toml).unwrap_err().to_string();
            assert!(err.contains("client settings"), "{extra}: {err}");
            assert!(err.contains("https_framing"), "{extra}: {err}");
        }
        // transport = "udp" on the server is harmless and accepted.
        let toml = format!(
            "[interface]\nprivate_key_file = \"/k\"\nlisten_port = 51820\n\
             address = [\"10.77.0.1/24\"]\n\n[[peer]]\npublic_key = \"{pk}\"\n\
             allowed_ips = [\"10.77.0.2/32\"]\ntransport = \"udp\"\n"
        );
        assert!(parse_and_validate_config(&toml).is_ok());
    }

    #[test]
    fn negative_two_peers_with_https_endpoint() {
        let (a, b) = (sample_pub(0x01), sample_pub(0x02));
        let peer = |pk: &str, ip: &str, extra: &str| {
            format!("[[peer]]\npublic_key = \"{pk}\"\nallowed_ips = [\"{ip}\"]\n{extra}\n")
        };
        let head = "[interface]\nprivate_key_file = \"/k\"\naddress = [\"10.77.0.2/32\"]\n";
        let https = "https_endpoint = \"vpn.example.com\"";
        let two = format!(
            "{head}{}{}",
            peer(&a, "10.1.0.0/16", https),
            peer(&b, "10.2.0.0/16", https)
        );
        assert!(parse_and_validate_config(&two).is_err());
        let one = format!(
            "{head}{}{}",
            peer(&a, "10.1.0.0/16", https),
            peer(&b, "10.2.0.0/16", "")
        );
        assert!(parse_and_validate_config(&one).is_ok());
    }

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

    fn sample_pq_pub() -> String {
        crate::keys::derive_pq_public_key_b64(&crate::keys::generate_pq_private_key_b64()).unwrap()
    }

    /// A server config with a classic and a post-quantum client.
    fn pq_server(interface_extra: &str, pq_pub: &str) -> Result<Config, ConfigError> {
        let (classic, pq) = (sample_pub(0x31), sample_pub(0x32));
        parse_and_validate_config(&format!(
            "[interface]\nprivate_key_file = \"/k\"\nlisten_port = 51820\n\
             address = [\"10.77.0.1/24\"]\n{interface_extra}\n\n\
             [[peer]]\npublic_key = \"{classic}\"\nallowed_ips = [\"10.77.0.2/32\"]\n\n\
             [[peer]]\npublic_key = \"{pq}\"\npq_public_key = \"{pq_pub}\"\n\
             allowed_ips = [\"10.77.0.3/32\"]\n"
        ))
    }

    #[test]
    fn pq_keys_parse_for_mixed_server_and_client() {
        let pq_pub = sample_pq_pub();
        let cfg = pq_server("pq_private_key_file = \"/pq.key\"", &pq_pub).unwrap();
        assert_eq!(
            cfg.interface.pq_private_key_file.as_deref(),
            Some(Path::new("/pq.key"))
        );
        let keys = peer_pq_public_keys(&cfg).unwrap();
        assert!(keys[0].is_none());
        assert_eq!(
            STANDARD.encode(keys[1].as_ref().unwrap().as_bytes()),
            pq_pub
        );

        // A client: own key in [interface], the server's key in [[peer]].
        let pk = sample_pub(0x66);
        let cfg = parse_and_validate_config(&format!(
            "[interface]\nprivate_key_file = \"/k\"\npq_private_key_file = \"/pq.key\"\n\
             address = [\"10.77.0.2/32\"]\n\n[[peer]]\npublic_key = \"{pk}\"\n\
             pq_public_key = \"{pq_pub}\"\nallowed_ips = [\"0.0.0.0/0\"]\n\
             endpoint = \"203.0.113.1:51820\"\n"
        ))
        .unwrap();
        assert!(peer_pq_public_keys(&cfg).unwrap()[0].is_some());

        // An own ML-KEM key without any peer key is fine (migration, §4.7.4).
        let cfg = client_peer("").unwrap();
        assert!(peer_pq_public_keys(&cfg).unwrap()[0].is_none());
    }

    #[test]
    fn negative_pq_key_settings_rejected() {
        let pq_pub = sample_pq_pub();
        // The peer's key without an own ML-KEM key.
        let err = pq_server("", &pq_pub).unwrap_err();
        assert!(err.to_string().contains("pq_private_key_file"), "{err}");
        // Empty path.
        assert!(pq_server("pq_private_key_file = \"\"", &pq_pub).is_err());
        // Not a key: wrong length, an X25519 key, out of range.
        let with_key = "pq_private_key_file = \"/pq.key\"";
        assert!(pq_server(with_key, &sample_pub(0x01)).is_err());
        assert!(pq_server(with_key, "not base64").is_err());
        let mut raw = STANDARD.decode(&pq_pub).unwrap();
        raw[0] = 0xFF;
        raw[1] |= 0x0F;
        assert!(pq_server(with_key, &STANDARD.encode(&raw)).is_err());
        // Inline ML-KEM private keys are not allowed.
        let seed = crate::keys::generate_pq_private_key_b64();
        let inline = format!("pq_private_key = \"{}\"", seed.as_str());
        assert!(matches!(
            pq_server(&inline, &pq_pub),
            Err(ConfigError::Parse(_))
        ));
    }

    /// `load_and_check_config` reads the ML-KEM key file.
    #[test]
    fn pq_private_key_file_is_checked_on_load() {
        let dir = std::env::temp_dir().join(format!(
            "alpha-config-pq-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        let key = dir.join("cli.key");
        crate::keys::write_secret_file(&key, &crate::keys::generate_private_key_b64()).unwrap();
        let pq_good = dir.join("pq.key");
        crate::keys::write_secret_file(&pq_good, &crate::keys::generate_pq_private_key_b64())
            .unwrap();
        // An X25519 key in the ML-KEM slot.
        let pq_bad = dir.join("pq-bad.key");
        crate::keys::write_secret_file(&pq_bad, &crate::keys::generate_private_key_b64()).unwrap();
        let pk = sample_pub(0x7a);
        let write_cfg = |pq: &Path| {
            let path = dir.join("cli.toml");
            fs::write(
                &path,
                format!(
                    "[interface]\nprivate_key_file = {key:?}\npq_private_key_file = {pq:?}\n\
                     address = [\"10.77.0.2/32\"]\n\n[[peer]]\npublic_key = \"{pk}\"\n\
                     allowed_ips = [\"10.77.0.1/32\"]\nendpoint = \"203.0.113.1:51820\"\n"
                ),
            )
            .unwrap();
            path
        };
        let ok = load_and_check_config(&write_cfg(&pq_good));
        let bad = load_and_check_config(&write_cfg(&pq_bad));
        let missing = load_and_check_config(&write_cfg(&dir.join("missing.key")));
        let _ = fs::remove_dir_all(&dir);
        assert!(ok.is_ok(), "{:?}", ok.err());
        assert!(matches!(bad, Err(ConfigError::Key(_))));
        assert!(matches!(missing, Err(ConfigError::Key(_))));
    }
}
