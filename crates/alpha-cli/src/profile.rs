//! Tunnel profile of the apps (`ROADMAP.md` T-16, T-20, `docs/android.md`).
//!
//! A profile is the `alpha-cli` client config with the keys written inside
//! (`private_key`, `psk`, `pq_private_key` in base64) instead of in files,
//! plus the app settings `dns`, `included_apps` and `excluded_apps`. It
//! arrives in an app as a file or a QR code, so there is no key file to point
//! at. The Android bridge (`alpha-android`) and the desktop service
//! (`alpha service`) share it, so a profile works the same in every app.
//!
//! With the device's ML-KEM-768 seed (`interface.pq_private_key`) and the
//! server's ML-KEM public key (`peer.pq_public_key`) the tunnel uses the
//! post-quantum handshake v0.2, as `alpha up` does; without the server's key
//! it stays v0.1 (`SPEC.md` §4.7.4, `ROADMAP.md` T-21).
//!
//! The semantic rules are the ones of `alpha check-config`: a parsed profile
//! is turned into an [`crate::config::Config`] and checked by
//! [`crate::config::validate_config`]. Rules that only make sense for an
//! app (exactly one server, no listener, the app lists) are added here.
//!
//! Keys live in zeroizing buffers ([`Zeroizing`], [`PqSeed`]) and never
//! appear in error messages or `Debug` output (`CLAUDE.md` §6.4, §6.6).

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use crate::config::{
    validate_config, Config, ConfigError, HttpsEndpoint, InterfaceConfig, PaddingConfig,
    PeerFileConfig,
};
use crate::keys::{parse_pq_public_key_b64, parse_public_key_b64};
use crate::transport::select::TransportMode;
use alpha_core::constants::{ML_KEM_SEED_LEN, PSK_LEN, X25519_KEY_LEN};
use alpha_core::{PqSeed, PqStaticKeyPair, PresharedKey, StaticKeyPair};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Longest profile text accepted, in bytes; a QR code holds less than 3 KiB.
pub const MAX_PROFILE_LEN: usize = 64 * 1024;

/// Most entries in `included_apps` or `excluded_apps`.
pub const MAX_APPS: usize = 1024;

/// Longest Android package name accepted in the app lists.
const MAX_PACKAGE_LEN: usize = 255;

/// Most DNS servers in `dns`.
pub const MAX_DNS: usize = 16;

/// Placeholder file name handed to the shared config rules; a profile has no
/// key files, only inline keys.
const INLINE_KEY: &str = "<inline>";

/// A profile the core rejected. The message names the field, never a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileError(String);

impl ProfileError {
    fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ProfileError {}

impl From<ConfigError> for ProfileError {
    fn from(err: ConfigError) -> Self {
        // `ConfigError` never carries key material (`crate::config`).
        Self(err.to_string())
    }
}

/// A checked tunnel profile with its keys.
pub struct Profile {
    private_key: Zeroizing<[u8; X25519_KEY_LEN]>,
    psk: Option<Zeroizing<[u8; PSK_LEN]>>,
    /// Seed of the device's static ML-KEM-768 key; [`PqSeed`] is zeroized
    /// on drop (`SPEC.md` §3).
    pq_seed: Option<PqSeed>,
    view: ProfileView,
}

impl fmt::Debug for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Profile")
            .field("private_key", &"<redacted>")
            .field("psk", &self.psk.as_ref().map(|_| "<redacted>"))
            .field(
                "pq_private_key",
                &self.pq_seed.as_ref().map(|_| "<redacted>"),
            )
            .field("view", &self.view)
            .finish()
    }
}

/// Everything in a profile except the keys: what crosses JNI as JSON
/// (`apps/tunnel`), so the keys can travel as byte arrays that both sides
/// wipe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileView {
    /// Tunnel addresses.
    pub addresses: Vec<IpNet>,
    /// DNS servers for the tunnel.
    #[serde(default)]
    pub dns: Vec<IpAddr>,
    /// Tunnel MTU; `None` means the core default.
    pub mtu: Option<u16>,
    /// Padding mode: `none`, `bucket` or `random`.
    pub padding: Option<String>,
    /// Apps that use the tunnel; empty means all.
    #[serde(default)]
    pub included_apps: Vec<String>,
    /// Apps that bypass the tunnel.
    #[serde(default)]
    pub excluded_apps: Vec<String>,
    /// The server.
    pub peer: PeerView,
}

/// The `[[peer]]` part of a [`ProfileView`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerView {
    /// Server's public key in base64.
    pub public_key: String,
    /// Server's ML-KEM-768 public key in base64 (1184 bytes). With it the
    /// handshake is v0.2 and needs the device's ML-KEM seed; without it,
    /// v0.1 (`SPEC.md` §4.7.4). May be absent in JSON written before it
    /// existed.
    #[serde(default)]
    pub pq_public_key: Option<String>,
    /// UDP address of the server.
    pub endpoint: Option<SocketAddr>,
    /// HTTPS transport address `host[:port]`.
    pub https_endpoint: Option<String>,
    /// Own secret WebSocket path.
    pub https_path: Option<String>,
    /// Optional sole HTTPS trust anchor for this server, in base64 DER
    /// format (§12.2 of `SPEC.md`). Omitted for the public trust store.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub https_ca_der: Option<String>,
    /// Transport mode: `udp`, `https` or `auto`.
    pub transport: Option<String>,
    /// Prefixes routed into the tunnel.
    pub allowed_ips: Vec<IpNet>,
    /// Keepalive interval in seconds.
    pub keepalive: Option<u64>,
}

// A view can be logged before validation. Omit raw strings, including
// the path and the server key that determines its default (SPEC.md §12.3).
impl fmt::Debug for PeerView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerView")
            .field("udp", &self.endpoint.is_some())
            .field("https", &self.https_endpoint.is_some())
            .field("keepalive", &self.keepalive)
            .finish_non_exhaustive()
    }
}

impl ProfileView {
    /// Parses the JSON view the app passes over JNI (`startTunnel`,
    /// `toToml`). Only the syntax is checked here; [`Profile::new`] checks
    /// the content together with the keys.
    pub fn from_json(json: &str) -> Result<Self, ProfileError> {
        if json.len() > MAX_PROFILE_LEN {
            return Err(ProfileError::new(format!(
                "profile JSON is longer than {MAX_PROFILE_LEN} bytes"
            )));
        }
        serde_json::from_str(json).map_err(|e| {
            // serde quotes the offending value; the view holds no keys, but
            // an app could put one in the wrong field.
            ProfileError::new(format!(
                "invalid profile JSON: {}",
                redact_quoted(&e.to_string())
            ))
        })
    }

    /// The JSON form [`ProfileView::from_json`] reads (`parseProfile`).
    pub fn to_json(&self) -> Result<String, ProfileError> {
        serde_json::to_string(self)
            .map_err(|e| ProfileError::new(format!("cannot encode profile: {e}")))
    }
}

/// TOML form of a profile, as imported from a file or a QR code.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ProfileFile {
    interface: InterfaceSection,
    #[serde(default, rename = "peer")]
    peers: Vec<PeerSection>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct InterfaceSection {
    private_key: Zeroizing<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pq_private_key: Option<Zeroizing<String>>,
    address: Vec<IpNet>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    dns: Vec<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mtu: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    padding: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    included_apps: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    excluded_apps: Vec<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PeerSection {
    public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pq_public_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    psk: Option<Zeroizing<String>>,
    allowed_ips: Vec<IpNet>,
    #[serde(skip_serializing_if = "Option::is_none")]
    endpoint: Option<SocketAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    keepalive: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    https_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    https_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    https_ca_der: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    transport: Option<String>,
}

impl Profile {
    /// Parses and checks a profile in TOML.
    pub fn from_toml(text: &str) -> Result<Self, ProfileError> {
        if text.len() > MAX_PROFILE_LEN {
            return Err(ProfileError::new(format!(
                "profile is longer than {MAX_PROFILE_LEN} bytes"
            )));
        }
        let file: ProfileFile = toml::from_str(text).map_err(|e| {
            // The TOML error quotes the offending line, which may hold a key:
            // keep only its message, and blank the values serde quotes in it
            // (a key pasted into the wrong field).
            ProfileError::new(format!("invalid profile: {}", redact_quoted(e.message())))
        })?;
        let ProfileFile { interface, peers } = file;
        let mut peers = peers.into_iter();
        let (Some(peer), None) = (peers.next(), peers.next()) else {
            return Err(ProfileError::new(
                "a profile needs exactly one [[peer]] section (the server)",
            ));
        };
        let private_key = decode_key(&interface.private_key, "interface.private_key")?;
        let psk = peer
            .psk
            .as_ref()
            .map(|psk| decode_key(psk, "peer.psk"))
            .transpose()?;
        let pq_seed = interface
            .pq_private_key
            .as_ref()
            .map(|seed| decode_pq_seed(seed, "interface.pq_private_key"))
            .transpose()?;
        let view = ProfileView {
            addresses: interface.address,
            dns: interface.dns,
            mtu: interface.mtu,
            padding: interface.padding,
            included_apps: interface.included_apps,
            excluded_apps: interface.excluded_apps,
            peer: PeerView {
                public_key: peer.public_key,
                pq_public_key: peer.pq_public_key,
                endpoint: peer.endpoint,
                https_endpoint: peer.https_endpoint,
                https_path: peer.https_path,
                https_ca_der: peer.https_ca_der,
                transport: peer.transport,
                allowed_ips: peer.allowed_ips,
                keepalive: peer.keepalive,
            },
        };
        Self::checked(view, private_key, psk, pq_seed)
    }

    /// Builds and checks a profile from its parts, as the app passes them
    /// over JNI. `private_key` and `psk` must be 32 bytes, `pq_private_key`
    /// (the device's ML-KEM-768 seed) 64 bytes.
    pub fn new(
        view: ProfileView,
        private_key: &[u8],
        psk: Option<&[u8]>,
        pq_private_key: Option<&[u8]>,
    ) -> Result<Self, ProfileError> {
        let private_key = key_from_slice(private_key, "private key")?;
        let psk = psk.map(|k| key_from_slice(k, "PSK")).transpose()?;
        let pq_seed = pq_private_key
            .map(|k| pq_seed_from_slice(k, "ML-KEM private key"))
            .transpose()?;
        Self::checked(view, private_key, psk, pq_seed)
    }

    /// Assembles a profile from keys of the right length and checks it.
    fn checked(
        view: ProfileView,
        private_key: Zeroizing<[u8; X25519_KEY_LEN]>,
        psk: Option<Zeroizing<[u8; PSK_LEN]>>,
        pq_seed: Option<PqSeed>,
    ) -> Result<Self, ProfileError> {
        let profile = Self {
            private_key,
            psk,
            pq_seed,
            view,
        };
        profile.check()?;
        Ok(profile)
    }

    /// Writes the profile in the TOML form [`Profile::from_toml`] reads,
    /// keys included.
    pub fn to_toml(&self) -> Result<Zeroizing<String>, ProfileError> {
        let view = &self.view;
        let file = ProfileFile {
            interface: InterfaceSection {
                private_key: Zeroizing::new(STANDARD.encode(&self.private_key[..])),
                pq_private_key: self
                    .pq_seed
                    .as_ref()
                    .map(|seed| Zeroizing::new(STANDARD.encode(seed.as_bytes()))),
                address: view.addresses.clone(),
                dns: view.dns.clone(),
                mtu: view.mtu,
                padding: view.padding.clone(),
                included_apps: view.included_apps.clone(),
                excluded_apps: view.excluded_apps.clone(),
            },
            peers: vec![PeerSection {
                public_key: view.peer.public_key.clone(),
                pq_public_key: view.peer.pq_public_key.clone(),
                psk: self
                    .psk
                    .as_ref()
                    .map(|psk| Zeroizing::new(STANDARD.encode(&psk[..]))),
                allowed_ips: view.peer.allowed_ips.clone(),
                endpoint: view.peer.endpoint,
                keepalive: view.peer.keepalive,
                https_endpoint: view.peer.https_endpoint.clone(),
                https_path: view.peer.https_path.clone(),
                https_ca_der: view.peer.https_ca_der.clone(),
                transport: view.peer.transport.clone(),
            }],
        };
        toml::to_string(&file)
            .map(Zeroizing::new)
            .map_err(|e| ProfileError::new(format!("cannot write profile: {e}")))
    }

    /// The profile without its keys.
    #[must_use]
    pub fn view(&self) -> &ProfileView {
        &self.view
    }

    /// Own static key pair.
    #[must_use]
    pub fn static_key(&self) -> StaticKeyPair {
        StaticKeyPair::from_secret_bytes(*self.private_key)
    }

    /// Raw private key, for handing back to the app (`parseProfile`).
    #[must_use]
    pub fn private_key_bytes(&self) -> &[u8; X25519_KEY_LEN] {
        &self.private_key
    }

    /// Raw pre-shared key, for handing back to the app.
    #[must_use]
    pub fn psk_bytes(&self) -> Option<&[u8; PSK_LEN]> {
        self.psk.as_deref()
    }

    /// Pre-shared key for the core.
    #[must_use]
    pub fn psk(&self) -> Option<PresharedKey> {
        self.psk.as_ref().map(|k| PresharedKey::from_bytes(**k))
    }

    /// Own static ML-KEM-768 key pair, regenerated from the seed
    /// (`SPEC.md` §3), or `None` without `interface.pq_private_key`.
    #[must_use]
    pub fn pq_static_key(&self) -> Option<PqStaticKeyPair> {
        self.pq_seed.as_ref().map(PqStaticKeyPair::from_seed)
    }

    /// Raw ML-KEM-768 seed, for handing back to the app (`parseProfile`).
    #[must_use]
    pub fn pq_private_key_bytes(&self) -> Option<&[u8; ML_KEM_SEED_LEN]> {
        self.pq_seed.as_ref().map(PqSeed::as_bytes)
    }

    /// The profile as an `alpha-cli` client config, so the same code runs
    /// it; key file paths are placeholders, the keys come from the profile.
    pub fn to_config(&self) -> Result<Config, ProfileError> {
        let view = &self.view;
        let padding = view
            .padding
            .as_deref()
            .map(|p| enum_value::<PaddingConfig>(p, "interface.padding"))
            .transpose()?;
        let transport = view
            .peer
            .transport
            .as_deref()
            .map(|t| enum_value::<TransportMode>(t, "peer.transport"))
            .transpose()?;
        let https_endpoint = view
            .peer
            .https_endpoint
            .clone()
            .map(HttpsEndpoint::try_from)
            .transpose()
            .map_err(|e| ProfileError::new(format!("peer.{e}")))?;
        Ok(Config {
            interface: InterfaceConfig {
                private_key_file: PathBuf::from(INLINE_KEY),
                listen_port: None,
                udp_source_port: None,
                address: view.addresses.clone(),
                mtu: view.mtu,
                padding,
                pq_private_key_file: self.pq_seed.as_ref().map(|_| PathBuf::from(INLINE_KEY)),
            },
            peers: vec![PeerFileConfig {
                public_key: view.peer.public_key.clone(),
                // With it the handshake is v0.2, without it v0.1 (SPEC.md §4.7.4).
                pq_public_key: view.peer.pq_public_key.clone(),
                psk_file: self.psk.as_ref().map(|_| PathBuf::from(INLINE_KEY)),
                allowed_ips: view.peer.allowed_ips.clone(),
                endpoint: view.peer.endpoint,
                keepalive: view.peer.keepalive,
                https_endpoint,
                https_path: view.peer.https_path.clone(),
                https_ca_file: None,
                https_ca_der: view.peer.https_ca_der.clone(),
                // `auto`: HTTP/2 when the server picks ALPN h2 (SPEC.md §12.8).
                https_framing: None,
                https_tcp_bbr: None,
                transport,
            }],
            https: None,
        })
    }

    /// Runs the `alpha check-config` rules and the app rules.
    fn check(&self) -> Result<(), ProfileError> {
        // `validate_config` says the same about key files, which a profile
        // does not have: name the profile's own field instead.
        if self.view.peer.pq_public_key.is_some() && self.pq_seed.is_none() {
            return Err(ProfileError::new(
                "peer.pq_public_key needs interface.pq_private_key, the device's own \
                 ML-KEM key: with only one side's key the handshake never succeeds",
            ));
        }
        let config = self.to_config()?;
        validate_config(&config)?;
        let peer = &config.peers[..];
        let [peer] = peer else {
            return Err(ProfileError::new("a profile needs exactly one server"));
        };
        if peer.endpoint.is_none() && peer.https_endpoint.is_none() {
            return Err(ProfileError::new(
                "peer needs endpoint or https_endpoint: the app is a client",
            ));
        }
        if peer.endpoint.is_none() && peer.effective_transport() == TransportMode::Udp {
            return Err(ProfileError::new("UDP needs peer.endpoint"));
        }
        // The shared rules accept a key that decodes; the server key must
        // also differ from our own, or the handshake can never succeed.
        let server = parse_public_key_b64(&peer.public_key)
            .map_err(|e| ProfileError::new(format!("peer.public_key: {e}")))?;
        if server == self.static_key().public_bytes() {
            return Err(ProfileError::new(
                "peer.public_key is this device's own public key",
            ));
        }
        if let (Some(server_pq), Some(own)) = (&peer.pq_public_key, self.pq_static_key()) {
            let server_pq = parse_pq_public_key_b64(server_pq)
                .map_err(|e| ProfileError::new(format!("peer.pq_public_key: {e}")))?;
            if &server_pq == own.public_key() {
                return Err(ProfileError::new(
                    "peer.pq_public_key is this device's own ML-KEM public key",
                ));
            }
        }
        let view = &self.view;
        if view.dns.len() > MAX_DNS {
            return Err(ProfileError::new(format!(
                "interface.dns has more than {MAX_DNS} servers"
            )));
        }
        if !view.included_apps.is_empty() && !view.excluded_apps.is_empty() {
            return Err(ProfileError::new(
                "interface.included_apps and interface.excluded_apps cannot both be set",
            ));
        }
        for (field, apps) in [
            ("included_apps", &view.included_apps),
            ("excluded_apps", &view.excluded_apps),
        ] {
            if apps.len() > MAX_APPS {
                return Err(ProfileError::new(format!(
                    "interface.{field} has more than {MAX_APPS} entries"
                )));
            }
            if let Some(idx) = apps.iter().position(|app| !valid_package_name(app)) {
                return Err(ProfileError::new(format!(
                    "interface.{field}[{idx}] is not an Android package name"
                )));
            }
        }
        Ok(())
    }
}

/// Generates a private key from the system CSPRNG (`CLAUDE.md` §6.10).
#[must_use]
pub fn generate_private_key() -> Zeroizing<[u8; X25519_KEY_LEN]> {
    use rand_core::RngCore;
    let mut key = Zeroizing::new([0u8; X25519_KEY_LEN]);
    rand_core::OsRng.fill_bytes(&mut *key);
    key
}

/// Base64 public key of a raw private key.
pub fn public_key_of(private_key: &[u8]) -> Result<String, ProfileError> {
    let key = key_from_slice(private_key, "private key")?;
    Ok(STANDARD.encode(StaticKeyPair::from_secret_bytes(*key).public_bytes()))
}

/// Generates the seed of a static ML-KEM-768 key from the system CSPRNG
/// (`SPEC.md` §3, `CLAUDE.md` §6.10): the device's `pq_private_key`.
#[must_use]
pub fn generate_pq_private_key() -> PqSeed {
    PqSeed::generate(&mut rand_core::OsRng)
}

/// Base64 ML-KEM-768 public key (1184 bytes) of a raw 64-byte seed, for the
/// server's config (`peer.pq_public_key` there).
pub fn pq_public_key_of(pq_private_key: &[u8]) -> Result<String, ProfileError> {
    let seed = pq_seed_from_slice(pq_private_key, "ML-KEM private key")?;
    let pair = PqStaticKeyPair::from_seed(&seed);
    Ok(STANDARD.encode(pair.public_key().as_bytes()))
}

/// Parses an enum value written as in the config (`bucket`, `auto`, ...).
fn enum_value<T: serde::de::DeserializeOwned>(value: &str, field: &str) -> Result<T, ProfileError> {
    T::deserialize(serde::de::value::StrDeserializer::<serde::de::value::Error>::new(value))
        .map_err(|_| ProfileError::new(format!("{field} has an unknown value")))
}

fn key_from_slice(
    bytes: &[u8],
    what: &str,
) -> Result<Zeroizing<[u8; X25519_KEY_LEN]>, ProfileError> {
    let mut key = Zeroizing::new([0u8; X25519_KEY_LEN]);
    if bytes.len() != key.len() {
        return Err(ProfileError::new(format!(
            "{what} must be {X25519_KEY_LEN} bytes"
        )));
    }
    key.copy_from_slice(bytes);
    Ok(key)
}

fn decode_key(b64: &str, field: &str) -> Result<Zeroizing<[u8; X25519_KEY_LEN]>, ProfileError> {
    let bad = || ProfileError::new(format!("{field} must be 32 bytes in base64"));
    let raw = Zeroizing::new(STANDARD.decode(b64.trim()).map_err(|_| bad())?);
    key_from_slice(&raw, field).map_err(|_| bad())
}

/// Copies an ML-KEM-768 seed straight into a [`PqSeed`], which is zeroized
/// on drop.
fn pq_seed_from_slice(bytes: &[u8], what: &str) -> Result<PqSeed, ProfileError> {
    PqSeed::from_slice(bytes)
        .map_err(|_| ProfileError::new(format!("{what} must be {ML_KEM_SEED_LEN} bytes")))
}

fn decode_pq_seed(b64: &str, field: &str) -> Result<PqSeed, ProfileError> {
    let bad = || ProfileError::new(format!("{field} must be {ML_KEM_SEED_LEN} bytes in base64"));
    let raw = Zeroizing::new(STANDARD.decode(b64.trim()).map_err(|_| bad())?);
    pq_seed_from_slice(&raw, field).map_err(|_| bad())
}

/// Replaces the values that a parser message repeats with `…`: every
/// double-quoted part and an unknown variant. Field names stay readable.
pub(crate) fn redact_quoted(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len());
    let mut msg = msg;
    if let Some((_, rest)) = msg
        .strip_prefix("unknown variant `")
        .and_then(|value| value.rsplit_once("`, expected"))
    {
        out.push_str("unknown variant `…`, expected");
        msg = rest;
    }
    let mut inside = false;
    for ch in msg.chars() {
        if ch == '"' {
            if inside {
                out.push('…');
            }
            out.push(ch);
            inside = !inside;
        } else if !inside {
            out.push(ch);
        }
    }
    out
}

/// Android package name: dot-separated segments of letters, digits and `_`,
/// each starting with a letter (what `VpnService.Builder` accepts).
fn valid_package_name(name: &str) -> bool {
    name.len() <= MAX_PACKAGE_LEN
        && name.contains('.')
        && name.split('.').all(|seg| {
            seg.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
                && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
}

#[cfg(test)]
mod tests;
