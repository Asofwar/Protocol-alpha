//! Wire format of the control channel (`ROADMAP.md` T-20.4).
//!
//! One JSON object per line, UTF-8, ending with `\n`.
//!
//! - Client to service: `{"id": 7, "method": "up", "params": {...}}`. `id`
//!   is any number the client picks; the answer carries it back.
//! - Service to client: `{"id": 7, "result": {...}}` or
//!   `{"id": 7, "error": "text"}`. After `subscribe` the service also sends
//!   `{"event": "state", "state": {...}}` on every change of the tunnel
//!   state, and `{"event": "update", "update": {...}}` on every change of
//!   [`UpdateStatus`].
//!
//! Methods (`params` in brackets):
//!
//! | method | params | result |
//! |---|---|---|
//! | `hello` | | `{"protocol": 1, "version": "0.1.0"}` |
//! | `status` | | `{"state": State, "stats": Stats}` |
//! | `subscribe` | | `{"state": State}`, then events |
//! | `up` | `{"name", "profile_b64"}` | `{}` |
//! | `down` | | `{}` |
//! | `store_list` | | `{"ids": [...]}` |
//! | `store_get` | `{"id"}` | `{"data_b64"}` |
//! | `store_put` | `{"id", "data_b64"}` | `{}` |
//! | `store_delete` | `{"id"}` | `{}` |
//! | `journal` | `{"after"}` | [`crate::journal::Page`] |
//! | `journal_clear` | | `{}` |
//! | `key_generate` | | `{"private_key_b64", "public_key"}` |
//! | `key_public` | `{"private_key_b64"}` | `{"public_key"}` |
//! | `pq_key_generate` | | `{"pq_private_key_b64", "pq_public_key"}` |
//! | `pq_key_public` | `{"pq_private_key_b64"}` | `{"pq_public_key"}` |
//! | `profile_parse` | `{"profile_b64"}` | `{"view", "private_key_b64", "psk_b64", "pq_private_key_b64"}` |
//! | `profile_build` | `{"view", "private_key_b64", "psk_b64"?, "pq_private_key_b64"?}` | `{"profile_b64"}` |
//! | `auto_status` | | `{"auto": AutoStatus}` |
//! | `auto_set` | [`AutoConfig`] | `{"auto": AutoStatus}` |
//! | `update_status` | | `{"update": UpdateStatus}` |
//! | `update_check` | | `{"update": UpdateStatus}` at once, events as it goes on |
//! | `update_install` | | the same |
//! | `update_set_automatic` | `{"automatic"}` | `{"update": UpdateStatus}` |
//!
//! `profile_b64` and `data_b64` hold a tunnel profile with its keys
//! (the format of `docs/android.md`) in standard base64. Base64 has no
//! characters JSON escapes, so the parser borrows these fields straight from
//! the line and the decoded bytes land in a zeroized buffer: no stray copy
//! of a key is left behind. The same holds for every other `*_b64` field:
//! the raw keys, an X25519 private key or PSK (32 bytes) or an ML-KEM-768
//! seed (64 bytes).
//!
//! The `key_*`, `pq_key_*` and `profile_*` methods are the key and profile
//! calls of the Android bridge (`alpha-android`, `jni_api.rs`) for the
//! desktop GUI, which has no Rust core of its own (`ROADMAP.md` T-20.5,
//! [`super::codec`]): a profile follows the rules of `alpha check-config`
//! in every app. `view` is the profile without its keys, the JSON of
//! [`crate::profile::ProfileView`]; `psk_b64` and `pq_private_key_b64` are
//! `null` when the profile has no such key.
//!
//! The `auto_*` methods are about the tunnel that follows the network
//! (`ROADMAP.md` T-28.2). `auto_set` replaces all the settings and brings the
//! profiles that the rules may start. `subscribe` answers with the status in
//! `auto` too, and `{"event": "auto", "auto": {...}}` follows on every change.
//! A service that cannot tell networks apart leaves the field out and refuses
//! the calls.
//!
//! The `update_*` methods are about new versions of the client itself
//! (`ROADMAP.md` T-26.2, `docs/updates.md`). An app that sees the phase
//! [`UpdatePhase::Installing`] must close at once: the installer cannot
//! replace files in use. The service opens it again afterwards. A service
//! older than these methods answers `unknown method`.

use std::borrow::Cow;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use zeroize::Zeroizing;

use super::rules::{check_tunnels, Rules, TunnelRule};
use crate::client::{Transport, TunnelStats};

/// Version of this protocol; `hello` reports it. A change that an older GUI
/// cannot read raises it.
pub const PROTOCOL_VERSION: u32 = 1;

/// Longest profile or stored blob, in bytes after base64 decoding. The same
/// limit as the app profile on Android (`docs/android.md`).
pub const MAX_PROFILE_LEN: usize = 64 * 1024;

/// Longest line either side accepts, newline included: a base64 profile of
/// [`MAX_PROFILE_LEN`] bytes plus room for the rest of the object.
pub const MAX_LINE: usize = 96 * 1024;

/// Longest tunnel name the service accepts.
pub const MAX_NAME_LEN: usize = 64;

/// Longest raw key in a request, in bytes after base64 decoding: an
/// ML-KEM-768 seed. The exact length of each key is checked where it is used.
pub const MAX_KEY_LEN: usize = alpha_core::constants::ML_KEM_SEED_LEN;

/// A parsed request. Holds key material in zeroized buffers only and does
/// not implement `Debug` (`CLAUDE.md` §6.4).
pub enum Request {
    /// Protocol and service version.
    Hello,
    /// Current tunnel state and counters.
    Status,
    /// Send state events on this connection from now on.
    Subscribe,
    /// Start the tunnel described by `profile`, replacing a running one.
    Up {
        /// Tunnel name, shown back in the state.
        name: String,
        /// The profile with its keys.
        profile: Zeroizing<Vec<u8>>,
    },
    /// Stop the running tunnel, if any.
    Down,
    /// Ids of the stored profiles.
    StoreList,
    /// Read a stored profile.
    StoreGet {
        /// Profile id.
        id: String,
    },
    /// Store a profile under `id`, replacing an older one.
    StorePut {
        /// Profile id.
        id: String,
        /// The profile with its keys.
        data: Zeroizing<Vec<u8>>,
    },
    /// Delete a stored profile.
    StoreDelete {
        /// Profile id.
        id: String,
    },
    /// Entries of the connection journal ([`crate::journal`]).
    Journal {
        /// Only those that changed after this: `next` of the last answer.
        after: u64,
    },
    /// Forget every entry of the connection journal.
    JournalClear,
    /// A key or profile call of the desktop GUI ([`super::codec`]).
    Codec(CodecRequest),
    /// What the rules see and do ([`super::rules`]).
    AutoStatus,
    /// New rules, and the text they came in, to be kept.
    AutoSet(Box<AutoConfig>, Zeroizing<Vec<u8>>),
    /// A call about new versions of the client ([`super::updates`]).
    Update(UpdateRequest),
}

/// Calls about new versions of the client (`update_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateRequest {
    /// What is known about updates.
    Status,
    /// Look for a new version now.
    Check,
    /// Install the new version now.
    Install,
    /// Whether the service looks for and installs new versions by itself.
    SetAutomatic(bool),
}

/// Key and profile calls (`key_*`, `pq_key_*`, `profile_*`): what the
/// Android app gets from its bridge (`alpha-android`, `jni_api.rs`), for the
/// desktop GUI. Keys are in zeroized buffers; no `Debug` (`CLAUDE.md` §6.4).
pub enum CodecRequest {
    /// A fresh X25519 key pair from the system CSPRNG.
    KeyGenerate,
    /// The public key of an X25519 private key.
    KeyPublic {
        /// The private key; must be 32 bytes.
        private_key: Zeroizing<Vec<u8>>,
    },
    /// A fresh ML-KEM-768 seed and its public key.
    PqKeyGenerate,
    /// The ML-KEM-768 public key of a seed.
    PqKeyPublic {
        /// The seed; must be 64 bytes.
        pq_private_key: Zeroizing<Vec<u8>>,
    },
    /// Parse and check a profile in TOML.
    ProfileParse {
        /// The profile text with its keys.
        profile: Zeroizing<Vec<u8>>,
    },
    /// Check a profile given as its view and keys and write it as TOML.
    ProfileBuild {
        /// JSON of [`crate::profile::ProfileView`]; holds no keys.
        view: String,
        /// X25519 private key.
        private_key: Zeroizing<Vec<u8>>,
        /// Pre-shared key, if any.
        psk: Option<Zeroizing<Vec<u8>>>,
        /// ML-KEM-768 seed, if any.
        pq_private_key: Option<Zeroizing<Vec<u8>>>,
    },
}

/// Settings of the tunnel that follows the network. Holds the keys of the
/// profiles; no `Debug` (`CLAUDE.md` §6.4).
#[derive(Default, PartialEq, Eq)]
pub struct AutoConfig {
    /// The rules, with the tunnels without their profiles.
    pub rules: Rules,
    /// The profiles, in the order of the tunnels in `rules`.
    profiles: Vec<Zeroizing<Vec<u8>>>,
}

/// A tunnel of [`AutoConfig`].
pub struct AutoTunnel<'a> {
    /// Its name.
    pub name: &'a String,
    /// The profile with its keys.
    pub profile: &'a Zeroizing<Vec<u8>>,
}

impl AutoConfig {
    /// Parses the params of `auto_set`. Errors never echo the input.
    pub fn parse(text: &[u8]) -> Result<Self, &'static str> {
        let p: AutoParams<'_> = serde_json::from_slice(text).map_err(|_| "malformed params")?;
        let mut tunnels = Vec::with_capacity(p.tunnels.len());
        let mut profiles = Vec::with_capacity(p.tunnels.len());
        for t in p.tunnels {
            tunnels.push(TunnelRule {
                name: check_name(&t.name)?,
                id: t.id,
                wifi: t.wifi,
            });
            profiles.push(decode_b64(t.profile_b64)?);
        }
        check_tunnels(&tunnels)?;
        Ok(Self {
            rules: Rules {
                enabled: p.enabled,
                on_wifi: p.on_wifi,
                on_ethernet: p.on_ethernet,
                trusted_wifi: p.trusted_wifi,
                exact_wifi: p.exact_wifi,
                use_wildcards: p.use_wildcards,
                stop_on_no_network: p.stop_on_no_network,
                wifi_stop_delay: std::time::Duration::from_secs(p.wifi_stop_delay_secs.into()),
                default_tunnel: p.default_tunnel,
                wifi_tunnel: p.wifi_tunnel,
                ethernet_tunnel: p.ethernet_tunnel,
                tunnels,
            },
            profiles,
        })
    }

    /// The tunnel with this id.
    #[must_use]
    pub fn tunnel(&self, id: &str) -> Option<AutoTunnel<'_>> {
        let at = self.rules.tunnels.iter().position(|t| t.id == id)?;
        Some(AutoTunnel {
            name: &self.rules.tunnels.get(at)?.name,
            profile: self.profiles.get(at)?,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AutoParams<'a> {
    enabled: bool,
    on_wifi: bool,
    on_ethernet: bool,
    trusted_wifi: Vec<String>,
    exact_wifi: Vec<String>,
    use_wildcards: bool,
    stop_on_no_network: bool,
    wifi_stop_delay_secs: u32,
    #[serde(default)]
    default_tunnel: Option<String>,
    #[serde(default)]
    wifi_tunnel: Option<String>,
    #[serde(default)]
    ethernet_tunnel: Option<String>,
    #[serde(borrow)]
    tunnels: Vec<AutoTunnelParams<'a>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AutoTunnelParams<'a> {
    id: String,
    name: String,
    wifi: Vec<String>,
    // Borrowed, as in `UpParams`.
    profile_b64: &'a str,
}

/// What the rules see and do.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoStatus {
    /// The rules are on.
    pub enabled: bool,
    /// The user started or stopped a tunnel by hand: the rules wait for
    /// another network.
    pub held: bool,
    /// Kind of the network, `None` without one or before it is known.
    pub network: Option<AutoNetwork>,
    /// Name of the Wi-Fi, if it is known.
    pub ssid: Option<String>,
}

/// Kind of a network in [`AutoStatus`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoNetwork {
    /// A wired network.
    Ethernet,
    /// Wi-Fi, or another network whose name is not known.
    Wifi,
}

/// A request that could not be parsed. `id` is set when the envelope was
/// readable, so the client can match the error to its call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BadRequest {
    /// The client's id, if it could be read.
    pub id: Option<u64>,
    /// What is wrong, without echoing the input.
    pub message: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope<'a> {
    id: u64,
    #[serde(borrow)]
    method: Cow<'a, str>,
    #[serde(borrow, default)]
    params: Option<&'a RawValue>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpParams<'a> {
    #[serde(borrow)]
    name: Cow<'a, str>,
    // Borrowed &str: a base64 field with a JSON escape in it is rejected
    // instead of being copied into an unzeroized scratch buffer.
    profile_b64: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IdParams<'a> {
    #[serde(borrow)]
    id: Cow<'a, str>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PutParams<'a> {
    #[serde(borrow)]
    id: Cow<'a, str>,
    data_b64: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JournalParams {
    after: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyParams<'a> {
    private_key_b64: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PqKeyParams<'a> {
    pq_private_key_b64: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileParams<'a> {
    profile_b64: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BuildParams<'a> {
    // Kept raw: `ProfileView::from_json` names the field that is wrong,
    // which a typo in an address in the GUI's editor needs.
    #[serde(borrow)]
    view: &'a RawValue,
    private_key_b64: &'a str,
    #[serde(borrow, default)]
    psk_b64: Option<&'a str>,
    #[serde(borrow, default)]
    pq_private_key_b64: Option<&'a str>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AutomaticParams {
    automatic: bool,
}

/// Parses one line (without its newline). Never panics; errors never echo
/// the input, which may hold keys.
pub fn parse_request(line: &[u8]) -> Result<(u64, Request), BadRequest> {
    let envelope: Envelope<'_> = serde_json::from_slice(line).map_err(|_| BadRequest {
        id: None,
        message: "malformed request".into(),
    })?;
    let id = envelope.id;
    let bad = |message: &str| BadRequest {
        id: Some(id),
        message: message.into(),
    };
    let no_params = |params: Option<&RawValue>| match params {
        None => Ok(()),
        Some(raw) if raw.get() == "null" || raw.get() == "{}" => Ok(()),
        Some(_) => Err(bad("this method takes no params")),
    };
    let request = match envelope.method.as_ref() {
        "hello" => no_params(envelope.params).map(|()| Request::Hello)?,
        "status" => no_params(envelope.params).map(|()| Request::Status)?,
        "subscribe" => no_params(envelope.params).map(|()| Request::Subscribe)?,
        "down" => no_params(envelope.params).map(|()| Request::Down)?,
        "store_list" => no_params(envelope.params).map(|()| Request::StoreList)?,
        "up" => {
            let p: UpParams<'_> = params(envelope.params).map_err(&bad)?;
            let name = check_name(&p.name).map_err(&bad)?;
            let profile = decode_b64(p.profile_b64).map_err(&bad)?;
            Request::Up { name, profile }
        }
        "store_get" => {
            let p: IdParams<'_> = params(envelope.params).map_err(&bad)?;
            Request::StoreGet {
                id: p.id.into_owned(),
            }
        }
        "store_put" => {
            let p: PutParams<'_> = params(envelope.params).map_err(&bad)?;
            let data = decode_b64(p.data_b64).map_err(&bad)?;
            Request::StorePut {
                id: p.id.into_owned(),
                data,
            }
        }
        "store_delete" => {
            let p: IdParams<'_> = params(envelope.params).map_err(&bad)?;
            Request::StoreDelete {
                id: p.id.into_owned(),
            }
        }
        "journal" => {
            let p: JournalParams = params(envelope.params).map_err(&bad)?;
            Request::Journal { after: p.after }
        }
        "journal_clear" => no_params(envelope.params).map(|()| Request::JournalClear)?,
        "auto_status" => no_params(envelope.params).map(|()| Request::AutoStatus)?,
        "auto_set" => {
            let raw = envelope.params.ok_or_else(|| bad("missing params"))?;
            let text = raw.get().as_bytes();
            let config = AutoConfig::parse(text).map_err(&bad)?;
            Request::AutoSet(Box::new(config), Zeroizing::new(text.to_vec()))
        }
        "key_generate" => {
            no_params(envelope.params).map(|()| Request::Codec(CodecRequest::KeyGenerate))?
        }
        "pq_key_generate" => {
            no_params(envelope.params).map(|()| Request::Codec(CodecRequest::PqKeyGenerate))?
        }
        "key_public" => {
            let p: KeyParams<'_> = params(envelope.params).map_err(&bad)?;
            let private_key = decode_key_b64(p.private_key_b64).map_err(&bad)?;
            Request::Codec(CodecRequest::KeyPublic { private_key })
        }
        "pq_key_public" => {
            let p: PqKeyParams<'_> = params(envelope.params).map_err(&bad)?;
            let pq_private_key = decode_key_b64(p.pq_private_key_b64).map_err(&bad)?;
            Request::Codec(CodecRequest::PqKeyPublic { pq_private_key })
        }
        "profile_parse" => {
            let p: ProfileParams<'_> = params(envelope.params).map_err(&bad)?;
            let profile = decode_b64(p.profile_b64).map_err(&bad)?;
            Request::Codec(CodecRequest::ProfileParse { profile })
        }
        "profile_build" => {
            let p: BuildParams<'_> = params(envelope.params).map_err(&bad)?;
            let private_key = decode_key_b64(p.private_key_b64).map_err(&bad)?;
            let psk = p.psk_b64.map(decode_key_b64).transpose().map_err(&bad)?;
            let pq_private_key = p
                .pq_private_key_b64
                .map(decode_key_b64)
                .transpose()
                .map_err(&bad)?;
            Request::Codec(CodecRequest::ProfileBuild {
                view: p.view.get().to_owned(),
                private_key,
                psk,
                pq_private_key,
            })
        }
        "update_status" => {
            no_params(envelope.params).map(|()| Request::Update(UpdateRequest::Status))?
        }
        "update_check" => {
            no_params(envelope.params).map(|()| Request::Update(UpdateRequest::Check))?
        }
        "update_install" => {
            no_params(envelope.params).map(|()| Request::Update(UpdateRequest::Install))?
        }
        "update_set_automatic" => {
            let p: AutomaticParams = params(envelope.params).map_err(&bad)?;
            Request::Update(UpdateRequest::SetAutomatic(p.automatic))
        }
        _ => return Err(bad("unknown method")),
    };
    Ok((id, request))
}

fn params<'a, T: Deserialize<'a>>(raw: Option<&'a RawValue>) -> Result<T, &'static str> {
    let raw = raw.ok_or("missing params")?;
    // The message of serde_json may quote the input; keep it out.
    serde_json::from_str(raw.get()).map_err(|_| "malformed params")
}

fn check_name(name: &str) -> Result<String, &'static str> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > MAX_NAME_LEN {
        return Err("bad tunnel name");
    }
    if name.chars().any(char::is_control) {
        return Err("bad tunnel name");
    }
    Ok(name.to_owned())
}

/// Decodes standard base64 into a zeroized buffer of at most
/// [`MAX_PROFILE_LEN`] bytes.
fn decode_b64(text: &str) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    decode_b64_limited(text, MAX_PROFILE_LEN, "profile too large")
}

/// Decodes a raw key of at most [`MAX_KEY_LEN`] bytes into a zeroized buffer.
fn decode_key_b64(text: &str) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    decode_b64_limited(text, MAX_KEY_LEN, "key too long")
}

/// Decodes standard base64 into a zeroized buffer of at most `max` bytes.
fn decode_b64_limited(
    text: &str,
    max: usize,
    too_large: &'static str,
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let estimate = base64::decoded_len_estimate(text.len());
    if estimate > max.saturating_add(2) {
        return Err(too_large);
    }
    let mut out = Zeroizing::new(vec![0u8; estimate]);
    let len = STANDARD
        .decode_slice(text, out.as_mut_slice())
        .map_err(|_| "bad base64")?;
    if len > max {
        return Err(too_large);
    }
    out.truncate(len);
    Ok(out)
}

/// Tunnel state as the GUI shows it; mirrors `TunnelState` of
/// `apps/tunnel-api`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum State {
    /// No tunnel.
    Down,
    /// Started, no session with the server yet.
    Connecting {
        /// Tunnel name.
        name: String,
    },
    /// A session with the server is up.
    Up {
        /// Tunnel name.
        name: String,
        /// Transport of the session.
        transport: TransportName,
        /// False when the system does not use the DNS servers of the
        /// profile, so names may be looked up around the tunnel. Left out
        /// while true.
        #[serde(default = "applied", skip_serializing_if = "is_applied")]
        dns_applied: bool,
    },
    /// The tunnel stopped on an error.
    Error {
        /// Tunnel name.
        name: String,
        /// What went wrong, safe to show.
        message: String,
    },
}

/// Value of a missing `dns_applied`.
fn applied() -> bool {
    true
}

/// True for the value of `dns_applied` that is left out.
#[allow(clippy::trivially_copy_pass_by_ref)] // serde passes a reference.
fn is_applied(value: &bool) -> bool {
    *value
}

/// Transport of a session on the wire of this protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportName {
    /// UDP (`SPEC.md` §6).
    Udp,
    /// HTTPS (`SPEC.md` §12).
    Https,
}

impl From<Transport> for TransportName {
    fn from(t: Transport) -> Self {
        match t {
            Transport::Udp => Self::Udp,
            Transport::Https => Self::Https,
        }
    }
}

/// Counters of the running tunnel; zeros and nulls without one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stats {
    /// Bytes received from the tunnel.
    pub rx_bytes: u64,
    /// Bytes sent into the tunnel.
    pub tx_bytes: u64,
    /// Last completed handshake, milliseconds since the Unix epoch.
    pub last_handshake_ms: Option<u64>,
    /// Transport of the current session.
    pub transport: Option<TransportName>,
    /// Current server address (`udp://ip:port` or `https://ip:port`).
    pub endpoint: Option<String>,
}

impl From<&TunnelStats> for Stats {
    fn from(s: &TunnelStats) -> Self {
        let last_handshake_ms = s.last_handshake.and_then(|t| {
            t.duration_since(std::time::UNIX_EPOCH)
                .ok()
                .and_then(|d| u64::try_from(d.as_millis()).ok())
        });
        Self {
            rx_bytes: s.rx_bytes,
            tx_bytes: s.tx_bytes,
            last_handshake_ms,
            transport: s.transport.map(TransportName::from),
            endpoint: s.endpoint.clone(),
        }
    }
}

/// What the service knows about new versions of the client
/// (`docs/updates.md`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateStatus {
    /// Version of the installed client.
    pub installed: String,
    /// The newer version that the last check found.
    pub available: Option<String>,
    /// The servers must be updated before this version, or the tunnel will
    /// not come up again: `"automatic": false` in the signed file. The app
    /// says so next to its button.
    pub servers_first: bool,
    /// Whether the service looks for new versions and installs them by
    /// itself; the user's setting.
    pub automatic: bool,
    /// Whether this service can install the new version. If not, the app
    /// sends the user to the page of the release.
    pub can_install: bool,
    /// The new version is downloaded and waits for the tunnel to be off and
    /// the app to be closed, or for `update_install`.
    pub ready: bool,
    /// What the service does right now.
    pub phase: UpdatePhase,
    /// Percent of the package so far while downloading.
    pub progress: Option<u8>,
    /// Last successful check, milliseconds since the Unix epoch.
    pub checked_ms: Option<u64>,
    /// Why the last step failed.
    pub problem: Option<UpdateProblem>,
}

/// What the service does about a new version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdatePhase {
    /// Nothing.
    Idle,
    /// It asks for the newest version.
    Checking,
    /// It downloads the package.
    Downloading,
    /// The installation starts: the app must close now.
    Installing,
    /// The installer has started this service and is about to end; the app
    /// may stay open.
    Finishing,
}

/// Why a check or an installation failed. A code, so that the app can say it
/// in the user's language; the log of the service has the details.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateProblem {
    /// No connection to the server, or it broke.
    Network,
    /// The server has no update file, or not the package.
    Missing,
    /// The update file or the package is not what the developers signed.
    Refused,
    /// The package or a note about it could not be written to the disk.
    Disk,
    /// The app is still open, so its files cannot be replaced.
    AppOpen,
    /// Another program is being installed on this computer.
    Busy,
    /// The installer failed; the old version is still there.
    Install,
}

/// Serializes `{"id": id, "result": result}` plus a newline into a zeroized
/// buffer (a result may carry a profile).
pub fn ok_line<T: Serialize>(id: u64, result: &T) -> Zeroizing<Vec<u8>> {
    #[derive(Serialize)]
    struct Ok<'a, T> {
        id: u64,
        result: &'a T,
    }
    line(&Ok { id, result })
}

/// Serializes `{"id": id, "error": message}` plus a newline.
pub fn error_line(id: Option<u64>, message: &str) -> Zeroizing<Vec<u8>> {
    #[derive(Serialize)]
    struct Err<'a> {
        id: Option<u64>,
        error: &'a str,
    }
    line(&Err { id, error: message })
}

/// Serializes a state event plus a newline.
pub fn state_event_line(state: &State) -> Zeroizing<Vec<u8>> {
    #[derive(Serialize)]
    struct Event<'a> {
        event: &'static str,
        state: &'a State,
    }
    line(&Event {
        event: "state",
        state,
    })
}

/// Serializes an update event plus a newline.
pub fn update_event_line(update: &UpdateStatus) -> Zeroizing<Vec<u8>> {
    #[derive(Serialize)]
    struct Event<'a> {
        event: &'static str,
        update: &'a UpdateStatus,
    }
    line(&Event {
        event: "update",
        update,
    })
}

/// Serializes an event of the tunnel that follows the network plus a newline.
pub fn auto_event_line(auto: &AutoStatus) -> Zeroizing<Vec<u8>> {
    #[derive(Serialize)]
    struct Event<'a> {
        event: &'static str,
        auto: &'a AutoStatus,
    }
    line(&Event {
        event: "auto",
        auto,
    })
}

fn line<T: Serialize>(value: &T) -> Zeroizing<Vec<u8>> {
    // Measure first, so the buffer is allocated once at its final size and
    // never reallocated: a reallocation would leave an unzeroized copy of a
    // profile in freed memory.
    let mut counter = Counter(0);
    if serde_json::to_writer(&mut counter, value).is_ok() {
        let mut out = Zeroizing::new(Vec::with_capacity(counter.0.saturating_add(1)));
        if serde_json::to_writer(&mut *out, value).is_ok() {
            out.push(b'\n');
            return out;
        }
        // `out` is zeroized when dropped here.
    }
    // Every value here serializes (no maps with non-string keys); this is a
    // safety net only.
    let mut out = Zeroizing::new(INTERNAL_ERROR.to_vec());
    out.push(b'\n');
    out
}

const INTERNAL_ERROR: &[u8] = br#"{"id":null,"error":"internal error"}"#;

/// Counts the bytes written to it.
struct Counter(usize);

impl std::io::Write for Counter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Encodes `data` as standard base64 into a zeroized string.
pub fn encode_b64(data: &[u8]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(data.len().div_ceil(3) * 4));
    STANDARD.encode_string(data, &mut out);
    out
}

#[cfg(test)]
mod tests;
