//! `alpha diagnose`: tells a blocked server address or route from a blocked
//! protocol (`SPEC.md` §12.9, `ROADMAP.md` T-13.4).
//!
//! The steps run one after another, each with its own time limit, and need
//! neither a TUN interface nor root: DNS, TCP, TLS and a plain HTTPS `GET /`
//! of the decoy site, then the protocol handshake over UDP and over HTTPS,
//! then an optional direct download of a user-chosen URL. A pure function
//! ([`verdict`]) turns the step results into a verdict.
//!
//! The TLS step offers ALPN `h2, http/1.1` like a browser and reports what
//! the server picked, so the output shows whether it speaks HTTP/2. The
//! decoy and URL steps write HTTP/1.1 by hand and offer only `http/1.1`.
//! The HTTPS handshake uses the configured framing (`SPEC.md` §12.8).
//!
//! Nothing printed contains keys, the PSK, the secret WebSocket path or
//! packet bytes (`CLAUDE.md` §6.6). Everything read from the network is
//! treated as hostile: it is only counted, or parsed for an HTTP status code.

use std::net::{IpAddr, SocketAddr};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use alpha_core::constants::{REKEY_TIMEOUT_SECS, X25519_KEY_LEN};
use alpha_core::endpoint::{
    Action, Endpoint, EndpointConfig, EndpointRole, PeerAddr, PeerConfig, PeerId,
};
use alpha_core::{PqPublicKey, PqStaticKeyPair, PresharedKey, StaticKeyPair, Tai64n};
use rand_core::OsRng;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::{timeout_at, Instant};
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use crate::transport::https::ws_path;
use crate::transport::https_client::{
    start_client, HttpsClient, HttpsClientSettings, HttpsFraming,
};

/// Default time limit of one step.
pub const DEFAULT_STEP_TIMEOUT: Duration = Duration::from_secs(10);

/// Default length of the `--url` download measurement.
pub const DEFAULT_DOWNLOAD_WINDOW: Duration = Duration::from_secs(5);

/// Init messages sent per handshake test: the first one and one retry.
const INIT_ATTEMPTS: u32 = 2;

/// Largest HTTP response head searched for the status line.
pub const MAX_HTTP_HEAD: usize = 8192;

/// The only peer of the diagnostic endpoint: the server.
const SERVER: PeerId = PeerId(0);

/// ALPN name of HTTP/2 (RFC 7301, RFC 9113).
const ALPN_H2: &[u8] = b"h2";

/// ALPN name of HTTP/1.1 (RFC 7301).
const ALPN_HTTP11: &[u8] = b"http/1.1";

/// What the client config says about the server.
///
/// Holds secrets, so it implements neither `Debug` nor `Clone`
/// (`CLAUDE.md` §6.4).
pub struct DiagnoseTarget {
    /// The client's static key pair.
    pub local_static: StaticKeyPair,
    /// The server's static public key.
    pub server_public: [u8; X25519_KEY_LEN],
    /// Optional preshared key of the server peer.
    pub psk: Option<PresharedKey>,
    /// The server's UDP endpoint, if the config has one.
    pub udp_endpoint: Option<SocketAddr>,
    /// The client's static ML-KEM-768 key, if the config has one.
    pub local_pq: Option<PqStaticKeyPair>,
    /// The server's ML-KEM-768 public key, if the config has one. With both
    /// keys the handshakes use v0.2 (`SPEC.md` §4.7.4, §12.9).
    pub server_pq: Option<PqPublicKey>,
}

/// The HTTPS transport server to test.
#[derive(Clone)]
pub struct HttpsTarget {
    /// Server domain (TLS SNI, certificate name and HTTP `Host`) or IP.
    pub host: String,
    /// Server TCP port.
    pub port: u16,
    /// Custom secret path of the WebSocket and the HTTP/2 tunnel stream;
    /// `None` derives it from the server key (`SPEC.md` §12.3).
    pub path: Option<String>,
    /// Framing of the HTTPS handshake step: the `https_framing` setting of
    /// the peer or `--https-framing` (`SPEC.md` §12.8).
    pub framing: HttpsFraming,
}

/// Parses an `https_framing` value (`auto`, `h2` or `websocket`) with the
/// same names as the config file.
///
/// # Errors
///
/// Returns an error for any other text.
pub fn parse_framing(text: &str) -> Result<HttpsFraming, String> {
    use serde::de::IntoDeserializer as _;
    use serde::Deserialize as _;
    HttpsFraming::deserialize(text.into_deserializer())
        .map_err(|_: serde::de::value::Error| "expected auto, h2 or websocket".to_owned())
}

/// The config-file name of a framing (`auto`, `h2` or `websocket`).
#[must_use]
pub fn framing_name(framing: HttpsFraming) -> &'static str {
    match framing {
        HttpsFraming::Auto => "auto",
        HttpsFraming::H2 => "h2",
        HttpsFraming::WebSocket => "websocket",
    }
}

/// What carries the tunnel inside TLS (`SPEC.md` §12.2, §12.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Carrier {
    /// One HTTP/2 stream (`POST` on the secret path).
    Http2,
    /// A WebSocket after an HTTP/1.1 Upgrade.
    WebSocket,
}

impl Carrier {
    fn label(self) -> &'static str {
        match self {
            Self::Http2 => "HTTP/2 stream",
            Self::WebSocket => "WebSocket",
        }
    }
}

/// Which carrier a client with `framing` ends up on when the server picks
/// `server_alpn` out of `h2, http/1.1` (`SPEC.md` §12.8): HTTP/2 iff the
/// framing is not `websocket` and the server picked `h2`.
///
/// # Errors
///
/// Framing `h2` with a server that did not pick `h2`: that client never
/// connects.
fn carrier(framing: HttpsFraming, server_alpn: Option<&[u8]>) -> Result<Carrier, String> {
    let server_h2 = server_alpn == Some(ALPN_H2);
    match (framing, server_h2) {
        (HttpsFraming::WebSocket, _) | (HttpsFraming::Auto, false) => Ok(Carrier::WebSocket),
        (HttpsFraming::Auto | HttpsFraming::H2, true) => Ok(Carrier::Http2),
        (HttpsFraming::H2, false) => {
            Err("the server did not pick ALPN h2 (http2 off in its [https]?)".to_owned())
        }
    }
}

/// A copy of `tls` that offers exactly `protocols` in ALPN.
fn with_alpn(tls: &Arc<rustls::ClientConfig>, protocols: &[&[u8]]) -> Arc<rustls::ClientConfig> {
    let mut config = rustls::ClientConfig::clone(tls);
    config.alpn_protocols = protocols.iter().map(|p| p.to_vec()).collect();
    Arc::new(config)
}

/// Settings of one diagnostic run.
#[derive(Clone)]
pub struct DiagnoseOptions {
    /// HTTPS transport server; `None` skips the TCP, TLS, decoy and HTTPS
    /// handshake steps.
    pub https: Option<HttpsTarget>,
    /// Optional `https://` URL to download directly.
    pub url: Option<String>,
    /// Time limit of each step.
    pub step_timeout: Duration,
    /// Pause before the Init retry of a handshake test.
    pub init_retry: Duration,
    /// How long the `--url` download is measured after the first byte.
    pub download_window: Duration,
    /// Client TLS configuration (normally
    /// [`crate::transport::https_client::client_tls_config`]). Each step
    /// replaces its ALPN list: `h2, http/1.1` for the TLS step, `http/1.1`
    /// for the decoy and URL steps, and the HTTPS client sets its own by
    /// the framing.
    pub tls: Arc<rustls::ClientConfig>,
}

impl DiagnoseOptions {
    /// Options with the default timers and the given TLS configuration.
    #[must_use]
    pub fn new(tls: Arc<rustls::ClientConfig>) -> Self {
        Self {
            https: None,
            url: None,
            step_timeout: DEFAULT_STEP_TIMEOUT,
            init_retry: Duration::from_secs(REKEY_TIMEOUT_SECS),
            download_window: DEFAULT_DOWNLOAD_WINDOW,
            tls,
        }
    }
}

/// Result of one step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// The step succeeded.
    Ok,
    /// The step failed or timed out.
    Failed,
    /// The step did not run (not requested, or an earlier step failed).
    Skipped,
}

impl Status {
    fn label(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Failed => "FAIL",
            Self::Skipped => "skip",
        }
    }
}

/// One line of the result table.
#[derive(Debug, Clone)]
pub struct Row {
    /// Step name.
    pub step: &'static str,
    /// Step result.
    pub status: Status,
    /// How long the step took; `None` if it did not run.
    pub elapsed: Option<Duration>,
    /// Human-readable details. Never contains secrets.
    pub detail: String,
}

impl Row {
    fn skipped(step: &'static str, why: &str) -> Self {
        Self {
            step,
            status: Status::Skipped,
            elapsed: None,
            detail: why.to_owned(),
        }
    }

    fn timed(step: &'static str, started: Instant, result: Result<String, String>) -> Self {
        let (status, detail) = match result {
            Ok(d) => (Status::Ok, d),
            Err(d) => (Status::Failed, d),
        };
        Self {
            step,
            status,
            elapsed: Some(started.elapsed()),
            detail,
        }
    }
}

/// Step results that the verdict depends on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Summary {
    /// Name resolution of the HTTPS host.
    pub dns: Status,
    /// TCP connection to the HTTPS host.
    pub tcp: Status,
    /// TLS handshake with the HTTPS host.
    pub tls: Status,
    /// Plain HTTPS `GET /` of the decoy site.
    pub decoy: Status,
    /// Protocol handshake over UDP.
    pub udp: Status,
    /// Protocol handshake over HTTPS.
    pub https: Status,
}

/// Conclusion drawn from a [`Summary`] (`SPEC.md` §12.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Both handshakes succeeded.
    BothWork,
    /// UDP works, HTTPS was not tested.
    UdpWorks,
    /// UDP works, the HTTPS transport does not.
    UdpOnly,
    /// HTTPS works, UDP was not tested (no endpoint in the config).
    HttpsWorks,
    /// HTTPS works, UDP does not: the protocol is blocked, not the address.
    UdpBlocked,
    /// No handshake worked and TCP or TLS to the server failed.
    AddressBlocked,
    /// No handshake worked and the server name did not resolve.
    DnsFailed,
    /// The server answers TLS but the tunnel handshake failed.
    HandshakeFailed,
    /// UDP failed and HTTPS was not tested.
    UdpFailedUntested,
    /// Nothing could be tested.
    NothingTested,
}

impl Verdict {
    /// The verdict as one line of advice.
    #[must_use]
    pub fn message(self) -> &'static str {
        match self {
            Self::BothWork => "Both transports work.",
            Self::UdpWorks => {
                "The UDP transport works (HTTPS was not tested: the peer has no https_endpoint; pass --https HOST:PORT)."
            }
            Self::UdpOnly => {
                "UDP works but the HTTPS transport does not; keep transport = udp or auto, and check https_framing, the server's [https] section and port."
            }
            Self::HttpsWorks => {
                "The HTTPS transport works (UDP was not tested: the peer has no endpoint)."
            }
            Self::UdpBlocked => "UDP looks blocked; use transport = auto or https.",
            Self::AddressBlocked => {
                "The server address or route looks blocked; changing the transport will not help."
            }
            Self::DnsFailed => {
                "The server name does not resolve: check the name and DNS (DNS may be filtered)."
            }
            Self::HandshakeFailed => {
                "Server reachable, but the tunnel handshake failed: check the keys, the path, https_framing and the server's [https] section."
            }
            Self::UdpFailedUntested => {
                "The UDP handshake failed and HTTPS was not tested; set https_endpoint or run again with --https HOST:PORT to tell a blocked protocol from a blocked address."
            }
            Self::NothingTested => {
                "Nothing was tested: the peer has neither endpoint nor https_endpoint, and --https was not given."
            }
        }
    }
}

/// Derives the verdict from the step results (`SPEC.md` §12.9).
#[must_use]
pub fn verdict(s: &Summary) -> Verdict {
    let https_tested = s.dns != Status::Skipped;
    match (s.udp == Status::Ok, s.https == Status::Ok) {
        (true, true) => Verdict::BothWork,
        (true, false) if https_tested => Verdict::UdpOnly,
        (true, false) => Verdict::UdpWorks,
        (false, true) if s.udp == Status::Skipped => Verdict::HttpsWorks,
        (false, true) => Verdict::UdpBlocked,
        (false, false) if !https_tested => {
            if s.udp == Status::Skipped {
                Verdict::NothingTested
            } else {
                Verdict::UdpFailedUntested
            }
        }
        (false, false) if s.dns == Status::Failed => Verdict::DnsFailed,
        (false, false) if s.tcp == Status::Failed || s.tls == Status::Failed => {
            Verdict::AddressBlocked
        }
        (false, false) => Verdict::HandshakeFailed,
    }
}

/// Result of a whole run.
#[derive(Debug, Clone)]
pub struct Report {
    /// Table rows in step order.
    pub rows: Vec<Row>,
    /// Results the verdict depends on.
    pub summary: Summary,
}

impl Report {
    /// Verdict of this run.
    #[must_use]
    pub fn verdict(&self) -> Verdict {
        verdict(&self.summary)
    }

    /// True if at least one transport handshake succeeded (exit code 0).
    #[must_use]
    pub fn success(&self) -> bool {
        self.summary.udp == Status::Ok || self.summary.https == Status::Ok
    }
}

/// Table header matching [`format_row`].
#[must_use]
pub fn table_header() -> String {
    format!(
        "{:<17} {:<6} {:>9}  {}",
        "STEP", "RESULT", "TIME", "DETAILS"
    )
}

/// Formats one table row.
#[must_use]
pub fn format_row(row: &Row) -> String {
    let time = row.elapsed.map_or_else(|| "-".to_owned(), fmt_duration);
    format!(
        "{:<17} {:<6} {:>9}  {}",
        row.step,
        row.status.label(),
        time,
        row.detail
    )
}

fn fmt_duration(d: Duration) -> String {
    format!("{} ms", d.as_millis())
}

/// Parses `HOST:PORT`, `HOST` (then `default_port`) or `[IPv6]:PORT`.
pub fn parse_host_port(s: &str, default_port: u16) -> Result<(String, u16), String> {
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| "missing ']' after the IPv6 address".to_owned())?;
        match after {
            "" => (host, None),
            _ => match after.strip_prefix(':') {
                Some(p) => (host, Some(p)),
                None => return Err("expected ':PORT' after ']'".to_owned()),
            },
        }
    } else {
        match s.split_once(':') {
            Some((h, p)) if !p.contains(':') => (h, Some(p)),
            Some(_) => return Err("put an IPv6 address in brackets: [ADDR]:PORT".to_owned()),
            None => (s, None),
        }
    };
    if host.is_empty() || !host.bytes().all(|b| b.is_ascii_graphic() && b != b'/') {
        return Err("invalid host".to_owned());
    }
    let port = match port {
        None => default_port,
        Some(p) => p
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| "invalid port".to_owned())?,
    };
    Ok((host.to_owned(), port))
}

/// Checks a custom WebSocket path with the same rule as `https.path` in the
/// server config.
pub fn validate_ws_path(path: &str) -> Result<(), String> {
    let valid = path.len() > 1
        && path.starts_with('/')
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/-_.~".contains(&b));
    if valid {
        Ok(())
    } else {
        Err("--path must start with '/' and use only letters, digits and -_.~/".to_owned())
    }
}

/// A parsed `https://` URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HttpsUrl {
    /// Domain or IP address (IPv6 without brackets).
    pub(crate) host: String,
    /// TCP port, 443 unless given.
    pub(crate) port: u16,
    /// Path with the query, always starting with `/`.
    pub(crate) path: String,
}

/// Parses an `https://` URL without a user name; the fragment is dropped.
pub(crate) fn parse_https_url(url: &str) -> Result<HttpsUrl, String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| "only https:// URLs are supported".to_owned())?;
    let (authority, target) = match rest.find(['/', '?', '#']) {
        Some(i) => rest.split_at(i),
        None => (rest, "/"),
    };
    if authority.contains('@') {
        return Err("user names in URLs are not supported".to_owned());
    }
    let (host, port) = parse_host_port(authority, 443)?;
    let target = target.split('#').next().unwrap_or_default();
    let path = match target {
        "" => "/".to_owned(),
        t if t.starts_with('/') => t.to_owned(),
        t => format!("/{t}"),
    };
    if !path.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("the URL path must be printable ASCII without spaces".to_owned());
    }
    Ok(HttpsUrl { host, port, path })
}

/// Value of the HTTP `Host` header: IPv6 in brackets, port unless 443.
pub(crate) fn host_header(host: &str, port: u16) -> String {
    let host = match host.parse::<IpAddr>() {
        Ok(IpAddr::V6(_)) => format!("[{host}]"),
        _ => host.to_owned(),
    };
    if port == 443 {
        host
    } else {
        format!("{host}:{port}")
    }
}

/// Monotonic and wall clocks for the sans-IO endpoint.
struct Clock {
    base: Instant,
}

impl Clock {
    fn now(&self) -> Duration {
        self.base.elapsed()
    }

    fn unix_now() -> Result<Tai64n, String> {
        #[cfg(not(test))]
        let wall = SystemTime::now();
        #[cfg(test)]
        let wall = tests::handshake_time();
        let dur = wall
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "system clock is before 1970".to_owned())?;
        Tai64n::from_unix(dur.as_secs(), dur.subsec_nanos())
            .map_err(|_| "system clock out of range".to_owned())
    }
}

/// Runs every step, calling `on_row` as soon as each row is ready.
pub async fn run(
    target: DiagnoseTarget,
    opts: &DiagnoseOptions,
    on_row: &mut dyn FnMut(&Row),
) -> Report {
    let mut rows = Vec::new();
    let mut push = |row: Row, rows: &mut Vec<Row>| -> Status {
        on_row(&row);
        let status = row.status;
        rows.push(row);
        status
    };

    let server_public = target.server_public;
    let udp_endpoint = target.udp_endpoint;
    let mut endpoint = build_endpoint(target);
    let clock = Clock {
        base: Instant::now(),
    };

    // Steps 1-4: DNS, TCP, TLS, decoy GET.
    let mut summary = Summary {
        dns: Status::Skipped,
        tcp: Status::Skipped,
        tls: Status::Skipped,
        decoy: Status::Skipped,
        udp: Status::Skipped,
        https: Status::Skipped,
    };
    let mut reached: Option<SocketAddr> = None;
    // ALPN the server picked in the TLS step: tells which framing an `auto`
    // client gets (`SPEC.md` §12.8).
    let mut server_alpn: Option<Vec<u8>> = None;
    // The TLS step offers what a browser does; the decoy and URL steps
    // speak HTTP/1.1 by hand, so they offer only that.
    let tls_browser = with_alpn(&opts.tls, &[ALPN_H2, ALPN_HTTP11]);
    let tls_http11 = with_alpn(&opts.tls, &[ALPN_HTTP11]);
    match &opts.https {
        None => {
            for step in ["dns", "tcp connect", "tls handshake", "decoy GET /"] {
                push(Row::skipped(step, "no https server"), &mut rows);
            }
        }
        Some(h) => {
            let started = Instant::now();
            let deadline = started + opts.step_timeout;
            let addrs = resolve(&h.host, h.port, deadline).await;
            let dns_row = Row::timed(
                "dns",
                started,
                addrs
                    .as_ref()
                    .map(|a| describe_addrs(a))
                    .map_err(Clone::clone),
            );
            summary.dns = push(dns_row, &mut rows);

            let addrs = addrs.unwrap_or_default();
            if summary.dns == Status::Ok {
                let started = Instant::now();
                let deadline = started + opts.step_timeout;
                let tcp = tcp_connect_any(&addrs, deadline).await;
                let detail = tcp
                    .as_ref()
                    .map(|(_, a)| a.to_string())
                    .map_err(Clone::clone);
                summary.tcp = push(Row::timed("tcp connect", started, detail), &mut rows);
                if let Ok((stream, addr)) = tcp {
                    reached = Some(addr);
                    drop(stream);
                }
            } else {
                push(Row::skipped("tcp connect", "needs dns"), &mut rows);
            }

            if let Some(addr) = reached {
                let started = Instant::now();
                let deadline = started + opts.step_timeout;
                let tls = tls_probe(&tls_browser, &h.host, addr, deadline).await;
                let tls = tls.map(|(detail, alpn)| {
                    server_alpn = alpn;
                    detail
                });
                summary.tls = push(Row::timed("tls handshake", started, tls), &mut rows);
            } else {
                push(Row::skipped("tls handshake", "needs tcp"), &mut rows);
            }

            match reached {
                Some(addr) if summary.tls == Status::Ok => {
                    let started = Instant::now();
                    let deadline = started + opts.step_timeout;
                    let get = decoy_get(&tls_http11, &h.host, h.port, addr, deadline).await;
                    summary.decoy = push(Row::timed("decoy GET /", started, get), &mut rows);
                }
                _ => {
                    push(Row::skipped("decoy GET /", "needs tls"), &mut rows);
                }
            }
        }
    }

    // Step 5: handshake over UDP.
    match udp_endpoint {
        None => {
            push(
                Row::skipped("udp handshake", "peer has no endpoint"),
                &mut rows,
            );
        }
        Some(server) => {
            let started = Instant::now();
            let deadline = started + opts.step_timeout;
            let result = udp_handshake(&mut endpoint, &clock, server, opts, deadline).await;
            let result = result.map(|d| format!("{server}: {d}"));
            summary.udp = push(Row::timed("udp handshake", started, result), &mut rows);
        }
    }

    // Step 6: handshake over HTTPS.
    match (&opts.https, reached) {
        (Some(h), Some(addr)) if summary.tls == Status::Ok => {
            let started = Instant::now();
            let deadline = started + opts.step_timeout;
            let result = https_handshake(
                &mut endpoint,
                &clock,
                h,
                addr,
                server_alpn.as_deref(),
                &server_public,
                opts,
                deadline,
            )
            .await;
            let path = if h.path.is_some() {
                "custom"
            } else {
                "derived"
            };
            let label = format!("framing {}, path ({path})", framing_name(h.framing));
            let result = result
                .map(|d| format!("{d}, {label}"))
                .map_err(|e| format!("{e}, {label}"));
            summary.https = push(Row::timed("https handshake", started, result), &mut rows);
        }
        (Some(_), _) => {
            push(Row::skipped("https handshake", "needs tls"), &mut rows);
        }
        (None, _) => {
            push(
                Row::skipped("https handshake", "no https server"),
                &mut rows,
            );
        }
    }

    // Step 7: direct download of a user-chosen URL.
    if let Some(url) = &opts.url {
        let started = Instant::now();
        let deadline = started + opts.step_timeout;
        let result = url_download(opts, &tls_http11, url, deadline).await;
        push(Row::timed("url download", started, result), &mut rows);
    }

    Report { rows, summary }
}

fn build_endpoint(target: DiagnoseTarget) -> Endpoint {
    let peer = PeerConfig {
        public_key: target.server_public,
        psk: target.psk,
        endpoint: target.udp_endpoint.map(PeerAddr::Udp),
        keepalive_secs: None,
    };
    let mut cfg = EndpointConfig::new(EndpointRole::Initiator, target.local_static);
    cfg.local_pq = target.local_pq;
    let mut endpoint = Endpoint::new(cfg, vec![peer]);
    endpoint.set_peer_pq_public_key(SERVER, target.server_pq);
    endpoint
}

/// Resolves `host` until `deadline`; an empty answer is an error.
pub(crate) async fn resolve(
    host: &str,
    port: u16,
    deadline: Instant,
) -> Result<Vec<SocketAddr>, String> {
    match timeout_at(deadline, tokio::net::lookup_host((host, port))).await {
        Err(_) => Err("timed out".to_owned()),
        Ok(Err(e)) => Err(format!("cannot resolve: {e}")),
        Ok(Ok(addrs)) => {
            let addrs: Vec<SocketAddr> = addrs.collect();
            if addrs.is_empty() {
                Err("no addresses".to_owned())
            } else {
                Ok(addrs)
            }
        }
    }
}

fn describe_addrs(addrs: &[SocketAddr]) -> String {
    let list: Vec<String> = addrs.iter().take(3).map(|a| a.ip().to_string()).collect();
    let more = if addrs.len() > 3 { ", ..." } else { "" };
    format!("{}{more}", list.join(", "))
}

/// Connects to the first address that accepts, trying them in order.
///
/// Each attempt gets an equal share of the time left, so an address that
/// silently drops SYNs (for example `::1` with nothing listening on Windows,
/// which retries instead of refusing) does not use up the whole step.
pub(crate) async fn tcp_connect_any(
    addrs: &[SocketAddr],
    deadline: Instant,
) -> Result<(TcpStream, SocketAddr), String> {
    let mut last = "no addresses".to_owned();
    for (i, &addr) in addrs.iter().enumerate() {
        let now = Instant::now();
        let left = u32::try_from(addrs.len() - i).unwrap_or(u32::MAX);
        let attempt_deadline = now + deadline.saturating_duration_since(now) / left;
        match timeout_at(attempt_deadline, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                // SPEC §12.4: TCP_NODELAY. Failure only costs latency.
                let _ = stream.set_nodelay(true);
                return Ok((stream, addr));
            }
            Ok(Err(e)) => last = format!("{addr}: {e}"),
            Err(_) => last = format!("{addr}: timed out"),
        }
    }
    Err(last)
}

async fn tls_connect(
    tls: &Arc<rustls::ClientConfig>,
    host: &str,
    addr: SocketAddr,
    deadline: Instant,
) -> Result<TlsStream<TcpStream>, String> {
    let name = ServerName::try_from(host.to_owned()).map_err(|_| "invalid host name".to_owned())?;
    let (tcp, _) = tcp_connect_any(&[addr], deadline).await?;
    match timeout_at(
        deadline,
        TlsConnector::from(Arc::clone(tls)).connect(name, tcp),
    )
    .await
    {
        Err(_) => Err("tls handshake timed out".to_owned()),
        Ok(Err(e)) => Err(format!("tls handshake failed: {e}")),
        Ok(Ok(stream)) => Ok(stream),
    }
}

/// The TLS step: connects with `tls` (ALPN `h2, http/1.1`) and returns the
/// row detail and the ALPN protocol the server picked.
async fn tls_probe(
    tls: &Arc<rustls::ClientConfig>,
    host: &str,
    addr: SocketAddr,
    deadline: Instant,
) -> Result<(String, Option<Vec<u8>>), String> {
    let stream = tls_connect(tls, host, addr, deadline).await?;
    let (_, conn) = stream.get_ref();
    let version = match conn.protocol_version() {
        Some(rustls::ProtocolVersion::TLSv1_3) => "TLS 1.3".to_owned(),
        Some(rustls::ProtocolVersion::TLSv1_2) => "TLS 1.2".to_owned(),
        Some(v) => format!("{v:?}"),
        None => "unknown version".to_owned(),
    };
    let alpn = match conn.alpn_protocol() {
        None => "none".to_owned(),
        Some(p) if p.iter().all(u8::is_ascii_graphic) => String::from_utf8_lossy(p).into_owned(),
        Some(_) => "(not printable)".to_owned(),
    };
    let picked = conn.alpn_protocol().map(<[u8]>::to_vec);
    Ok((format!("{version}, ALPN {alpn}"), picked))
}

/// What a `GET` returned.
struct HttpResponse {
    status: u16,
    bytes: u64,
    /// From the request being sent to the first response byte.
    ttfb: Duration,
    /// From the first byte to the end of reading.
    body_time: Duration,
    /// Reading stopped at the time limit, not at the end of the response.
    cut: bool,
}

/// Parses the status code from the start of an HTTP/1.x response.
///
/// `head` comes from an untrusted server and may be anything; this never
/// panics (fuzz target `diagnose_status_line`, `CLAUDE.md` §7). Returns
/// `Ok(Some(code))` with `code` in `100..=999` for a status line
/// `HTTP/1.x DDD ...\r\n`, `Ok(None)` while no `\r\n` has arrived and
/// `head` is shorter than [`MAX_HTTP_HEAD`], and an error otherwise.
pub fn parse_status_line(head: &[u8]) -> Result<Option<u16>, String> {
    let Some(end) = head.windows(2).position(|w| w == b"\r\n") else {
        return if head.len() >= MAX_HTTP_HEAD {
            Err("malformed HTTP response".to_owned())
        } else {
            Ok(None)
        };
    };
    let line = head.get(..end).unwrap_or_default();
    let mut parts = line.split(|&b| b == b' ');
    let version = parts.next().unwrap_or_default();
    let code = parts.next().unwrap_or_default();
    let valid_code = matches!(code, [b'1'..=b'9', b'0'..=b'9', b'0'..=b'9']);
    if !version.starts_with(b"HTTP/1.") || !valid_code {
        return Err("malformed HTTP response".to_owned());
    }
    let code = code
        .iter()
        .fold(0u16, |acc, d| acc * 10 + u16::from(d - b'0'));
    Ok(Some(code))
}

/// Appends one chunk read from an untrusted server to the response `head`
/// (never past [`MAX_HTTP_HEAD`] bytes) and parses the status line so far
/// with [`parse_status_line`]. Never panics (fuzz target
/// `diagnose_status_line`).
pub fn feed_status_head(head: &mut Vec<u8>, chunk: &[u8]) -> Result<Option<u16>, String> {
    let room = MAX_HTTP_HEAD.saturating_sub(head.len());
    head.extend_from_slice(chunk.get(..chunk.len().min(room)).unwrap_or_default());
    parse_status_line(head)
}

/// Sends a minimal `GET` and reads the response until EOF, `deadline`, or
/// `window` after the first byte.
async fn http_get(
    stream: &mut TlsStream<TcpStream>,
    host_header: &str,
    path: &str,
    deadline: Instant,
    window: Option<Duration>,
) -> Result<HttpResponse, String> {
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    let sent_at = Instant::now();
    match timeout_at(deadline, async {
        stream.write_all(request.as_bytes()).await?;
        stream.flush().await
    })
    .await
    {
        Err(_) => return Err("request timed out".to_owned()),
        Ok(Err(e)) => return Err(format!("request failed: {e}")),
        Ok(Ok(())) => {}
    }

    let mut buf = vec![0u8; 16 * 1024];
    let mut head: Vec<u8> = Vec::new();
    let mut status: Option<u16> = None;
    let mut bytes: u64 = 0;
    let mut first_byte: Option<Instant> = None;
    let mut cut = false;
    loop {
        let limit = match (first_byte, window) {
            (Some(t), Some(w)) => deadline.min(t + w),
            _ => deadline,
        };
        match timeout_at(limit, stream.read(&mut buf)).await {
            Err(_) => {
                cut = true;
                break;
            }
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                first_byte.get_or_insert_with(Instant::now);
                bytes = bytes.saturating_add(n as u64);
                if status.is_none() {
                    status = feed_status_head(&mut head, buf.get(..n).unwrap_or_default())?;
                }
            }
            // A missing TLS close_notify after the response is common.
            Ok(Err(_)) if status.is_some() => break,
            Ok(Err(e)) => return Err(format!("read failed: {e}")),
        }
    }
    let Some(status) = status else {
        return Err(if cut {
            "no response before the time limit".to_owned()
        } else {
            "connection closed without a response".to_owned()
        });
    };
    let first = first_byte.unwrap_or(sent_at);
    Ok(HttpResponse {
        status,
        bytes,
        ttfb: first.saturating_duration_since(sent_at),
        body_time: Instant::now().saturating_duration_since(first),
        cut,
    })
}

/// The decoy step: a hand-written HTTP/1.1 `GET /` over `tls`, which must
/// offer only ALPN `http/1.1`.
async fn decoy_get(
    tls: &Arc<rustls::ClientConfig>,
    host: &str,
    port: u16,
    addr: SocketAddr,
    deadline: Instant,
) -> Result<String, String> {
    let mut stream = tls_connect(tls, host, addr, deadline).await?;
    let resp = http_get(&mut stream, &host_header(host, port), "/", deadline, None).await?;
    let cut = if resp.cut {
        " (cut at the time limit)"
    } else {
        ""
    };
    Ok(format!("HTTP {}, {} bytes{cut}", resp.status, resp.bytes))
}

/// The URL step: a hand-written HTTP/1.1 `GET` over `tls`, which must offer
/// only ALPN `http/1.1`.
async fn url_download(
    opts: &DiagnoseOptions,
    tls: &Arc<rustls::ClientConfig>,
    url: &str,
    deadline: Instant,
) -> Result<String, String> {
    let url = parse_https_url(url)?;
    let addrs = resolve(&url.host, url.port, deadline).await?;
    let (_, addr) = tcp_connect_any(&addrs, deadline).await?;
    let mut stream = tls_connect(tls, &url.host, addr, deadline).await?;
    // The download window is measured on its own, after the first byte.
    let read_deadline = Instant::now() + opts.step_timeout + opts.download_window;
    let resp = http_get(
        &mut stream,
        &host_header(&url.host, url.port),
        &url.path,
        read_deadline,
        Some(opts.download_window),
    )
    .await?;
    let secs = resp.body_time.as_secs_f64().max(0.001);
    #[allow(clippy::cast_precision_loss)]
    let rate = resp.bytes as f64 / secs;
    let detail = format!(
        "HTTP {}, TTFB {}, {} bytes in {:.1} s ({})",
        resp.status,
        fmt_duration(resp.ttfb),
        resp.bytes,
        resp.body_time.as_secs_f64(),
        fmt_rate(rate)
    );
    if (200..400).contains(&resp.status) {
        Ok(detail)
    } else {
        Err(detail)
    }
}

fn fmt_rate(bytes_per_sec: f64) -> String {
    if bytes_per_sec >= 1_000_000.0 {
        format!("{:.2} MB/s", bytes_per_sec / 1_000_000.0)
    } else {
        format!("{:.1} KB/s", bytes_per_sec / 1000.0)
    }
}

/// Messages the HTTPS client received: `(server address, bytes)`.
type Inbound = Receiver<(SocketAddr, Vec<u8>)>;

/// A transport for handshake messages.
enum Link {
    Udp(UdpSocket),
    Https {
        client: Arc<HttpsClient>,
        /// The HTTPS client delivers into a std channel; a blocking task
        /// waits on it so `recv` needs no polling.
        inbound: Arc<Mutex<Inbound>>,
    },
}

enum Received {
    Message(PeerAddr, Vec<u8>),
    Timeout,
    Error(String),
}

impl Link {
    async fn send(&self, addr: PeerAddr, bytes: &[u8]) -> Result<(), String> {
        match (self, addr) {
            (Self::Udp(sock), PeerAddr::Udp(to)) => sock
                .send_to(bytes, to)
                .await
                .map(|_| ())
                .map_err(|e| format!("udp send failed: {e}")),
            (Self::Https { client, .. }, PeerAddr::Https(_)) => {
                if client.send(bytes) {
                    Ok(())
                } else {
                    Err("https connection lost".to_owned())
                }
            }
            // Never cross transports.
            _ => Ok(()),
        }
    }

    async fn recv(&mut self, until: Instant, buf: &mut [u8]) -> Received {
        match self {
            Self::Udp(sock) => match timeout_at(until, sock.recv_from(buf)).await {
                Err(_) => Received::Timeout,
                Ok(Ok((n, src))) => match buf.get(..n) {
                    Some(b) => Received::Message(PeerAddr::Udp(src), b.to_vec()),
                    None => Received::Timeout,
                },
                Ok(Err(e))
                    if e.kind() == std::io::ErrorKind::ConnectionRefused
                        || e.kind() == std::io::ErrorKind::ConnectionReset =>
                {
                    Received::Error("port unreachable (ICMP)".to_owned())
                }
                Ok(Err(e)) => Received::Error(format!("udp receive failed: {e}")),
            },
            Self::Https { inbound, .. } => {
                let wait = until.saturating_duration_since(Instant::now());
                let inbound = Arc::clone(inbound);
                let got = tokio::task::spawn_blocking(move || {
                    let rx = inbound.lock().map_err(|_| RecvTimeoutError::Disconnected)?;
                    rx.recv_timeout(wait)
                })
                .await;
                match got {
                    Ok(Ok((src, bytes))) => Received::Message(PeerAddr::Https(src), bytes),
                    Ok(Err(RecvTimeoutError::Timeout)) => Received::Timeout,
                    Ok(Err(RecvTimeoutError::Disconnected)) | Err(_) => {
                        Received::Error("https client stopped".to_owned())
                    }
                }
            }
        }
    }
}

/// Runs one handshake test to `peer` over `link`: Init, wait for a valid
/// Resp, one retry with fresh ephemerals after `opts.init_retry`.
///
/// Success means the endpoint accepted a Resp and holds a new session. The
/// confirming keepalive the endpoint asks to send is deliberately dropped:
/// this is only a probe, and the server keeps the session unconfirmed, so a
/// tunnel already running with the same key is not disturbed (`SPEC.md`
/// §4.5).
async fn handshake(
    ep: &mut Endpoint,
    clock: &Clock,
    peer: PeerAddr,
    link: &mut Link,
    opts: &DiagnoseOptions,
    deadline: Instant,
) -> Result<String, String> {
    ep.set_peer_addr(SERVER, peer);
    let started = Instant::now();
    let mut attempts = 0u32;
    let mut next_init = started;
    let mut buf = vec![0u8; 65_535];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(format!("no valid answer to {attempts} Init message(s)"));
        }
        if attempts < INIT_ATTEMPTS && now >= next_init {
            let unix_now = Clock::unix_now()?;
            let actions = ep.start_handshake_via(clock.now(), unix_now, SERVER, peer, &mut OsRng);
            for action in actions {
                if let Action::SendDatagram { addr, bytes } = action {
                    if addr == peer {
                        link.send(addr, &bytes).await?;
                    }
                }
            }
            attempts += 1;
            next_init = now + opts.init_retry;
        }
        let until = if attempts < INIT_ATTEMPTS {
            next_init.min(deadline)
        } else {
            deadline
        };
        match link.recv(until, &mut buf).await {
            Received::Message(src, bytes) => {
                let unix_now = Clock::unix_now()?;
                // The returned actions (the confirming keepalive) are not sent.
                let _ = ep.handle_datagram(clock.now(), unix_now, src, &bytes, &mut OsRng);
                let done = ep
                    .handshake_status(clock.now(), SERVER)
                    .is_some_and(|s| s.has_session && s.pending_attempts == 0);
                if done {
                    // Which handshake succeeded (`SPEC.md` §4.7.4, §12.9).
                    let version = if ep.peer_is_post_quantum(SERVER) == Some(true) {
                        "v0.2"
                    } else {
                        "v0.1"
                    };
                    return Ok(format!(
                        "session after {attempts} Init(s), {version}, {}",
                        fmt_duration(started.elapsed())
                    ));
                }
            }
            Received::Timeout => {}
            Received::Error(e) => return Err(e),
        }
    }
}

async fn udp_handshake(
    ep: &mut Endpoint,
    clock: &Clock,
    server: SocketAddr,
    opts: &DiagnoseOptions,
    deadline: Instant,
) -> Result<String, String> {
    let bind: SocketAddr = if server.is_ipv4() {
        SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([0u16; 8], 0))
    };
    let sock = UdpSocket::bind(bind)
        .await
        .map_err(|e| format!("udp bind failed: {e}"))?;
    let mut link = Link::Udp(sock);
    handshake(ep, clock, PeerAddr::Udp(server), &mut link, opts, deadline).await
}

/// The HTTPS handshake step with `target.framing`. `server_alpn` is what
/// the server picked in the TLS step; it tells which carrier the client
/// ends up on (`SPEC.md` §12.8).
#[allow(clippy::too_many_arguments)]
async fn https_handshake(
    ep: &mut Endpoint,
    clock: &Clock,
    target: &HttpsTarget,
    addr: SocketAddr,
    server_alpn: Option<&[u8]>,
    server_public: &[u8; X25519_KEY_LEN],
    opts: &DiagnoseOptions,
    deadline: Instant,
) -> Result<String, String> {
    // Framing h2 against a server without HTTP/2 would only retry until
    // the time limit: say why at once.
    let carrier = carrier(target.framing, server_alpn)?;
    let settings = HttpsClientSettings {
        host: target.host.clone(),
        port: target.port,
        late_addrs: None,
        ws_path: target
            .path
            .clone()
            .unwrap_or_else(|| ws_path(server_public)),
        // The client sets the ALPN list by the framing.
        tls: Arc::clone(&opts.tls),
        framing: target.framing,
        // The diagnostic checks reachability, not transfer speed.
        tcp_bbr: false,
        // The address the TCP and TLS steps reached: test the same server.
        addrs: vec![addr],
    };
    let (tx, inbound) = sync_channel(64);
    let client = start_client(settings, tx);
    client.set_enabled(true);
    let started = Instant::now();
    let remote = loop {
        if let Some(remote) = client.remote_addr().filter(|_| client.is_connected()) {
            break remote;
        }
        if Instant::now() >= deadline {
            client.set_enabled(false);
            return Err(format!(
                "{} not connected (wrong path or no [https] on the server?)",
                carrier.label()
            ));
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    let connected_in = started.elapsed();
    let mut link = Link::Https {
        client: Arc::clone(&client),
        inbound: Arc::new(Mutex::new(inbound)),
    };
    let result = handshake(
        ep,
        clock,
        PeerAddr::Https(remote),
        &mut link,
        opts,
        deadline,
    )
    .await;
    client.set_enabled(false);
    // Give the manager a moment to send the close frame.
    tokio::time::sleep(Duration::from_millis(20)).await;
    result.map(|d| {
        format!(
            "{} up in {}, {d}",
            carrier.label(),
            fmt_duration(connected_in)
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL_OK: Summary = Summary {
        dns: Status::Ok,
        tcp: Status::Ok,
        tls: Status::Ok,
        decoy: Status::Ok,
        udp: Status::Ok,
        https: Status::Ok,
    };

    const NO_HTTPS: Summary = Summary {
        dns: Status::Skipped,
        tcp: Status::Skipped,
        tls: Status::Skipped,
        decoy: Status::Skipped,
        udp: Status::Ok,
        https: Status::Skipped,
    };

    #[test]
    fn verdict_both_work() {
        assert_eq!(verdict(&ALL_OK), Verdict::BothWork);
    }

    #[test]
    fn verdict_udp_blocked() {
        let s = Summary {
            udp: Status::Failed,
            ..ALL_OK
        };
        assert_eq!(verdict(&s), Verdict::UdpBlocked);
    }

    #[test]
    fn verdict_https_works_without_udp_endpoint() {
        let s = Summary {
            udp: Status::Skipped,
            ..ALL_OK
        };
        assert_eq!(verdict(&s), Verdict::HttpsWorks);
    }

    #[test]
    fn verdict_udp_only() {
        let s = Summary {
            https: Status::Failed,
            ..ALL_OK
        };
        assert_eq!(verdict(&s), Verdict::UdpOnly);
        let s = Summary {
            tcp: Status::Failed,
            tls: Status::Skipped,
            decoy: Status::Skipped,
            https: Status::Skipped,
            ..ALL_OK
        };
        assert_eq!(verdict(&s), Verdict::UdpOnly);
    }

    #[test]
    fn verdict_udp_works_https_untested() {
        assert_eq!(verdict(&NO_HTTPS), Verdict::UdpWorks);
    }

    #[test]
    fn verdict_address_blocked_on_tcp_or_tls_failure() {
        let tcp = Summary {
            tcp: Status::Failed,
            tls: Status::Skipped,
            decoy: Status::Skipped,
            udp: Status::Failed,
            https: Status::Skipped,
            ..ALL_OK
        };
        assert_eq!(verdict(&tcp), Verdict::AddressBlocked);
        let tls = Summary {
            tls: Status::Failed,
            decoy: Status::Skipped,
            udp: Status::Failed,
            https: Status::Skipped,
            ..ALL_OK
        };
        assert_eq!(verdict(&tls), Verdict::AddressBlocked);
    }

    #[test]
    fn verdict_dns_failed() {
        let s = Summary {
            dns: Status::Failed,
            tcp: Status::Skipped,
            tls: Status::Skipped,
            decoy: Status::Skipped,
            udp: Status::Failed,
            https: Status::Skipped,
        };
        assert_eq!(verdict(&s), Verdict::DnsFailed);
    }

    #[test]
    fn verdict_handshake_failed_when_tls_works() {
        let s = Summary {
            udp: Status::Failed,
            https: Status::Failed,
            ..ALL_OK
        };
        assert_eq!(verdict(&s), Verdict::HandshakeFailed);
        // The decoy page failing does not change it.
        let s = Summary {
            decoy: Status::Failed,
            ..s
        };
        assert_eq!(verdict(&s), Verdict::HandshakeFailed);
    }

    #[test]
    fn verdict_untested_cases() {
        let s = Summary {
            udp: Status::Failed,
            ..NO_HTTPS
        };
        assert_eq!(verdict(&s), Verdict::UdpFailedUntested);
        let s = Summary {
            udp: Status::Skipped,
            ..NO_HTTPS
        };
        assert_eq!(verdict(&s), Verdict::NothingTested);
    }

    #[test]
    fn host_port_parsing() {
        assert_eq!(
            parse_host_port("vpn.example.com:443", 1).unwrap(),
            ("vpn.example.com".to_owned(), 443)
        );
        assert_eq!(
            parse_host_port("vpn.example.com", 443).unwrap(),
            ("vpn.example.com".to_owned(), 443)
        );
        assert_eq!(
            parse_host_port("[::1]:8443", 443).unwrap(),
            ("::1".to_owned(), 8443)
        );
        assert_eq!(
            parse_host_port("[::1]", 443).unwrap(),
            ("::1".to_owned(), 443)
        );
        for bad in [
            "", ":443", "h:0", "h:x", "h:70000", "::1", "[::1", "[::1]x", "a/b:1",
        ] {
            assert!(parse_host_port(bad, 443).is_err(), "{bad}");
        }
    }

    #[test]
    fn url_parsing() {
        let u = parse_https_url("https://example.com/f.bin?x=1#frag").unwrap();
        assert_eq!(u.host, "example.com");
        assert_eq!(u.port, 443);
        assert_eq!(u.path, "/f.bin?x=1");
        let u = parse_https_url("https://[::1]:8443").unwrap();
        assert_eq!(
            (u.host.as_str(), u.port, u.path.as_str()),
            ("::1", 8443, "/")
        );
        let u = parse_https_url("https://h?q").unwrap();
        assert_eq!(u.path, "/?q");
        assert!(parse_https_url("http://example.com/").is_err());
        assert!(parse_https_url("https://user@example.com/").is_err());
        assert!(parse_https_url("https://example.com/a b").is_err());
    }

    #[test]
    fn host_header_brackets_ipv6_and_drops_443() {
        assert_eq!(host_header("example.com", 443), "example.com");
        assert_eq!(host_header("example.com", 8443), "example.com:8443");
        assert_eq!(host_header("::1", 8443), "[::1]:8443");
    }

    #[test]
    fn ws_path_validation() {
        assert!(validate_ws_path("/x-Y_1").is_ok());
        for bad in ["", "/", "x", "/a?b", "/a b"] {
            assert!(validate_ws_path(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn framing_names_parse_and_print() {
        for f in [
            HttpsFraming::Auto,
            HttpsFraming::H2,
            HttpsFraming::WebSocket,
        ] {
            assert_eq!(parse_framing(framing_name(f)), Ok(f));
        }
        for bad in ["", "H2", "Auto", "http2", "ws", "web-socket", "h2 "] {
            assert!(parse_framing(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn carrier_follows_framing_and_server_alpn() {
        let (h2, h1) = (Some(ALPN_H2), Some(ALPN_HTTP11));
        assert_eq!(carrier(HttpsFraming::Auto, h2), Ok(Carrier::Http2));
        assert_eq!(carrier(HttpsFraming::Auto, h1), Ok(Carrier::WebSocket));
        assert_eq!(carrier(HttpsFraming::Auto, None), Ok(Carrier::WebSocket));
        assert_eq!(carrier(HttpsFraming::H2, h2), Ok(Carrier::Http2));
        assert_eq!(carrier(HttpsFraming::WebSocket, h2), Ok(Carrier::WebSocket));
        assert_eq!(carrier(HttpsFraming::WebSocket, h1), Ok(Carrier::WebSocket));
        assert_eq!(
            carrier(HttpsFraming::WebSocket, None),
            Ok(Carrier::WebSocket)
        );
    }

    #[test]
    fn negative_carrier_h2_needs_server_h2() {
        for alpn in [Some(ALPN_HTTP11), None, Some(&b"h3"[..])] {
            let err = carrier(HttpsFraming::H2, alpn).unwrap_err();
            assert!(err.contains("ALPN h2"), "{err}");
        }
    }

    #[test]
    fn with_alpn_replaces_only_the_alpn_list() {
        let base = client_tls_config_with_roots(rustls::RootCertStore::empty());
        let before = base.alpn_protocols.clone();
        let both = with_alpn(&base, &[ALPN_H2, ALPN_HTTP11]);
        assert_eq!(
            both.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
        let h1 = with_alpn(&base, &[ALPN_HTTP11]);
        assert_eq!(h1.alpn_protocols, vec![b"http/1.1".to_vec()]);
        assert_eq!(base.alpn_protocols, before);
        assert_eq!(both.enable_sni, base.enable_sni);
    }

    #[test]
    fn status_line_parsing() {
        assert_eq!(
            parse_status_line(b"HTTP/1.1 200 OK\r\n").unwrap(),
            Some(200)
        );
        assert_eq!(
            parse_status_line(b"HTTP/1.0 404 Not Found\r\nX").unwrap(),
            Some(404)
        );
        assert_eq!(parse_status_line(b"HTTP/1.1 20").unwrap(), None);
        assert!(parse_status_line(b"SSH-2.0-x\r\n").is_err());
        assert!(parse_status_line(b"HTTP/1.1 2x0 OK\r\n").is_err());
        assert!(parse_status_line(b"HTTP/1.1 099 Odd\r\n").is_err());
        assert!(parse_status_line(b"HTTP/1.1 2000 OK\r\n").is_err());
        assert_eq!(parse_status_line(b"HTTP/1.1 999\r\n").unwrap(), Some(999));
        assert!(parse_status_line(b"HTTP/1.1\r\n").is_err());
        assert!(parse_status_line(&[b'a'; MAX_HTTP_HEAD]).is_err());
    }

    #[test]
    fn status_head_is_fed_in_chunks_and_capped() {
        let mut head = Vec::new();
        assert_eq!(feed_status_head(&mut head, b"HTTP/1.1 2").unwrap(), None);
        assert_eq!(
            feed_status_head(&mut head, b"04 No Content\r\nX").unwrap(),
            Some(204)
        );
        let mut head = Vec::new();
        assert!(feed_status_head(&mut head, &[b'a'; MAX_HTTP_HEAD + 100]).is_err());
        assert_eq!(head.len(), MAX_HTTP_HEAD);
    }

    #[test]
    fn rows_format_as_a_table() {
        let row = Row {
            step: "tcp connect",
            status: Status::Failed,
            elapsed: Some(Duration::from_millis(12)),
            detail: "refused".to_owned(),
        };
        assert_eq!(
            format_row(&row),
            "tcp connect       FAIL       12 ms  refused"
        );
        assert!(table_header().starts_with("STEP "));
    }

    // ---- Loopback integration tests (no root, no external network). ----

    use crate::transport::https::{server_tls_config, start_server, HttpsServerSettings};
    use crate::transport::https_client::client_tls_config_with_roots;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// Short timers so the tests run fast.
    fn fast_opts(tls: Arc<rustls::ClientConfig>) -> DiagnoseOptions {
        DiagnoseOptions {
            step_timeout: Duration::from_secs(3),
            init_retry: Duration::from_millis(500),
            download_window: Duration::from_millis(300),
            ..DiagnoseOptions::new(tls)
        }
    }

    struct Keys {
        server: StaticKeyPair,
        client: StaticKeyPair,
    }

    fn keys() -> Keys {
        Keys {
            server: StaticKeyPair::generate(&mut OsRng),
            client: StaticKeyPair::generate(&mut OsRng),
        }
    }

    fn responder(server: StaticKeyPair, client_pub: [u8; 32]) -> Endpoint {
        let peer = PeerConfig {
            public_key: client_pub,
            psk: None,
            endpoint: None,
            keepalive_secs: None,
        };
        Endpoint::new(
            EndpointConfig::new(EndpointRole::Responder, server),
            vec![peer],
        )
    }

    // A running tunnel and both diagnostic probes share a test peer. Keep
    // their timestamps on the same timeline even if the VM corrects its clock
    // between requests. No test changes the host clock or the peer checks.
    pub(super) fn handshake_time() -> SystemTime {
        use std::sync::LazyLock;
        use std::time::Instant;

        static START: LazyLock<(SystemTime, Instant)> =
            LazyLock::new(|| (SystemTime::now(), Instant::now()));
        START.0 + START.1.elapsed()
    }

    fn unix_now() -> Tai64n {
        Clock::unix_now().unwrap()
    }

    /// Stops a background responder thread when dropped.
    struct StopOnDrop(Arc<AtomicBool>, Option<std::thread::JoinHandle<()>>);

    impl Drop for StopOnDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
            if let Some(h) = self.1.take() {
                let _ = h.join();
            }
        }
    }

    /// Datagrams an endpoint asked to send.
    type Outgoing = Vec<(PeerAddr, Vec<u8>)>;

    /// A responder `Endpoint` that the UDP and HTTPS responder threads and
    /// the test itself drive with one clock.
    #[derive(Clone)]
    struct SharedServer {
        ep: Arc<std::sync::Mutex<Endpoint>>,
        base: std::time::Instant,
    }

    impl SharedServer {
        fn new(ep: Endpoint) -> Self {
            Self {
                ep: Arc::new(std::sync::Mutex::new(ep)),
                base: std::time::Instant::now(),
            }
        }

        /// Feeds one message to the endpoint and returns its datagrams to
        /// send and the IP packets it delivered.
        fn handle(&self, src: PeerAddr, bytes: &[u8]) -> (Outgoing, Vec<Vec<u8>>) {
            let actions = self.ep.lock().unwrap().handle_datagram(
                self.base.elapsed(),
                unix_now(),
                src,
                bytes,
                &mut OsRng,
            );
            split_actions(actions)
        }
    }

    fn split_actions(actions: Vec<Action>) -> (Outgoing, Vec<Vec<u8>>) {
        let mut send = Vec::new();
        let mut delivered = Vec::new();
        for a in actions {
            match a {
                Action::SendDatagram { addr, bytes } => send.push((addr, bytes)),
                Action::DeliverIpPacket { bytes, .. } => delivered.push(bytes),
                Action::ScheduleTick { .. } => {}
            }
        }
        (send, delivered)
    }

    /// A real responder `Endpoint` answering on a loopback UDP socket.
    fn spawn_udp_responder(ep: Endpoint) -> (SocketAddr, StopOnDrop) {
        let (addr, _sock, _delivered, guard) = spawn_shared_udp_responder(&SharedServer::new(ep));
        (addr, guard)
    }

    /// Like [`spawn_udp_responder`] for a shared endpoint. Also returns a
    /// clone of the server socket and the IP packets the server delivered.
    fn spawn_shared_udp_responder(
        server: &SharedServer,
    ) -> (
        SocketAddr,
        std::net::UdpSocket,
        std::sync::mpsc::Receiver<Vec<u8>>,
        StopOnDrop,
    ) {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let addr = sock.local_addr().unwrap();
        let sock_out = sock.try_clone().unwrap();
        let (deliver_tx, deliver_rx) = std::sync::mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let server = server.clone();
        let handle = std::thread::spawn(move || {
            let mut buf = vec![0u8; 65_535];
            while !flag.load(Ordering::Relaxed) {
                let Ok((n, src)) = sock.recv_from(&mut buf) else {
                    continue;
                };
                let (send, delivered) = server.handle(PeerAddr::Udp(src), &buf[..n]);
                for (to, bytes) in send {
                    if let PeerAddr::Udp(to) = to {
                        let _ = sock.send_to(&bytes, to);
                    }
                }
                for p in delivered {
                    let _ = deliver_tx.send(p);
                }
            }
        });
        (addr, sock_out, deliver_rx, StopOnDrop(stop, Some(handle)))
    }

    /// The HTTPS transport server with a self-signed `localhost` certificate
    /// and a responder `Endpoint` answering through the hub.
    struct HttpsServer {
        port: u16,
        tls: Arc<rustls::ClientConfig>,
        _responder: StopOnDrop,
        _certs: CertDir,
    }

    struct CertDir(std::path::PathBuf);

    impl Drop for CertDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A self-signed `localhost` certificate in a temporary directory.
    struct TestCert {
        dir: CertDir,
        cert_path: std::path::PathBuf,
        key_path: std::path::PathBuf,
        /// A client configuration that trusts only this certificate.
        client_tls: Arc<rustls::ClientConfig>,
    }

    fn test_cert() -> TestCert {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        // The counter keeps parallel tests apart where the clock is coarse
        // (macOS), which otherwise made them share and overwrite one directory.
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "alpha-diagnose-{}-{nanos}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(&cert_path, ck.cert.pem()).unwrap();
        std::fs::write(&key_path, ck.signing_key.serialize_pem()).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ck.cert.der().clone()).unwrap();
        TestCert {
            dir: CertDir(dir),
            cert_path,
            key_path,
            client_tls: client_tls_config_with_roots(roots),
        }
    }

    /// The transport server with HTTP/1.1 only (`http2 = false`).
    async fn spawn_https_server(ep: Endpoint, server_pub: [u8; 32]) -> HttpsServer {
        spawn_shared_https_server(&SharedServer::new(ep), server_pub, false).await
    }

    /// The transport server with HTTP/2 on or off.
    async fn spawn_https_server_h2(ep: Endpoint, server_pub: [u8; 32], http2: bool) -> HttpsServer {
        spawn_shared_https_server(&SharedServer::new(ep), server_pub, http2).await
    }

    async fn spawn_shared_https_server(
        server: &SharedServer,
        server_pub: [u8; 32],
        http2: bool,
    ) -> HttpsServer {
        let cert = test_cert();
        let settings = HttpsServerSettings {
            listen: "127.0.0.1:0".parse().unwrap(),
            tls: server_tls_config(&cert.cert_path, &cert.key_path).unwrap(),
            ws_path: ws_path(&server_pub),
            site_dir: None,
            http2,
            tcp_bbr: false,
        };
        let (tx, rx) = sync_channel::<(SocketAddr, Vec<u8>)>(64);
        let hub = start_server(settings, tx).await.unwrap();
        let port = hub.local_addr().port();

        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let server = server.clone();
        let handle = std::thread::spawn(move || {
            while !flag.load(Ordering::Relaxed) {
                let Ok((remote, bytes)) = rx.recv_timeout(Duration::from_millis(20)) else {
                    continue;
                };
                let (send, _delivered) = server.handle(PeerAddr::Https(remote), &bytes);
                for (to, bytes) in send {
                    if let PeerAddr::Https(to) = to {
                        let _ = hub.send(to, &bytes);
                    }
                }
            }
        });

        HttpsServer {
            port,
            tls: cert.client_tls,
            _responder: StopOnDrop(stop, Some(handle)),
            _certs: cert.dir,
        }
    }

    fn target(
        client: StaticKeyPair,
        server_pub: [u8; 32],
        udp: Option<SocketAddr>,
    ) -> DiagnoseTarget {
        DiagnoseTarget {
            local_static: client,
            server_public: server_pub,
            psk: None,
            udp_endpoint: udp,
            local_pq: None,
            server_pq: None,
        }
    }

    async fn run_collect(t: DiagnoseTarget, opts: &DiagnoseOptions) -> Report {
        let mut printed = Vec::new();
        let report = run(t, opts, &mut |row| printed.push(format_row(row))).await;
        assert_eq!(printed.len(), report.rows.len());
        for line in &printed {
            println!("{line}");
        }
        println!("Verdict: {}", report.verdict().message());
        report
    }

    #[tokio::test]
    async fn tcp_connect_tries_next_address_when_first_hangs() {
        // 192.0.2.1 (TEST-NET-1) is never routed: the attempt either hangs
        // or, in a sandbox without a route, fails at once. Either way the
        // second address must get its turn.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good = listener.local_addr().unwrap();
        let dead: SocketAddr = "192.0.2.1:9".parse().unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let (_, addr) = tcp_connect_any(&[dead, good], deadline).await.unwrap();
        assert_eq!(addr, good);
    }

    #[tokio::test]
    async fn negative_tcp_connect_reports_last_failure_within_deadline() {
        let dead: SocketAddr = "192.0.2.1:9".parse().unwrap();
        let deadline = Instant::now() + Duration::from_millis(300);
        let err = tcp_connect_any(&[dead, dead], deadline).await.unwrap_err();
        assert!(err.starts_with("192.0.2.1:9"), "{err}");
        assert!(Instant::now() < deadline + Duration::from_millis(200));
    }

    #[tokio::test]
    async fn udp_handshake_against_loopback_responder() {
        let k = keys();
        let server_pub = k.server.public_bytes();
        let (addr, _guard) = spawn_udp_responder(responder(k.server, k.client.public_bytes()));
        let tls = client_tls_config_with_roots(rustls::RootCertStore::empty());
        let report = run_collect(target(k.client, server_pub, Some(addr)), &fast_opts(tls)).await;
        assert_eq!(report.summary.udp, Status::Ok);
        assert_eq!(report.verdict(), Verdict::UdpWorks);
        assert!(report.success());
        assert!(report
            .rows
            .iter()
            .any(|r| r.step == "udp handshake" && r.detail.contains("v0.1")));
    }

    /// ML-KEM keys of a client and a server.
    struct PqKeys {
        client: PqStaticKeyPair,
        server: PqStaticKeyPair,
    }

    fn pq_keys() -> PqKeys {
        PqKeys {
            client: PqStaticKeyPair::generate(&mut OsRng).0,
            server: PqStaticKeyPair::generate(&mut OsRng).0,
        }
    }

    /// A post-quantum responder: its own ML-KEM key and, if given, the
    /// client's ML-KEM public key.
    fn pq_responder(
        server: StaticKeyPair,
        server_pq: PqStaticKeyPair,
        client_pub: [u8; 32],
        client_pq: Option<PqPublicKey>,
    ) -> Endpoint {
        let peer = PeerConfig {
            public_key: client_pub,
            psk: None,
            endpoint: None,
            keepalive_secs: None,
        };
        let mut cfg = EndpointConfig::new(EndpointRole::Responder, server);
        cfg.local_pq = Some(server_pq);
        let mut ep = Endpoint::new(cfg, vec![peer]);
        ep.set_peer_pq_public_key(PeerId(0), client_pq);
        ep
    }

    fn pq_target(
        client: StaticKeyPair,
        client_pq: PqStaticKeyPair,
        server_pub: [u8; 32],
        server_pq: PqPublicKey,
        udp: Option<SocketAddr>,
    ) -> DiagnoseTarget {
        DiagnoseTarget {
            local_pq: Some(client_pq),
            server_pq: Some(server_pq),
            ..target(client, server_pub, udp)
        }
    }

    /// v0.2 handshakes over UDP and over HTTPS, on the HTTP/2 stream and on
    /// the WebSocket (`SPEC.md` §4.7.4, §12.8).
    #[tokio::test]
    async fn pq_handshakes_over_udp_and_https() {
        for (framing, carried) in [
            (HttpsFraming::H2, "HTTP/2 stream"),
            (HttpsFraming::WebSocket, "WebSocket"),
        ] {
            pq_handshakes_with(framing, carried).await;
        }
    }

    async fn pq_handshakes_with(framing: HttpsFraming, carried: &str) {
        let k = keys();
        let pq = pq_keys();
        let client_pub = k.client.public_bytes();
        let client_pq_pub = pq.client.public_key().clone();
        // One server identity behind both responders (as in the full test).
        let mut secret = [0u8; 32];
        rand_core::RngCore::fill_bytes(&mut OsRng, &mut secret);
        let server_pub = StaticKeyPair::from_secret_bytes(secret).public_bytes();
        let mut pq_secret = [0u8; 64];
        rand_core::RngCore::fill_bytes(&mut OsRng, &mut pq_secret);
        let server_pq = || PqStaticKeyPair::from_seed(&alpha_core::PqSeed::from_bytes(pq_secret));
        let server_pq_pub_shared = server_pq().public_key().clone();
        let (udp_addr, _udp) = spawn_udp_responder(pq_responder(
            StaticKeyPair::from_secret_bytes(secret),
            server_pq(),
            client_pub,
            Some(client_pq_pub.clone()),
        ));
        let srv = spawn_https_server_h2(
            pq_responder(
                StaticKeyPair::from_secret_bytes(secret),
                server_pq(),
                client_pub,
                Some(client_pq_pub),
            ),
            server_pub,
            true,
        )
        .await;
        let mut opts = fast_opts(Arc::clone(&srv.tls));
        opts.https = https_target(srv.port, framing);
        let t = pq_target(
            k.client,
            pq.client,
            server_pub,
            server_pq_pub_shared,
            Some(udp_addr),
        );
        let report = run_collect(t, &opts).await;
        assert_eq!(report.summary.udp, Status::Ok, "{:?}", report.rows);
        assert_eq!(report.summary.https, Status::Ok, "{:?}", report.rows);
        for step in ["udp handshake", "https handshake"] {
            assert!(report
                .rows
                .iter()
                .any(|r| r.step == step && r.detail.contains("v0.2")));
        }
        let detail = &row(&report, "https handshake").detail;
        assert!(
            detail.starts_with(&format!("{carried} up in ")),
            "{framing:?}: {detail}"
        );
    }

    #[tokio::test]
    async fn negative_pq_key_on_client_only_fails_handshake() {
        // The server has its own ML-KEM key but not the client's: it drops
        // the client's Init2 (`SPEC.md` §4.7.4) and diagnose reports it.
        let k = keys();
        let pq = pq_keys();
        let server_pub = k.server.public_bytes();
        let server_pq_pub = pq.server.public_key().clone();
        let (addr, _guard) = spawn_udp_responder(pq_responder(
            k.server,
            pq.server,
            k.client.public_bytes(),
            None,
        ));
        let tls = client_tls_config_with_roots(rustls::RootCertStore::empty());
        let opts = DiagnoseOptions {
            step_timeout: Duration::from_millis(400),
            init_retry: Duration::from_millis(150),
            ..fast_opts(tls)
        };
        let t = pq_target(k.client, pq.client, server_pub, server_pq_pub, Some(addr));
        let report = run_collect(t, &opts).await;
        assert_eq!(report.summary.udp, Status::Failed);
        assert!(!report.success());
    }

    #[tokio::test]
    async fn udp_handshake_with_wrong_server_key_fails() {
        let k = keys();
        let other = StaticKeyPair::generate(&mut OsRng).public_bytes();
        let (addr, _guard) = spawn_udp_responder(responder(k.server, k.client.public_bytes()));
        let tls = client_tls_config_with_roots(rustls::RootCertStore::empty());
        let opts = DiagnoseOptions {
            step_timeout: Duration::from_millis(400),
            init_retry: Duration::from_millis(150),
            ..fast_opts(tls)
        };
        let report = run_collect(target(k.client, other, Some(addr)), &opts).await;
        assert_eq!(report.summary.udp, Status::Failed);
        assert_eq!(report.verdict(), Verdict::UdpFailedUntested);
        assert!(!report.success());
        assert!(report.rows.iter().any(|r| r.detail.contains("2 Init")));
    }

    #[tokio::test]
    async fn full_https_path_against_transport_server() {
        let client = StaticKeyPair::generate(&mut OsRng);
        let client_pub = client.public_bytes();
        // The UDP and HTTPS responders share one server identity: both key
        // pairs are built from the same random secret.
        let mut secret = [0u8; 32];
        rand_core::RngCore::fill_bytes(&mut OsRng, &mut secret);
        let server_a = StaticKeyPair::from_secret_bytes(secret);
        let server_b = StaticKeyPair::from_secret_bytes(secret);
        let server_pub_fixed = server_a.public_bytes();
        let (udp_addr, _udp) = spawn_udp_responder(responder(server_a, client_pub));
        let srv = spawn_https_server(responder(server_b, client_pub), server_pub_fixed).await;

        let mut opts = fast_opts(Arc::clone(&srv.tls));
        opts.https = Some(HttpsTarget {
            host: "localhost".to_owned(),
            port: srv.port,
            path: None,
            framing: HttpsFraming::Auto,
        });
        opts.url = Some(format!("https://localhost:{}/", srv.port));
        let report = run_collect(target(client, server_pub_fixed, Some(udp_addr)), &opts).await;
        let s = report.summary;
        assert_eq!(
            (s.dns, s.tcp, s.tls, s.decoy, s.udp, s.https),
            (
                Status::Ok,
                Status::Ok,
                Status::Ok,
                Status::Ok,
                Status::Ok,
                Status::Ok
            ),
            "{:?}",
            report.rows
        );
        assert_eq!(report.verdict(), Verdict::BothWork);
        assert!(report.success());
        let url = report
            .rows
            .iter()
            .find(|r| r.step == "url download")
            .unwrap();
        assert_eq!(url.status, Status::Ok, "{}", url.detail);
        let tls_row = report
            .rows
            .iter()
            .find(|r| r.step == "tls handshake")
            .unwrap();
        assert_eq!(tls_row.detail, "TLS 1.3, ALPN http/1.1");

        // The secret path never shows up in the output.
        let secret = ws_path(&server_pub_fixed);
        for row in &report.rows {
            assert!(!row.detail.contains(secret.trim_start_matches('/')));
        }
        // `auto` against a server without HTTP/2 runs on the WebSocket.
        let https_row = row(&report, "https handshake");
        assert!(
            https_row.detail.starts_with("WebSocket up in ")
                && https_row.detail.ends_with("framing auto, path (derived)"),
            "{}",
            https_row.detail
        );
    }

    fn row<'a>(report: &'a Report, step: &str) -> &'a Row {
        report.rows.iter().find(|r| r.step == step).unwrap()
    }

    fn https_target(port: u16, framing: HttpsFraming) -> Option<HttpsTarget> {
        Some(HttpsTarget {
            host: "localhost".to_owned(),
            port,
            path: None,
            framing,
        })
    }

    /// Framing `websocket` and `auto` against a server without HTTP/2: the
    /// TLS step sees ALPN `http/1.1` and both handshakes use the WebSocket.
    #[tokio::test]
    async fn websocket_carries_auto_and_websocket_framing_without_http2() {
        let mut secret = [0u8; 32];
        rand_core::RngCore::fill_bytes(&mut OsRng, &mut secret);
        let client_pub = StaticKeyPair::from_secret_bytes(secret).public_bytes();
        let server = StaticKeyPair::generate(&mut OsRng);
        let server_pub = server.public_bytes();
        let srv = spawn_https_server(responder(server, client_pub), server_pub).await;
        for framing in [HttpsFraming::WebSocket, HttpsFraming::Auto] {
            let mut opts = fast_opts(Arc::clone(&srv.tls));
            opts.https = https_target(srv.port, framing);
            let client = StaticKeyPair::from_secret_bytes(secret);
            let report = run_collect(target(client, server_pub, None), &opts).await;
            assert_eq!(
                row(&report, "tls handshake").detail,
                "TLS 1.3, ALPN http/1.1"
            );
            assert_eq!(report.summary.https, Status::Ok, "{:?}", report.rows);
            let detail = &row(&report, "https handshake").detail;
            let name = framing_name(framing);
            assert!(
                detail.starts_with("WebSocket up in ")
                    && detail.ends_with(&format!("framing {name}, path (derived)")),
                "{detail}"
            );
            assert_eq!(report.verdict(), Verdict::HttpsWorks);
        }
    }

    /// Framing `h2` against a server without HTTP/2 fails at once with the
    /// reason, instead of retrying until the time limit.
    #[tokio::test]
    async fn negative_h2_framing_without_server_http2_fails_fast() {
        let k = keys();
        let server_pub = k.server.public_bytes();
        let srv =
            spawn_https_server(responder(k.server, k.client.public_bytes()), server_pub).await;
        let mut opts = fast_opts(Arc::clone(&srv.tls));
        opts.step_timeout = Duration::from_secs(5);
        opts.https = https_target(srv.port, HttpsFraming::H2);
        let report = run_collect(target(k.client, server_pub, None), &opts).await;
        assert_eq!(
            row(&report, "tls handshake").detail,
            "TLS 1.3, ALPN http/1.1"
        );
        assert_eq!(report.summary.decoy, Status::Ok);
        let https = row(&report, "https handshake");
        assert_eq!(https.status, Status::Failed);
        assert!(
            https.detail.contains("did not pick ALPN h2") && https.detail.contains("framing h2"),
            "{}",
            https.detail
        );
        assert!(https.elapsed.unwrap() < Duration::from_secs(1));
        assert_eq!(report.verdict(), Verdict::HandshakeFailed);
    }

    /// A TLS server preferring ALPN `h2` over `http/1.1` that answers every
    /// HTTP/1.1 request with `200` and closes `h2` connections at once.
    struct AlpnServer {
        port: u16,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for AlpnServer {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    async fn spawn_alpn_server(cert: &TestCert) -> AlpnServer {
        let base = server_tls_config(&cert.cert_path, &cert.key_path).unwrap();
        let mut config = rustls::ServerConfig::clone(&base);
        // rustls picks by the server's order: `h2` whenever offered.
        config.alpn_protocols = vec![ALPN_H2.to_vec(), ALPN_HTTP11.to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    if tls.get_ref().1.alpn_protocol() == Some(ALPN_H2) {
                        return;
                    }
                    let mut head = Vec::new();
                    let mut buf = [0u8; 1024];
                    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                        match tls.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => head.extend_from_slice(&buf[..n]),
                        }
                    }
                    let _ = tls
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                    let _ = tls.shutdown().await;
                });
            }
        });
        AlpnServer { port, task }
    }

    /// The TLS step offers `h2, http/1.1` and reports `h2`; the decoy and
    /// URL steps write HTTP/1.1 and so offer only `http/1.1`: against a
    /// server that prefers `h2` they would otherwise get no answer.
    #[tokio::test]
    async fn tls_step_offers_h2_and_http11_steps_offer_only_http11() {
        let cert = test_cert();
        let srv = spawn_alpn_server(&cert).await;
        let k = keys();
        let mut opts = fast_opts(Arc::clone(&cert.client_tls));
        opts.step_timeout = Duration::from_millis(800);
        opts.https = https_target(srv.port, HttpsFraming::Auto);
        opts.url = Some(format!("https://localhost:{}/file", srv.port));
        let report = run_collect(target(k.client, k.server.public_bytes(), None), &opts).await;
        assert_eq!(row(&report, "tls handshake").detail, "TLS 1.3, ALPN h2");
        let decoy = row(&report, "decoy GET /");
        assert_eq!(decoy.status, Status::Ok, "{}", decoy.detail);
        assert!(decoy.detail.starts_with("HTTP 200"), "{}", decoy.detail);
        let url = row(&report, "url download");
        assert_eq!(url.status, Status::Ok, "{}", url.detail);
        // `auto` against a server that picked `h2` expects the HTTP/2
        // stream; this server has no tunnel, so the step fails.
        let https = row(&report, "https handshake");
        assert_eq!(https.status, Status::Failed);
        assert!(
            https.detail.starts_with("HTTP/2 stream not connected"),
            "{}",
            https.detail
        );
        assert_eq!(report.verdict(), Verdict::HandshakeFailed);
    }

    /// A server with HTTP/2 on: the TLS step reports `h2`, the decoy page
    /// still answers HTTP/1.1, `auto` and `h2` run on the HTTP/2 stream and
    /// `websocket` on the WebSocket (`SPEC.md` §12.8).
    #[tokio::test]
    async fn http2_server_carries_each_framing() {
        let mut secret = [0u8; 32];
        rand_core::RngCore::fill_bytes(&mut OsRng, &mut secret);
        let client_pub = StaticKeyPair::from_secret_bytes(secret).public_bytes();
        let server = StaticKeyPair::generate(&mut OsRng);
        let server_pub = server.public_bytes();
        let srv = spawn_https_server_h2(responder(server, client_pub), server_pub, true).await;
        for (framing, carried) in [
            (HttpsFraming::Auto, "HTTP/2 stream"),
            (HttpsFraming::H2, "HTTP/2 stream"),
            (HttpsFraming::WebSocket, "WebSocket"),
        ] {
            let mut opts = fast_opts(Arc::clone(&srv.tls));
            opts.https = https_target(srv.port, framing);
            let client = StaticKeyPair::from_secret_bytes(secret);
            let report = run_collect(target(client, server_pub, None), &opts).await;
            assert_eq!(row(&report, "tls handshake").detail, "TLS 1.3, ALPN h2");
            assert_eq!(report.summary.decoy, Status::Ok, "{:?}", report.rows);
            assert_eq!(report.summary.https, Status::Ok, "{:?}", report.rows);
            let detail = &row(&report, "https handshake").detail;
            assert!(
                detail.starts_with(&format!("{carried} up in ")),
                "{framing:?}: {detail}"
            );
            assert_eq!(report.verdict(), Verdict::HttpsWorks);
            // The secret path never shows up in the output.
            let secret_path = ws_path(&server_pub);
            for r in &report.rows {
                assert!(!r.detail.contains(secret_path.trim_start_matches('/')));
            }
        }
    }

    #[tokio::test]
    async fn udp_blocked_but_https_works() {
        let k = keys();
        let server_pub = k.server.public_bytes();
        let srv =
            spawn_https_server(responder(k.server, k.client.public_bytes()), server_pub).await;
        // Nothing answers on this UDP port.
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut opts = fast_opts(Arc::clone(&srv.tls));
        opts.step_timeout = Duration::from_millis(1500);
        opts.https = Some(HttpsTarget {
            host: "localhost".to_owned(),
            port: srv.port,
            path: None,
            framing: HttpsFraming::Auto,
        });
        let udp = silent.local_addr().unwrap();
        let report = run_collect(target(k.client, server_pub, Some(udp)), &opts).await;
        assert_eq!(report.summary.udp, Status::Failed);
        assert_eq!(report.summary.https, Status::Ok);
        assert_eq!(report.verdict(), Verdict::UdpBlocked);
        assert!(report.success());
    }

    #[tokio::test]
    async fn wrong_custom_path_reports_handshake_failure() {
        let k = keys();
        let server_pub = k.server.public_bytes();
        let srv =
            spawn_https_server(responder(k.server, k.client.public_bytes()), server_pub).await;
        let mut opts = fast_opts(Arc::clone(&srv.tls));
        opts.step_timeout = Duration::from_millis(800);
        opts.https = Some(HttpsTarget {
            host: "localhost".to_owned(),
            port: srv.port,
            path: Some("/not-the-secret".to_owned()),
            framing: HttpsFraming::Auto,
        });
        let report = run_collect(target(k.client, server_pub, None), &opts).await;
        assert_eq!(report.summary.tls, Status::Ok);
        assert_eq!(report.summary.decoy, Status::Ok);
        assert_eq!(report.summary.https, Status::Failed);
        assert_eq!(report.verdict(), Verdict::HandshakeFailed);
        assert!(!report.success());
        let row = report
            .rows
            .iter()
            .find(|r| r.step == "https handshake")
            .unwrap();
        assert!(row.detail.contains("(custom)") && !row.detail.contains("not-the-secret"));
    }

    #[tokio::test]
    async fn closed_port_yields_address_blocked() {
        // A port that was just free: connecting to it is refused.
        let closed = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap()
        };
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let k = keys();
        let tls = client_tls_config_with_roots(rustls::RootCertStore::empty());
        let mut opts = fast_opts(tls);
        opts.step_timeout = Duration::from_millis(400);
        opts.init_retry = Duration::from_millis(150);
        opts.https = Some(HttpsTarget {
            host: "127.0.0.1".to_owned(),
            port: closed.port(),
            path: None,
            framing: HttpsFraming::Auto,
        });
        let udp = silent.local_addr().unwrap();
        let report = run_collect(target(k.client, k.server.public_bytes(), Some(udp)), &opts).await;
        let s = report.summary;
        assert_eq!((s.dns, s.tcp), (Status::Ok, Status::Failed));
        assert_eq!(
            (s.tls, s.decoy, s.https),
            (Status::Skipped, Status::Skipped, Status::Skipped)
        );
        assert_eq!(s.udp, Status::Failed);
        assert_eq!(report.verdict(), Verdict::AddressBlocked);
        assert!(!report.success());
    }

    /// A running tunnel client: an initiator `Endpoint` on its own loopback
    /// UDP socket, driven by hand.
    struct TunnelClient {
        ep: Endpoint,
        sock: std::net::UdpSocket,
        base: std::time::Instant,
    }

    impl TunnelClient {
        fn new(local: StaticKeyPair, server_pub: [u8; 32], server: SocketAddr) -> Self {
            let peer = PeerConfig {
                public_key: server_pub,
                psk: None,
                endpoint: Some(PeerAddr::Udp(server)),
                keepalive_secs: None,
            };
            let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            sock.set_read_timeout(Some(Duration::from_millis(20)))
                .unwrap();
            Self {
                ep: Endpoint::new(
                    EndpointConfig::new(EndpointRole::Initiator, local),
                    vec![peer],
                ),
                sock,
                base: std::time::Instant::now(),
            }
        }

        fn addr(&self) -> PeerAddr {
            PeerAddr::Udp(self.sock.local_addr().unwrap())
        }

        fn transmit(&self, send: Outgoing) {
            for (to, bytes) in send {
                if let PeerAddr::Udp(to) = to {
                    self.sock.send_to(&bytes, to).unwrap();
                }
            }
        }

        /// Encrypts (or queues behind a handshake) and sends one IP packet.
        fn send_ip(&mut self, packet: &[u8]) -> usize {
            let actions =
                self.ep
                    .send_ip_packet(self.base.elapsed(), unix_now(), SERVER, packet, &mut OsRng);
            let (send, _) = split_actions(actions);
            let n = send.len();
            self.transmit(send);
            n
        }

        /// Handles datagrams from the server until `done` returns true for
        /// the IP packets delivered so far, sending what the endpoint asks.
        fn pump(&mut self, mut done: impl FnMut(&[Vec<u8>]) -> bool) -> Vec<Vec<u8>> {
            let mut buf = vec![0u8; 65_535];
            let mut delivered = Vec::new();
            let until = std::time::Instant::now() + Duration::from_secs(3);
            while !done(&delivered) {
                assert!(std::time::Instant::now() < until, "server went silent");
                let Ok((n, src)) = self.sock.recv_from(&mut buf) else {
                    continue;
                };
                let actions = self.ep.handle_datagram(
                    self.base.elapsed(),
                    unix_now(),
                    PeerAddr::Udp(src),
                    &buf[..n],
                    &mut OsRng,
                );
                let (send, got) = split_actions(actions);
                self.transmit(send);
                delivered.extend(got);
            }
            delivered
        }
    }

    /// Sends one IP packet from the server to the client through the
    /// server's confirmed session and returns where the endpoint sent it.
    fn server_send(server: &SharedServer, sock: &std::net::UdpSocket, packet: &[u8]) -> PeerAddr {
        let actions = server.ep.lock().unwrap().send_ip_packet(
            server.base.elapsed(),
            unix_now(),
            PeerId(0),
            packet,
            &mut OsRng,
        );
        let (send, _) = split_actions(actions);
        assert_eq!(send.len(), 1, "server has no confirmed session to send on");
        let (to, bytes) = send.into_iter().next().unwrap();
        if let PeerAddr::Udp(addr) = to {
            sock.send_to(&bytes, addr).unwrap();
        }
        to
    }

    fn expect_delivered(rx: &std::sync::mpsc::Receiver<Vec<u8>>, want: &[u8]) {
        let got = rx
            .recv_timeout(Duration::from_secs(3))
            .expect("server delivered nothing");
        assert_eq!(got, want);
    }

    /// `SPEC.md` §4.5: the server keeps the diagnose session unconfirmed
    /// (diagnose never sends the confirming keepalive), so a tunnel already
    /// running with the same client static key keeps its session and its
    /// address on the server.
    #[tokio::test]
    async fn diagnose_does_not_disturb_running_tunnel_with_same_key() {
        let mut client_secret = [0u8; 32];
        rand_core::RngCore::fill_bytes(&mut OsRng, &mut client_secret);
        let tunnel_key = StaticKeyPair::from_secret_bytes(client_secret);
        let diagnose_key = StaticKeyPair::from_secret_bytes(client_secret);
        let server_key = StaticKeyPair::generate(&mut OsRng);
        let server_pub = server_key.public_bytes();

        let server = SharedServer::new(responder(server_key, tunnel_key.public_bytes()));
        let (udp_addr, server_sock, delivered, _udp) = spawn_shared_udp_responder(&server);
        let srv = spawn_shared_https_server(&server, server_pub, false).await;

        // A working tunnel: handshake, then data both ways.
        let mut tunnel = TunnelClient::new(tunnel_key, server_pub, udp_addr);
        tunnel.send_ip(b"c2s before");
        expect_delivered_while_pumping(&mut tunnel, &delivered, b"c2s before");
        assert_eq!(
            server_send(&server, &server_sock, b"s2c before"),
            tunnel.addr()
        );
        assert_eq!(tunnel.pump(|d| !d.is_empty()), vec![b"s2c before".to_vec()]);
        let tunnel_addr = tunnel.addr();
        assert_eq!(
            server.ep.lock().unwrap().peer_addr(PeerId(0)),
            Some(tunnel_addr)
        );

        // Diagnose with the same client key, over UDP and over HTTPS.
        let mut opts = fast_opts(Arc::clone(&srv.tls));
        opts.https = Some(HttpsTarget {
            host: "localhost".to_owned(),
            port: srv.port,
            path: None,
            framing: HttpsFraming::Auto,
        });
        let report = run_collect(target(diagnose_key, server_pub, Some(udp_addr)), &opts).await;
        assert_eq!(
            (report.summary.udp, report.summary.https),
            (Status::Ok, Status::Ok),
            "{:?}",
            report.rows
        );

        // The server still sends to the tunnel's socket, not to diagnose's.
        assert_eq!(
            server.ep.lock().unwrap().peer_addr(PeerId(0)),
            Some(tunnel_addr)
        );

        // The old session still carries data both ways, with no new
        // handshake: the client sends exactly one data packet.
        assert_eq!(tunnel.send_ip(b"c2s after"), 1);
        expect_delivered(&delivered, b"c2s after");
        assert_eq!(
            server_send(&server, &server_sock, b"s2c after"),
            tunnel_addr
        );
        assert_eq!(tunnel.pump(|d| !d.is_empty()), vec![b"s2c after".to_vec()]);
        assert_eq!(
            server.ep.lock().unwrap().peer_addr(PeerId(0)),
            Some(tunnel_addr)
        );
    }

    /// Pumps the tunnel client until the server delivers `want`.
    fn expect_delivered_while_pumping(
        tunnel: &mut TunnelClient,
        rx: &std::sync::mpsc::Receiver<Vec<u8>>,
        want: &[u8],
    ) {
        let mut got = None;
        tunnel.pump(|_| {
            got = got.take().or_else(|| rx.try_recv().ok());
            got.is_some()
        });
        assert_eq!(got.as_deref(), Some(want));
    }
}
