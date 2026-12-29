//! HTTPS transport, client side (`SPEC.md` §12).
//!
//! Stack: TCP -> TLS 1.3 (`rustls`, ring provider, `webpki-roots`) -> by
//! ALPN and the `https_framing` setting either HTTP/2 with one tunnel stream
//! (`POST` on the secret path, bodies of records, `SPEC.md` §12.4.2) or
//! HTTP/1.1 Upgrade to a WebSocket on the secret path (§12.4.1) -> messages.
//!
//! Like the server module, this one only moves opaque message bytes. The
//! connection manager keeps one connection to the server up while enabled and
//! reconnects with exponential backoff after any error; every message
//! received goes to the `inbound` channel together with the server's address,
//! and the caller sends through [`HttpsClient::send`].

use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Duration;

use alpha_core::constants::{MAX_WS_MESSAGE, WS_SEND_QUEUE};
use bytes::Buf as _;
use futures_util::StreamExt as _;
use http_body_util::BodyExt as _;
use hyper::body::Incoming;
use hyper::client::conn::http2::SendRequest;
use hyper::{header, Method, Request, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::CertificateError;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch, Notify};
use tokio::time::Instant;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use tokio_tungstenite::WebSocketStream;

use super::https::{ring_provider, HttpsError};
use super::records::{send_pending, BatchEncoder, BodyChunk, ChannelBody, RecordDecoder};
use crate::journal::{CertificateIssue, Event, HttpsFailure, HttpsLoss, TunnelJournal};

/// Time limit for one TCP connect attempt to one resolved address.
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Time limit for a whole connection attempt: DNS, TCP, TLS and the
/// WebSocket handshake.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// First pause before reconnecting; doubled after every failure.
const BACKOFF_MIN: Duration = Duration::from_secs(1);

/// Largest pause before reconnecting.
const BACKOFF_MAX: Duration = Duration::from_secs(30);

/// A connection that lived at least this long resets the backoff.
const STABLE_AFTER: Duration = Duration::from_secs(30);

/// Limit on sending one message. A send that stalls this long (the TCP send
/// buffer stays full) ends the connection, so the client reconnects instead
/// of hanging.
const SEND_STALL_TIMEOUT: Duration = Duration::from_secs(15);

/// Limit on the closing handshake when the client is disabled.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);

/// HTTP/2 receive window of the tunnel stream
/// (`SETTINGS_INITIAL_WINDOW_SIZE`). It caps the download speed at about
/// window / RTT, so it must not be smaller than what TCP itself allows
/// (`SPEC.md` §12.4.2). 16 MiB keeps the stream as fast as the WebSocket at
/// 50 and 100 ms RTT, where 4 MiB was 15% slower (`docs/benchmarks.md`).
/// The session reads the body as soon as it arrives, so the window is
/// rarely filled.
const H2_STREAM_WINDOW: u32 = 16 * 1024 * 1024;

/// HTTP/2 receive window of the whole connection: twice the stream window.
const H2_CONN_WINDOW: u32 = 2 * H2_STREAM_WINDOW;

/// ALPN protocol id of HTTP/2.
const ALPN_H2: &[u8] = b"h2";

/// ALPN protocol id of HTTP/1.1.
const ALPN_HTTP11: &[u8] = b"http/1.1";

/// `content-type` of both bodies of the tunnel stream (`SPEC.md` §12.4.2).
const TUNNEL_CONTENT_TYPE: &str = "application/octet-stream";

type Ws = WebSocketStream<TlsStream<super::Stream>>;

/// Builds the client TLS configuration (`SPEC.md` §12.2): `rustls` with the
/// ring provider, TLS 1.3 only, the `webpki-roots` trust anchors, ALPN
/// `["http/1.1"]` and normal certificate and name verification.
/// [`start_client`] replaces the ALPN list according to
/// [`HttpsClientSettings::framing`].
pub fn client_tls_config() -> Arc<rustls::ClientConfig> {
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    client_tls_config_with_roots(roots)
}

/// [`client_tls_config`] that also trusts the certificates of a PEM file
/// (the `https_ca_file` setting of `[[peer]]`): an own CA or a test
/// certificate. The `webpki-roots` anchors stay trusted, and the certificate
/// and name are verified as usual; only the set of roots grows.
///
/// # Errors
///
/// Returns an error if the file cannot be read, holds no `CERTIFICATE`
/// section, or a certificate is not a usable trust anchor.
pub fn client_tls_config_with_ca_file(
    ca_pem: &Path,
) -> Result<Arc<rustls::ClientConfig>, HttpsError> {
    let bad = || HttpsError::Certificate {
        path: ca_pem.to_path_buf(),
    };
    let certs = CertificateDer::pem_file_iter(ca_pem)
        .map_err(|_| bad())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| bad())?;
    if certs.is_empty() {
        return Err(HttpsError::NoCertificates {
            path: ca_pem.to_path_buf(),
        });
    }
    let mut roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    for cert in certs {
        roots.add(cert).map_err(|_| bad())?;
    }
    Ok(client_tls_config_with_roots(roots))
}

/// [`client_tls_config`] trusting only the supplied anchors. The relay uses
/// this for its private CA without adding public roots (SPEC §12.2).
pub fn client_tls_config_with_roots(roots: rustls::RootCertStore) -> Arc<rustls::ClientConfig> {
    // SPEC §12.2: the client offers only TLS 1.3.
    // The ring provider always supports TLS 1.3, so this cannot fail; the
    // input is a compile-time constant, not network data.
    #[allow(clippy::expect_used)]
    let builder = rustls::ClientConfig::builder_with_provider(ring_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("ring provider supports TLS 1.3");
    let mut config = builder.with_root_certificates(roots).with_no_client_auth();
    // SPEC §12.2: `start_client` sets the list for the framing in use.
    config.alpn_protocols = vec![ALPN_HTTP11.to_vec()];
    Arc::new(config)
}

/// ALPN list the client offers for `framing` (`SPEC.md` §12.2): `h2,
/// http/1.1` like a browser for `Auto` and `H2`, `http/1.1` alone for
/// `WebSocket`.
fn client_alpn(framing: HttpsFraming) -> Vec<Vec<u8>> {
    match framing {
        HttpsFraming::Auto | HttpsFraming::H2 => vec![ALPN_H2.to_vec(), ALPN_HTTP11.to_vec()],
        HttpsFraming::WebSocket => vec![ALPN_HTTP11.to_vec()],
    }
}

/// How protocol messages are framed inside TLS (`SPEC.md` §12.2, §12.4,
/// §12.8): the `https_framing` setting of `[[peer]]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HttpsFraming {
    /// Offer ALPN `h2, http/1.1` like a browser; use the HTTP/2 stream if
    /// the server picks `h2`, the WebSocket if it picks `http/1.1`.
    #[default]
    Auto,
    /// Offer ALPN `h2, http/1.1`; require the server to pick `h2`.
    H2,
    /// Offer only ALPN `http/1.1` and use the WebSocket (servers before
    /// SPEC 0.1.5 and networks where HTTP/2 misbehaves).
    WebSocket,
}

/// Settings of the HTTPS transport client.
#[derive(Clone)]
pub struct HttpsClientSettings {
    /// Server domain: TLS SNI, certificate name and HTTP Host. A bare IP
    /// address is accepted too (then the certificate must name that IP).
    pub host: String,
    /// Server TCP port (usually 443).
    pub port: u16,
    /// Addresses to connect to instead of resolving `host` on every
    /// connection. The Linux client resolves the name once at start and
    /// routes exactly these addresses around a full tunnel; a later DNS
    /// answer could point into the tunnel itself. Empty: resolve `host`.
    pub addrs: Vec<SocketAddr>,
    /// Where the addresses come from if there are none yet, see
    /// [`Self::wait_for_addrs`].
    pub late_addrs: Option<watch::Receiver<Vec<SocketAddr>>>,
    /// Secret WebSocket path including the leading `/`, see
    /// [`super::https::ws_path`].
    pub ws_path: String,
    /// Client TLS configuration, see [`client_tls_config`]. Its ALPN list
    /// is replaced according to `framing`.
    pub tls: Arc<rustls::ClientConfig>,
    /// Framing inside TLS: HTTP/2 stream or WebSocket.
    pub framing: HttpsFraming,
    /// Request BBR on this client's Linux TCP sockets, including reconnects.
    pub tcp_bbr: bool,
}

/// A server name whose addresses were not known at the start: whoever looks
/// it up later sends them, not empty, into `found`, once they have routes
/// around the tunnel.
pub struct LateAddrs {
    /// Name to look up.
    pub host: String,
    /// Port of the addresses.
    pub port: u16,
    /// Takes the addresses. Dropped without any, HTTPS stays off.
    pub found: watch::Sender<Vec<SocketAddr>>,
}

impl HttpsClientSettings {
    /// Without `addrs`, makes the client wait for those sent into the
    /// returned handle instead of looking the name up on every connection.
    pub fn wait_for_addrs(&mut self) -> Option<LateAddrs> {
        if !self.addrs.is_empty() {
            return None;
        }
        let (found, late) = watch::channel(Vec::new());
        self.late_addrs = Some(late);
        Some(LateAddrs {
            host: self.host.clone(),
            port: self.port,
            found,
        })
    }
}

/// Timers of the connection manager, split out so tests can shorten them.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Timing {
    pub(crate) backoff_min: Duration,
    pub(crate) backoff_max: Duration,
    pub(crate) stable_after: Duration,
    pub(crate) connect_timeout: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            backoff_min: BACKOFF_MIN,
            backoff_max: BACKOFF_MAX,
            stable_after: STABLE_AFTER,
            connect_timeout: CONNECT_TIMEOUT,
        }
    }
}

/// The live connection as seen by [`HttpsClient::send`].
#[derive(Default)]
struct Live {
    tx: Option<Arc<super::SendQueue>>,
    remote: Option<SocketAddr>,
    /// `H2` or `WebSocket` while connected.
    framing: Option<HttpsFraming>,
}

/// One supervisor per client, either a Tokio task or a blocking thread.
#[derive(Default)]
struct Signals {
    reconnect: Notify,
    ready: Notify,
    blocking_ready: OnceLock<SyncSender<()>>,
}

impl Signals {
    fn wake_blocking(&self) -> bool {
        let Some(tx) = self.blocking_ready.get() else {
            return false;
        };
        // A full channel already guarantees a step that rechecks both states.
        let _ = tx.try_send(());
        true
    }
}

/// Handle of the HTTPS transport client. The connection itself is run by a
/// task spawned in [`start_client`]; that task ends when the handle is
/// dropped.
pub struct HttpsClient {
    live: Arc<Mutex<Live>>,
    enabled: watch::Sender<bool>,
    signals: Arc<Signals>,
}

impl HttpsClient {
    /// Attach a queue with no connection task so tests can control its capacity.
    #[cfg(test)]
    pub(crate) fn set_test_queue(&self, remote: SocketAddr, tx: mpsc::Sender<bytes::Bytes>) {
        *lock(&self.live) = Live {
            tx: Some(super::SendQueue::new(remote, tx)),
            remote: Some(remote),
            framing: Some(HttpsFraming::H2),
        };
    }

    /// Queues one protocol message on the current connection.
    ///
    /// Never blocks, so it can be called from plain OS threads. Returns
    /// `false` if there is no connection or its queue (`WS_SEND_QUEUE`,
    /// `SPEC.md` §12.7) is full; the message is then dropped like a lost UDP
    /// packet.
    pub fn send(&self, msg: &[u8]) -> bool {
        match &lock(&self.live).tx {
            Some(tx) => tx.send(msg),
            None => false,
        }
    }

    /// Sends one sealed batch from a dedicated, single-peer TUN reader.
    /// May briefly block that thread for queue space. Returns the number queued.
    pub fn send_tun_batch<'a>(
        &self,
        remote: SocketAddr,
        packets: impl ExactSizeIterator<Item = &'a [u8]>,
    ) -> usize {
        self.send_from_tun(remote, packets, &mut super::TunWriter::dedicated())
    }

    /// Send one run from the current TUN read, sharing the wait budget.
    pub fn send_from_tun<'a>(
        &self,
        remote: SocketAddr,
        packets: impl ExactSizeIterator<Item = &'a [u8]>,
        writer: &mut super::TunWriter,
    ) -> usize {
        let tx = {
            let live = lock(&self.live);
            if live.remote != Some(remote) {
                return 0;
            }
            live.tx.clone()
        };
        tx.map_or(0, |tx| tx.send_batch(writer, packets))
    }

    /// Turns the connection on or off. While enabled the client keeps one
    /// connection up, reconnecting with backoff; disabling closes it. A new
    /// client starts disabled.
    pub fn set_enabled(&self, on: bool) {
        self.enabled.send_if_modified(|v| {
            let changed = *v != on;
            *v = on;
            changed
        });
    }

    /// Replaces the current connection, or the wait for the next attempt, by
    /// a new connection attempt at once. For a connection known to be dead
    /// before TCP notices, as after a long sleep.
    pub fn reconnect(&self) {
        self.signals.reconnect.notify_one();
    }

    /// Subscribe before enabling the client. The blocking supervisor gets
    /// one pending wakeup at most and rechecks the connection and uplink.
    /// A second subscription returns `None`.
    pub fn ready_receiver(&self) -> Option<std::sync::mpsc::Receiver<()>> {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        self.signals.blocking_ready.set(tx).ok()?;
        Some(rx)
    }

    /// Wake the subscribed thread after an uplink change. Only the
    /// supervisor decides if the connection needs replacing (§12.8).
    pub fn wake_blocking_supervisor(&self) {
        self.signals.wake_blocking();
    }

    /// Async counterpart of [`Self::ready_receiver`].
    pub(crate) async fn ready(&self) {
        self.signals.ready.notified().await;
    }

    /// True while a connection to the server is up (HTTP/2 tunnel stream
    /// answered `200`, or WebSocket open).
    pub fn is_connected(&self) -> bool {
        lock(&self.live).tx.is_some()
    }

    /// Server address of the live connection, if any.
    pub fn remote_addr(&self) -> Option<SocketAddr> {
        lock(&self.live).remote
    }

    /// Framing of the live connection: [`HttpsFraming::H2`] or
    /// [`HttpsFraming::WebSocket`], never `Auto`; `None` while disconnected.
    pub fn framing(&self) -> Option<HttpsFraming> {
        lock(&self.live).framing
    }
}

fn lock(live: &Mutex<Live>) -> MutexGuard<'_, Live> {
    // Every critical section is a plain field assignment or read, so the
    // state stays consistent even if a holder panicked.
    live.lock().unwrap_or_else(|e| e.into_inner())
}

/// Spawns the connection manager on the current tokio runtime and returns
/// its handle, initially disabled.
///
/// Every message received (a binary WebSocket message or one record of the
/// HTTP/2 tunnel stream) is passed as `(server remote addr, bytes)` with
/// `inbound.try_send`; if the channel is full the message is dropped, so the
/// runtime never blocks.
///
/// Must be called from within a tokio runtime.
pub fn start_client(
    settings: HttpsClientSettings,
    inbound: SyncSender<(SocketAddr, Vec<u8>)>,
) -> Arc<HttpsClient> {
    start_client_with_journal(settings, inbound, None)
}

/// [`start_client`] that writes down in `journal` when the connection is
/// made or lost and why an attempt failed.
pub fn start_client_with_journal(
    settings: HttpsClientSettings,
    inbound: SyncSender<(SocketAddr, Vec<u8>)>,
    journal: Option<TunnelJournal>,
) -> Arc<HttpsClient> {
    spawn_client(settings, inbound, Timing::default(), journal)
}

/// [`start_client`] with explicit timers.
#[cfg(test)]
pub(crate) fn start_client_with_timing(
    settings: HttpsClientSettings,
    inbound: SyncSender<(SocketAddr, Vec<u8>)>,
    timing: Timing,
) -> Arc<HttpsClient> {
    spawn_client(settings, inbound, timing, None)
}

fn spawn_client(
    mut settings: HttpsClientSettings,
    inbound: SyncSender<(SocketAddr, Vec<u8>)>,
    timing: Timing,
    journal: Option<TunnelJournal>,
) -> Arc<HttpsClient> {
    let mut tls = (*settings.tls).clone();
    tls.alpn_protocols = client_alpn(settings.framing);
    settings.tls = Arc::new(tls);
    let (enabled, enabled_rx) = watch::channel(false);
    let live = Arc::new(Mutex::new(Live::default()));
    let signals = Arc::new(Signals::default());
    tokio::spawn(manager(
        settings,
        inbound,
        timing,
        Arc::clone(&live),
        enabled_rx,
        Arc::clone(&signals),
        journal,
    ));
    Arc::new(HttpsClient {
        live,
        enabled,
        signals,
    })
}

/// Why waiting on the enabled flag ended.
enum Stop {
    /// The client was disabled.
    Disabled,
    /// The handle was dropped or nobody reads `inbound`: the manager ends.
    Shutdown,
}

/// Resolves once the client is disabled or the handle is dropped.
async fn until_disabled(rx: &mut watch::Receiver<bool>) -> Stop {
    loop {
        if !*rx.borrow_and_update() {
            return Stop::Disabled;
        }
        if rx.changed().await.is_err() {
            return Stop::Shutdown;
        }
    }
}

/// Waits until the client is enabled; `false` if the handle was dropped.
async fn until_enabled(rx: &mut watch::Receiver<bool>) -> bool {
    loop {
        if *rx.borrow_and_update() {
            return true;
        }
        if rx.changed().await.is_err() {
            return false;
        }
    }
}

/// The addresses sent into [`LateAddrs::found`]; `None` if the handle of
/// the client or of the addresses was dropped before they came.
async fn wait_for_late_addrs(
    late: &mut watch::Receiver<Vec<SocketAddr>>,
    enabled: &mut watch::Receiver<bool>,
) -> Option<Vec<SocketAddr>> {
    let handle_dropped = async { while enabled.changed().await.is_ok() {} };
    tokio::select! {
        found = late.wait_for(|addrs| !addrs.is_empty()) => found.ok().map(|addrs| addrs.clone()),
        () = handle_dropped => None,
    }
}

/// Connection manager: one connection at a time while enabled, reconnect
/// with exponential backoff (`SPEC.md` §12.5).
async fn manager(
    mut settings: HttpsClientSettings,
    inbound: SyncSender<(SocketAddr, Vec<u8>)>,
    timing: Timing,
    live: Arc<Mutex<Live>>,
    mut enabled: watch::Receiver<bool>,
    signals: Arc<Signals>,
    journal: Option<TunnelJournal>,
) {
    let inbound = super::InboundQueue::new("client", inbound);
    let note = |event: Event| {
        if let Some(journal) = &journal {
            journal.note(event);
        }
    };
    if let Some(mut late) = settings.late_addrs.take() {
        let Some(addrs) = wait_for_late_addrs(&mut late, &mut enabled).await else {
            return;
        };
        settings.addrs = addrs;
    }
    let mut backoff = timing.backoff_min;
    let mut first = 0usize;
    loop {
        if !until_enabled(&mut enabled).await {
            return;
        }

        let attempt = tokio::time::timeout(
            timing.connect_timeout,
            connect(&settings, first, timing.connect_timeout),
        );
        // Rotate even if the outer timeout cancels the current attempt.
        first = first.wrapping_add(1);
        let result = tokio::select! {
            r = attempt => r,
            stop = until_disabled(&mut enabled) => match stop {
                Stop::Disabled => {
                    backoff = timing.backoff_min;
                    continue;
                }
                Stop::Shutdown => return,
            },
            () = signals.reconnect.notified() => {
                backoff = timing.backoff_min;
                continue;
            }
        };

        match result {
            Ok(Ok((conn, remote, local))) => {
                first = settings
                    .addrs
                    .iter()
                    .position(|a| *a == remote)
                    .unwrap_or(0);
                let framing = conn.framing();
                tracing::debug!(%remote, framing = %framing_name(framing), "https transport connected");
                note(Event::HttpsConnected {
                    server: remote.to_string(),
                    framing: framing_name(framing).into(),
                });
                let started = Instant::now();
                let (tx, rx) = super::SendQueue::channel(remote, WS_SEND_QUEUE);
                {
                    let mut l = lock(&live);
                    l.tx = Some(tx);
                    l.remote = Some(remote);
                    l.framing = Some(framing);
                }
                // Publish the queue and address before waking the supervisor.
                if !signals.wake_blocking() {
                    signals.ready.notify_one();
                }
                let end = tokio::select! {
                    end = run_session(conn, remote, rx, &inbound, &mut enabled) => end,
                    () = source_address_lost(local) => {
                        // Dropping the session also drops the TLS stream / H2 driver.
                        tracing::debug!("HTTPS source address removed, reconnecting");
                        backoff = timing.backoff_min;
                        SessionEnd::Lost(HttpsLoss::AddressLost)
                    }
                    // Dropped without a goodbye: nobody is there to hear it.
                    () = signals.reconnect.notified() => SessionEnd::Replaced,
                };
                // Drops the queue: messages not yet sent are lost, like UDP.
                *lock(&live) = Live::default();
                tracing::debug!(%remote, "https transport disconnected");
                if started.elapsed() >= timing.stable_after {
                    backoff = timing.backoff_min;
                }
                match end {
                    SessionEnd::Disabled | SessionEnd::Replaced => {
                        backoff = timing.backoff_min;
                        continue;
                    }
                    SessionEnd::Shutdown => return,
                    SessionEnd::Lost(reason) => note(Event::HttpsLost {
                        server: remote.to_string(),
                        reason: Some(reason),
                        framing: Some(framing_name(framing).into()),
                        retry_ms: u64::try_from(backoff.as_millis()).ok(),
                    }),
                }
            }
            Ok(Err(e)) => {
                tracing::debug!(error = %e, "https transport connect failed");
                note(e.event());
            }
            Err(_) => {
                tracing::debug!("https transport connect timed out");
                note(ConnectError::Timeout.event());
            }
        }

        // Backoff before the next attempt; disabling cuts it short.
        tokio::select! {
            () = tokio::time::sleep(backoff) => {
                backoff = backoff.saturating_mul(2).min(timing.backoff_max);
            }
            stop = until_disabled(&mut enabled) => match stop {
                Stop::Disabled => backoff = timing.backoff_min,
                Stop::Shutdown => return,
            },
            () = signals.reconnect.notified() => backoff = timing.backoff_min,
        }
    }
}

/// Why a connection attempt failed. Messages never contain the secret path
/// or message bytes.
#[derive(Debug)]
enum ConnectError {
    /// `host` is not a valid DNS name or IP address.
    BadHost,
    /// Name resolution failed or returned no address.
    Resolve,
    /// This address did not complete setup within its share of the deadline.
    Timeout,
    /// No resolved address accepted a TCP connection.
    Tcp(std::io::Error),
    /// TLS handshake failed (for example, the certificate is not trusted).
    Tls(std::io::Error),
    /// WebSocket handshake failed (for example, the server answered `404`).
    WebSocket(WsError),
    /// Framing `H2` is required, but the server did not pick ALPN `h2`.
    NoH2,
    /// The tunnel request URI could not be built from the host and path.
    BadRequest,
    /// The HTTP/2 handshake or the tunnel request failed.
    H2(hyper::Error),
    /// The server answered the tunnel request with another status than
    /// `200` (for example `404` on a wrong path).
    H2Status(StatusCode),
}

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConnectError::BadHost => write!(f, "invalid server host name"),
            ConnectError::Resolve => write!(f, "cannot resolve server host"),
            ConnectError::Timeout => write!(f, "tunnel setup timed out"),
            ConnectError::Tcp(e) => write!(f, "tcp connect failed: {e}"),
            ConnectError::Tls(e) => write!(f, "tls handshake failed: {e}"),
            // Only the status line or the error kind; tungstenite does not
            // echo the request URL.
            ConnectError::WebSocket(e) => write!(f, "websocket handshake failed: {e}"),
            ConnectError::NoH2 => write!(f, "server did not select http/2 (alpn h2)"),
            ConnectError::BadRequest => write!(f, "invalid http/2 tunnel request"),
            // hyper errors name the failure kind, never the request URI.
            ConnectError::H2(e) => write!(f, "http/2 tunnel request failed: {e}"),
            ConnectError::H2Status(status) => {
                write!(f, "http/2 tunnel request answered {status}")
            }
        }
    }
}

impl ConnectError {
    /// The failure as the connection journal keeps it. Like the messages
    /// above, it never holds the secret path.
    fn event(&self) -> Event {
        let mut certificate_issue = None;
        let (reason, status, detail) = match self {
            ConnectError::BadHost => (HttpsFailure::Host, None, None),
            ConnectError::Resolve => (HttpsFailure::Dns, None, None),
            ConnectError::Timeout => (HttpsFailure::Timeout, None, None),
            ConnectError::Tcp(e) => (HttpsFailure::Tcp, None, Some(e.to_string())),
            ConnectError::Tls(e) => {
                let inner = e.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>());
                match inner {
                    Some(rustls::Error::InvalidCertificate(why)) => {
                        certificate_issue = verification_issue(why);
                        (
                            HttpsFailure::Certificate,
                            None,
                            Some(certificate_error(why)),
                        )
                    }
                    _ => (HttpsFailure::Tls, None, Some(e.to_string())),
                }
            }
            ConnectError::WebSocket(WsError::Http(response)) => {
                (HttpsFailure::Status, Some(response.status().as_u16()), None)
            }
            // These errors are about the URL, which holds the secret path.
            ConnectError::WebSocket(WsError::Url(_) | WsError::HttpFormat(_)) => {
                (HttpsFailure::Protocol, None, None)
            }
            ConnectError::WebSocket(e) => (HttpsFailure::Protocol, None, Some(e.to_string())),
            ConnectError::NoH2 => (HttpsFailure::NoHttp2, None, None),
            ConnectError::BadRequest => (HttpsFailure::Protocol, None, Some(self.to_string())),
            ConnectError::H2(e) => (HttpsFailure::Protocol, None, Some(e.to_string())),
            ConnectError::H2Status(status) => (HttpsFailure::Status, Some(status.as_u16()), None),
        };
        Event::HttpsFailed {
            reason,
            status,
            certificate_issue,
            detail,
        }
    }
}

fn verification_issue(error: &CertificateError) -> Option<CertificateIssue> {
    use CertificateError as Error;
    Some(match error {
        Error::UnknownIssuer => CertificateIssue::UnknownIssuer,
        Error::Expired | Error::ExpiredContext { .. } => CertificateIssue::Expired,
        Error::NotValidYet | Error::NotValidYetContext { .. } => CertificateIssue::NotYetValid,
        Error::NotValidForName | Error::NotValidForNameContext { .. } => {
            CertificateIssue::NameMismatch
        }
        Error::Revoked => CertificateIssue::Revoked,
        _ => return None,
    })
}

/// Why the certificate is not accepted. Unlike the text of rustls it leaves
/// out the time of the attempt, which would make every failure look new.
fn certificate_error(error: &CertificateError) -> String {
    match error {
        CertificateError::ExpiredContext { not_after, .. } => {
            format!("certificate expired at {} (UNIX)", not_after.as_secs())
        }
        CertificateError::NotValidYetContext { not_before, .. } => format!(
            "certificate not valid before {} (UNIX)",
            not_before.as_secs()
        ),
        other => rustls::Error::InvalidCertificate(other.clone()).to_string(),
    }
}

/// Builds `scheme://host[:port]path`. The port is included only when it is
/// not 443; an IPv6 literal is bracketed.
fn server_url(scheme: &str, host: &str, port: u16, path: &str) -> String {
    let host = match host.parse::<IpAddr>() {
        Ok(IpAddr::V6(_)) => format!("[{host}]"),
        _ => host.to_string(),
    };
    if port == 443 {
        format!("{scheme}://{host}{path}")
    } else {
        format!("{scheme}://{host}:{port}{path}")
    }
}

/// Builds the `wss://` URL of the WebSocket.
fn ws_url(host: &str, port: u16, ws_path: &str) -> String {
    server_url("wss", host, port, ws_path)
}

/// Builds the `https://` URI of the HTTP/2 tunnel stream (`SPEC.md`
/// §12.4.2): the same secret path as the WebSocket.
fn h2_url(host: &str, port: u16, ws_path: &str) -> String {
    server_url("https", host, port, ws_path)
}

/// Name of a connection's framing in logs (`framing=h2` or
/// `framing=websocket`).
fn framing_name(framing: HttpsFraming) -> &'static str {
    match framing {
        HttpsFraming::H2 => "h2",
        HttpsFraming::WebSocket => "websocket",
        HttpsFraming::Auto => "auto",
    }
}

/// An established connection, by framing.
enum Conn {
    /// WebSocket over HTTP/1.1 (`SPEC.md` §12.4.1). Boxed: the TLS state
    /// makes it much larger than the other variant.
    WebSocket(Box<Ws>),
    /// HTTP/2 tunnel stream (`SPEC.md` §12.4.2).
    H2(H2Tunnel),
}

impl Conn {
    fn framing(&self) -> HttpsFraming {
        match self {
            Conn::WebSocket(_) => HttpsFraming::WebSocket,
            Conn::H2(_) => HttpsFraming::H2,
        }
    }
}

/// The client's end of the HTTP/2 tunnel stream.
struct H2Tunnel {
    /// Task driving the connection; dropping this closes the TCP
    /// connection. Declared first so it is dropped first: a lost or broken
    /// stream is dropped without writing `END_STREAM` or `RST_STREAM`.
    _driver: AbortOnDrop,
    /// Keeps the connection up: hyper shuts an HTTP/2 client connection
    /// down once every request handle is dropped.
    _requests: SendRequest<ChannelBody>,
    /// Request body: chunks of records to the server. Dropping it ends the
    /// request body (`END_STREAM`).
    body_tx: mpsc::Sender<BodyChunk>,
    /// Response body: records from the server.
    incoming: Incoming,
}

/// Aborts a task when dropped.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// A TCP socket can stay established after its source address disappears.
/// Check local ownership without sending traffic or requiring a route to
/// the server. Resource limits and permission errors are not link failures.
async fn source_address_lost(mut local: SocketAddr) {
    local.set_port(0);
    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        if let Err(err) = std::net::UdpSocket::bind(local) {
            if err.kind() == std::io::ErrorKind::AddrNotAvailable {
                return;
            }
        }
    }
}

/// One connection attempt: DNS, TCP, TLS 1.3, then the HTTP/2 tunnel
/// request or the WebSocket handshake as ALPN picked (`SPEC.md` §12.2,
/// §12.8).
async fn connect(
    settings: &HttpsClientSettings,
    first: usize,
    budget: Duration,
) -> Result<(Conn, SocketAddr, SocketAddr), ConnectError> {
    let deadline = Instant::now() + budget;
    let server_name =
        ServerName::try_from(settings.host.clone()).map_err(|_| ConnectError::BadHost)?;
    let addrs: Vec<SocketAddr> = if settings.addrs.is_empty() {
        tokio::net::lookup_host((settings.host.as_str(), settings.port))
            .await
            .map_err(|_| ConnectError::Resolve)?
            .collect()
    } else {
        settings.addrs.clone()
    };

    if addrs.is_empty() {
        return Err(ConnectError::Resolve);
    }
    let mut last = ConnectError::Resolve;
    let start = first % addrs.len();
    for (i, &addr) in addrs[start..].iter().chain(&addrs[..start]).enumerate() {
        // Reserve time for other candidates, even if TCP succeeds but
        // the TLS handshake or the HTTP response never arrives.
        let left = deadline.saturating_duration_since(Instant::now());
        let count = u32::try_from(addrs.len() - i).unwrap_or(u32::MAX);
        let attempt = connect_address(settings, server_name.clone(), addr);
        last = match tokio::time::timeout(left / count, attempt).await {
            Ok(Ok((conn, local))) => return Ok((conn, addr, local)),
            Ok(Err(err)) => err,
            Err(_) => ConnectError::Timeout,
        };
        tracing::debug!(%addr, error = %last, "https address unavailable");
    }
    Err(last)
}

async fn connect_address(
    settings: &HttpsClientSettings,
    server_name: ServerName<'static>,
    addr: SocketAddr,
) -> Result<(Conn, SocketAddr), ConnectError> {
    let tcp = tokio::time::timeout(TCP_CONNECT_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| ConnectError::Timeout)?
        .map_err(ConnectError::Tcp)?;
    let local = tcp.local_addr().map_err(ConnectError::Tcp)?;
    // A lost path can leave TCP established with a nearly empty write
    // buffer. Bound unacknowledged data on this socket, including keepalives.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Err(e) = socket2::SockRef::from(&tcp).set_tcp_user_timeout(Some(SEND_STALL_TIMEOUT)) {
        tracing::debug!(error = %e, "could not set TCP_USER_TIMEOUT");
    }
    // Set congestion control on each new socket, including reconnects.
    // Other peers and the Linux default keep their own settings.
    #[cfg(target_os = "linux")]
    if settings.tcp_bbr {
        if let Err(error) = socket2::SockRef::from(&tcp).set_tcp_congestion(b"bbr") {
            tracing::warn!(%error, "TCP BBR unavailable for the HTTPS client, keeping the system default");
        }
    }
    if let Err(e) = tcp.set_nodelay(true) {
        tracing::debug!(error = %e, "set TCP_NODELAY failed");
    }

    #[cfg(target_os = "linux")]
    let tcp = super::Stream::new(tcp, None);
    let tls = TlsConnector::from(Arc::clone(&settings.tls))
        .connect(server_name, tcp)
        .await
        .map_err(ConnectError::Tls)?;

    // SPEC §12.2: the server's ALPN choice picks the framing. `WebSocket`
    // never offers h2, so the server cannot pick it then.
    let alpn_h2 = tls.get_ref().1.alpn_protocol() == Some(ALPN_H2);
    match settings.framing {
        HttpsFraming::Auto | HttpsFraming::H2 if alpn_h2 => {
            let tunnel = connect_h2(tls, settings).await?;
            return Ok((Conn::H2(tunnel), local));
        }
        HttpsFraming::H2 => return Err(ConnectError::NoH2),
        HttpsFraming::Auto | HttpsFraming::WebSocket => {}
    }

    // SPEC §12.4: nothing legitimate exceeds MAX_WS_MESSAGE; tungstenite
    // fails the connection on a bigger message or frame.
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_WS_MESSAGE))
        .max_frame_size(Some(MAX_WS_MESSAGE));
    let url = ws_url(&settings.host, settings.port, &settings.ws_path);
    let (ws, _response) = tokio_tungstenite::client_async_with_config(url, tls, Some(config))
        .await
        .map_err(ConnectError::WebSocket)?;
    Ok((Conn::WebSocket(Box::new(ws)), local))
}

/// HTTP/2 handshake and the tunnel request (`SPEC.md` §12.4.2): `POST` on
/// the secret path with a streaming body. Succeeds once the server answered
/// `200`; the response body then carries the server's records.
async fn connect_h2(
    tls: TlsStream<super::Stream>,
    settings: &HttpsClientSettings,
) -> Result<H2Tunnel, ConnectError> {
    let mut builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
    builder
        .timer(TokioTimer::new())
        .initial_stream_window_size(H2_STREAM_WINDOW)
        .initial_connection_window_size(H2_CONN_WINDOW);
    let (mut requests, conn) = builder
        .handshake::<_, ChannelBody>(TokioIo::new(tls))
        .await
        .map_err(ConnectError::H2)?;
    // Every return below drops the driver, which closes the connection.
    let driver = AbortOnDrop(tokio::spawn(async move {
        if let Err(e) = conn.await {
            tracing::debug!(error = %e, "https http/2 connection failed");
        }
    }));

    // Capacity 1: a full channel means the server stopped reading, which
    // the session notices as a stalled send.
    let (body_tx, body_rx) = mpsc::channel(1);
    let request = Request::builder()
        .method(Method::POST)
        .uri(h2_url(&settings.host, settings.port, &settings.ws_path))
        .header(header::CONTENT_TYPE, TUNNEL_CONTENT_TYPE)
        .body(ChannelBody::new(body_rx))
        .map_err(|_| ConnectError::BadRequest)?;
    let response = requests
        .send_request(request)
        .await
        .map_err(ConnectError::H2)?;
    if response.status() != StatusCode::OK {
        return Err(ConnectError::H2Status(response.status()));
    }
    Ok(H2Tunnel {
        _driver: driver,
        _requests: requests,
        body_tx,
        incoming: response.into_body(),
    })
}

/// How a session ended.
enum SessionEnd {
    /// Error or close from the server: reconnect after backoff.
    Lost(HttpsLoss),
    /// The client was disabled: closed on purpose.
    Disabled,
    /// [`HttpsClient::reconnect`]: connect again without a backoff.
    Replaced,
    /// The handle was dropped or `inbound` has no reader: stop the manager.
    Shutdown,
}

/// One live connection: queued messages go to the server, messages from the
/// server go to `inbound` (`SPEC.md` §12.4, §12.7).
async fn run_session(
    conn: Conn,
    remote: SocketAddr,
    outbound: super::QueueReceiver,
    inbound: &super::InboundQueue,
    enabled: &mut watch::Receiver<bool>,
) -> SessionEnd {
    match conn {
        Conn::WebSocket(ws) => run_ws_session(*ws, remote, outbound, inbound, enabled).await,
        Conn::H2(tunnel) => run_h2_session(tunnel, remote, outbound, inbound, enabled).await,
    }
}

/// WebSocket session: one binary message per protocol message
/// (`SPEC.md` §12.4.1).
async fn run_ws_session(
    mut ws: Ws,
    remote: SocketAddr,
    mut outbound: super::QueueReceiver,
    inbound: &super::InboundQueue,
    enabled: &mut watch::Receiver<bool>,
) -> SessionEnd {
    loop {
        tokio::select! {
            msg = outbound.recv() => {
                // The sender lives in `Live` until this session returns.
                let Some(msg) = msg else { return SessionEnd::Lost(HttpsLoss::QueueClosed) };
                let write = outbound.send_websocket(&mut ws, msg);
                let send = tokio::time::timeout(SEND_STALL_TIMEOUT, write);
                tokio::select! {
                    r = send => match r {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => {
                            tracing::debug!(error = %e, "websocket send failed");
                            return SessionEnd::Lost(HttpsLoss::WriteFailed);
                        }
                        Err(_) => {
                            tracing::debug!("websocket send stalled, reconnecting");
                            return SessionEnd::Lost(HttpsLoss::WriteTimeout);
                        }
                    },
                    stop = until_disabled(enabled) => return stop_ws(ws, stop).await,
                }
            }
            incoming = ws.next() => match incoming {
                Some(Ok(Message::Binary(data))) => {
                    if !inbound.push_websocket(remote, &data) {
                        close_ws(ws).await;
                        return SessionEnd::Shutdown;
                    }
                }
                // Text is ignored (SPEC §12.4); ping, pong and close are
                // answered by tungstenite itself.
                Some(Ok(_)) => {}
                Some(Err(e)) => {
                    tracing::debug!(error = %e, "websocket closed with error");
                    return SessionEnd::Lost(HttpsLoss::ReadFailed);
                }
                None => return SessionEnd::Lost(HttpsLoss::StreamEnded),
            },
            stop = until_disabled(enabled) => return stop_ws(ws, stop).await,
        }
    }
}

/// HTTP/2 session: records in the request and response bodies
/// (`SPEC.md` §12.4.2). Queued messages leave in batches, several records
/// per DATA frame (§12.7).
async fn run_h2_session(
    mut tunnel: H2Tunnel,
    remote: SocketAddr,
    mut outbound: super::QueueReceiver,
    inbound: &super::InboundQueue,
    enabled: &mut watch::Receiver<bool>,
) -> SessionEnd {
    let mut decoder = RecordDecoder::new();
    // A batch waiting for the request body, and the stall timer armed for
    // it: a send stalled SEND_STALL_TIMEOUT ends the connection.
    let mut pending: Option<BodyChunk> = None;
    let mut encoder = BatchEncoder::default();
    let stall = tokio::time::sleep(Duration::ZERO);
    // Keep the watch registration when a frame or an outbound batch wins.
    let disabled = until_disabled(enabled);
    tokio::pin!(stall, disabled);
    loop {
        tokio::select! {
            msg = outbound.recv_batch(&mut encoder), if pending.is_none() => {
                // The sender lives in `Live` until this session returns.
                let Some(batch) = msg else { return SessionEnd::Lost(HttpsLoss::QueueClosed) };
                if !batch.has_remaining() {
                    continue;
                }
                match tunnel.body_tx.try_send(batch) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(batch)) => {
                        pending = Some(batch);
                        stall.as_mut().reset(Instant::now() + SEND_STALL_TIMEOUT);
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        tracing::debug!("https http/2 request body closed");
                        return SessionEnd::Lost(HttpsLoss::RequestClosed);
                    }
                }
            }
            sent = send_pending(&tunnel.body_tx, &mut pending), if pending.is_some() => {
                if !sent {
                    tracing::debug!("https http/2 request body closed");
                    return SessionEnd::Lost(HttpsLoss::RequestClosed);
                }
            }
            () = &mut stall, if pending.is_some() => {
                tracing::debug!("https http/2 send stalled, reconnecting");
                return SessionEnd::Lost(HttpsLoss::WriteTimeout);
            }
            frame = tunnel.incoming.frame() => match frame {
                Some(Ok(frame)) => {
                    // Trailers carry nothing for the tunnel.
                    let Ok(data) = frame.into_data() else { continue };
                    let delivered = decoder.drain_chunk(&data, |record| inbound.push_h2(remote, record));
                    match delivered {
                        Ok(Some(_)) => {
                            // Release the DATA frame before waiting for peer shutdown.
                            drop(data);
                            close_h2(tunnel).await;
                            return SessionEnd::Shutdown;
                        }
                        Ok(None) => {}
                        Err(e) => {
                            // SPEC §12.4.2: a bad record ends the connection.
                            tracing::debug!(error = %e, "https http/2 bad record, reconnecting");
                            return SessionEnd::Lost(HttpsLoss::InvalidRecord);
                        }
                    }
                }
                Some(Err(e)) => {
                    tracing::debug!(error = %e, "https http/2 stream failed");
                    return SessionEnd::Lost(HttpsLoss::ReadFailed);
                }
                None => {
                    tracing::debug!("https http/2 stream ended by the server");
                    return SessionEnd::Lost(HttpsLoss::StreamEnded);
                }
            },
            stop = &mut disabled => {
                close_h2(tunnel).await;
                return session_end(stop);
            }
        }
    }
}

fn session_end(stop: Stop) -> SessionEnd {
    match stop {
        Stop::Disabled => SessionEnd::Disabled,
        Stop::Shutdown => SessionEnd::Shutdown,
    }
}

async fn stop_ws(ws: Ws, stop: Stop) -> SessionEnd {
    close_ws(ws).await;
    session_end(stop)
}

/// Ends the request body (`END_STREAM`), briefly waits for the server to
/// close, then drops the connection (`SPEC.md` §12.4.2).
async fn close_h2(tunnel: H2Tunnel) {
    let H2Tunnel {
        body_tx,
        mut incoming,
        ..
    } = tunnel;
    drop(body_tx);
    let _ = tokio::time::timeout(CLOSE_TIMEOUT, async {
        while let Some(Ok(_)) = incoming.frame().await {}
    })
    .await;
}

/// Sends a close frame, briefly waits for the server's answer, then drops
/// the connection.
async fn close_ws(mut ws: Ws) {
    let _ = tokio::time::timeout(CLOSE_TIMEOUT, async {
        if ws.close(None).await.is_ok() {
            while let Some(Ok(_)) = ws.next().await {}
        }
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::journal::Journal;
    use crate::transport::https::{
        server_tls_config, start_server_with_timeouts, ws_path, HttpsHub, HttpsServerSettings,
        Timeouts,
    };
    use crate::AtomicU64;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc::{sync_channel, Receiver};

    /// A throwaway directory under the system temp dir, removed on drop.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let dir = std::env::temp_dir().join(format!(
                "alpha-https-client-{tag}-{}-{nanos}-{n}",
                std::process::id()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const TEST_SERVER_PUB: [u8; 32] = [9u8; 32];

    struct Server {
        hub: Arc<HttpsHub>,
        inbound: Receiver<(SocketAddr, Vec<u8>)>,
        /// The certificate the server presents (test only).
        cert_der: rustls::pki_types::CertificateDer<'static>,
        ws_path: String,
        _certs: TempDir,
    }

    /// A server with HTTP/2 off, as before SPEC 0.1.5.
    async fn start_server(timeouts: Timeouts) -> Server {
        start_server_with(timeouts, false).await
    }

    async fn start_server_with(timeouts: Timeouts, http2: bool) -> Server {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        start_server_as(ck, timeouts, http2).await
    }

    async fn start_server_as(
        ck: rcgen::CertifiedKey<rcgen::KeyPair>,
        timeouts: Timeouts,
        http2: bool,
    ) -> Server {
        let certs = TempDir::new("cert");
        let cert_path = certs.0.join("cert.pem");
        let key_path = certs.0.join("key.pem");
        std::fs::write(&cert_path, ck.cert.pem()).unwrap();
        std::fs::write(&key_path, ck.signing_key.serialize_pem()).unwrap();
        let tls = server_tls_config(&cert_path, &key_path).unwrap();
        let ws_path = ws_path(&TEST_SERVER_PUB);
        let (tx, rx) = sync_channel(64);
        let settings = HttpsServerSettings {
            listen: "127.0.0.1:0".parse().unwrap(),
            tls,
            ws_path: ws_path.clone(),
            site_dir: None,
            http2,
            tcp_bbr: false,
        };
        let hub = start_server_with_timeouts(settings, tx, timeouts)
            .await
            .unwrap();
        Server {
            hub,
            inbound: rx,
            cert_der: ck.cert.der().clone(),
            ws_path,
            _certs: certs,
        }
    }

    fn trusting(cert: &rustls::pki_types::CertificateDer<'static>) -> Arc<rustls::ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        client_tls_config_with_roots(roots)
    }

    fn fast_timing() -> Timing {
        Timing {
            backoff_min: Duration::from_millis(50),
            backoff_max: Duration::from_millis(200),
            stable_after: Duration::from_secs(30),
            connect_timeout: Duration::from_secs(5),
        }
    }

    struct Client {
        client: Arc<HttpsClient>,
        inbound: Receiver<(SocketAddr, Vec<u8>)>,
    }

    fn client_for(server: &Server, path: &str, tls: Arc<rustls::ClientConfig>) -> Client {
        client_with(server, path, tls, HttpsFraming::WebSocket)
    }

    fn client_with(
        server: &Server,
        path: &str,
        tls: Arc<rustls::ClientConfig>,
        framing: HttpsFraming,
    ) -> Client {
        client_timed(server, path, tls, framing, fast_timing())
    }

    fn client_timed(
        server: &Server,
        path: &str,
        tls: Arc<rustls::ClientConfig>,
        framing: HttpsFraming,
        timing: Timing,
    ) -> Client {
        let (tx, rx) = sync_channel(64);
        let settings = HttpsClientSettings {
            tcp_bbr: false,
            host: "localhost".to_string(),
            port: server.hub.local_addr().port(),
            addrs: Vec::new(),
            late_addrs: None,
            ws_path: path.to_string(),
            tls,
            framing,
        };
        Client {
            client: start_client_with_timing(settings, tx, timing),
            inbound: rx,
        }
    }

    /// Polls a std channel without blocking the test runtime, on which the
    /// server and the client run too.
    async fn recv(rx: &Receiver<(SocketAddr, Vec<u8>)>) -> (SocketAddr, Vec<u8>) {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Ok(item) = rx.try_recv() {
                    return item;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("inbound message")
    }

    async fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
        let ok = tokio::time::timeout(Duration::from_secs(5), async {
            while !cond() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(ok.is_ok(), "timed out waiting for {what}");
    }

    /// Sends a probe until the server sees one and returns the client's
    /// address as the server sees it.
    async fn client_addr_at_server(server: &Server, c: &Client) -> SocketAddr {
        assert!(c.client.send(b"probe"));
        let (addr, data) = recv(&server.inbound).await;
        assert_eq!(data, b"probe");
        addr
    }

    #[test]
    fn default_config_offers_http11_alpn() {
        let config = client_tls_config();
        assert_eq!(config.alpn_protocols, vec![b"http/1.1".to_vec()]);
        assert!(!config.enable_early_data);
    }

    /// Runs one raw TLS handshake against a server limited to `versions`
    /// and returns the negotiated (version, ALPN) or `None` on failure.
    async fn handshake_with(
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> Option<(rustls::ProtocolVersion, Option<Vec<u8>>)> {
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
        let mut server = rustls::ServerConfig::builder_with_provider(ring_provider())
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![ck.cert.der().clone()], key)
            .unwrap();
        server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((tcp, _)) = listener.accept().await {
                let _ = acceptor.accept(tcp).await;
            }
        });
        let tcp = TcpStream::connect(addr).await.unwrap();
        let connector = TlsConnector::from(trusting(ck.cert.der()));
        let name = ServerName::try_from("localhost").unwrap();
        let tls = connector.connect(name, tcp).await.ok()?;
        let (_, conn) = tls.get_ref();
        Some((
            conn.protocol_version()?,
            conn.alpn_protocol().map(<[u8]>::to_vec),
        ))
    }

    #[tokio::test]
    async fn client_offers_only_tls13_and_http11() {
        // SPEC §12.2: TLS 1.3 only, ALPN http/1.1 (the server would prefer
        // h2 if it were offered).
        assert_eq!(
            handshake_with(&[&rustls::version::TLS13, &rustls::version::TLS12]).await,
            Some((rustls::ProtocolVersion::TLSv1_3, Some(b"http/1.1".to_vec())))
        );
        assert_eq!(handshake_with(&[&rustls::version::TLS12]).await, None);
    }

    #[test]
    fn url_includes_port_only_when_not_443() {
        assert_eq!(ws_url("example.com", 443, "/p"), "wss://example.com/p");
        assert_eq!(
            ws_url("example.com", 8443, "/p"),
            "wss://example.com:8443/p"
        );
        assert_eq!(ws_url("::1", 8443, "/p"), "wss://[::1]:8443/p");
        assert_eq!(ws_url("127.0.0.1", 443, "/p"), "wss://127.0.0.1/p");
    }

    #[tokio::test]
    async fn send_is_false_without_connection_and_when_queue_is_full() {
        let (tx, _rx) = sync_channel(1);
        let settings = HttpsClientSettings {
            tcp_bbr: false,
            host: "localhost".to_string(),
            port: 9,
            addrs: Vec::new(),
            late_addrs: None,
            ws_path: "/x".to_string(),
            tls: client_tls_config(),
            framing: HttpsFraming::WebSocket,
        };
        // Disabled: the manager never connects.
        let client = start_client(settings, tx);
        assert!(!client.send(b"x"));
        assert!(!client.is_connected());
        assert_eq!(client.remote_addr(), None);
        let packets = [b"a".as_slice(), b"b"];
        let remote = "127.0.0.1:443".parse().unwrap();
        assert_eq!(client.send_tun_batch(remote, packets.into_iter()), 0);

        // Simulate a live connection whose queue nobody drains.
        let (qtx, mut qrx) = mpsc::channel(WS_SEND_QUEUE);
        client.set_test_queue(remote, qtx);
        assert!(client.is_connected());
        let other = "127.0.0.1:444".parse().unwrap();
        assert_eq!(client.send_tun_batch(other, packets.into_iter()), 0);
        assert_eq!(client.send_tun_batch(remote, packets.into_iter()), 2);
        for packet in packets {
            assert_eq!(qrx.try_recv().unwrap(), packet);
        }
        for _ in 0..WS_SEND_QUEUE {
            assert!(client.send(b"m"));
        }
        assert!(!client.send(b"overflow"));
        assert_eq!(qrx.recv().await.as_deref(), Some(&b"m"[..]));
        assert!(client.send(b"again"));
        *lock(&client.live) = Live::default();
    }

    #[tokio::test]
    async fn carries_messages_both_ways() {
        let server = start_server(Timeouts::default()).await;
        let c = client_for(&server, &server.ws_path, trusting(&server.cert_der));
        c.client.set_enabled(true);
        wait_for("connection", || c.client.is_connected()).await;
        assert_eq!(c.client.remote_addr(), Some(server.hub.local_addr()));

        let local = client_addr_at_server(&server, &c).await;
        assert!(c.client.send(b"hello"));
        assert_eq!(recv(&server.inbound).await, (local, b"hello".to_vec()));

        assert!(server.hub.send(local, b"reply"));
        let (from, data) = recv(&c.inbound).await;
        assert_eq!(from, server.hub.local_addr());
        assert_eq!(data, b"reply");

        // Exactly MAX_WS_MESSAGE bytes pass in both directions.
        let max = vec![0xCD; MAX_WS_MESSAGE];
        assert!(c.client.send(&max));
        assert_eq!(recv(&server.inbound).await.1, max);
        assert!(server.hub.send(local, &max));
        assert_eq!(recv(&c.inbound).await.1, max);

        // Cross a flush boundary in each direction over the real WebSocket.
        for n in 0..9u8 {
            assert!(c.client.send(&[n]));
            assert!(server.hub.send(local, &[n]));
        }
        for n in 0..9u8 {
            assert_eq!(recv(&server.inbound).await.1, [n]);
            assert_eq!(recv(&c.inbound).await.1, [n]);
        }
    }

    #[tokio::test]
    async fn dropping_last_handle_releases_the_session() {
        use std::sync::mpsc::TryRecvError;

        for framing in [HttpsFraming::WebSocket, HttpsFraming::H2] {
            let server = start_server_with(Timeouts::default(), true).await;
            let c = client_with(
                &server,
                &server.ws_path,
                trusting(&server.cert_der),
                framing,
            );
            c.client.set_enabled(true);
            wait_for("connection", || c.client.is_connected()).await;
            assert_eq!(c.client.framing(), Some(framing));
            let remote = client_addr_at_server(&server, &c).await;

            // Leave both ends idle and the inbound receiver open. Only dropping
            // the final handle should tell the manager to stop.
            let live = Arc::downgrade(&c.client.live);
            let signals = Arc::downgrade(&c.client.signals);
            let queue = Arc::downgrade(lock(&c.client.live).tx.as_ref().unwrap());
            drop(c.client);
            wait_for("client manager shutdown", || {
                matches!(c.inbound.try_recv(), Err(TryRecvError::Disconnected))
            })
            .await;
            assert!(live.upgrade().is_none());
            assert!(signals.upgrade().is_none());
            assert!(queue.upgrade().is_none());
            wait_for("server drop", || server.hub.connection_count() == 0).await;
            assert!(!server.hub.send(remote, b"closed"));
        }
    }

    #[tokio::test]
    async fn starts_disabled_and_disable_closes() {
        let server = start_server(Timeouts::default()).await;
        let c = client_for(&server, &server.ws_path, trusting(&server.cert_der));
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!c.client.is_connected());
        assert_eq!(server.hub.connection_count(), 0);

        c.client.set_enabled(true);
        wait_for("connection", || c.client.is_connected()).await;
        wait_for("server side", || server.hub.connection_count() == 1).await;

        c.client.set_enabled(false);
        wait_for("disconnect", || !c.client.is_connected()).await;
        assert_eq!(c.client.remote_addr(), None);
        assert!(!c.client.send(b"x"));
        wait_for("server drop", || server.hub.connection_count() == 0).await;
        // Stays down while disabled.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(server.hub.connection_count(), 0);

        // And comes back when enabled again.
        c.client.set_enabled(true);
        wait_for("reconnection", || c.client.is_connected()).await;
    }

    /// A client that waits a minute after a lost connection.
    fn client_with_long_backoff(server: &Server) -> Client {
        let timing = Timing {
            backoff_min: Duration::from_secs(60),
            backoff_max: Duration::from_secs(60),
            ..fast_timing()
        };
        let tls = trusting(&server.cert_der);
        client_timed(
            server,
            &server.ws_path,
            tls,
            HttpsFraming::WebSocket,
            timing,
        )
    }

    #[tokio::test]
    async fn reconnect_replaces_a_live_connection_at_once() {
        let server = start_server(Timeouts::default()).await;
        let c = client_with_long_backoff(&server);
        let ready = c.client.ready_receiver().unwrap();
        c.client.set_enabled(true);
        wait_for("connection", || c.client.is_connected()).await;
        ready.try_recv().expect("wake even before the thread waits");
        let first = client_addr_at_server(&server, &c).await;

        c.client.reconnect();
        wait_for("old connection closed", || !server.hub.send(first, b"x")).await;
        wait_for("new connection", || c.client.is_connected()).await;
        ready.try_recv().expect("wake on reconnection");
        assert!(ready.try_recv().is_err());
        assert_ne!(client_addr_at_server(&server, &c).await, first);
    }

    #[tokio::test]
    async fn reconnect_cuts_the_backoff_short() {
        let server = start_server(Timeouts::default()).await;
        let c = client_with_long_backoff(&server);
        c.client.set_enabled(true);
        wait_for("connection", || c.client.is_connected()).await;
        // The server closes the connection on such a message (SPEC §12.4).
        assert!(c.client.send(&vec![0u8; MAX_WS_MESSAGE + 1]));
        wait_for("disconnect", || !c.client.is_connected()).await;

        c.client.reconnect();
        wait_for("new connection", || c.client.is_connected()).await;
    }

    #[tokio::test]
    async fn network_changes_wake_only_a_subscribed_blocking_supervisor() {
        use futures_util::FutureExt as _;

        let server = start_server(Timeouts::default()).await;
        let c = client_for(&server, &server.ws_path, trusting(&server.cert_der));
        c.client.wake_blocking_supervisor();
        assert!(c.client.ready().now_or_never().is_none());
        let wake = c.client.ready_receiver().unwrap();
        assert!(wake.try_recv().is_err());
        // A move and a ready connection can arrive before the same step.
        c.client.wake_blocking_supervisor();
        c.client.wake_blocking_supervisor();
        assert_eq!(wake.try_recv(), Ok(()));
        assert!(wake.try_recv().is_err());
        assert!(c.client.ready().now_or_never().is_none());
        assert!(!c.client.is_connected());
    }

    #[tokio::test]
    async fn negative_reconnect_does_not_enable_a_disabled_client() {
        let server = start_server(Timeouts::default()).await;
        let c = client_for(&server, &server.ws_path, trusting(&server.cert_der));
        c.client.reconnect();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(server.hub.connection_count(), 0);
    }

    #[tokio::test]
    async fn reconnects_after_server_closes() {
        let server = start_server(Timeouts::default()).await;
        let c = client_for(&server, &server.ws_path, trusting(&server.cert_der));
        c.client.set_enabled(true);
        wait_for("connection", || c.client.is_connected()).await;
        let first = client_addr_at_server(&server, &c).await;

        // A message above MAX_WS_MESSAGE makes the server close the
        // connection (SPEC §12.4).
        assert!(c.client.send(&vec![0u8; MAX_WS_MESSAGE + 1]));
        wait_for("server drop", || !server.hub.send(first, b"x")).await;

        // The client reconnects by itself on a new TCP connection.
        let second = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if c.client.send(b"probe") {
                    if let Ok((addr, _)) =
                        tokio::time::timeout(Duration::from_millis(200), recv(&server.inbound))
                            .await
                    {
                        return addr;
                    }
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("reconnection");
        assert_ne!(first, second);
        // Drop the probes `wait_for` above delivered on the old connection.
        while c.inbound.try_recv().is_ok() {}
        assert!(server.hub.send(second, b"back"));
        assert_eq!(recv(&c.inbound).await.1, b"back");
    }

    #[tokio::test]
    async fn negative_oversized_inbound_message_closes_and_reconnects() {
        let server = start_server(Timeouts::default()).await;
        let c = client_for(&server, &server.ws_path, trusting(&server.cert_der));
        c.client.set_enabled(true);
        wait_for("connection", || c.client.is_connected()).await;
        let first = client_addr_at_server(&server, &c).await;

        // SPEC §12.4: a message above MAX_WS_MESSAGE closes the connection
        // without delivering anything.
        assert!(server.hub.send(first, &vec![0xEE; MAX_WS_MESSAGE + 1]));

        // The client drops the connection and, after its backoff, opens a
        // new one from another TCP address.
        let second = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if c.client.send(b"probe") {
                    if let Ok((addr, _)) =
                        tokio::time::timeout(Duration::from_millis(50), recv(&server.inbound)).await
                    {
                        if addr != first {
                            return addr;
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("reconnection");
        assert_ne!(first, second);
        // The old connection is gone on the server side too.
        wait_for("server drop", || !server.hub.send(first, b"x")).await;

        // Nothing from the oversized message reached the inbound channel.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(c.inbound.try_recv().is_err());

        // The new connection works.
        assert!(server.hub.send(second, b"back"));
        assert_eq!(recv(&c.inbound).await.1, b"back");
    }

    #[tokio::test]
    async fn reconnects_after_server_idle_timeout() {
        let timeouts = Timeouts {
            ws_handshake: Duration::from_millis(400),
            reject_after: Duration::from_millis(400),
            http_phase: Duration::from_secs(30),
        };
        let server = start_server(timeouts).await;
        let c = client_for(&server, &server.ws_path, trusting(&server.cert_der));
        c.client.set_enabled(true);
        wait_for("connection", || c.client.is_connected()).await;
        let first = client_addr_at_server(&server, &c).await;
        // The server closes the silent connection; the client notices and
        // connects again.
        let second = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if c.client.send(b"probe") {
                    if let Ok((addr, _)) =
                        tokio::time::timeout(Duration::from_millis(50), recv(&server.inbound)).await
                    {
                        if addr != first {
                            return addr;
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("reconnection");
        assert_ne!(first, second);
    }

    /// The name (`localhost`, which would lead to the server) is not looked
    /// up by the client itself: its answer has no route around the tunnel.
    #[tokio::test]
    async fn late_addrs_are_waited_for() {
        let server = start_server(Timeouts::default()).await;
        let (tx, _rx) = sync_channel(64);
        let mut settings = HttpsClientSettings {
            tcp_bbr: false,
            host: "localhost".to_string(),
            port: server.hub.local_addr().port(),
            addrs: Vec::new(),
            late_addrs: None,
            ws_path: server.ws_path.clone(),
            tls: trusting(&server.cert_der),
            framing: HttpsFraming::WebSocket,
        };
        let late = settings.wait_for_addrs().expect("no address yet");
        assert_eq!(
            (late.host.as_str(), late.port),
            ("localhost", settings.port)
        );
        let client = start_client_with_timing(settings.clone(), tx, fast_timing());
        let ready = client.ready_receiver().unwrap();
        client.set_enabled(true);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!client.is_connected());
        assert!(ready.try_recv().is_err());
        late.found.send(vec![server.hub.local_addr()]).unwrap();
        wait_for("connection", || client.is_connected()).await;
        ready.try_recv().expect("wake after a late DNS answer");

        settings.addrs = vec![server.hub.local_addr()];
        assert!(settings.wait_for_addrs().is_none(), "nothing to wait for");
    }

    #[tokio::test]
    async fn fixed_addrs_replace_name_resolution() {
        let server = start_server(Timeouts::default()).await;
        let port = server.hub.local_addr().port();
        let connect_with = |addrs: Vec<SocketAddr>| {
            let (tx, rx) = sync_channel(64);
            let settings = HttpsClientSettings {
                tcp_bbr: false,
                host: "localhost".to_string(),
                port,
                addrs,
                late_addrs: None,
                ws_path: server.ws_path.clone(),
                tls: trusting(&server.cert_der),
                framing: HttpsFraming::WebSocket,
            };
            Client {
                client: start_client_with_timing(settings, tx, fast_timing()),
                inbound: rx,
            }
        };
        // The fixed address is used; the name still gives SNI and the
        // certificate check.
        let c = connect_with(vec![server.hub.local_addr()]);
        c.client.set_enabled(true);
        wait_for("connection", || c.client.is_connected()).await;
        assert_eq!(c.client.remote_addr(), Some(server.hub.local_addr()));
        c.client.set_enabled(false);
        wait_for("server drop", || server.hub.connection_count() == 0).await;

        // Negative: with a fixed address where nothing listens, the client
        // does not fall back to resolving `localhost`, which would reach
        // the server on `port`.
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dead = closed.local_addr().unwrap();
        drop(closed);
        let c = connect_with(vec![dead]);
        c.client.set_enabled(true);
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!c.client.is_connected());
        assert_eq!(server.hub.connection_count(), 0);
        assert!(c.inbound.try_recv().is_err());
    }

    /// Runs a client with a journal against `port` until the journal has
    /// counted `count` events and returns its entries.
    async fn journal_of(
        port: u16,
        path: &str,
        tls: Arc<rustls::ClientConfig>,
        framing: HttpsFraming,
        count: u64,
    ) -> Vec<Event> {
        let (tx, _rx) = sync_channel(64);
        let settings = HttpsClientSettings {
            tcp_bbr: false,
            host: "localhost".to_string(),
            port,
            addrs: vec![SocketAddr::from(([127, 0, 0, 1], port))],
            late_addrs: None,
            ws_path: path.to_string(),
            tls,
            framing,
        };
        let journal = Arc::new(Journal::new());
        let tunnel = TunnelJournal::new(Arc::clone(&journal), "test");
        let client = spawn_client(settings, tx, fast_timing(), Some(tunnel));
        client.set_enabled(true);
        let counted = || journal.read(0).entries.iter().map(|e| e.count).sum::<u64>();
        wait_for("journal", || counted() >= count).await;
        let entries = journal.read(0).entries;
        let text = serde_json::to_string(&entries).unwrap();
        assert!(!text.contains(path.trim_start_matches('/')), "{text}");
        entries.into_iter().map(|e| e.event).collect()
    }

    #[tokio::test]
    async fn the_journal_tells_why_there_is_no_connection() {
        let failure = |events: Vec<Event>| match events.first() {
            Some(Event::HttpsFailed {
                reason,
                status,
                detail,
                ..
            }) => (*reason, *status, detail.is_some()),
            other => panic!("{other:?}"),
        };
        // Both framings: the server answers a wrong path with its site.
        for (http2, framing) in [(false, HttpsFraming::WebSocket), (true, HttpsFraming::H2)] {
            let server = start_server_with(Timeouts::default(), http2).await;
            let port = server.hub.local_addr().port();
            let tls = trusting(&server.cert_der);
            let events = journal_of(port, "/secret-path", tls, framing, 1).await;
            assert_eq!(failure(events), (HttpsFailure::Status, Some(404), false));
        }

        let server = start_server_with(Timeouts::default(), false).await;
        let port = server.hub.local_addr().port();
        let path = server.ws_path.clone();
        let events = journal_of(port, &path, client_tls_config(), HttpsFraming::WebSocket, 1).await;
        assert_eq!(
            serde_json::to_value(&events[0]).unwrap()["certificate_issue"],
            "unknown_issuer"
        );
        assert_eq!(failure(events), (HttpsFailure::Certificate, None, true));
        let tls = trusting(&server.cert_der);
        let events = journal_of(port, &path, tls.clone(), HttpsFraming::H2, 1).await;
        assert_eq!(failure(events), (HttpsFailure::NoHttp2, None, false));

        // Nobody listens.
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        let framing = HttpsFraming::WebSocket;
        let events = journal_of(port, &path, tls.clone(), framing, 1).await;
        assert_eq!(failure(events), (HttpsFailure::Tcp, None, true));

        // Something cuts the connection at the first byte of TLS.
        let cutter = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = cutter.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = cutter.accept().await {
                let _ = tcp.readable().await;
                drop(tcp);
            }
        });
        let events = journal_of(port, &path, tls, framing, 1).await;
        assert_eq!(failure(events), (HttpsFailure::Tls, None, true));
    }

    #[test]
    fn only_identified_certificate_failures_get_an_issue() {
        assert_eq!(
            verification_issue(&CertificateError::NotValidForName),
            Some(CertificateIssue::NameMismatch)
        );
        assert_eq!(
            verification_issue(&CertificateError::Revoked),
            Some(CertificateIssue::Revoked)
        );
        assert_eq!(verification_issue(&CertificateError::BadEncoding), None);
    }

    /// The error text of rustls holds the time of the attempt: with it no
    /// two failures would be the same.
    #[tokio::test]
    async fn failures_of_an_outdated_certificate_are_counted_in_one_entry() {
        for (from, to, issue, text) in [
            (
                2000,
                2001,
                CertificateIssue::Expired,
                "certificate expired at 978307200 (UNIX)",
            ),
            (
                3000,
                3001,
                CertificateIssue::NotYetValid,
                "certificate not valid before 32503680000 (UNIX)",
            ),
        ] {
            let key = rcgen::KeyPair::generate().unwrap();
            let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
            params.not_before = rcgen::date_time_ymd(from, 1, 1);
            params.not_after = rcgen::date_time_ymd(to, 1, 1);
            let cert = params.self_signed(&key).unwrap();
            let ck = rcgen::CertifiedKey {
                cert,
                signing_key: key,
            };
            let server = start_server_as(ck, Timeouts::default(), false).await;
            let started = std::time::Instant::now();
            let events = journal_of(
                server.hub.local_addr().port(),
                &server.ws_path,
                trusting(&server.cert_der),
                HttpsFraming::WebSocket,
                // More than a second of attempts.
                9,
            )
            .await;
            assert!(started.elapsed() > Duration::from_secs(1));
            let expected = Event::HttpsFailed {
                reason: HttpsFailure::Certificate,
                status: None,
                certificate_issue: Some(issue),
                detail: Some(text.into()),
            };
            assert_eq!(events, [expected]);
        }
    }

    #[tokio::test]
    async fn bad_h2_record_explains_the_cut_without_payload_or_path() {
        let (addr, cert, _) = raw_h2_server(b"\x00\x00private bytes").await;
        let events = journal_of(
            addr.port(),
            "/opaque-test-path",
            trusting(&cert),
            HttpsFraming::H2,
            2,
        )
        .await;
        let event = serde_json::to_value(&events[1]).unwrap();
        assert_eq!(event["code"], "https_lost");
        assert_eq!(event["reason"], "invalid_record");
        assert_eq!(event["framing"], "h2");
        assert_eq!(event["retry_ms"], 50);
        assert!(!event.to_string().contains("private bytes"));
    }

    #[tokio::test]
    async fn the_journal_tells_of_a_connection_that_is_cut() {
        let server = start_server(Timeouts::default()).await;
        let port = server.hub.local_addr().port();
        // A relay that cuts every connection after a while.
        let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut client, _)) = relay.accept().await {
                let mut server = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                let copy = tokio::io::copy_bidirectional(&mut client, &mut server);
                let _ = tokio::time::timeout(Duration::from_millis(400), copy).await;
            }
        });
        let events = journal_of(
            relay_addr.port(),
            &server.ws_path,
            trusting(&server.cert_der),
            HttpsFraming::WebSocket,
            2,
        )
        .await;
        let server = relay_addr.to_string();
        assert_eq!(
            events,
            [
                Event::HttpsConnected {
                    server: server.clone(),
                    framing: "websocket".into(),
                },
                Event::HttpsLost {
                    server,
                    reason: Some(HttpsLoss::ReadFailed),
                    framing: Some("websocket".into()),
                    retry_ms: Some(50),
                },
            ]
        );
    }

    #[tokio::test]
    async fn wrong_path_never_connects() {
        let server = start_server(Timeouts::default()).await;
        let c = client_for(&server, "/wrong", trusting(&server.cert_der));
        c.client.set_enabled(true);
        // Several backoff rounds of 404 answers.
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert!(!c.client.is_connected());
        assert!(!c.client.send(b"x"));
        assert_eq!(server.hub.connection_count(), 0);
        assert!(server.inbound.try_recv().is_err());
        // Fixing nothing, it keeps trying without panicking; disabling stops.
        c.client.set_enabled(false);
    }

    #[tokio::test]
    async fn untrusted_certificate_fails() {
        let server = start_server(Timeouts::default()).await;
        // Trusts another self-signed certificate, not the server's.
        let other = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let c = client_for(&server, &server.ws_path, trusting(other.cert.der()));
        c.client.set_enabled(true);
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!c.client.is_connected());
        assert_eq!(server.hub.connection_count(), 0);

        // The real roots do not trust a self-signed certificate either.
        let c = client_for(&server, &server.ws_path, client_tls_config());
        c.client.set_enabled(true);
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!c.client.is_connected());
        assert_eq!(server.hub.connection_count(), 0);
    }

    #[tokio::test]
    async fn https_ca_der_limits_trust_to_the_named_server() {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine as _;

        let server = start_server_with(Timeouts::default(), true).await;
        let other = start_server_with(Timeouts::default(), true).await;
        let addr = server.hub.local_addr();
        let peer: crate::config::PeerFileConfig = toml::from_str(&format!(
            "public_key = \"{}\"\nallowed_ips = [\"0.0.0.0/0\"]\n\
             https_endpoint = \"localhost:{}\"\nhttps_ca_der = \"{}\"",
            STANDARD.encode(TEST_SERVER_PUB),
            addr.port(),
            STANDARD.encode(server.cert_der.as_ref()),
        ))
        .unwrap();
        let mut settings = crate::client::https_client_settings(&peer, &TEST_SERVER_PUB)
            .unwrap()
            .unwrap();
        settings.addrs = vec![addr];
        Arc::make_mut(&mut settings.tls).alpn_protocols = client_alpn(HttpsFraming::Auto);
        let (conn, _, _) = connect(&settings, 0, CONNECT_TIMEOUT).await.unwrap();
        assert!(matches!(conn, Conn::H2(_)));
        drop(conn);

        // Same DNS name with a different issuer; same issuer with a wrong name.
        settings.addrs = vec![other.hub.local_addr()];
        assert!(matches!(
            connect(&settings, 0, CONNECT_TIMEOUT).await,
            Err(ConnectError::Tls(_))
        ));
        settings.addrs = vec![addr];
        settings.host = "wrong.invalid".into();
        assert!(matches!(
            connect(&settings, 0, CONNECT_TIMEOUT).await,
            Err(ConnectError::Tls(_))
        ));
    }

    #[tokio::test]
    async fn ca_file_adds_a_trusted_root() {
        let server = start_server(Timeouts::default()).await;
        let dir = TempDir::new("ca");
        let ca = dir.0.join("ca.pem");
        std::fs::write(&ca, pem_of(&server.cert_der)).unwrap();
        let tls = client_tls_config_with_ca_file(&ca).unwrap();
        assert_eq!(tls.alpn_protocols, vec![b"http/1.1".to_vec()]);
        let c = client_for(&server, &server.ws_path, tls);
        c.client.set_enabled(true);
        wait_for("connection", || c.client.is_connected()).await;
        let _ = client_addr_at_server(&server, &c).await;
    }

    #[tokio::test]
    async fn negative_ca_file_with_other_root_fails() {
        let server = start_server(Timeouts::default()).await;
        let other = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let dir = TempDir::new("ca-other");
        let ca = dir.0.join("ca.pem");
        std::fs::write(&ca, other.cert.pem()).unwrap();
        let c = client_for(
            &server,
            &server.ws_path,
            client_tls_config_with_ca_file(&ca).unwrap(),
        );
        c.client.set_enabled(true);
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!c.client.is_connected());
        assert_eq!(server.hub.connection_count(), 0);
    }

    #[test]
    fn negative_ca_file_rejects_bad_files() {
        let dir = TempDir::new("ca-bad");
        let missing = dir.0.join("missing.pem");
        assert!(matches!(
            client_tls_config_with_ca_file(&missing),
            Err(HttpsError::Certificate { .. })
        ));
        let empty = dir.0.join("empty.pem");
        std::fs::write(&empty, "no pem sections here\n").unwrap();
        assert!(matches!(
            client_tls_config_with_ca_file(&empty),
            Err(HttpsError::NoCertificates { .. })
        ));
        // A key alone is not a certificate.
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let key_only = dir.0.join("key.pem");
        std::fs::write(&key_only, ck.signing_key.serialize_pem()).unwrap();
        assert!(matches!(
            client_tls_config_with_ca_file(&key_only),
            Err(HttpsError::NoCertificates { .. })
        ));
        // A CERTIFICATE section that is not a certificate.
        let junk = dir.0.join("junk.pem");
        std::fs::write(
            &junk,
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        assert!(matches!(
            client_tls_config_with_ca_file(&junk),
            Err(HttpsError::Certificate { .. })
        ));
    }

    fn pem_of(der: &CertificateDer<'_>) -> String {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD.encode(der.as_ref());
        let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).unwrap());
            out.push('\n');
        }
        out.push_str("-----END CERTIFICATE-----\n");
        out
    }

    #[test]
    fn alpn_list_follows_framing() {
        let both = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        assert_eq!(client_alpn(HttpsFraming::Auto), both);
        assert_eq!(client_alpn(HttpsFraming::H2), both);
        assert_eq!(
            client_alpn(HttpsFraming::WebSocket),
            vec![b"http/1.1".to_vec()]
        );
        assert_eq!(HttpsFraming::default(), HttpsFraming::Auto);
        assert_eq!(h2_url("example.com", 443, "/p"), "https://example.com/p");
        assert_eq!(h2_url("::1", 8443, "/p"), "https://[::1]:8443/p");
    }

    /// ALPN list in the ClientHello the client sends for `framing`.
    async fn offered_alpn(framing: HttpsFraming) -> Vec<Vec<u8>> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, _rx) = sync_channel(1);
        let settings = HttpsClientSettings {
            tcp_bbr: false,
            host: "localhost".to_string(),
            port: addr.port(),
            addrs: vec![addr],
            late_addrs: None,
            ws_path: "/x".to_string(),
            tls: client_tls_config(),
            framing,
        };
        let client = start_client_with_timing(settings, tx, fast_timing());
        client.set_enabled(true);
        let (tcp, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let start = tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), tcp)
            .await
            .unwrap();
        let hello = start.client_hello();
        let alpn = hello
            .alpn()
            .map(|list| list.map(<[u8]>::to_vec).collect())
            .unwrap_or_default();
        client.set_enabled(false);
        alpn
    }

    #[tokio::test]
    async fn client_offers_alpn_by_framing() {
        let both = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        assert_eq!(offered_alpn(HttpsFraming::Auto).await, both);
        assert_eq!(offered_alpn(HttpsFraming::H2).await, both);
        assert_eq!(
            offered_alpn(HttpsFraming::WebSocket).await,
            vec![b"http/1.1".to_vec()]
        );
    }

    /// Connects `framing` to `server`, checks the framing in use and one
    /// message each way.
    async fn connects_with(server: &Server, framing: HttpsFraming, expect: HttpsFraming) {
        let c = client_with(server, &server.ws_path, trusting(&server.cert_der), framing);
        c.client.set_enabled(true);
        wait_for("connection", || c.client.is_connected()).await;
        assert_eq!(c.client.framing(), Some(expect));
        let local = client_addr_at_server(server, &c).await;
        assert!(server.hub.send(local, b"reply"));
        assert_eq!(
            recv(&c.inbound).await,
            (server.hub.local_addr(), b"reply".to_vec())
        );
        c.client.set_enabled(false);
        wait_for("disconnect", || c.client.framing().is_none()).await;
        wait_for("server drop", || server.hub.connection_count() == 0).await;
    }

    #[tokio::test]
    async fn framing_follows_server_alpn() {
        let h2_server = start_server_with(Timeouts::default(), true).await;
        let h1_server = start_server_with(Timeouts::default(), false).await;
        // Auto takes h2 where offered and falls back to the WebSocket.
        connects_with(&h2_server, HttpsFraming::Auto, HttpsFraming::H2).await;
        connects_with(&h1_server, HttpsFraming::Auto, HttpsFraming::WebSocket).await;
        // H2 on an HTTP/2 server; WebSocket still works on one.
        connects_with(&h2_server, HttpsFraming::H2, HttpsFraming::H2).await;
        connects_with(&h2_server, HttpsFraming::WebSocket, HttpsFraming::WebSocket).await;
    }

    /// Collects formatted log output (test only).
    #[derive(Clone, Default)]
    struct LogBuf(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for LogBuf {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuf {
        type Writer = LogBuf;

        fn make_writer(&'a self) -> LogBuf {
            self.clone()
        }
    }

    fn capture_debug_log() -> (LogBuf, tracing::subscriber::DefaultGuard, tracing::Dispatch) {
        let logs = LogBuf::default();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(logs.clone())
            .finish();
        // Thread-local: the test runtime, server and client all run on
        // this thread.
        let guard = tracing::subscriber::set_default(subscriber);
        // While only one dispatcher exists, tracing-core caches a callsite's
        // interest from the default of whichever thread hits it first, so a
        // test on another thread could disable these callsites for this one.
        // A second live dispatcher makes it consult every dispatcher.
        let second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        tracing::callsite::rebuild_interest_cache();
        (logs, guard, second)
    }

    #[tokio::test]
    async fn inbound_drops_are_bounded_and_do_not_stop_a_full_queue() {
        for framing in [HttpsFraming::WebSocket, HttpsFraming::H2] {
            let (logs, _guard, _second) = capture_debug_log();
            let drops = |role: &str| {
                let prefix = format!(
                    "HTTPS inbound drops role={role} framing={} ",
                    framing_name(framing)
                );
                let bytes = logs.0.lock().unwrap();
                std::str::from_utf8(&bytes)
                    .unwrap()
                    .lines()
                    .filter_map(|line| {
                        line.split_once(prefix.as_str())
                            .map(|(_, tail)| tail.to_owned())
                    })
                    .collect::<Vec<_>>()
            };
            let server = start_server_with(Timeouts::default(), true).await;
            let connect = || {
                let c = client_with(
                    &server,
                    &server.ws_path,
                    trusting(&server.cert_der),
                    framing,
                );
                c.client.set_enabled(true);
                c
            };
            let c = connect();
            wait_for("connection", || c.client.is_connected()).await;
            let remote = client_addr_at_server(&server, &c).await;
            // Both test channels hold 64 messages. Let eight more arrive.
            for _ in 0..72 {
                assert!(c.client.send(b"private-test-data"));
                assert!(server.hub.send(remote, b"private-test-data"));
            }
            wait_for("both receive queues to overflow", || {
                ["server", "client"]
                    .iter()
                    .all(|role| drops(role).iter().any(|s| s.ends_with("total=8")))
            })
            .await;
            let full = [1, 2, 4, 8].map(|n| format!("reason=\"full\" total={n}"));
            for (role, rx) in [("client", &c.inbound), ("server", &server.inbound)] {
                assert_eq!(drops(role), full);
                assert_eq!(rx.try_iter().count(), 64);
            }
            assert_eq!(client_addr_at_server(&server, &c).await, remote);
            assert!(server.hub.send(remote, b"next"));
            assert_eq!(recv(&c.inbound).await.1, b"next");

            drop(c.inbound);
            assert!(server.hub.send(remote, b"closed"));
            wait_for("client shutdown", || !c.client.is_connected()).await;
            assert_eq!(drops("client")[4], "reason=\"closed\" total=1");

            // A different connection feeds the same server queue.
            let next = connect();
            wait_for("next connection", || next.client.is_connected()).await;
            for _ in 0..72 {
                assert!(next.client.send(b"private-test-data"));
            }
            wait_for("shared server counter", || drops("server").len() >= 5).await;
            drop(server.inbound);
            assert!(next.client.send(b"closed"));
            wait_for("closed server queue", || drops("server").len() >= 6).await;
            assert_eq!(
                &drops("server")[4..],
                ["reason=\"full\" total=16", "reason=\"closed\" total=1"]
            );
        }
    }

    #[tokio::test]
    async fn debug_log_names_the_framing_but_not_the_path() {
        let (logs, _guard, _second) = capture_debug_log();
        let server = start_server_with(Timeouts::default(), true).await;
        connects_with(&server, HttpsFraming::H2, HttpsFraming::H2).await;
        connects_with(&server, HttpsFraming::WebSocket, HttpsFraming::WebSocket).await;

        let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        let lines = |msg: &str, framing: &str| {
            text.lines()
                .filter(|l| l.contains(msg) && l.contains(framing))
                .count()
        };
        // Client and server each say which framing a connection uses.
        assert_eq!(
            lines("https transport connected", "framing=h2"),
            1,
            "{text}"
        );
        assert_eq!(lines("https transport connected", "framing=websocket"), 1);
        assert_eq!(lines("https tunnel opened", "framing=h2"), 1);
        assert_eq!(lines("https tunnel opened", "framing=websocket"), 1);
        // The secret path is never logged.
        assert!(!text.contains(&server.ws_path));
    }

    #[tokio::test]
    async fn negative_h2_framing_never_connects_to_http11_server() {
        let server = start_server_with(Timeouts::default(), false).await;
        let c = client_with(
            &server,
            &server.ws_path,
            trusting(&server.cert_der),
            HttpsFraming::H2,
        );
        c.client.set_enabled(true);
        // Several backoff rounds of ALPN http/1.1 answers.
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert!(!c.client.is_connected());
        assert_eq!(c.client.framing(), None);
        assert_eq!(server.hub.connection_count(), 0);
        assert!(server.inbound.try_recv().is_err());
        assert!(!format!("{}", ConnectError::NoH2).contains(&server.ws_path));
    }

    #[tokio::test]
    async fn negative_h2_wrong_path_never_connects() {
        let server = start_server_with(Timeouts::default(), true).await;
        let c = client_with(
            &server,
            "/wrong",
            trusting(&server.cert_der),
            HttpsFraming::H2,
        );
        c.client.set_enabled(true);
        // Several backoff rounds of decoy 404 answers.
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert!(!c.client.is_connected());
        assert_eq!(server.hub.connection_count(), 0);
        assert!(server.inbound.try_recv().is_err());
        let text = format!("{}", ConnectError::H2Status(StatusCode::NOT_FOUND));
        assert!(text.contains("404") && !text.contains("/wrong"));
    }

    #[test]
    fn h2_stop_watch_survives_ready_frames_until_disable_or_shutdown() {
        use futures_util::FutureExt;

        for disable in [true, false] {
            let (tx, mut rx) = watch::channel(true);
            let stop = until_disabled(&mut rx);
            tokio::pin!(stop);
            // Other branches can repeatedly win the session select.
            for _ in 0..8 {
                assert!(stop.as_mut().now_or_never().is_none());
            }
            // The latest value still wins if the client was re-enabled
            // between polls. A stale notification must not end the session.
            tx.send(false).unwrap();
            tx.send(true).unwrap();
            assert!(stop.as_mut().now_or_never().is_none());
            if disable {
                tx.send(false).unwrap();
                assert!(matches!(stop.now_or_never(), Some(Stop::Disabled)));
            } else {
                drop(tx);
                assert!(matches!(stop.now_or_never(), Some(Stop::Shutdown)));
            }
        }
    }

    #[tokio::test]
    async fn h2_carries_messages_both_ways() {
        let server = start_server_with(Timeouts::default(), true).await;
        let c = client_with(
            &server,
            &server.ws_path,
            trusting(&server.cert_der),
            HttpsFraming::H2,
        );
        c.client.set_enabled(true);
        wait_for("connection", || c.client.is_connected()).await;
        assert_eq!(c.client.remote_addr(), Some(server.hub.local_addr()));
        let local = client_addr_at_server(&server, &c).await;

        for len in [1, 1410, MAX_WS_MESSAGE] {
            let msg = vec![0xC3; len];
            assert!(c.client.send(&msg));
            assert_eq!(recv(&server.inbound).await, (local, msg.clone()));
            assert!(server.hub.send(local, &msg));
            assert_eq!(recv(&c.inbound).await, (server.hub.local_addr(), msg));
        }

        // Many messages at once, in order, both ways (the inbound channels
        // hold 64).
        let msgs: Vec<Vec<u8>> = (0..60u8)
            .map(|n| vec![n; 50 + usize::from(n) * 30])
            .collect();
        for m in &msgs {
            assert!(c.client.send(m));
        }
        for m in &msgs {
            assert_eq!(&recv(&server.inbound).await.1, m);
        }
        for m in &msgs {
            assert!(server.hub.send(local, m));
        }
        for m in &msgs {
            assert_eq!(&recv(&c.inbound).await.1, m);
        }
    }

    #[tokio::test]
    async fn h2_disable_closes_and_enable_reconnects() {
        let server = start_server_with(Timeouts::default(), true).await;
        let c = client_with(
            &server,
            &server.ws_path,
            trusting(&server.cert_der),
            HttpsFraming::H2,
        );
        c.client.set_enabled(true);
        wait_for("connection", || c.client.is_connected()).await;
        wait_for("server side", || server.hub.connection_count() == 1).await;

        c.client.set_enabled(false);
        wait_for("disconnect", || !c.client.is_connected()).await;
        assert_eq!(c.client.framing(), None);
        assert!(!c.client.send(b"x"));
        // The server sees the request body end and drops the connection.
        wait_for("server drop", || server.hub.connection_count() == 0).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(server.hub.connection_count(), 0);

        c.client.set_enabled(true);
        wait_for("reconnection", || c.client.is_connected()).await;
        assert_eq!(c.client.framing(), Some(HttpsFraming::H2));
    }

    #[tokio::test]
    async fn h2_reconnects_after_server_closes() {
        let timeouts = Timeouts {
            ws_handshake: Duration::from_millis(400),
            reject_after: Duration::from_millis(400),
            http_phase: Duration::from_secs(30),
        };
        let server = start_server_with(timeouts, true).await;
        let c = client_with(
            &server,
            &server.ws_path,
            trusting(&server.cert_der),
            HttpsFraming::H2,
        );
        c.client.set_enabled(true);
        wait_for("connection", || c.client.is_connected()).await;
        let first = client_addr_at_server(&server, &c).await;
        // Nothing is touched, so the server closes the tunnel after
        // ws_handshake; the client notices and connects again.
        let second = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if c.client.send(b"probe") {
                    if let Ok((addr, _)) =
                        tokio::time::timeout(Duration::from_millis(50), recv(&server.inbound)).await
                    {
                        if addr != first {
                            return addr;
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("reconnection");
        assert_ne!(first, second);
        assert_eq!(c.client.framing(), Some(HttpsFraming::H2));
        while c.inbound.try_recv().is_ok() {}
        assert!(server.hub.send(second, b"back"));
        assert_eq!(recv(&c.inbound).await.1, b"back");
    }

    /// A TLS server with ALPN `h2` that answers every request `200` with
    /// `payload` as the start of a body it keeps open. Returns its address,
    /// certificate and the number of TCP connections accepted.
    async fn raw_h2_server(
        payload: &'static [u8],
    ) -> (SocketAddr, CertificateDer<'static>, Arc<AtomicUsize>) {
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
        let mut config = rustls::ServerConfig::builder_with_provider(ring_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![ck.cert.der().clone()], key)
            .unwrap();
        config.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let accepted = Arc::clone(&count);
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                accepted.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let service = hyper::service::service_fn(move |req: Request<Incoming>| {
                        let (tx, rx) = mpsc::channel(1);
                        let _ = tx.try_send(bytes::Bytes::from_static(payload));
                        // Keep both bodies open as long as the stream lives.
                        tokio::spawn(async move {
                            let _request_body = req.into_body();
                            tx.closed().await;
                        });
                        async move {
                            Ok::<_, std::convert::Infallible>(hyper::Response::new(
                                ChannelBody::new(rx),
                            ))
                        }
                    });
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), service)
                        .await;
                });
            }
        });
        (addr, ck.cert.der().clone(), count)
    }

    fn client_of_raw(addr: SocketAddr, cert: &CertificateDer<'static>) -> Client {
        let (tx, rx) = sync_channel(64);
        let settings = HttpsClientSettings {
            tcp_bbr: false,
            host: "localhost".to_string(),
            port: addr.port(),
            addrs: vec![addr],
            late_addrs: None,
            ws_path: "/tunnel".to_string(),
            tls: trusting(cert),
            framing: HttpsFraming::H2,
        };
        Client {
            client: start_client_with_timing(settings, tx, fast_timing()),
            inbound: rx,
        }
    }

    #[tokio::test]
    async fn negative_bad_records_from_server_close_and_reconnect() {
        // Control: a valid record is delivered and the connection stays.
        let (addr, cert, count) = raw_h2_server(&[0, 2, b'h', b'i']).await;
        let c = client_of_raw(addr, &cert);
        c.client.set_enabled(true);
        assert_eq!(recv(&c.inbound).await, (addr, b"hi".to_vec()));
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(c.client.is_connected());
        assert_eq!(count.load(Ordering::SeqCst), 1);

        // A record of length 0 or above MAX_WS_MESSAGE ends the connection
        // (SPEC §12.4.2); the client reconnects, nothing is delivered.
        const TOO_LONG: [u8; 3] = [0x08, 0x01, 0];
        for payload in [&[0u8, 0, 1][..], &TOO_LONG[..], &[0xff, 0xff][..]] {
            let (addr, cert, count) = raw_h2_server(payload).await;
            let c = client_of_raw(addr, &cert);
            c.client.set_enabled(true);
            wait_for("reconnections", || count.load(Ordering::SeqCst) >= 3).await;
            assert!(c.inbound.try_recv().is_err(), "{payload:?}");
        }

        // A truncated record is never delivered; the connection stays.
        let (addr, cert, count) = raw_h2_server(&[0, 9, 1, 2, 3]).await;
        let c = client_of_raw(addr, &cert);
        c.client.set_enabled(true);
        wait_for("connection", || c.client.is_connected()).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(c.client.is_connected());
        assert_eq!(count.load(Ordering::SeqCst), 1);
        assert!(c.inbound.try_recv().is_err());
    }

    #[tokio::test]
    async fn pinned_failover_respects_required_framing_and_start_index() {
        let first = start_server_with(Timeouts::default(), false).await;
        let second = start_server_with(Timeouts::default(), true).await;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(first.cert_der.clone()).unwrap();
        roots.add(second.cert_der.clone()).unwrap();
        let mut tls = client_tls_config_with_roots(roots);
        Arc::make_mut(&mut tls).alpn_protocols = client_alpn(HttpsFraming::H2);
        let address = second.hub.local_addr();
        let mut settings = HttpsClientSettings {
            tcp_bbr: false,
            host: "localhost".into(),
            port: address.port(),
            addrs: vec![first.hub.local_addr(), address],
            late_addrs: None,
            ws_path: second.ws_path.clone(),
            tls,
            framing: HttpsFraming::H2,
        };
        // Both certificates are trusted. The first server only offers HTTP/1.1.
        let (conn, remote, _) = connect(&settings, 0, CONNECT_TIMEOUT).await.unwrap();
        assert_eq!(remote, address);
        assert!(matches!(conn, Conn::H2(_)));
        // Both can serve Auto. Starting from the second must choose that address.
        settings.framing = HttpsFraming::Auto;
        let (_, remote, _) = connect(&settings, 1, CONNECT_TIMEOUT).await.unwrap();
        assert_eq!(remote, address);
    }

    // Distinct ports work even on systems with just one IPv4 loopback address.
    // The first service accepts TCP but cannot complete TLS.
    async fn tls_failover(stall: bool) {
        let server = start_server_with(Timeouts::default(), true).await;
        let good = server.hub.local_addr();
        let stub = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bad = stub.local_addr().unwrap();
        let (tx, _inbound) = sync_channel(64);
        let settings = HttpsClientSettings {
            tcp_bbr: false,
            host: "localhost".into(),
            port: good.port(),
            addrs: vec![bad, good],
            late_addrs: None,
            ws_path: server.ws_path.clone(),
            tls: trusting(&server.cert_der),
            framing: HttpsFraming::H2,
        };
        let timing = Timing {
            connect_timeout: Duration::from_secs(3),
            ..fast_timing()
        };
        let c = start_client_with_timing(settings, tx, timing);
        c.set_enabled(true);
        let (stream, _) = tokio::time::timeout(Duration::from_secs(2), stub.accept())
            .await
            .unwrap()
            .unwrap();
        let held = stall.then_some(stream);
        // Must reach the second address in this attempt, even if the
        // first one never responds. Keep its TCP listener open throughout.
        tokio::time::timeout(
            Duration::from_millis(2600),
            wait_for("second address", || c.remote_addr() == Some(good)),
        )
        .await
        .expect("healthy server was never tried");
        assert_eq!(c.framing(), Some(HttpsFraming::H2));
        c.set_enabled(false);
        drop(held);
    }

    #[tokio::test]
    async fn tls_error_tries_next_pinned_address() {
        tls_failover(false).await;
    }

    #[tokio::test]
    async fn stalled_tls_leaves_time_for_second_address() {
        tls_failover(true).await;
    }
}
