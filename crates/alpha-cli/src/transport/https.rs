//! HTTPS transport, server side (`SPEC.md` §12).
//!
//! Stack: TCP -> TLS (`rustls`, ring provider) -> by ALPN either HTTP/1.1
//! (`hyper`) with a WebSocket on the secret path, or HTTP/2 (`hyper`) with
//! one tunnel stream (`POST` on the secret path) whose bodies carry records
//! (`SPEC.md` §12.4.2) -> messages. Every other request gets a decoy static
//! site, over either HTTP version.
//!
//! This module only moves opaque message bytes. It does not parse, check or
//! answer protocol messages: every message received (a binary WebSocket
//! message or one record of the tunnel stream) goes to the `inbound` channel
//! together with the client's TCP address, and the caller answers through
//! [`HttpsHub::send`]. The caller does not know which framing a connection
//! uses.

// Only the Linux data plane runs the HTTPS server so far (`SPEC.md` §12);
// on other targets the module is compiled for `check-config` and tests.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use crate::AtomicU64;
use std::collections::HashMap;
use std::convert::Infallible;
use std::fmt;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use alpha_core::constants::{
    MAX_WS_MESSAGE, REJECT_AFTER_SECS, WS_HANDSHAKE_TIMEOUT_SECS, WS_SEND_QUEUE,
};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use bytes::{Buf as _, Bytes};
use futures_util::StreamExt as _;
use http_body_util::{combinators::MapFrame, BodyExt as _, Either, Full};
use hyper::body::{Frame, Incoming};
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use subtle::ConstantTimeEq as _;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

use super::certificate::FileCertificate;
use super::records::{
    send_pending, unprefixed, BatchEncoder, BodyChunk, ChannelBody, RecordDecoder,
};
use super::slots::{Slot, Slots};
use crate::udp_family;

/// Time limit for the TLS handshake plus the whole plain HTTP phase of one
/// connection (until it is upgraded to WebSocket or closed). Keeps idle or
/// slow sockets from piling up; a real browser finishes far sooner.
const HTTP_PHASE_TIMEOUT: Duration = Duration::from_secs(30);

/// Upper bound on concurrently open TCP connections (TLS, HTTP and WebSocket
/// together). Connections above it are closed right after `accept`, so a flood
/// of sockets cannot exhaust file descriptors or memory.
const MAX_CONNECTIONS: usize = 1024;

/// Upper bound on the connections of one address (one /64 of IPv6) that have
/// not opened a tunnel yet, so that idle sockets of one host cannot take all
/// of [`MAX_CONNECTIONS`]. One /48 of IPv6 may hold twice as many.
const MAX_GUESTS_PER_ADDRESS: usize = 64;

/// Largest decoy-site file served from `site_dir`. Bigger files get `404`,
/// so one request cannot pull an arbitrary amount of data into memory.
const MAX_SITE_FILE: u64 = 16 * 1024 * 1024;

/// Pause between two warnings about refused connections, so a flood does not
/// fill the log.
const REFUSED_WARNING_PAUSE: Duration = Duration::from_secs(60);

/// Pause after a failed `accept` (for example, out of file descriptors), so
/// the loop does not spin.
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);

/// HTTP/2 receive window of one stream (`SETTINGS_INITIAL_WINDOW_SIZE`).
/// It caps the upload speed of the tunnel stream at about window / RTT, so
/// it must not be smaller than what TCP itself allows (`SPEC.md` §12.4.2).
/// Measured in netns (`docs/benchmarks.md`): with 4 MiB the stream was 15%
/// slower than the WebSocket at 50 ms RTT; with 16 MiB both framings run
/// at the same speed at 50 and 100 ms. The tunnel task reads the body as
/// soon as it arrives, so the window is rarely filled and costs no memory.
const H2_STREAM_WINDOW: u32 = 16 * 1024 * 1024;

/// HTTP/2 receive window of the whole connection. Twice the stream window,
/// so decoy requests on the tunnel's connection cannot starve the tunnel.
const H2_CONN_WINDOW: u32 = 2 * H2_STREAM_WINDOW;

/// `SETTINGS_MAX_CONCURRENT_STREAMS` of the server: enough for a browser
/// loading the decoy site, small enough to bound one connection's work.
const H2_MAX_CONCURRENT_STREAMS: u32 = 100;

/// ALPN protocol id of HTTP/2.
const ALPN_H2: &[u8] = b"h2";

/// ALPN protocol id of HTTP/1.1.
const ALPN_HTTP11: &[u8] = b"http/1.1";

/// `content-type` of both bodies of the tunnel stream (`SPEC.md` §12.4.2).
const TUNNEL_CONTENT_TYPE: &str = "application/octet-stream";

/// Built-in neutral page served on `/` when no `site_dir` is configured
/// (`SPEC.md` §12.6). Nothing in it hints at a VPN.
const DEFAULT_INDEX: &str = "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>Welcome</title>\n</head>\n\
<body>\n<h1>Welcome</h1>\n<p>This site is under construction. Please check back later.</p>\n</body>\n</html>\n";

/// Body of every `404` response.
const NOT_FOUND_PAGE: &str =
    "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
<title>404 Not Found</title>\n</head>\n<body>\n<h1>Not Found</h1>\n\
<p>The requested URL was not found on this server.</p>\n</body>\n</html>\n";

/// Builds the secret WebSocket path for a server public key (`SPEC.md` §12.3):
/// `"/" + base64url-no-pad(derive_ws_path_secret(server_pub))`.
pub fn ws_path(server_pub: &[u8; 32]) -> String {
    let secret = alpha_core::derive_ws_path_secret(server_pub);
    format!("/{}", URL_SAFE_NO_PAD.encode(secret))
}

/// Error while building the server TLS configuration.
///
/// Messages name files and reasons only; they never contain key bytes or PEM
/// contents.
#[derive(Debug)]
pub enum HttpsError {
    /// The certificate file could not be read or parsed as PEM.
    Certificate {
        /// Path of the certificate file.
        path: PathBuf,
    },
    /// The certificate file has no `CERTIFICATE` sections.
    NoCertificates {
        /// Path of the certificate file.
        path: PathBuf,
    },
    /// The private key file could not be read or holds no supported PEM key.
    PrivateKey {
        /// Path of the private key file.
        path: PathBuf,
    },
    /// `rustls` rejected the configuration (for example, the key does not
    /// match the certificate or uses an unsupported algorithm).
    Tls(rustls::Error),
}

impl fmt::Display for HttpsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HttpsError::Certificate { path } => write!(
                f,
                "cannot read PEM certificate chain from {}",
                path.display()
            ),
            HttpsError::NoCertificates { path } => {
                write!(f, "no certificates found in {}", path.display())
            }
            HttpsError::PrivateKey { path } => {
                write!(f, "cannot read PEM private key from {}", path.display())
            }
            HttpsError::Tls(e) => write!(f, "invalid TLS configuration: {e}"),
        }
    }
}

impl std::error::Error for HttpsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            HttpsError::Tls(e) => Some(e),
            _ => None,
        }
    }
}

/// Builds the server TLS configuration around a PEM certificate chain and a
/// PEM private key: `rustls` with the ring provider, TLS 1.3 and TLS 1.2
/// (the default AEAD, forward-secret suites), ALPN `["http/1.1"]`
/// (`SPEC.md` §3, §12.2). A renewed certificate is picked up from the same
/// files. [`start_server`] replaces the ALPN list according to
/// [`HttpsServerSettings::http2`].
pub fn server_tls_config(
    cert_pem: &Path,
    key_pem: &Path,
) -> Result<Arc<rustls::ServerConfig>, HttpsError> {
    let certificate = FileCertificate::open(cert_pem, key_pem)?;
    let mut config = rustls::ServerConfig::builder_with_provider(ring_provider())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(HttpsError::Tls)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(certificate));
    // SPEC §12.2: http/1.1 alone is always valid; `start_server` adds h2
    // when HTTP/2 is enabled.
    config.alpn_protocols = vec![ALPN_HTTP11.to_vec()];
    Ok(Arc::new(config))
}

/// ALPN list of the server (`SPEC.md` §12.2): `h2, http/1.1` with HTTP/2
/// enabled, otherwise `http/1.1` only.
fn server_alpn(http2: bool) -> Vec<Vec<u8>> {
    if http2 {
        vec![ALPN_H2.to_vec(), ALPN_HTTP11.to_vec()]
    } else {
        vec![ALPN_HTTP11.to_vec()]
    }
}

/// The `rustls` crypto provider backed by `ring` (`SPEC.md` §3).
///
/// rustls 0.23.48 deprecated the ring provider because it has no post-quantum
/// key exchange. That is accepted here: TLS is camouflage only, and the
/// tunnel's post-quantum confidentiality comes from the protocol handshake
/// inside it (`SPEC.md` §3, §4). SPEC §3 requires ring so that no second
/// crypto implementation (aws-lc) enters the build.
#[allow(deprecated)]
pub(crate) fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Settings of the HTTPS transport server.
#[derive(Clone)]
pub struct HttpsServerSettings {
    /// TCP address to listen on (usually port 443).
    pub listen: SocketAddr,
    /// Server TLS configuration, see [`server_tls_config`].
    pub tls: Arc<rustls::ServerConfig>,
    /// Secret WebSocket path including the leading `/`, see [`ws_path`].
    pub ws_path: String,
    /// Directory of the decoy static site. `None` serves a built-in neutral
    /// page on `/` and `404` elsewhere.
    pub site_dir: Option<PathBuf>,
    /// Also serve HTTP/2: ALPN `h2, http/1.1`, the decoy site over HTTP/2 and
    /// the tunnel stream (`SPEC.md` §12.2, §12.4). `false` keeps ALPN
    /// `http/1.1` and the WebSocket only. Its ALPN list replaces the one in
    /// `tls`.
    pub http2: bool,
    /// Try BBR on this listener (Linux only). A missing module is non-fatal.
    pub tcp_bbr: bool,
}

/// Timers of one server, split out so tests can shorten them.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Timeouts {
    /// Close a tunnel (WebSocket or HTTP/2 stream) if no valid message
    /// arrived this long after it opened (`WS_HANDSHAKE_TIMEOUT`).
    pub(crate) ws_handshake: Duration,
    /// Close a tunnel if no valid message arrived this long after the last
    /// one (`REJECT_AFTER_SECS`); also the limit on one stalled send.
    pub(crate) reject_after: Duration,
    /// Limit on TLS handshake plus the plain HTTP phase: an HTTP/1.1
    /// connection until Upgrade, an HTTP/2 connection until its tunnel
    /// stream opens.
    pub(crate) http_phase: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            ws_handshake: Duration::from_secs(WS_HANDSHAKE_TIMEOUT_SECS),
            reject_after: Duration::from_secs(REJECT_AFTER_SECS),
            http_phase: HTTP_PHASE_TIMEOUT,
        }
    }
}

/// Send side of one live tunnel (WebSocket or HTTP/2 stream).
struct ConnEntry {
    /// Distinguishes a connection from a newer one with the same address.
    id: u64,
    tx: Arc<super::SendQueue>,
    /// Time of the last valid inbound message, see [`HttpsHub::touch`].
    last_valid: Arc<AtomicU64>,
}

/// Value of a connection's `last_valid` before any valid message arrived.
const NEVER_VALID: u64 = 0;

/// Registry of live tunnels keyed by the client's remote TCP address
/// (`SPEC.md` §12.5). One TCP connection carries at most one tunnel,
/// WebSocket or HTTP/2 stream, so the address is unambiguous.
pub struct HttpsHub {
    conns: Mutex<HashMap<SocketAddr, ConnEntry>>,
    next_id: AtomicU64,
    local_addr: SocketAddr,
    /// Origin of the `last_valid` timestamps of all connections.
    epoch: std::time::Instant,
}

/// Tied to the tunnel future. The HTTP/2 driver can finish first and
/// cancel that future before its body loop returns (SPEC §12.5).
#[must_use]
struct Registration<'a> {
    hub: &'a HttpsHub,
    remote: SocketAddr,
    id: u64,
    rx: super::QueueReceiver,
    #[cfg(target_os = "linux")]
    // A replacement must still close the old receiver. The monitor never owns a sender.
    queue: std::sync::Weak<super::SendQueue>,
    last_valid: Arc<AtomicU64>,
}

impl Drop for Registration<'_> {
    fn drop(&mut self) {
        let mut conns = self.hub.lock();
        if conns
            .get(&self.remote)
            .is_some_and(|entry| entry.id == self.id)
        {
            conns.remove(&self.remote);
        }
    }
}

impl HttpsHub {
    fn new(local_addr: SocketAddr) -> Self {
        Self {
            conns: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(0),
            local_addr,
            epoch: std::time::Instant::now(),
        }
    }

    /// Records that the protocol core accepted a message that arrived over
    /// the connection from `remote`: a valid Init, or a packet that passed
    /// AEAD and the replay check. This keeps the connection open for
    /// another `REJECT_AFTER_SECS` (`SPEC.md` §12.6).
    ///
    /// Must be called only after the message passed verification
    /// (`CLAUDE.md` §6.9), so unauthenticated junk cannot keep a connection
    /// alive. Never blocks for long: one short map lookup and one atomic
    /// store, so the data plane calls it at most once per connection and
    /// receive batch. Unknown addresses are ignored.
    pub fn touch(&self, remote: SocketAddr) {
        // Stored as milliseconds since `epoch`, plus one so that zero stays
        // "never". A millisecond is far finer than the 180 s timer needs.
        let stamp = u64::try_from(self.epoch.elapsed().as_millis())
            .unwrap_or(u64::MAX - 1)
            .saturating_add(1);
        if let Some(entry) = self.lock().get(&remote) {
            entry.last_valid.fetch_max(stamp, Ordering::Relaxed);
        }
    }

    /// Instant of the last valid message recorded in `last_valid`, or `None`
    /// if there was none.
    fn last_valid_at(&self, last_valid: &AtomicU64) -> Option<Instant> {
        match last_valid.load(Ordering::Relaxed) {
            NEVER_VALID => None,
            stamp => Some(Instant::from_std(
                self.epoch + Duration::from_millis(stamp - 1),
            )),
        }
    }

    /// Queues one protocol message for the connection from `remote`.
    ///
    /// Never blocks, so it can be called from plain OS threads. Returns
    /// `false` if there is no such connection or its queue
    /// (`WS_SEND_QUEUE`, `SPEC.md` §12.7) is full; the message is then dropped
    /// like a lost UDP packet.
    pub fn send(&self, remote: SocketAddr, msg: &[u8]) -> bool {
        let conns = self.lock();
        match conns.get(&remote) {
            Some(entry) => entry.tx.send(msg),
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
        let tx = self.lock().get(&remote).map(|entry| entry.tx.clone());
        tx.map_or(0, |tx| tx.send_batch(writer, packets))
    }

    /// Address the server is listening on.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// The registered tunnel has carried a valid message (SPEC §12.6).
    /// A newly opened connection at a reused address starts unverified.
    pub fn has_verified_connection(&self, remote: SocketAddr) -> bool {
        self.lock()
            .get(&remote)
            .is_some_and(|entry| entry.last_valid.load(Ordering::Relaxed) != NEVER_VALID)
    }

    /// Number of live tunnels.
    #[cfg(test)]
    pub fn connection_count(&self) -> usize {
        self.lock().len()
    }

    /// Replaces an older connection from this address. Dropping the old
    /// registration must leave the new one intact.
    fn register(&self, remote: SocketAddr) -> Registration<'_> {
        let (tx, rx) = super::SendQueue::channel(remote, WS_SEND_QUEUE);
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let last_valid = Arc::new(AtomicU64::new(NEVER_VALID));
        #[cfg(target_os = "linux")]
        let queue = Arc::downgrade(&tx);
        self.lock().insert(
            remote,
            ConnEntry {
                id,
                tx,
                last_valid: Arc::clone(&last_valid),
            },
        );
        Registration {
            hub: self,
            #[cfg(target_os = "linux")]
            queue,
            remote,
            id,
            rx,
            last_valid,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<SocketAddr, ConnEntry>> {
        // The map stays consistent even if a holder panicked: every critical
        // section is a single map operation.
        self.conns.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Binds `settings.listen` and spawns the accept loop on the current tokio
/// runtime.
///
/// Every message received (a binary WebSocket message or one record of an
/// HTTP/2 tunnel stream) is passed as `(remote, bytes)` with
/// `inbound.try_send`; if the channel is full the message is dropped, so the
/// runtime never blocks.
pub async fn start_server(
    settings: HttpsServerSettings,
    inbound: SyncSender<(SocketAddr, Vec<u8>)>,
) -> std::io::Result<Arc<HttpsHub>> {
    start_server_with_timeouts(settings, inbound, Timeouts::default()).await
}

/// [`start_server`] with explicit timers (tests use short ones).
pub(crate) async fn start_server_with_timeouts(
    settings: HttpsServerSettings,
    inbound: SyncSender<(SocketAddr, Vec<u8>)>,
    timeouts: Timeouts,
) -> std::io::Result<Arc<HttpsHub>> {
    let listener = listen(settings.listen)?;
    // Linux passes the listener's congestion control to accepted sockets.
    // Set it once, leaving other listeners and the host default alone.
    #[cfg(target_os = "linux")]
    if settings.tcp_bbr {
        if let Err(error) = socket2::SockRef::from(&listener).set_tcp_congestion(b"bbr") {
            tracing::warn!(%error, "TCP BBR unavailable for HTTPS, keeping the system default");
        }
    }
    let hub = Arc::new(HttpsHub::new(listener.local_addr()?));
    let mut tls = (*settings.tls).clone();
    tls.alpn_protocols = server_alpn(settings.http2);
    let shared = Arc::new(Shared {
        acceptor: TlsAcceptor::from(Arc::new(tls)),
        ws_path: settings.ws_path,
        site_dir: settings.site_dir,
        http2: settings.http2,
        hub: Arc::clone(&hub),
        inbound: super::InboundQueue::new("server", inbound),
        timeouts,
    });
    tokio::spawn(accept_loop(listener, shared));
    Ok(hub)
}

/// A listening socket for `addr`. Like the UDP socket of a server, `[::]`
/// takes IPv4 clients too, and means `0.0.0.0` on a host without IPv6.
fn listen(addr: SocketAddr) -> std::io::Result<TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let open = |addr| Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP));
    let (socket, addr) = match open(addr) {
        Err(err) if udp_family::is_dual_stack(addr) && udp_family::is_no_ipv6(&err) => {
            let v4 = SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, addr.port()));
            (open(v4)?, v4)
        }
        socket => (socket?, addr),
    };
    if udp_family::is_dual_stack(addr) {
        socket.set_only_v6(false)?;
    }
    // A restarted server must not wait for the old connections to time out.
    // On Windows the option means that another program may take the port.
    #[cfg(not(windows))]
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    TcpListener::from_std(socket.into())
}

/// State shared by all connections of one server.
struct Shared {
    acceptor: TlsAcceptor,
    ws_path: String,
    site_dir: Option<PathBuf>,
    http2: bool,
    hub: Arc<HttpsHub>,
    inbound: super::InboundQueue,
    timeouts: Timeouts,
}

async fn accept_loop(listener: TcpListener, shared: Arc<Shared>) {
    let slots = Slots::new(MAX_CONNECTIONS, MAX_GUESTS_PER_ADDRESS);
    let mut warned: Option<Instant> = None;
    loop {
        let (tcp, remote) = match listener.accept().await {
            // Limits per address must not see all of IPv4 as one network.
            Ok((tcp, remote)) => (tcp, udp_family::canonical(remote)),
            Err(e) => {
                tracing::debug!(error = %e, "https accept failed");
                tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                continue;
            }
        };
        let Some(slot) = slots.enter(remote.ip()) else {
            if warned.is_none_or(|at| at.elapsed() >= REFUSED_WARNING_PAUSE) {
                warned = Some(Instant::now());
                tracing::warn!(%remote, "https connection limit reached, dropping connections");
            }
            drop(tcp);
            continue;
        };
        // SPEC §12.4: TCP_NODELAY. Failure only costs latency.
        if let Err(e) = tcp.set_nodelay(true) {
            tracing::debug!(error = %e, "set TCP_NODELAY failed");
        }
        tokio::spawn(handle_connection(
            tcp,
            remote,
            Arc::clone(&shared),
            Arc::new(slot),
        ));
    }
}

/// One TCP connection: the TLS handshake, then HTTP/1.1 or HTTP/2 as ALPN
/// picked (`SPEC.md` §12.2). `slot` is held for the connection's life; an
/// upgraded WebSocket continues in its own task, which keeps it.
async fn handle_connection(
    tcp: TcpStream,
    remote: SocketAddr,
    shared: Arc<Shared>,
    slot: Arc<Slot>,
) {
    // One limit covers TLS and the plain HTTP phase of either version.
    let deadline = Instant::now() + shared.timeouts.http_phase;
    #[cfg(target_os = "linux")]
    let tcp = super::Stream::new(tcp, Some(&slot));
    let tls = match tokio::time::timeout_at(deadline, shared.acceptor.accept(tcp)).await {
        Ok(Ok(tls)) => tls,
        Ok(Err(e)) => {
            // SPEC §12.6: rustls handles TLS errors like any TLS server.
            tracing::debug!(error = %e, "https tls handshake failed");
            return;
        }
        Err(_) => {
            tracing::debug!("https connection closed: http phase timeout");
            return;
        }
    };
    let h2 = shared.http2 && tls.get_ref().1.alpn_protocol() == Some(ALPN_H2);
    if h2 {
        serve_http2(tls, remote, &shared, deadline, &slot).await;
        return;
    }
    // After an upgrade `with_upgrades` resolves and the WebSocket lives on in
    // its own task, so this limit covers only TLS and plain HTTP.
    let work = serve_http1(tls, remote, Arc::clone(&shared), slot);
    if tokio::time::timeout_at(deadline, work).await.is_err() {
        tracing::debug!("https connection closed: http phase timeout");
    }
}

/// HTTP/1.1 phase of one connection: the decoy site and the WebSocket
/// Upgrade (`SPEC.md` §12.4.1).
async fn serve_http1(
    tls: TlsStream<super::Stream>,
    remote: SocketAddr,
    shared: Arc<Shared>,
    slot: Arc<Slot>,
) {
    let phase = shared.timeouts.http_phase;
    let svc_shared = Arc::clone(&shared);
    let service = hyper::service::service_fn(move |req| {
        let shared = Arc::clone(&svc_shared);
        let slot = Arc::clone(&slot);
        async move { Ok::<_, Infallible>(handle_request(req, remote, shared, slot).await) }
    });
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder.timer(TokioTimer::new()).header_read_timeout(phase);
    if let Err(e) = builder
        .serve_connection(TokioIo::new(tls), service)
        .with_upgrades()
        .await
    {
        tracing::debug!(error = %e, "https connection error");
    }
}

/// Answers one HTTP/1.1 request: a WebSocket upgrade on the secret path, the
/// decoy site for everything else, `POST` on the secret path included
/// (`SPEC.md` §12.6).
async fn handle_request(
    mut req: Request<Incoming>,
    remote: SocketAddr,
    shared: Arc<Shared>,
    slot: Arc<Slot>,
) -> Response<Full<Bytes>> {
    let route = classify_request(
        req.method(),
        req.uri().path(),
        req.headers(),
        &shared.ws_path,
    );
    if let RequestRoute::WebSocket { accept } = route {
        let on_upgrade = hyper::upgrade::on(&mut req);
        let ws_shared = Arc::clone(&shared);
        tokio::spawn(async move {
            match on_upgrade.await {
                Ok(upgraded) => run_websocket(upgraded, remote, ws_shared, slot).await,
                Err(e) => tracing::debug!(error = %e, "https upgrade failed"),
            }
        });
        return switching_protocols(&accept);
    }
    decoy_response(req.uri().path(), shared.site_dir.as_deref()).await
}

/// Where a request goes (`SPEC.md` §12.3, §12.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestRoute {
    /// A valid WebSocket upgrade on the secret path over HTTP/1.1; `accept`
    /// is the `Sec-WebSocket-Accept` value.
    WebSocket {
        /// `Sec-WebSocket-Accept` header value for the 101 response.
        accept: String,
    },
    /// `POST` on the secret path over HTTP/2: the tunnel stream
    /// (`SPEC.md` §12.4.2), if it is the connection's first one.
    Stream,
    /// Everything else: served by the decoy site.
    Decoy,
}

/// True if `path` is the secret path (`SPEC.md` §12.3): constant-time
/// comparison; the query string is not part of `path`. A length mismatch
/// may short-circuit, the length is public.
fn is_secret_path(path: &str, ws_path: &str) -> bool {
    bool::from(path.as_bytes().ct_eq(ws_path.as_bytes()))
}

/// Decides between the WebSocket and the decoy site for one HTTP/1.1
/// request. Never returns [`RequestRoute::Stream`]: over HTTP/1.1 the tunnel
/// is the WebSocket only (`SPEC.md` §12.4.2). Pure, so the fuzz target can
/// drive it with arbitrary input (`CLAUDE.md` §7).
#[must_use]
pub fn classify_request(
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    ws_path: &str,
) -> RequestRoute {
    if is_secret_path(path, ws_path) {
        if let Some(accept) = websocket_accept_key(method, headers) {
            return RequestRoute::WebSocket { accept };
        }
    }
    RequestRoute::Decoy
}

/// Decides between the tunnel stream and the decoy site for one HTTP/2
/// request (`SPEC.md` §12.4.2, §12.6): [`RequestRoute::Stream`] for `POST`
/// on the secret path, [`RequestRoute::Decoy`] for everything else. Whether
/// the connection already has a tunnel is up to the caller. Pure, so the
/// fuzz target can drive it with arbitrary input (`CLAUDE.md` §7).
#[must_use]
pub fn classify_h2_request(method: &Method, path: &str, ws_path: &str) -> RequestRoute {
    if is_secret_path(path, ws_path) && method == Method::POST {
        RequestRoute::Stream
    } else {
        RequestRoute::Decoy
    }
}

/// Checks a request for a valid WebSocket upgrade (RFC 6455 §4.2.1) and
/// returns the `Sec-WebSocket-Accept` value.
fn websocket_accept_key(method: &Method, headers: &HeaderMap) -> Option<String> {
    if method != Method::GET {
        return None;
    }
    if !header_has_token(headers, &header::UPGRADE, "websocket") {
        return None;
    }
    if !header_has_token(headers, &header::CONNECTION, "upgrade") {
        return None;
    }
    let version = headers.get(header::SEC_WEBSOCKET_VERSION)?;
    if version.as_bytes() != b"13" {
        return None;
    }
    let mut keys = headers.get_all(header::SEC_WEBSOCKET_KEY).iter();
    let key = keys.next()?;
    if keys.next().is_some() {
        return None;
    }
    // The key must be base64 of 16 bytes.
    let decoded = STANDARD.decode(key.as_bytes()).ok()?;
    if decoded.len() != 16 {
        return None;
    }
    Some(derive_accept_key(key.as_bytes()))
}

/// True if any comma-separated token of any `name` header equals `token`,
/// ignoring ASCII case.
fn header_has_token(headers: &HeaderMap, name: &header::HeaderName, token: &str) -> bool {
    headers.get_all(name).iter().any(|value| {
        value.to_str().is_ok_and(|s| {
            s.split(',')
                .any(|part| part.trim().eq_ignore_ascii_case(token))
        })
    })
}

fn switching_protocols(accept: &str) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(Bytes::new()));
    *resp.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    let headers = resp.headers_mut();
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    if let Ok(value) = HeaderValue::from_str(accept) {
        headers.insert(header::SEC_WEBSOCKET_ACCEPT, value);
    }
    resp
}

/// One WebSocket connection: binary messages go to `inbound`, queued
/// messages from [`HttpsHub::send`] go to the client (`SPEC.md` §12.4–12.7).
async fn run_websocket(
    upgraded: hyper::upgrade::Upgraded,
    remote: SocketAddr,
    shared: Arc<Shared>,
    slot: Arc<Slot>,
) {
    // tungstenite closes the connection on a message or frame above the
    // limit: a legitimate protocol message is at most 1410 bytes (SPEC §7).
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_WS_MESSAGE))
        .max_frame_size(Some(MAX_WS_MESSAGE));
    let mut ws =
        WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Server, Some(config)).await;
    let mut tunnel = shared.hub.register(remote);
    tracing::debug!(framing = %"websocket", "https tunnel opened");

    // Idle rules (SPEC §12.6): only valid inbound messages count, as
    // reported by the data plane through `HttpsHub::touch` after the core
    // accepted them. No valid message within WS_HANDSHAKE_TIMEOUT after
    // Upgrade, or none for REJECT_AFTER_SECS after the last one, closes the
    // TCP connection without a close frame (dropping the stream). What the
    // server sends does not count: a peer that is gone must not be kept
    // alive by our own keepalives; a live client sends keepalives
    // (SPEC §8.1) and rekeys on its own.
    //
    // The timer only wakes at the current deadline and then re-reads
    // `last_valid`, so touches cost this task nothing.
    let upgraded_at = Instant::now();
    let deadline_for = |valid: Option<Instant>| match valid {
        Some(at) => at + shared.timeouts.reject_after,
        None => upgraded_at + shared.timeouts.ws_handshake,
    };
    let mut deadline = deadline_for(None);
    loop {
        tokio::select! {
            msg = tunnel.rx.recv() => {
                let Some(msg) = msg else { break };
                // The server only writes to a client after a valid Init
                // (SPEC §6.6), so this is a tunnel, not a guest.
                slot.admit();
                // A send stalled this long means the client is gone.
                let stall = shared.timeouts.reject_after;
                let send = tunnel.rx.send_websocket(&mut ws, msg);
                match tokio::time::timeout(stall, send).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        tracing::debug!(error = %e, "websocket send failed");
                        break;
                    }
                    Err(_) => {
                        tracing::debug!("websocket send stalled, closing");
                        break;
                    }
                }
            }
            incoming = ws.next() => match incoming {
                Some(Ok(Message::Binary(data))) => {
                    if !shared.inbound.push_websocket(remote, &data) {
                        break;
                    }
                }
                // Text is ignored (SPEC §12.4); ping, pong and close are
                // answered by tungstenite itself.
                Some(Ok(_)) => {}
                Some(Err(e)) => {
                    tracing::debug!(error = %e, "websocket closed with error");
                    break;
                }
                None => break,
            },
            _ = tokio::time::sleep_until(deadline) => {
                deadline = deadline_for(shared.hub.last_valid_at(&tunnel.last_valid));
                if deadline <= Instant::now() {
                    tracing::debug!("websocket idle timeout, closing");
                    break;
                }
            }
        }
    }
}

/// Response body over HTTP/2: a decoy page or the tunnel stream.
type H2Body = Either<MapFrame<Full<Bytes>, fn(Frame<Bytes>) -> Frame<BodyChunk>>, ChannelBody>;

/// The accepted tunnel stream, handed from the HTTP/2 service to the task
/// of its connection.
struct TunnelStart {
    /// Request body: records from the client.
    body: Incoming,
    /// Response body: chunks of records to the client.
    body_tx: mpsc::Sender<BodyChunk>,
}

/// Where the first tunnel stream of an HTTP/2 connection is handed over.
/// Emptied by that stream, so later ones find nothing and get the decoy.
type TunnelSlot = Arc<Mutex<Option<oneshot::Sender<TunnelStart>>>>;

/// HTTP/2 connection (`SPEC.md` §12.4.2, §12.6): the decoy site on every
/// stream but the first `POST` on the secret path, which becomes the tunnel.
///
/// Without a tunnel the connection is closed at `deadline` (the end of the
/// plain HTTP phase), like an HTTP/1.1 connection without Upgrade. With one
/// it lives exactly as long as the tunnel. Either way it is closed by
/// dropping it: the TCP connection ends without GOAWAY.
async fn serve_http2(
    tls: TlsStream<super::Stream>,
    remote: SocketAddr,
    shared: &Arc<Shared>,
    deadline: Instant,
    connection: &Slot,
) {
    let (start_tx, start_rx) = oneshot::channel();
    let slot: TunnelSlot = Arc::new(Mutex::new(Some(start_tx)));
    let svc_shared = Arc::clone(shared);
    let service = hyper::service::service_fn(move |req| {
        let shared = Arc::clone(&svc_shared);
        let slot = Arc::clone(&slot);
        async move { Ok::<_, Infallible>(handle_h2_request(req, &shared, &slot).await) }
    });
    let mut builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
    builder
        .timer(TokioTimer::new())
        .initial_stream_window_size(H2_STREAM_WINDOW)
        .initial_connection_window_size(H2_CONN_WINDOW)
        .max_concurrent_streams(H2_MAX_CONCURRENT_STREAMS);
    // The driver borrows the TLS stream. Its socket stays owned by this
    // future until the driver and its delay monitor have both been dropped.
    #[cfg(target_os = "linux")]
    let socket = std::os::fd::AsRawFd::as_raw_fd(tls.get_ref().0);
    let mut tls = tls;
    let conn = builder.serve_connection(TokioIo::new(&mut tls), service);
    tokio::pin!(conn);

    let start = tokio::select! {
        res = conn.as_mut() => {
            if let Err(e) = res {
                tracing::debug!(error = %e, "https connection error");
            }
            return;
        }
        Ok(start) = start_rx => start,
        () = tokio::time::sleep_until(deadline) => {
            tracing::debug!("https connection closed: http phase timeout");
            return;
        }
    };
    let tunnel = shared.hub.register(remote);
    #[cfg(target_os = "linux")]
    let conn = super::delay::watch(socket, tunnel.queue.clone(), conn);
    tokio::select! {
        res = conn => {
            if let Err(e) = res {
                tracing::debug!(error = %e, "https connection error");
            }
        }
        () = run_h2_tunnel(start, remote, shared, tunnel, connection) => {}
    }
    // Dropping `conn` here closes the TCP connection: no GOAWAY, nothing
    // else is written (SPEC §12.6).
}

/// Answers one HTTP/2 request: the connection's first `POST` on the secret
/// path opens the tunnel stream, everything else gets the decoy site
/// (`SPEC.md` §12.4.2, §12.6).
async fn handle_h2_request(
    req: Request<Incoming>,
    shared: &Shared,
    slot: &TunnelSlot,
) -> Response<H2Body> {
    let (parts, body) = req.into_parts();
    let path = parts.uri.path();
    if classify_h2_request(&parts.method, path, &shared.ws_path) == RequestRoute::Stream {
        // The slot stays consistent even if a holder panicked: the only
        // critical section is this `take`.
        let taken = slot.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(start_tx) = taken {
            // Capacity 1: a full channel means the client stopped reading,
            // which the tunnel task notices as a stalled send.
            let (body_tx, body_rx) = mpsc::channel(1);
            if start_tx.send(TunnelStart { body, body_tx }).is_ok() {
                return tunnel_response(body_rx);
            }
            // The connection is closing; answer like any other request.
        }
    }
    let page: fn(Frame<Bytes>) -> Frame<BodyChunk> = |frame| frame.map_data(unprefixed);
    decoy_response(path, shared.site_dir.as_deref())
        .await
        .map(|body| Either::Left(body.map_frame(page)))
}

/// `200` with `content-type: application/octet-stream` and the streaming
/// body of the tunnel (`SPEC.md` §12.4.2). hyper adds `date` as for every
/// response and sends the headers at once.
fn tunnel_response(body_rx: mpsc::Receiver<BodyChunk>) -> Response<H2Body> {
    let mut resp = Response::new(Either::Right(ChannelBody::new(body_rx)));
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(TUNNEL_CONTENT_TYPE),
    );
    resp
}

/// One HTTP/2 tunnel stream: records of the request body go to `inbound`,
/// queued messages from [`HttpsHub::send`] go to the response body as
/// records (`SPEC.md` §12.4.2, §12.5–12.7). Returns when the tunnel ends for
/// any reason; the caller then closes the connection.
async fn run_h2_tunnel(
    start: TunnelStart,
    remote: SocketAddr,
    shared: &Shared,
    mut tunnel: Registration<'_>,
    slot: &Slot,
) {
    let TunnelStart { mut body, body_tx } = start;
    tracing::debug!(framing = %"h2", "https tunnel opened");

    // Idle rules as for the WebSocket (SPEC §12.6): only messages the data
    // plane accepted (`HttpsHub::touch`) count, from the start of the stream.
    let timeouts = shared.timeouts;
    let opened_at = Instant::now();
    let deadline_for = |valid: Option<Instant>| match valid {
        Some(at) => at + timeouts.reject_after,
        None => opened_at + timeouts.ws_handshake,
    };
    let idle = tokio::time::sleep_until(deadline_for(None));
    tokio::pin!(idle);
    // Armed while a batch waits for the response body: a send stalled
    // `reject_after` means the client is gone.
    let stall = tokio::time::sleep_until(opened_at);
    tokio::pin!(stall);
    let mut pending: Option<BodyChunk> = None;
    let mut encoder = BatchEncoder::default();
    let mut decoder = RecordDecoder::new();
    let inbound = &shared.inbound;

    loop {
        tokio::select! {
            // A new batch only once the previous one was handed to hyper;
            // meanwhile messages wait in the bounded queue (SPEC §12.7).
            msg = tunnel.rx.recv_batch(&mut encoder), if pending.is_none() => {
                let Some(batch) = msg else { break };
                // Only a client with a valid Init gets an answer (SPEC §6.6).
                slot.admit();
                if !batch.has_remaining() {
                    continue;
                }
                match body_tx.try_send(batch) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(batch)) => {
                        pending = Some(batch);
                        stall.as_mut().reset(Instant::now() + timeouts.reject_after);
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => break,
                }
            }
            sent = send_pending(&body_tx, &mut pending), if pending.is_some() => {
                if !sent {
                    break;
                }
            }
            () = &mut stall, if pending.is_some() => {
                tracing::debug!("https tunnel send stalled, closing");
                break;
            }
            frame = body.frame() => match frame {
                Some(Ok(frame)) => {
                    // Trailers carry nothing for the tunnel.
                    let Ok(data) = frame.into_data() else { continue };
                    let delivered = decoder.drain_chunk(&data, |record| inbound.push_h2(remote, record));
                    match delivered {
                        Ok(None) => {}
                        Ok(Some(_)) => break,
                        Err(e) => {
                            // SPEC §12.4.2: a bad record closes the
                            // connection without an answer.
                            tracing::debug!(error = %e, "https tunnel got a bad record, closing");
                            break;
                        }
                    }
                }
                Some(Err(e)) => {
                    tracing::debug!(error = %e, "https tunnel stream failed");
                    break;
                }
                None => {
                    tracing::debug!("https tunnel stream ended by the client");
                    break;
                }
            },
            () = &mut idle => {
                let next = deadline_for(shared.hub.last_valid_at(&tunnel.last_valid));
                if next <= Instant::now() {
                    tracing::debug!("https tunnel idle timeout, closing");
                    break;
                }
                idle.as_mut().reset(next);
            }
        }
    }
}

/// Answer of the decoy static site (`SPEC.md` §12.6). Every response has the
/// same header set: `content-type` and `content-length` (hyper adds `date`).
/// `HEAD` gets the same headers without a body (hyper strips it).
/// Every method is answered the same way.
async fn decoy_response(path: &str, site_dir: Option<&Path>) -> Response<Full<Bytes>> {
    let found = match site_dir {
        Some(dir) => read_site_file(dir, path).await,
        None if path == "/" => Some((Bytes::from_static(DEFAULT_INDEX.as_bytes()), "text/html")),
        None => None,
    };
    match found {
        Some((body, content_type)) => static_response(StatusCode::OK, content_type, body),
        None => static_response(
            StatusCode::NOT_FOUND,
            "text/html",
            Bytes::from_static(NOT_FOUND_PAGE.as_bytes()),
        ),
    }
}

fn static_response(status: StatusCode, content_type: &str, body: Bytes) -> Response<Full<Bytes>> {
    let len = body.len();
    let mut resp = Response::new(Full::new(body));
    *resp.status_mut() = status;
    let headers = resp.headers_mut();
    let ct = match content_type {
        "text/html" | "text/css" | "text/plain" | "text/javascript" => {
            format!("{content_type}; charset=utf-8")
        }
        other => other.to_string(),
    };
    if let Ok(value) = HeaderValue::from_str(&ct) {
        headers.insert(header::CONTENT_TYPE, value);
    }
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    resp
}

/// Maps a request path to a file inside `site_dir`, or `None` if the path is
/// not a plain relative path. Percent signs, backslashes, `.`/`..` segments,
/// empty segments and hidden names are rejected outright, so no encoding or
/// platform trick can step outside the directory.
#[must_use]
pub fn site_relative_path(path: &str) -> Option<PathBuf> {
    let rest = path.strip_prefix('/')?;
    let rest = if rest.is_empty() || rest.ends_with('/') {
        format!("{rest}index.html")
    } else {
        rest.to_string()
    };
    let mut rel = PathBuf::new();
    for segment in rest.split('/') {
        if segment.is_empty()
            || segment.starts_with('.')
            || segment
                .chars()
                .any(|c| matches!(c, '%' | '\\' | ':' | '\0') || c.is_control())
        {
            return None;
        }
        rel.push(segment);
    }
    // Belt and braces: only normal components may remain.
    if rel.components().all(|c| matches!(c, Component::Normal(_))) {
        Some(rel)
    } else {
        None
    }
}

/// Reads a regular file of the decoy site; `None` means `404`.
async fn read_site_file(site_dir: &Path, path: &str) -> Option<(Bytes, &'static str)> {
    let rel = site_relative_path(path)?;
    let full = site_dir.join(&rel);
    // Symlinks inside the site may point anywhere inside it, but not out.
    let root = tokio::fs::canonicalize(site_dir).await.ok()?;
    let real = tokio::fs::canonicalize(&full).await.ok()?;
    if !real.starts_with(&root) {
        return None;
    }
    let meta = tokio::fs::metadata(&real).await.ok()?;
    if !meta.is_file() || meta.len() > MAX_SITE_FILE {
        return None;
    }
    let data = tokio::fs::read(&real).await.ok()?;
    Some((Bytes::from(data), content_type_for(&rel)))
}

fn content_type_for(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("html" | "htm") => "text/html",
        Some("css") => "text/css",
        Some("js") => "text/javascript",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("svg") => "image/svg+xml",
        Some("ico") => "image/x-icon",
        Some("txt") => "text/plain",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::records::{encode_record, MAX_RECORD};
    use bytes::BytesMut;
    use futures_util::SinkExt as _;
    use hyper::client::conn::http2::SendRequest;
    use std::sync::mpsc::{sync_channel, Receiver};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::client::TlsStream;
    use tokio_rustls::TlsConnector;

    /// A throwaway directory under the system temp dir, removed on drop.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "alpha-https-{tag}-{}-{nanos}-{n}",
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

    struct Server {
        hub: Arc<HttpsHub>,
        inbound: Receiver<(SocketAddr, Vec<u8>)>,
        /// Offers ALPN `http/1.1` only.
        client_tls: Arc<rustls::ClientConfig>,
        /// Offers ALPN `h2, http/1.1`.
        client_tls_h2: Arc<rustls::ClientConfig>,
        ws_path: String,
        _certs: TempDir,
    }

    const TEST_SERVER_PUB: [u8; 32] = [7u8; 32];

    /// A server with HTTP/2 off, as before SPEC 0.1.5.
    async fn start(site_dir: Option<PathBuf>, timeouts: Timeouts) -> Server {
        start_with(site_dir, timeouts, false).await
    }

    /// A server with HTTP/2 on.
    async fn start_h2(site_dir: Option<PathBuf>, timeouts: Timeouts) -> Server {
        start_with(site_dir, timeouts, true).await
    }

    async fn start_with(site_dir: Option<PathBuf>, timeouts: Timeouts, http2: bool) -> Server {
        start_on("127.0.0.1:0", site_dir, timeouts, http2).await
    }

    async fn start_on(
        listen: &str,
        site_dir: Option<PathBuf>,
        timeouts: Timeouts,
        http2: bool,
    ) -> Server {
        let certs = TempDir::new("cert");
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_path = certs.0.join("cert.pem");
        let key_path = certs.0.join("key.pem");
        std::fs::write(&cert_path, ck.cert.pem()).unwrap();
        std::fs::write(&key_path, ck.signing_key.serialize_pem()).unwrap();
        let tls = server_tls_config(&cert_path, &key_path).unwrap();

        let mut roots = rustls::RootCertStore::empty();
        roots.add(ck.cert.der().clone()).unwrap();
        let mut client = rustls::ClientConfig::builder_with_provider(ring_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.alpn_protocols = vec![b"http/1.1".to_vec()];
        let mut client_h2 = client.clone();
        client_h2.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

        let ws_path = ws_path(&TEST_SERVER_PUB);
        let (tx, rx) = sync_channel(64);
        let settings = HttpsServerSettings {
            listen: listen.parse().unwrap(),
            tls,
            ws_path: ws_path.clone(),
            site_dir,
            http2,
            tcp_bbr: false,
        };
        let hub = start_server_with_timeouts(settings, tx, timeouts)
            .await
            .unwrap();
        Server {
            hub,
            inbound: rx,
            client_tls: Arc::new(client),
            client_tls_h2: Arc::new(client_h2),
            ws_path,
            _certs: certs,
        }
    }

    /// Opens a TLS connection offering ALPN `http/1.1`; returns it with the
    /// client's local TCP address.
    async fn connect(server: &Server) -> (TlsStream<TcpStream>, SocketAddr) {
        connect_with(server, &server.client_tls).await
    }

    async fn connect_with(
        server: &Server,
        tls: &Arc<rustls::ClientConfig>,
    ) -> (TlsStream<TcpStream>, SocketAddr) {
        let tcp = TcpStream::connect(server.hub.local_addr()).await.unwrap();
        let local = tcp.local_addr().unwrap();
        let connector = TlsConnector::from(Arc::clone(tls));
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        (connector.connect(name, tcp).await.unwrap(), local)
    }

    /// Limits per address must see an IPv4 client of `[::]` as itself. All
    /// of IPv4 is one `/64` in the mapped form.
    #[tokio::test]
    async fn dual_stack_listener_reports_ipv4_clients_by_their_own_address() {
        let mut server = start_on("[::]:0", None, Timeouts::default(), true).await;
        let port = server.hub.local_addr().port();
        for ip in ["127.0.0.1", "::1"] {
            let to = SocketAddr::new(ip.parse().unwrap(), port);
            let tcp = match TcpStream::connect(to).await {
                Ok(tcp) => tcp,
                // A host without IPv6 still serves IPv4.
                Err(_) if to.is_ipv6() => continue,
                Err(err) => panic!("{err}"),
            };
            let local = tcp.local_addr().unwrap();
            let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            let tls = TlsConnector::from(Arc::clone(&server.client_tls_h2))
                .connect(name, tcp)
                .await
                .unwrap();
            let mut client = h2_over_tls(tls, local).await;
            let (_body, tx) = client.open_tunnel(&server).await;
            let mut record = BytesMut::new();
            encode_record(&[1; 40], &mut record);
            tx.send(record.freeze()).await.unwrap();
            let (inbound, received) = tokio::task::spawn_blocking(move || {
                let received = server.inbound.recv_timeout(Duration::from_secs(5));
                (server, received)
            })
            .await
            .unwrap();
            server = inbound;
            assert_eq!(received.unwrap().0, local);
        }
    }

    /// Opens a TCP connection from `from` and says whether the server keeps
    /// it: a refused one is closed right after `accept`.
    async fn idle(server: &Server, from: &str) -> Option<TcpStream> {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind(format!("{from}:0").parse().unwrap()).unwrap();
        let mut tcp = socket.connect(server.hub.local_addr()).await.unwrap();
        let mut byte = [0; 1];
        let read = tokio::io::AsyncReadExt::read(&mut tcp, &mut byte);
        let kept = tokio::time::timeout(Duration::from_millis(300), read).await;
        kept.is_err().then_some(tcp)
    }

    /// Idle connections of one address must leave room for everyone else.
    #[tokio::test]
    async fn one_address_cannot_take_every_connection() {
        let server = start(None, Timeouts::default()).await;
        let mut held = Vec::new();
        for _ in 0..MAX_GUESTS_PER_ADDRESS {
            held.push(TcpStream::connect(server.hub.local_addr()).await.unwrap());
        }
        assert!(idle(&server, "127.0.0.1").await.is_none());
        // macOS has no second loopback address.
        if !cfg!(target_os = "macos") {
            assert!(idle(&server, "127.0.0.2").await.is_some());
        }

        // A closed connection gives its place back.
        held.pop();
        let again = tokio::time::timeout(Duration::from_secs(5), async {
            while idle(&server, "127.0.0.1").await.is_none() {}
        })
        .await;
        assert!(again.is_ok());
    }

    /// Clients behind one address (a NAT) are not limited once the server
    /// answered them: it only answers a valid handshake (`SPEC.md` §6.6).
    #[tokio::test]
    async fn answered_tunnels_do_not_count_as_guests() {
        let server = start_h2(None, Timeouts::default()).await;
        let path = server.ws_path.clone();
        let (mut ws, ws_local) = ws_connect(&server, &path).await.unwrap();
        let mut h2 = h2_connect(&server).await;
        let (mut body, _tx) = h2.open_tunnel(&server).await;
        let mut held = Vec::new();
        for _ in 2..MAX_GUESTS_PER_ADDRESS {
            held.push(TcpStream::connect(server.hub.local_addr()).await.unwrap());
        }
        assert!(idle(&server, "127.0.0.1").await.is_none());

        wait_hub(&server, 2).await;
        assert!(server.hub.send(ws_local, b"reply"));
        assert!(server.hub.send(h2.local, b"reply"));
        assert!(ws.next().await.unwrap().is_ok());
        assert_eq!(
            read_records(&mut body, &mut RecordDecoder::new(), 1)
                .await
                .0,
            [b"reply"]
        );
        held.push(idle(&server, "127.0.0.1").await.unwrap());
        held.push(idle(&server, "127.0.0.1").await.unwrap());
        assert!(idle(&server, "127.0.0.1").await.is_none());
    }

    /// A raw HTTP/2 client on one TLS connection (hyper's connection API).
    struct H2Client {
        requests: SendRequest<ChannelBody<Bytes>>,
        /// Finishes when the connection ends.
        driver: tokio::task::JoinHandle<()>,
        /// The client's TCP address, as the server sees it.
        local: SocketAddr,
    }

    async fn h2_connect(server: &Server) -> H2Client {
        let (tls, local) = connect_with(server, &server.client_tls_h2).await;
        h2_over_tls(tls, local).await
    }

    async fn h2_over_tls(tls: TlsStream<TcpStream>, local: SocketAddr) -> H2Client {
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
        let (requests, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .handshake::<_, ChannelBody<Bytes>>(TokioIo::new(tls))
            .await
            .unwrap();
        let driver = tokio::spawn(async move {
            let _ = conn.await;
        });
        H2Client {
            requests,
            driver,
            local,
        }
    }

    impl H2Client {
        /// Sends a request whose body is fed through the returned sender;
        /// dropping the sender ends the body.
        async fn request(
            &mut self,
            method: Method,
            path: &str,
        ) -> (Response<Incoming>, mpsc::Sender<Bytes>) {
            let (tx, rx) = mpsc::channel(64);
            let req = Request::builder()
                .method(method)
                .uri(format!("https://localhost{path}"))
                .header(header::CONTENT_TYPE, TUNNEL_CONTENT_TYPE)
                .body(ChannelBody::new(rx))
                .unwrap();
            let resp =
                tokio::time::timeout(Duration::from_secs(5), self.requests.send_request(req))
                    .await
                    .expect("response in time")
                    .expect("response");
            (resp, tx)
        }

        /// One request with an empty body: (status, headers without
        /// `date`, body), in the format of [`http`].
        async fn fetch(&mut self, method: Method, path: &str) -> (u16, Vec<String>, Vec<u8>) {
            let (resp, tx) = self.request(method, path).await;
            drop(tx);
            let status = resp.status().as_u16();
            let headers = header_lines(resp.headers());
            let body = tokio::time::timeout(Duration::from_secs(5), resp.into_body().collect())
                .await
                .expect("body in time")
                .expect("body")
                .to_bytes()
                .to_vec();
            (status, headers, body)
        }

        /// Opens the tunnel stream on the secret path; returns the response
        /// body and the request body sender.
        async fn open_tunnel(&mut self, server: &Server) -> (Incoming, mpsc::Sender<Bytes>) {
            let (resp, tx) = self.request(Method::POST, &server.ws_path).await;
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(
                header_lines(resp.headers()),
                vec!["content-type: application/octet-stream".to_string()]
            );
            (resp.into_body(), tx)
        }

        /// Waits until the server closed the connection.
        async fn wait_closed(&mut self) {
            let closed = tokio::time::timeout(Duration::from_secs(5), &mut self.driver).await;
            assert!(closed.is_ok(), "connection was not closed");
        }
    }

    /// Header lines as `name: value`, lowercase and sorted, without `date`.
    fn header_lines(headers: &HeaderMap) -> Vec<String> {
        let mut lines: Vec<String> = headers
            .iter()
            .map(|(name, value)| {
                format!("{name}: {}", value.to_str().unwrap()).to_ascii_lowercase()
            })
            .filter(|h| !h.starts_with("date:"))
            .collect();
        lines.sort();
        lines
    }

    /// Encodes messages as records, as one body chunk.
    fn records(msgs: &[&[u8]]) -> Bytes {
        let mut out = BytesMut::new();
        for m in msgs {
            assert!(encode_record(m, &mut out));
        }
        out.freeze()
    }

    /// Reads a tunnel response body until `n` records arrived; returns them
    /// and the number of DATA frames they came in.
    async fn read_records(
        body: &mut Incoming,
        dec: &mut RecordDecoder,
        n: usize,
    ) -> (Vec<Vec<u8>>, usize) {
        let mut got = Vec::new();
        let mut frames = 0;
        let res = tokio::time::timeout(Duration::from_secs(5), async {
            while got.len() < n {
                let frame = body.frame().await.expect("stream open").expect("frame");
                if let Ok(data) = frame.into_data() {
                    frames += 1;
                    dec.push(&data);
                    while let Some(r) = dec.next_record().unwrap() {
                        got.push(r.to_vec());
                    }
                }
            }
        })
        .await;
        assert!(res.is_ok(), "records did not arrive");
        (got, frames)
    }

    /// Reads a tunnel response body to its end; asserts it carried no data.
    async fn assert_no_data_until_end(body: &mut Incoming) {
        let res = tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(Ok(frame)) = body.frame().await {
                assert!(!frame.is_data(), "the server sent data");
            }
        })
        .await;
        assert!(res.is_ok(), "stream did not end");
    }

    /// Sends one raw HTTP/1.1 request and returns (status, headers without
    /// `date`, body).
    async fn http(server: &Server, method: &str, path: &str) -> (u16, Vec<String>, Vec<u8>) {
        let (mut tls, _) = connect(server).await;
        let req =
            format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        tls.write_all(req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        // The server may end the TLS session without close_notify; keep what
        // was read.
        let _ = tls.read_to_end(&mut raw).await;
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("response head");
        let head = String::from_utf8(raw[..split].to_vec()).unwrap();
        let body = raw[split + 4..].to_vec();
        let mut lines = head.split("\r\n");
        let status: u16 = lines
            .next()
            .unwrap()
            .split(' ')
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let mut headers: Vec<String> = lines
            .map(str::to_ascii_lowercase)
            .filter(|h| !h.starts_with("date:"))
            .collect();
        headers.sort();
        (status, headers, body)
    }

    async fn ws_connect(
        server: &Server,
        path: &str,
    ) -> Result<
        (WebSocketStream<TlsStream<TcpStream>>, SocketAddr),
        tokio_tungstenite::tungstenite::Error,
    > {
        let (tls, local) = connect(server).await;
        let url = format!("wss://localhost{path}");
        let (ws, _) = tokio_tungstenite::client_async(url, tls).await?;
        Ok((ws, local))
    }

    /// Polls the inbound channel without blocking the test runtime, on which
    /// the server runs too.
    async fn recv_inbound(server: &Server) -> (SocketAddr, Vec<u8>) {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Ok(item) = server.inbound.try_recv() {
                    return item;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("inbound message")
    }

    /// Reads from the client WebSocket until the connection ends; returns
    /// whether a close frame was seen.
    async fn wait_closed(ws: &mut WebSocketStream<TlsStream<TcpStream>>) -> bool {
        let mut saw_close = false;
        let res = tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(m) = ws.next().await {
                match m {
                    Ok(Message::Close(_)) => saw_close = true,
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        })
        .await;
        assert!(res.is_ok(), "connection was not closed");
        saw_close
    }

    #[test]
    fn ws_path_matches_spec_vector() {
        let mut server_pub = [0u8; 32];
        for (i, b) in server_pub.iter_mut().enumerate() {
            *b = (i + 1) as u8;
        }
        assert_eq!(ws_path(&server_pub), "/MURfGs3qREjqZ6pPuvcofg");
    }

    #[tokio::test]
    async fn hub_send_unknown_and_full_queue() {
        let hub = HttpsHub::new("127.0.0.1:1".parse().unwrap());
        let remote: SocketAddr = "127.0.0.1:2".parse().unwrap();
        assert!(!hub.send(remote, b"x"));
        let packets = [b"first".as_slice(), b"second"];
        assert_eq!(hub.send_tun_batch(remote, packets.into_iter()), 0);

        let mut first = hub.register(remote);
        assert_eq!(hub.send_tun_batch(remote, packets.into_iter()), 2);
        for packet in packets {
            assert_eq!(first.rx.recv().await.unwrap(), packet);
        }
        for _ in 0..WS_SEND_QUEUE {
            assert!(hub.send(remote, b"m"));
        }
        assert!(!hub.send(remote, b"overflow"));
        assert_eq!(first.rx.recv().await.as_deref(), Some(&b"m"[..]));
        assert!(hub.send(remote, b"again"));

        // A newer connection on the same address replaces the older one, and
        // the older one's cleanup does not remove it.
        let second = hub.register(remote);
        drop(first);
        assert!(hub.send(remote, b"new"));
        drop(second);
        assert!(!hub.send(remote, b"gone"));
    }

    #[test]
    fn site_paths_are_confined() {
        assert_eq!(site_relative_path("/"), Some(PathBuf::from("index.html")));
        assert_eq!(
            site_relative_path("/a/b.css"),
            Some(PathBuf::from("a").join("b.css"))
        );
        assert_eq!(
            site_relative_path("/docs/"),
            Some(PathBuf::from("docs").join("index.html"))
        );
        for bad in [
            "",
            "/..",
            "/../x",
            "/a/../../x",
            "/%2e%2e/x",
            "/a%2fb",
            "/.hidden",
            "//etc/passwd",
            "/a\\..\\b",
            "/C:/x",
            "/a//b",
        ] {
            assert_eq!(site_relative_path(bad), None, "{bad}");
        }
    }

    #[tokio::test]
    async fn builtin_decoy_site() {
        let server = start(None, Timeouts::default()).await;
        let (status, headers, body) = http(&server, "GET", "/").await;
        assert_eq!(status, 200);
        assert!(String::from_utf8(body.clone()).unwrap().contains("<html"));
        assert!(headers.contains(&"content-type: text/html; charset=utf-8".to_string()));
        assert!(headers.contains(&format!("content-length: {}", body.len())));

        let (head_status, head_headers, head_body) = http(&server, "HEAD", "/").await;
        assert_eq!(head_status, 200);
        assert_eq!(head_headers, headers);
        assert!(head_body.is_empty());

        let (status, nope_headers, nope_body) = http(&server, "GET", "/nope").await;
        assert_eq!(status, 404);
        let names = |h: &[String]| -> Vec<String> {
            h.iter()
                .map(|l| l.split(':').next().unwrap_or("").to_string())
                .collect()
        };
        assert_eq!(names(&nope_headers), names(&headers));

        // The secret path without an upgrade looks like any other path, with
        // or without a query string.
        let (s, h, b) = http(&server, "GET", &server.ws_path).await;
        assert_eq!((s, &h, &b), (404, &nope_headers, &nope_body));
        let q = format!("{}?x=1", server.ws_path);
        let (s, h, b) = http(&server, "GET", &q).await;
        assert_eq!((s, &h, &b), (404, &nope_headers, &nope_body));
        let (s, h, b) = http(&server, "POST", &server.ws_path).await;
        assert_eq!((s, &h, &b), (404, &nope_headers, &nope_body));

        // Nothing in the responses hints at the tunnel.
        let all = format!(
            "{headers:?}{nope_headers:?}{}",
            String::from_utf8_lossy(&body)
        );
        for word in ["vpn", "alpha", "tunnel", "websocket"] {
            assert!(!all.to_ascii_lowercase().contains(word), "{word}");
        }
    }

    #[tokio::test]
    async fn site_dir_is_served_and_confined() {
        let outer = TempDir::new("site");
        let site = outer.0.join("www");
        std::fs::create_dir_all(site.join("css")).unwrap();
        std::fs::write(site.join("index.html"), "<html>home</html>").unwrap();
        std::fs::write(site.join("css").join("a.css"), "body{}").unwrap();
        std::fs::write(outer.0.join("secret.txt"), "TOPSECRET").unwrap();

        let server = start(Some(site.clone()), Timeouts::default()).await;
        let (status, headers, body) = http(&server, "GET", "/").await;
        assert_eq!((status, body.as_slice()), (200, &b"<html>home</html>"[..]));
        assert!(headers.contains(&"content-type: text/html; charset=utf-8".to_string()));

        let (status, headers, body) = http(&server, "GET", "/css/a.css").await;
        assert_eq!((status, body.as_slice()), (200, &b"body{}"[..]));
        assert!(headers.contains(&"content-type: text/css; charset=utf-8".to_string()));

        // A directory is not a regular file.
        assert_eq!(http(&server, "GET", "/css").await.0, 404);

        for bad in [
            "/../secret.txt",
            "/css/../../secret.txt",
            "/%2e%2e/secret.txt",
            "/..%2fsecret.txt",
            "/nope",
        ] {
            let (status, _, body) = http(&server, "GET", bad).await;
            assert_eq!(status, 404, "{bad}");
            assert!(
                !String::from_utf8_lossy(&body).contains("TOPSECRET"),
                "{bad}"
            );
        }
    }

    #[tokio::test]
    async fn tls_uses_http11_alpn_and_tls13() {
        let server = start(None, Timeouts::default()).await;
        let (tls, _) = connect(&server).await;
        let (_, conn) = tls.get_ref();
        assert_eq!(conn.alpn_protocol(), Some(&b"http/1.1"[..]));
        assert_eq!(
            conn.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
    }

    #[tokio::test]
    async fn websocket_on_wrong_path_gets_404() {
        let server = start(None, Timeouts::default()).await;
        match ws_connect(&server, "/wrong").await {
            Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => {
                assert_eq!(resp.status(), StatusCode::NOT_FOUND);
            }
            Err(e) => panic!("unexpected error: {e}"),
            Ok(_) => panic!("upgrade on a wrong path succeeded"),
        }
        assert_eq!(server.hub.connection_count(), 0);
    }

    #[tokio::test]
    async fn websocket_carries_binary_messages() {
        let server = start(None, Timeouts::default()).await;
        let path = server.ws_path.clone();
        let (mut ws, local) = ws_connect(&server, &path).await.unwrap();

        ws.send(Message::Binary(Bytes::from_static(b"hello")))
            .await
            .unwrap();
        let (remote, data) = recv_inbound(&server).await;
        assert_eq!(remote, local);
        assert_eq!(data, b"hello");

        assert!(server.hub.send(local, b"reply"));
        let got = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(got, Message::Binary(Bytes::from_static(b"reply")));

        // Text is ignored: the next inbound message is the following binary.
        ws.send(Message::text("ignored")).await.unwrap();
        ws.send(Message::Binary(Bytes::from_static(b"second")))
            .await
            .unwrap();
        assert_eq!(recv_inbound(&server).await.1, b"second");

        // A message of exactly MAX_WS_MESSAGE bytes still passes.
        let max = vec![0xAB; MAX_WS_MESSAGE];
        ws.send(Message::Binary(Bytes::from(max.clone())))
            .await
            .unwrap();
        assert_eq!(recv_inbound(&server).await.1, max);

        // A bigger one closes the connection.
        ws.send(Message::Binary(Bytes::from(vec![0u8; MAX_WS_MESSAGE + 1])))
            .await
            .unwrap();
        wait_closed(&mut ws).await;
        assert!(server.inbound.try_recv().is_err());

        // The hub forgets a closed connection.
        let gone = tokio::time::timeout(Duration::from_secs(5), async {
            while server.hub.send(local, b"x") {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        assert!(gone.is_ok());
    }

    fn short_timeouts() -> Timeouts {
        Timeouts {
            ws_handshake: Duration::from_millis(300),
            reject_after: Duration::from_millis(600),
            http_phase: Duration::from_secs(30),
        }
    }

    /// Sends `rounds` binary messages 150 ms apart; each one is touched on
    /// the hub (as the data plane does for accepted messages) if `touch`.
    async fn send_rounds(
        server: &Server,
        ws: &mut WebSocketStream<TlsStream<TcpStream>>,
        local: SocketAddr,
        rounds: usize,
        touch: bool,
    ) {
        for _ in 0..rounds {
            tokio::time::sleep(Duration::from_millis(150)).await;
            ws.send(Message::Binary(Bytes::from_static(b"msg")))
                .await
                .unwrap();
            let (remote, _) = recv_inbound(server).await;
            assert_eq!(remote, local);
            if touch {
                server.hub.touch(remote);
            }
        }
    }

    #[test]
    fn hub_touch_records_only_known_connections() {
        let hub = HttpsHub::new("127.0.0.1:1".parse().unwrap());
        let remote: SocketAddr = "127.0.0.1:2".parse().unwrap();
        let other: SocketAddr = "127.0.0.1:3".parse().unwrap();
        // Unknown address: ignored, nothing to panic about.
        hub.touch(remote);

        let first = hub.register(remote);
        assert_eq!(hub.last_valid_at(&first.last_valid), None);
        assert!(!hub.has_verified_connection(remote));
        hub.touch(other);
        assert_eq!(hub.last_valid_at(&first.last_valid), None);
        let before = Instant::now();
        hub.touch(remote);
        let at = hub.last_valid_at(&first.last_valid).expect("touched");
        assert!(hub.has_verified_connection(remote));
        // Millisecond resolution: within a few ms of the call.
        assert!(at <= Instant::now() && at + Duration::from_millis(5) >= before);

        // A newer connection on the same address gets the touches.
        let second = hub.register(remote);
        assert!(!hub.has_verified_connection(remote));
        hub.touch(remote);
        assert!(hub.last_valid_at(&second.last_valid).is_some());
        drop(first);
        assert!(hub.has_verified_connection(remote));
        drop(second);
        assert!(!hub.has_verified_connection(remote));
    }

    #[tokio::test]
    async fn websocket_closed_without_valid_messages() {
        let server = start(None, short_timeouts()).await;
        let path = server.ws_path.clone();

        // Junk only, never accepted by the core: closed after ws_handshake,
        // without a close frame.
        let (mut ws, _) = ws_connect(&server, &path).await.unwrap();
        ws.send(Message::Binary(Bytes::from_static(b"junk")))
            .await
            .unwrap();
        let started = std::time::Instant::now();
        assert!(!wait_closed(&mut ws).await, "close frame was sent");
        assert!(started.elapsed() < Duration::from_secs(3));

        // What the server sends does not count either (SPEC §12.6: only
        // valid inbound messages do).
        let (mut ws, local) = ws_connect(&server, &path).await.unwrap();
        let started = std::time::Instant::now();
        let outlived = tokio::time::timeout(Duration::from_secs(5), async {
            while server.hub.send(local, b"keepalive") {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await;
        assert!(outlived.is_ok(), "server sends kept the connection open");
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(!wait_closed(&mut ws).await, "close frame was sent");
    }

    #[tokio::test]
    async fn websocket_kept_open_by_valid_inbound_messages() {
        let timeouts = short_timeouts();
        let server = start(None, timeouts).await;
        let path = server.ws_path.clone();
        let (mut ws, local) = ws_connect(&server, &path).await.unwrap();

        // 12 x 150 ms = 1.8 s: three times reject_after, while the server
        // sends nothing at all.
        let started = std::time::Instant::now();
        send_rounds(&server, &mut ws, local, 12, true).await;
        assert!(started.elapsed() > timeouts.reject_after * 2);
        assert_eq!(server.hub.connection_count(), 1);

        // Once the messages stop being valid, the connection is closed
        // reject_after past the last valid one, without a close frame.
        let last_valid = std::time::Instant::now();
        let gone = tokio::time::timeout(Duration::from_secs(5), async {
            while server.hub.connection_count() > 0 {
                // Errors are expected once the server dropped the socket.
                let _ = ws.send(Message::Binary(Bytes::from_static(b"junk"))).await;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
        assert!(gone.is_ok(), "junk kept the connection open");
        let lived = last_valid.elapsed();
        assert!(
            lived >= timeouts.reject_after,
            "closed too early: {lived:?}"
        );
        assert!(
            lived < timeouts.reject_after * 3,
            "closed too late: {lived:?}"
        );
        // The junk did reach the inbound channel: it was dropped by the
        // (absent) core, not by the transport.
        assert!(server.inbound.try_recv().is_ok());
    }

    #[test]
    fn upgrade_header_checks() {
        let mut h = HeaderMap::new();
        h.insert(header::UPGRADE, HeaderValue::from_static("WebSocket"));
        h.insert(
            header::CONNECTION,
            HeaderValue::from_static("keep-alive, Upgrade"),
        );
        h.insert(
            header::SEC_WEBSOCKET_VERSION,
            HeaderValue::from_static("13"),
        );
        h.insert(
            header::SEC_WEBSOCKET_KEY,
            HeaderValue::from_static("dGhlIHNhbXBsZSBub25jZQ=="),
        );
        // RFC 6455 §1.3 example.
        assert_eq!(
            websocket_accept_key(&Method::GET, &h).as_deref(),
            Some("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
        );
        assert_eq!(websocket_accept_key(&Method::POST, &h), None);

        let mut bad = h.clone();
        bad.insert(header::SEC_WEBSOCKET_VERSION, HeaderValue::from_static("8"));
        assert_eq!(websocket_accept_key(&Method::GET, &bad), None);
        let mut bad = h.clone();
        bad.insert(header::SEC_WEBSOCKET_KEY, HeaderValue::from_static("short"));
        assert_eq!(websocket_accept_key(&Method::GET, &bad), None);
        let mut bad = h.clone();
        bad.remove(header::SEC_WEBSOCKET_KEY);
        assert_eq!(websocket_accept_key(&Method::GET, &bad), None);
        let mut bad = h.clone();
        bad.insert(header::CONNECTION, HeaderValue::from_static("keep-alive"));
        assert_eq!(websocket_accept_key(&Method::GET, &bad), None);
        let mut bad = h;
        bad.insert(header::UPGRADE, HeaderValue::from_static("h2c"));
        assert_eq!(websocket_accept_key(&Method::GET, &bad), None);
    }

    #[test]
    fn tls_config_errors_do_not_leak_contents() {
        let dir = TempDir::new("badpem");
        let cert = dir.0.join("cert.pem");
        let key = dir.0.join("key.pem");
        std::fs::write(&cert, "not a pem").unwrap();
        std::fs::write(
            &key,
            "-----BEGIN PRIVATE KEY-----\nU0VDUkVUS0VZ\n-----END PRIVATE KEY-----\n",
        )
        .unwrap();
        let err = server_tls_config(&cert, &key).unwrap_err();
        assert!(matches!(err, HttpsError::NoCertificates { .. }), "{err}");

        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        std::fs::write(&cert, ck.cert.pem()).unwrap();
        let err = server_tls_config(&cert, &key).unwrap_err();
        let text = format!("{err} {err:?}");
        assert!(!text.contains("U0VDUkVUS0VZ") && !text.contains("SECRETKEY"));

        let missing = dir.0.join("missing.pem");
        assert!(matches!(
            server_tls_config(&missing, &key),
            Err(HttpsError::Certificate { .. })
        ));
    }

    #[test]
    fn h2_stream_only_for_post_on_exact_secret_path() {
        let p = "/MURfGs3qREjqZ6pPuvcofg";
        assert_eq!(
            classify_h2_request(&Method::POST, p, p),
            RequestRoute::Stream
        );
        for method in [
            Method::GET,
            Method::HEAD,
            Method::PUT,
            Method::OPTIONS,
            Method::CONNECT,
            Method::DELETE,
        ] {
            assert_eq!(
                classify_h2_request(&method, p, p),
                RequestRoute::Decoy,
                "{method}"
            );
        }
        for path in [
            "",
            "/",
            "/MURfGs3qREjqZ6pPuvcof",
            "/MURfGs3qREjqZ6pPuvcofgx",
            "/murfgs3qrejqz6ppuvcofg",
            "/MURfGs3qREjqZ6pPuvcofg/",
        ] {
            assert_eq!(
                classify_h2_request(&Method::POST, path, p),
                RequestRoute::Decoy,
                "{path}"
            );
        }
        // Over HTTP/1.1 a POST on the secret path is no tunnel.
        assert_eq!(
            classify_request(&Method::POST, p, &HeaderMap::new(), p),
            RequestRoute::Decoy
        );
    }

    #[tokio::test]
    async fn alpn_follows_http2_flag() {
        assert_eq!(
            server_alpn(true),
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
        assert_eq!(server_alpn(false), vec![b"http/1.1".to_vec()]);

        let server = start_h2(None, Timeouts::default()).await;
        let (tls, _) = connect_with(&server, &server.client_tls_h2).await;
        let (_, conn) = tls.get_ref();
        assert_eq!(conn.alpn_protocol(), Some(&b"h2"[..]));
        assert_eq!(
            conn.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        // A client without h2 still gets HTTP/1.1.
        let (tls, _) = connect(&server).await;
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));

        // HTTP/2 off: h2 is never picked, even when offered.
        let server = start(None, Timeouts::default()).await;
        let (tls, _) = connect_with(&server, &server.client_tls_h2).await;
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
    }

    #[tokio::test]
    async fn h2_decoy_site_matches_http11() {
        let server = start_h2(None, Timeouts::default()).await;
        let mut c = h2_connect(&server).await;

        let (status, headers, body) = c.fetch(Method::GET, "/").await;
        assert_eq!(status, 200);
        assert!(String::from_utf8(body.clone()).unwrap().contains("<html"));
        // The same answer, header for header, as over HTTP/1.1.
        assert_eq!(
            (status, headers.clone(), body.clone()),
            http11_answer(&server, "GET", "/").await
        );
        let nope = c.fetch(Method::GET, "/nope").await;
        assert_eq!(nope.0, 404);
        assert_eq!(nope, http11_answer(&server, "GET", "/nope").await);

        // The secret path without POST, and POST elsewhere, look like any
        // other unknown path.
        assert_eq!(c.fetch(Method::GET, &server.ws_path).await, nope);
        assert_eq!(c.fetch(Method::PUT, &server.ws_path).await, nope);
        let q = format!("{}?x=1", server.ws_path);
        assert_eq!(c.fetch(Method::GET, &q).await, nope);
        assert_eq!(c.fetch(Method::POST, "/nope").await, nope);
        assert_eq!(server.hub.connection_count(), 0);

        // The first POST on the secret path opens the tunnel; a second one
        // on the same connection gets the decoy and leaves the tunnel be.
        let (_down, up) = c.open_tunnel(&server).await;
        wait_hub(&server, 1).await;
        assert_eq!(c.fetch(Method::POST, &server.ws_path).await, nope);
        assert_eq!(server.hub.connection_count(), 1);
        up.send(records(&[b"still here"])).await.unwrap();
        assert_eq!(
            recv_inbound(&server).await,
            (c.local, b"still here".to_vec())
        );

        // Over HTTP/1.1 a POST on the secret path is the decoy too.
        assert_eq!(
            http(&server, "POST", &server.ws_path).await,
            http(&server, "GET", "/nope").await
        );
    }

    /// [`http`] without the `connection: close` the test request asked for
    /// (HTTP/2 has no connection-specific headers).
    async fn http11_answer(
        server: &Server,
        method: &str,
        path: &str,
    ) -> (u16, Vec<String>, Vec<u8>) {
        let (status, mut headers, body) = http(server, method, path).await;
        headers.retain(|h| h != "connection: close");
        (status, headers, body)
    }

    /// Waits until the hub holds `n` tunnels.
    async fn wait_hub(server: &Server, n: usize) {
        let ok = tokio::time::timeout(Duration::from_secs(5), async {
            while server.hub.connection_count() != n {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(ok.is_ok(), "hub never held {n} tunnels");
    }

    #[tokio::test]
    async fn h2_transport_disconnect_removes_the_tunnel_queue() {
        let server = start_h2(None, Timeouts::default()).await;
        let (tls, local) = connect_with(&server, &server.client_tls_h2).await;
        let socket = socket2::SockRef::from(tls.get_ref().0).try_clone().unwrap();
        let mut c = h2_over_tls(tls, local).await;
        let (_down, _up) = c.open_tunnel(&server).await;
        wait_hub(&server, 1).await;

        // End the TCP connection while the HTTP/2 stream is still open.
        // The connection driver can finish before the tunnel body task.
        socket.shutdown(std::net::Shutdown::Both).unwrap();
        wait_hub(&server, 0).await;
        assert!(!server.hub.send(c.local, b"after disconnect"));
    }

    #[tokio::test]
    async fn h2_tunnel_carries_records_both_ways() {
        let server = start_h2(None, Timeouts::default()).await;
        let mut c = h2_connect(&server).await;
        let (mut down, up) = c.open_tunnel(&server).await;

        // One record per chunk, smallest to largest.
        for len in [1, 1410, MAX_RECORD] {
            let msg = vec![0xA5; len];
            up.send(records(&[&msg])).await.unwrap();
            assert_eq!(recv_inbound(&server).await, (c.local, msg));
        }
        // One record split over three DATA frames.
        let msg = vec![0x11; 1000];
        let wire = records(&[&msg]);
        for part in [wire.slice(..1), wire.slice(1..500), wire.slice(500..)] {
            up.send(part).await.unwrap();
        }
        assert_eq!(recv_inbound(&server).await.1, msg);
        // Many records in one DATA frame, in order.
        let msgs: Vec<Vec<u8>> = (1..=40u8).map(|n| vec![n; usize::from(n) * 30]).collect();
        let refs: Vec<&[u8]> = msgs.iter().map(Vec::as_slice).collect();
        up.send(records(&refs)).await.unwrap();
        for m in &msgs {
            assert_eq!(&recv_inbound(&server).await.1, m);
        }

        // Server to client.
        let mut dec = RecordDecoder::new();
        let edge = [vec![0x01; 1], vec![0x02; MAX_RECORD]];
        for m in &edge {
            assert!(server.hub.send(c.local, m));
        }
        assert_eq!(read_records(&mut down, &mut dec, 2).await.0, edge);

        // Messages queued together leave batched in a few DATA frames.
        let msgs: Vec<Vec<u8>> = (0..100u8).map(|n| vec![n; 100]).collect();
        for m in &msgs {
            assert!(server.hub.send(c.local, m));
        }
        let (got, frames) = read_records(&mut down, &mut dec, msgs.len()).await;
        assert_eq!(got, msgs);
        assert!(frames <= 5, "{frames} DATA frames for 100 small messages");

        let big: Vec<Vec<u8>> = (0..200u8).map(|n| vec![n; MAX_RECORD]).collect();
        for m in &big {
            assert!(server.hub.send(c.local, m));
        }
        let (got, _) = read_records(&mut down, &mut dec, big.len()).await;
        assert_eq!(got, big);
        assert_eq!(dec.buffered(), 0);
    }

    #[tokio::test]
    async fn websocket_still_served_with_http2_enabled() {
        let server = start_h2(None, Timeouts::default()).await;
        let path = server.ws_path.clone();
        let (mut ws, local) = ws_connect(&server, &path).await.unwrap();
        ws.send(Message::Binary(Bytes::from_static(b"hello")))
            .await
            .unwrap();
        assert_eq!(recv_inbound(&server).await, (local, b"hello".to_vec()));
        assert!(server.hub.send(local, b"reply"));
        let got = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(got, Message::Binary(Bytes::from_static(b"reply")));
    }

    #[tokio::test]
    async fn negative_h2_bad_record_closes_connection() {
        let server = start_h2(None, Timeouts::default()).await;
        let too_long = u16::try_from(MAX_RECORD + 1).unwrap().to_be_bytes();
        for bad in [vec![0u8, 0, 1, 2], too_long.to_vec(), vec![0xff, 0xff, 7]] {
            let mut c = h2_connect(&server).await;
            let (mut down, up) = c.open_tunnel(&server).await;
            up.send(records(&[b"good"])).await.unwrap();
            assert_eq!(recv_inbound(&server).await.1, b"good");

            // SPEC §12.4.2: closed without an answer, nothing delivered.
            up.send(Bytes::from(bad.clone())).await.unwrap();
            c.wait_closed().await;
            assert_no_data_until_end(&mut down).await;
            wait_hub(&server, 0).await;
            assert!(server.inbound.try_recv().is_err(), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn negative_h2_junk_and_truncated_records_get_no_reply() {
        let server = start_h2(None, short_timeouts()).await;
        let mut c = h2_connect(&server).await;
        let started = std::time::Instant::now();
        let (mut down, up) = c.open_tunnel(&server).await;

        // A well-framed junk message reaches the data plane, which drops
        // it; the server sends nothing back.
        up.send(records(&[b"junk junk junk"])).await.unwrap();
        assert_eq!(recv_inbound(&server).await.1, b"junk junk junk");
        // A truncated record is never delivered.
        let wire = records(&[&[0x42; 300]]);
        up.send(wire.slice(..wire.len() - 1)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(server.inbound.try_recv().is_err());

        // Nothing valid arrived: closed after ws_handshake, with no data
        // on the stream at any point.
        c.wait_closed().await;
        assert!(started.elapsed() < Duration::from_secs(3));
        assert_no_data_until_end(&mut down).await;
        wait_hub(&server, 0).await;
        assert!(server.inbound.try_recv().is_err());
    }

    #[tokio::test]
    async fn h2_tunnel_follows_idle_rules() {
        let timeouts = short_timeouts();
        let server = start_h2(None, timeouts).await;

        // Server sends do not count (SPEC §12.6).
        let mut c = h2_connect(&server).await;
        let started = std::time::Instant::now();
        let (_down, _up) = c.open_tunnel(&server).await;
        wait_hub(&server, 1).await;
        let outlived = tokio::time::timeout(Duration::from_secs(5), async {
            while server.hub.send(c.local, b"keepalive") {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await;
        assert!(outlived.is_ok(), "server sends kept the tunnel open");
        assert!(started.elapsed() < Duration::from_secs(2));
        c.wait_closed().await;

        // Valid inbound messages keep it open: 12 x 150 ms = 1.8 s, three
        // times reject_after.
        let mut c = h2_connect(&server).await;
        let (_down, up) = c.open_tunnel(&server).await;
        let started = std::time::Instant::now();
        for _ in 0..12 {
            tokio::time::sleep(Duration::from_millis(150)).await;
            up.send(records(&[b"msg"])).await.unwrap();
            let (remote, _) = recv_inbound(&server).await;
            assert_eq!(remote, c.local);
            server.hub.touch(remote);
        }
        assert!(started.elapsed() > timeouts.reject_after * 2);
        assert_eq!(server.hub.connection_count(), 1);
        assert!(!c.driver.is_finished());

        // Then junk only: closed reject_after past the last valid message.
        let last_valid = std::time::Instant::now();
        let gone = tokio::time::timeout(Duration::from_secs(5), async {
            while server.hub.connection_count() > 0 {
                // Errors are expected once the server dropped the socket.
                let _ = up.try_send(records(&[b"junk"]));
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
        assert!(gone.is_ok(), "junk kept the tunnel open");
        let lived = last_valid.elapsed();
        assert!(
            lived >= timeouts.reject_after,
            "closed too early: {lived:?}"
        );
        assert!(
            lived < timeouts.reject_after * 3,
            "closed too late: {lived:?}"
        );
        c.wait_closed().await;
    }

    #[tokio::test]
    async fn h2_connection_lives_as_long_as_its_tunnel() {
        let timeouts = Timeouts {
            ws_handshake: Duration::from_secs(5),
            reject_after: Duration::from_secs(5),
            http_phase: Duration::from_millis(400),
        };
        let server = start_h2(None, timeouts).await;

        // Without a tunnel stream: closed after http_phase, decoy requests
        // or not.
        let mut c = h2_connect(&server).await;
        let started = std::time::Instant::now();
        assert_eq!(c.fetch(Method::GET, "/").await.0, 200);
        c.wait_closed().await;
        let lived = started.elapsed();
        assert!(
            lived >= timeouts.http_phase / 2,
            "closed too early: {lived:?}"
        );
        assert!(lived < Duration::from_secs(2), "closed too late: {lived:?}");

        // With one: it outlives http_phase.
        let mut c = h2_connect(&server).await;
        let (_down, up) = c.open_tunnel(&server).await;
        tokio::time::sleep(timeouts.http_phase * 2).await;
        assert!(!c.driver.is_finished());
        assert_eq!(server.hub.connection_count(), 1);
        up.send(records(&[b"alive"])).await.unwrap();
        assert_eq!(recv_inbound(&server).await.1, b"alive");

        // The client ending its request body ends the tunnel and the
        // connection.
        drop(up);
        c.wait_closed().await;
        wait_hub(&server, 0).await;
    }
}
