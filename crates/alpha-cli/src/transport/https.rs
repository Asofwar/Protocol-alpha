//! HTTPS transport, server side (`SPEC.md` §12).
//!
//! Stack: TCP -> TLS (`rustls`, ring provider) -> HTTP/1.1 (`hyper`) -> either
//! a decoy static site or a WebSocket on the secret path -> binary messages.
//!
//! This module only moves opaque message bytes. It does not parse, check or
//! answer protocol messages: every binary WebSocket message goes to the
//! `inbound` channel together with the client's TCP address, and the caller
//! answers through [`HttpsHub::send`].

// Only the Linux data plane runs the HTTPS server so far (`SPEC.md` §12);
// on other targets the module is compiled for `check-config` and tests.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::collections::HashMap;
use std::convert::Infallible;
use std::fmt;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use alpha_core::constants::{
    MAX_WS_MESSAGE, REJECT_AFTER_SECS, WS_HANDSHAKE_TIMEOUT_SECS, WS_SEND_QUEUE,
};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use bytes::Bytes;
use futures_util::{SinkExt as _, StreamExt as _};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use subtle::ConstantTimeEq as _;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

/// Time limit for the TLS handshake plus the whole plain HTTP phase of one
/// connection (until it is upgraded to WebSocket or closed). Keeps idle or
/// slow sockets from piling up; a real browser finishes far sooner.
const HTTP_PHASE_TIMEOUT: Duration = Duration::from_secs(30);

/// Upper bound on concurrently open TCP connections (TLS, HTTP and WebSocket
/// together). Connections above it are closed right after `accept`, so a flood
/// of sockets cannot exhaust file descriptors or memory.
const MAX_CONNECTIONS: usize = 1024;

/// Largest decoy-site file served from `site_dir`. Bigger files get `404`,
/// so one request cannot pull an arbitrary amount of data into memory.
const MAX_SITE_FILE: u64 = 16 * 1024 * 1024;

/// Pause after a failed `accept` (for example, out of file descriptors), so
/// the loop does not spin.
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);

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

/// Loads a PEM certificate chain and a PEM private key and builds the server
/// TLS configuration: `rustls` with the ring provider, TLS 1.3 and TLS 1.2
/// (the default AEAD, forward-secret suites), ALPN `["http/1.1"]`
/// (`SPEC.md` §3, §12.2).
pub fn server_tls_config(
    cert_pem: &Path,
    key_pem: &Path,
) -> Result<Arc<rustls::ServerConfig>, HttpsError> {
    // PEM errors are dropped on purpose: some variants carry raw file lines,
    // which for the key file could be key material.
    let certs = CertificateDer::pem_file_iter(cert_pem)
        .map_err(|_| HttpsError::Certificate {
            path: cert_pem.to_path_buf(),
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| HttpsError::Certificate {
            path: cert_pem.to_path_buf(),
        })?;
    if certs.is_empty() {
        return Err(HttpsError::NoCertificates {
            path: cert_pem.to_path_buf(),
        });
    }
    let key = PrivateKeyDer::from_pem_file(key_pem).map_err(|_| HttpsError::PrivateKey {
        path: key_pem.to_path_buf(),
    })?;

    let mut config = rustls::ServerConfig::builder_with_provider(ring_provider())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(HttpsError::Tls)?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(HttpsError::Tls)?;
    // SPEC §12.2: only http/1.1 until HTTP/2 is supported (ROADMAP T-13.6).
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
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
}

/// Timers of one server, split out so tests can shorten them.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Timeouts {
    /// Close a WebSocket if no valid message arrived this long after Upgrade
    /// (`WS_HANDSHAKE_TIMEOUT`).
    pub(crate) ws_handshake: Duration,
    /// Close a WebSocket if no valid message arrived this long after the last
    /// one (`REJECT_AFTER_SECS`).
    pub(crate) reject_after: Duration,
    /// Limit on TLS handshake plus the plain HTTP phase.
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

/// Send side of one live WebSocket connection.
struct ConnEntry {
    /// Distinguishes a connection from a newer one with the same address.
    id: u64,
    tx: mpsc::Sender<Bytes>,
    /// Time of the last valid inbound message, see [`HttpsHub::touch`].
    last_valid: Arc<AtomicU64>,
}

/// Value of a connection's `last_valid` before any valid message arrived.
const NEVER_VALID: u64 = 0;

/// Registry of live WebSocket connections keyed by the client's remote TCP
/// address (`SPEC.md` §12.5).
pub struct HttpsHub {
    conns: Mutex<HashMap<SocketAddr, ConnEntry>>,
    next_id: AtomicU64,
    local_addr: SocketAddr,
    /// Origin of the `last_valid` timestamps of all connections.
    epoch: std::time::Instant,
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
            Some(entry) => entry.tx.try_send(Bytes::copy_from_slice(msg)).is_ok(),
            None => false,
        }
    }

    /// Address the server is listening on.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Number of live WebSocket connections.
    #[cfg(test)]
    pub fn connection_count(&self) -> usize {
        self.lock().len()
    }

    /// Registers a connection and returns its id, receive side and
    /// `last_valid` cell. A previous connection with the same address is
    /// replaced (cannot happen for TCP, but the newer one wins to be safe).
    fn register(&self, remote: SocketAddr) -> (u64, mpsc::Receiver<Bytes>, Arc<AtomicU64>) {
        let (tx, rx) = mpsc::channel(WS_SEND_QUEUE);
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let last_valid = Arc::new(AtomicU64::new(NEVER_VALID));
        self.lock().insert(
            remote,
            ConnEntry {
                id,
                tx,
                last_valid: Arc::clone(&last_valid),
            },
        );
        (id, rx, last_valid)
    }

    /// Removes the connection `id` from `remote`, unless a newer one took
    /// the address over.
    fn unregister(&self, remote: SocketAddr, id: u64) {
        let mut conns = self.lock();
        if conns.get(&remote).is_some_and(|e| e.id == id) {
            conns.remove(&remote);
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
/// Every binary WebSocket message received is passed as `(remote, bytes)`
/// with `inbound.try_send`; if the channel is full the message is dropped, so
/// the runtime never blocks.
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
    let listener = TcpListener::bind(settings.listen).await?;
    let hub = Arc::new(HttpsHub::new(listener.local_addr()?));
    let shared = Arc::new(Shared {
        acceptor: TlsAcceptor::from(settings.tls),
        ws_path: settings.ws_path,
        site_dir: settings.site_dir,
        hub: Arc::clone(&hub),
        inbound,
        timeouts,
    });
    tokio::spawn(accept_loop(listener, shared));
    Ok(hub)
}

/// State shared by all connections of one server.
struct Shared {
    acceptor: TlsAcceptor,
    ws_path: String,
    site_dir: Option<PathBuf>,
    hub: Arc<HttpsHub>,
    inbound: SyncSender<(SocketAddr, Vec<u8>)>,
    timeouts: Timeouts,
}

async fn accept_loop(listener: TcpListener, shared: Arc<Shared>) {
    let limit = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let (tcp, remote) = match listener.accept().await {
            Ok(pair) => pair,
            Err(e) => {
                tracing::debug!(error = %e, "https accept failed");
                tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                continue;
            }
        };
        let Ok(permit) = Arc::clone(&limit).try_acquire_owned() else {
            tracing::warn!("https connection limit reached, dropping connection");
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
            Arc::new(permit),
        ));
    }
}

/// TLS handshake and HTTP/1.1 phase of one TCP connection. An upgraded
/// WebSocket continues in its own task, which keeps `permit`.
async fn handle_connection(
    tcp: TcpStream,
    remote: SocketAddr,
    shared: Arc<Shared>,
    permit: Arc<OwnedSemaphorePermit>,
) {
    let phase = shared.timeouts.http_phase;
    let work = async {
        let tls = match shared.acceptor.accept(tcp).await {
            Ok(tls) => tls,
            Err(e) => {
                // SPEC §12.6: rustls handles TLS errors like any TLS server.
                tracing::debug!(error = %e, "https tls handshake failed");
                return;
            }
        };
        let svc_shared = Arc::clone(&shared);
        let svc_permit = Arc::clone(&permit);
        let service = hyper::service::service_fn(move |req| {
            let shared = Arc::clone(&svc_shared);
            let permit = Arc::clone(&svc_permit);
            async move { Ok::<_, Infallible>(handle_request(req, remote, shared, permit).await) }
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
    };
    // After an upgrade `with_upgrades` resolves and the WebSocket lives on in
    // its own task, so this limit covers only TLS and plain HTTP.
    if tokio::time::timeout(phase, work).await.is_err() {
        tracing::debug!("https connection closed: http phase timeout");
    }
}

/// Answers one HTTP request: a WebSocket upgrade on the secret path, the decoy
/// site for everything else (`SPEC.md` §12.6).
async fn handle_request(
    mut req: Request<Incoming>,
    remote: SocketAddr,
    shared: Arc<Shared>,
    permit: Arc<OwnedSemaphorePermit>,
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
                Ok(upgraded) => run_websocket(upgraded, remote, ws_shared, permit).await,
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
    /// A valid WebSocket upgrade on the secret path; `accept` is the
    /// `Sec-WebSocket-Accept` value.
    WebSocket {
        /// `Sec-WebSocket-Accept` header value for the 101 response.
        accept: String,
    },
    /// Everything else: served by the decoy site.
    Decoy,
}

/// Decides between the WebSocket and the decoy site for one request. Pure,
/// so the fuzz target can drive it with arbitrary input (`CLAUDE.md` §7).
#[must_use]
pub fn classify_request(
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    ws_path: &str,
) -> RequestRoute {
    // SPEC §12.3: constant-time comparison; the query string is not part of
    // `path()`. A length mismatch may short-circuit, the length is public.
    let on_secret_path = bool::from(path.as_bytes().ct_eq(ws_path.as_bytes()));
    if on_secret_path {
        if let Some(accept) = websocket_accept_key(method, headers) {
            return RequestRoute::WebSocket { accept };
        }
    }
    RequestRoute::Decoy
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
    _permit: Arc<OwnedSemaphorePermit>,
) {
    // tungstenite closes the connection on a message or frame above the
    // limit: a legitimate protocol message is at most 1410 bytes (SPEC §7).
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_WS_MESSAGE))
        .max_frame_size(Some(MAX_WS_MESSAGE));
    let mut ws =
        WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Server, Some(config)).await;
    let (id, mut outbound, last_valid) = shared.hub.register(remote);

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
            msg = outbound.recv() => {
                let Some(msg) = msg else { break };
                // A send stalled this long means the client is gone.
                let stall = shared.timeouts.reject_after;
                match tokio::time::timeout(stall, ws.send(Message::Binary(msg))).await {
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
                    match shared.inbound.try_send((remote, data.to_vec())) {
                        Ok(()) | Err(TrySendError::Full(_)) => {}
                        Err(TrySendError::Disconnected(_)) => break,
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
                deadline = deadline_for(shared.hub.last_valid_at(&last_valid));
                if deadline <= Instant::now() {
                    tracing::debug!("websocket idle timeout, closing");
                    break;
                }
            }
        }
    }
    shared.hub.unregister(remote, id);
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
        client_tls: Arc<rustls::ClientConfig>,
        ws_path: String,
        _certs: TempDir,
    }

    const TEST_SERVER_PUB: [u8; 32] = [7u8; 32];

    async fn start(site_dir: Option<PathBuf>, timeouts: Timeouts) -> Server {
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

        let ws_path = ws_path(&TEST_SERVER_PUB);
        let (tx, rx) = sync_channel(64);
        let settings = HttpsServerSettings {
            listen: "127.0.0.1:0".parse().unwrap(),
            tls,
            ws_path: ws_path.clone(),
            site_dir,
        };
        let hub = start_server_with_timeouts(settings, tx, timeouts)
            .await
            .unwrap();
        Server {
            hub,
            inbound: rx,
            client_tls: Arc::new(client),
            ws_path,
            _certs: certs,
        }
    }

    /// Opens a TLS connection; returns it with the client's local TCP address.
    async fn connect(server: &Server) -> (TlsStream<TcpStream>, SocketAddr) {
        let tcp = TcpStream::connect(server.hub.local_addr()).await.unwrap();
        let local = tcp.local_addr().unwrap();
        let connector = TlsConnector::from(Arc::clone(&server.client_tls));
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        (connector.connect(name, tcp).await.unwrap(), local)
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

        let (id, mut rx, _) = hub.register(remote);
        for _ in 0..WS_SEND_QUEUE {
            assert!(hub.send(remote, b"m"));
        }
        assert!(!hub.send(remote, b"overflow"));
        assert_eq!(rx.recv().await.as_deref(), Some(&b"m"[..]));
        assert!(hub.send(remote, b"again"));

        // A newer connection on the same address replaces the older one, and
        // the older one's cleanup does not remove it.
        let (id2, _rx2, _) = hub.register(remote);
        hub.unregister(remote, id);
        assert!(hub.send(remote, b"new"));
        hub.unregister(remote, id2);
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

        let (_, _rx, cell) = hub.register(remote);
        assert_eq!(hub.last_valid_at(&cell), None);
        hub.touch(other);
        assert_eq!(hub.last_valid_at(&cell), None);
        let before = Instant::now();
        hub.touch(remote);
        let at = hub.last_valid_at(&cell).expect("touched");
        // Millisecond resolution: within a few ms of the call.
        assert!(at <= Instant::now() && at + Duration::from_millis(5) >= before);

        // A newer connection on the same address gets the touches.
        let (_, _rx2, cell2) = hub.register(remote);
        hub.touch(remote);
        assert!(hub.last_valid_at(&cell2).is_some());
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
}
