//! HTTPS transport, client side (`SPEC.md` §12).
//!
//! Stack: TCP -> TLS 1.3 (`rustls`, ring provider, `webpki-roots`) ->
//! HTTP/1.1 Upgrade -> WebSocket on the secret path -> binary messages.
//!
//! Like the server module, this one only moves opaque message bytes. The
//! connection manager keeps one connection to the server up while enabled and
//! reconnects with exponential backoff after any error; every binary message
//! received goes to the `inbound` channel together with the server's address,
//! and the caller sends through [`HttpsClient::send`].

use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::mpsc::{SyncSender, TrySendError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use alpha_core::constants::{MAX_WS_MESSAGE, WS_SEND_QUEUE};
use bytes::Bytes;
use futures_util::{SinkExt as _, StreamExt as _};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

use super::https::{ring_provider, HttpsError};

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

type Ws = WebSocketStream<TlsStream<TcpStream>>;

/// Builds the client TLS configuration (`SPEC.md` §12.2): `rustls` with the
/// ring provider, TLS 1.3 only, the `webpki-roots` trust anchors, ALPN
/// `["http/1.1"]` and normal certificate and name verification.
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

/// [`client_tls_config`] with explicit trust anchors (tests trust a
/// self-signed certificate).
pub(crate) fn client_tls_config_with_roots(
    roots: rustls::RootCertStore,
) -> Arc<rustls::ClientConfig> {
    // SPEC §12.2: the client offers only TLS 1.3.
    // The ring provider always supports TLS 1.3, so this cannot fail; the
    // input is a compile-time constant, not network data.
    #[allow(clippy::expect_used)]
    let builder = rustls::ClientConfig::builder_with_provider(ring_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("ring provider supports TLS 1.3");
    let mut config = builder.with_root_certificates(roots).with_no_client_auth();
    // SPEC §12.2: only http/1.1 until HTTP/2 is supported (ROADMAP T-13.6).
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(config)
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
    /// Secret WebSocket path including the leading `/`, see
    /// [`super::https::ws_path`].
    pub ws_path: String,
    /// Client TLS configuration, see [`client_tls_config`].
    pub tls: Arc<rustls::ClientConfig>,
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
    tx: Option<mpsc::Sender<Bytes>>,
    remote: Option<SocketAddr>,
}

/// Handle of the HTTPS transport client. The connection itself is run by a
/// task spawned in [`start_client`]; that task ends when the handle is
/// dropped.
pub struct HttpsClient {
    live: Arc<Mutex<Live>>,
    enabled: watch::Sender<bool>,
}

impl HttpsClient {
    /// Queues one protocol message on the current connection.
    ///
    /// Never blocks, so it can be called from plain OS threads. Returns
    /// `false` if there is no connection or its queue (`WS_SEND_QUEUE`,
    /// `SPEC.md` §12.7) is full; the message is then dropped like a lost UDP
    /// packet.
    pub fn send(&self, msg: &[u8]) -> bool {
        match &lock(&self.live).tx {
            Some(tx) => tx.try_send(Bytes::copy_from_slice(msg)).is_ok(),
            None => false,
        }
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

    /// True while a WebSocket connection to the server is up.
    pub fn is_connected(&self) -> bool {
        lock(&self.live).tx.is_some()
    }

    /// Server address of the live connection, if any.
    pub fn remote_addr(&self) -> Option<SocketAddr> {
        lock(&self.live).remote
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
/// Every binary WebSocket message received is passed as
/// `(server remote addr, bytes)` with `inbound.try_send`; if the channel is
/// full the message is dropped, so the runtime never blocks.
///
/// Must be called from within a tokio runtime.
pub fn start_client(
    settings: HttpsClientSettings,
    inbound: SyncSender<(SocketAddr, Vec<u8>)>,
) -> Arc<HttpsClient> {
    start_client_with_timing(settings, inbound, Timing::default())
}

/// [`start_client`] with explicit timers (tests use short ones).
pub(crate) fn start_client_with_timing(
    settings: HttpsClientSettings,
    inbound: SyncSender<(SocketAddr, Vec<u8>)>,
    timing: Timing,
) -> Arc<HttpsClient> {
    let (enabled, enabled_rx) = watch::channel(false);
    let live = Arc::new(Mutex::new(Live::default()));
    tokio::spawn(manager(
        settings,
        inbound,
        timing,
        Arc::clone(&live),
        enabled_rx,
    ));
    Arc::new(HttpsClient { live, enabled })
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

/// Connection manager: one connection at a time while enabled, reconnect
/// with exponential backoff (`SPEC.md` §12.5).
async fn manager(
    settings: HttpsClientSettings,
    inbound: SyncSender<(SocketAddr, Vec<u8>)>,
    timing: Timing,
    live: Arc<Mutex<Live>>,
    mut enabled: watch::Receiver<bool>,
) {
    let mut backoff = timing.backoff_min;
    loop {
        if !until_enabled(&mut enabled).await {
            return;
        }

        let attempt = tokio::time::timeout(timing.connect_timeout, connect(&settings));
        let result = tokio::select! {
            r = attempt => r,
            stop = until_disabled(&mut enabled) => match stop {
                Stop::Disabled => {
                    backoff = timing.backoff_min;
                    continue;
                }
                Stop::Shutdown => return,
            },
        };

        match result {
            Ok(Ok((ws, remote))) => {
                tracing::debug!(%remote, "https transport connected");
                let started = Instant::now();
                let (tx, rx) = mpsc::channel(WS_SEND_QUEUE);
                {
                    let mut l = lock(&live);
                    l.tx = Some(tx);
                    l.remote = Some(remote);
                }
                let end = run_session(ws, remote, rx, &inbound, &mut enabled).await;
                // Drops the queue: messages not yet sent are lost, like UDP.
                *lock(&live) = Live::default();
                tracing::debug!(%remote, "https transport disconnected");
                if started.elapsed() >= timing.stable_after {
                    backoff = timing.backoff_min;
                }
                match end {
                    SessionEnd::Disabled => {
                        backoff = timing.backoff_min;
                        continue;
                    }
                    SessionEnd::Shutdown => return,
                    SessionEnd::Lost => {}
                }
            }
            Ok(Err(e)) => tracing::debug!(error = %e, "https transport connect failed"),
            Err(_) => tracing::debug!("https transport connect timed out"),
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
    /// No resolved address accepted a TCP connection in time.
    Tcp,
    /// TLS handshake failed (for example, the certificate is not trusted).
    Tls(std::io::Error),
    /// WebSocket handshake failed (for example, the server answered `404`).
    WebSocket(tokio_tungstenite::tungstenite::Error),
}

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConnectError::BadHost => write!(f, "invalid server host name"),
            ConnectError::Resolve => write!(f, "cannot resolve server host"),
            ConnectError::Tcp => write!(f, "tcp connect failed"),
            ConnectError::Tls(e) => write!(f, "tls handshake failed: {e}"),
            // Only the status line or the error kind; tungstenite does not
            // echo the request URL.
            ConnectError::WebSocket(e) => write!(f, "websocket handshake failed: {e}"),
        }
    }
}

/// Builds the `wss://` URL. The port is included only when it is not 443;
/// an IPv6 literal is bracketed.
fn ws_url(host: &str, port: u16, ws_path: &str) -> String {
    let host = match host.parse::<IpAddr>() {
        Ok(IpAddr::V6(_)) => format!("[{host}]"),
        _ => host.to_string(),
    };
    if port == 443 {
        format!("wss://{host}{ws_path}")
    } else {
        format!("wss://{host}:{port}{ws_path}")
    }
}

/// One connection attempt: DNS, TCP, TLS 1.3, WebSocket handshake.
async fn connect(settings: &HttpsClientSettings) -> Result<(Ws, SocketAddr), ConnectError> {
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

    let mut found = None;
    let mut any = false;
    for addr in addrs {
        any = true;
        match tokio::time::timeout(TCP_CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(tcp)) => {
                found = Some((tcp, addr));
                break;
            }
            Ok(Err(e)) => tracing::debug!(%addr, error = %e, "https tcp connect failed"),
            Err(_) => tracing::debug!(%addr, "https tcp connect timed out"),
        }
    }
    if !any {
        return Err(ConnectError::Resolve);
    }
    let (tcp, remote) = found.ok_or(ConnectError::Tcp)?;
    // SPEC §12.4: TCP_NODELAY. Failure only costs latency.
    if let Err(e) = tcp.set_nodelay(true) {
        tracing::debug!(error = %e, "set TCP_NODELAY failed");
    }

    let tls = TlsConnector::from(Arc::clone(&settings.tls))
        .connect(server_name, tcp)
        .await
        .map_err(ConnectError::Tls)?;

    // SPEC §12.4: nothing legitimate exceeds MAX_WS_MESSAGE; tungstenite
    // fails the connection on a bigger message or frame.
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_WS_MESSAGE))
        .max_frame_size(Some(MAX_WS_MESSAGE));
    let url = ws_url(&settings.host, settings.port, &settings.ws_path);
    let (ws, _response) = tokio_tungstenite::client_async_with_config(url, tls, Some(config))
        .await
        .map_err(ConnectError::WebSocket)?;
    Ok((ws, remote))
}

/// How a session ended.
enum SessionEnd {
    /// Error or close from the server: reconnect after backoff.
    Lost,
    /// The client was disabled: closed on purpose.
    Disabled,
    /// The handle was dropped or `inbound` has no reader: stop the manager.
    Shutdown,
}

/// One live connection: queued messages go to the server, binary messages
/// from the server go to `inbound` (`SPEC.md` §12.4, §12.7).
async fn run_session(
    mut ws: Ws,
    remote: SocketAddr,
    mut outbound: mpsc::Receiver<Bytes>,
    inbound: &SyncSender<(SocketAddr, Vec<u8>)>,
    enabled: &mut watch::Receiver<bool>,
) -> SessionEnd {
    loop {
        tokio::select! {
            msg = outbound.recv() => {
                // The sender lives in `Live` until this session returns.
                let Some(msg) = msg else { return SessionEnd::Lost };
                let send = tokio::time::timeout(SEND_STALL_TIMEOUT, ws.send(Message::Binary(msg)));
                tokio::select! {
                    r = send => match r {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => {
                            tracing::debug!(error = %e, "websocket send failed");
                            return SessionEnd::Lost;
                        }
                        Err(_) => {
                            tracing::debug!("websocket send stalled, reconnecting");
                            return SessionEnd::Lost;
                        }
                    },
                    stop = until_disabled(enabled) => return stop_session(ws, stop).await,
                }
            }
            incoming = ws.next() => match incoming {
                Some(Ok(Message::Binary(data))) => {
                    match inbound.try_send((remote, data.to_vec())) {
                        Ok(()) | Err(TrySendError::Full(_)) => {}
                        Err(TrySendError::Disconnected(_)) => {
                            close(ws).await;
                            return SessionEnd::Shutdown;
                        }
                    }
                }
                // Text is ignored (SPEC §12.4); ping, pong and close are
                // answered by tungstenite itself.
                Some(Ok(_)) => {}
                Some(Err(e)) => {
                    tracing::debug!(error = %e, "websocket closed with error");
                    return SessionEnd::Lost;
                }
                None => return SessionEnd::Lost,
            },
            stop = until_disabled(enabled) => return stop_session(ws, stop).await,
        }
    }
}

async fn stop_session(ws: Ws, stop: Stop) -> SessionEnd {
    close(ws).await;
    match stop {
        Stop::Disabled => SessionEnd::Disabled,
        Stop::Shutdown => SessionEnd::Shutdown,
    }
}

/// Sends a close frame, briefly waits for the server's answer, then drops
/// the connection.
async fn close(mut ws: Ws) {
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
    use crate::transport::https::{
        server_tls_config, start_server_with_timeouts, ws_path, HttpsHub, HttpsServerSettings,
        Timeouts,
    };
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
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

    async fn start_server(timeouts: Timeouts) -> Server {
        let certs = TempDir::new("cert");
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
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
        let (tx, rx) = sync_channel(64);
        let settings = HttpsClientSettings {
            host: "localhost".to_string(),
            port: server.hub.local_addr().port(),
            addrs: Vec::new(),
            ws_path: path.to_string(),
            tls,
        };
        Client {
            client: start_client_with_timing(settings, tx, fast_timing()),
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
            host: "localhost".to_string(),
            port: 9,
            addrs: Vec::new(),
            ws_path: "/x".to_string(),
            tls: client_tls_config(),
        };
        // Disabled: the manager never connects.
        let client = start_client(settings, tx);
        assert!(!client.send(b"x"));
        assert!(!client.is_connected());
        assert_eq!(client.remote_addr(), None);

        // Simulate a live connection whose queue nobody drains.
        let (qtx, mut qrx) = mpsc::channel(WS_SEND_QUEUE);
        *lock(&client.live) = Live {
            tx: Some(qtx),
            remote: Some("127.0.0.1:443".parse().unwrap()),
        };
        assert!(client.is_connected());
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

    #[tokio::test]
    async fn fixed_addrs_replace_name_resolution() {
        let server = start_server(Timeouts::default()).await;
        let port = server.hub.local_addr().port();
        let connect_with = |addrs: Vec<SocketAddr>| {
            let (tx, rx) = sync_channel(64);
            let settings = HttpsClientSettings {
                host: "localhost".to_string(),
                port,
                addrs,
                ws_path: server.ws_path.clone(),
                tls: trusting(&server.cert_der),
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
}
