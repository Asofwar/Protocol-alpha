//! Downloads over HTTPS for the updater: the small update file and the big
//! packages (`docs/updates.md`).
//!
//! What arrives is protected by the signature of the update file and the
//! SHA-256 in it, not by TLS; TLS only keeps the traffic ordinary. The
//! server is still treated as hostile (`CLAUDE.md` §6.7): every answer has a
//! length limit, every wait a time limit, and redirects stay on `https://`.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt as _, Empty};
use hyper::body::{Bytes, Incoming};
use hyper::{header, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use ring::digest;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncWrite, AsyncWriteExt as _};
use tokio::time::{timeout, timeout_at, Instant};
use tokio_rustls::TlsConnector;

use super::manifest::{Package, MAX_MANIFEST_LEN};
use crate::diagnose::{host_header, parse_https_url, resolve, tcp_connect_any};
use crate::transport::https::ring_provider;

/// Time limit for DNS, TCP and TLS of one connection together.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

/// Longest wait for the head of an answer and for each next piece of its
/// body.
const STALL_TIMEOUT: Duration = Duration::from_secs(30);

/// Time limit for a whole package, so that a server that trickles bytes
/// cannot hold the updater forever.
const PACKAGE_TIMEOUT: Duration = Duration::from_secs(2 * 60 * 60);

/// Time limit for the whole update file.
const MANIFEST_TIMEOUT: Duration = Duration::from_secs(60);

/// Most redirects followed for one download. GitHub needs one.
const MAX_REDIRECTS: usize = 5;

/// Limit on the head of an answer.
const MAX_HEAD_LEN: usize = 32 * 1024;

/// Why a download failed.
#[derive(Debug)]
pub enum FetchError {
    /// The server could not be reached or the connection broke.
    Network(String),
    /// The server answered with this status instead of a file.
    Status(u16),
    /// The answer is longer or shorter than announced.
    Length,
    /// The bytes are not the ones of the signed SHA-256.
    Hash,
    /// The package could not be written to the disk.
    Write(std::io::Error),
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Network(reason) => write!(f, "the download failed: {reason}"),
            Self::Status(code) => write!(f, "the server answered with HTTP {code}"),
            Self::Length => f.write_str("the downloaded file has a wrong length"),
            Self::Hash => f.write_str("the downloaded file has a wrong SHA-256"),
            Self::Write(err) => write!(f, "cannot save the download: {err}"),
        }
    }
}

impl std::error::Error for FetchError {}

/// HTTPS client of the updater.
#[derive(Clone)]
pub struct Fetcher {
    tls: Arc<rustls::ClientConfig>,
}

impl Default for Fetcher {
    fn default() -> Self {
        Self::new()
    }
}

impl Fetcher {
    /// Trusts the `webpki-roots` anchors.
    #[must_use]
    pub fn new() -> Self {
        Self::with_roots(rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        })
    }

    /// Trusts `roots` only (tests use a self-signed certificate).
    pub(crate) fn with_roots(roots: rustls::RootCertStore) -> Self {
        // The ring provider always supports the default versions; the input
        // is a compile-time constant, not network data. TLS 1.2 is allowed
        // here, unlike in the tunnel transport: a download server is not
        // ours, and the signature protects the file.
        #[allow(clippy::expect_used)]
        let mut config = rustls::ClientConfig::builder_with_provider(ring_provider())
            .with_safe_default_protocol_versions()
            .expect("ring provider supports TLS 1.2 and 1.3")
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Self {
            tls: Arc::new(config),
        }
    }

    /// Downloads an update file, at most [`MAX_MANIFEST_LEN`] bytes.
    ///
    /// # Errors
    ///
    /// See [`FetchError`].
    pub async fn manifest(&self, url: &str) -> Result<Vec<u8>, FetchError> {
        let read = async {
            let mut answer = self.get(url).await?;
            let mut file = Vec::new();
            while let Some(chunk) = answer.chunk().await? {
                if file.len() + chunk.len() > MAX_MANIFEST_LEN {
                    return Err(FetchError::Length);
                }
                file.extend_from_slice(&chunk);
            }
            Ok(file)
        };
        timeout(MANIFEST_TIMEOUT, read)
            .await
            .unwrap_or_else(|_| Err(timed_out()))
    }

    /// Downloads `package` into `out` and checks its length and SHA-256.
    /// `progress` gets the number of bytes so far. After an error `out`
    /// holds bytes that must not be used.
    ///
    /// # Errors
    ///
    /// See [`FetchError`].
    pub async fn package(
        &self,
        package: &Package,
        out: &mut (impl AsyncWrite + Unpin),
        mut progress: impl FnMut(u64),
    ) -> Result<(), FetchError> {
        let read = async {
            let mut answer = self.get(&package.url).await?;
            let mut check = PackageCheck::new(package);
            while let Some(chunk) = answer.chunk().await? {
                check.update(&chunk)?;
                out.write_all(&chunk).await.map_err(FetchError::Write)?;
                progress(check.len);
            }
            check.finish()?;
            out.flush().await.map_err(FetchError::Write)
        };
        timeout(PACKAGE_TIMEOUT, read)
            .await
            .unwrap_or_else(|_| Err(timed_out()))
    }

    /// Sends a `GET`, follows redirects and returns the answer with status
    /// 200.
    async fn get(&self, url: &str) -> Result<Answer, FetchError> {
        let mut url = url.to_owned();
        for _ in 0..=MAX_REDIRECTS {
            let (response, connection) = self.request(&url).await?;
            let status = response.status();
            if status == StatusCode::OK {
                return Ok(Answer {
                    body: response.into_body(),
                    _connection: connection,
                });
            }
            if !status.is_redirection() {
                return Err(FetchError::Status(status.as_u16()));
            }
            // `request` refuses anything but an absolute https:// URL.
            url = response
                .headers()
                .get(header::LOCATION)
                .and_then(|location| location.to_str().ok())
                .ok_or(FetchError::Status(status.as_u16()))?
                .to_owned();
        }
        Err(network("too many redirects"))
    }

    /// One request on a connection of its own.
    async fn request(&self, url: &str) -> Result<(Response<Incoming>, Connection), FetchError> {
        let url = parse_https_url(url).map_err(network)?;
        let name = ServerName::try_from(url.host.clone()).map_err(|_| network("invalid host"))?;
        let deadline = Instant::now() + CONNECT_TIMEOUT;
        let addrs = resolve(&url.host, url.port, deadline)
            .await
            .map_err(network)?;
        let (tcp, _) = tcp_connect_any(&addrs, deadline).await.map_err(network)?;
        let tls = TlsConnector::from(Arc::clone(&self.tls)).connect(name, tcp);
        let tls = timeout_at(deadline, tls)
            .await
            .map_err(|_| timed_out())?
            .map_err(network)?;
        let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
            .max_buf_size(MAX_HEAD_LEN)
            .handshake(TokioIo::new(tls))
            .await
            .map_err(network)?;
        let connection = Connection(tokio::spawn(async move {
            // The reader of the body sees the same error.
            let _ = connection.await;
        }));
        let request = Request::get(&url.path)
            .header(header::HOST, host_header(&url.host, url.port))
            .header(header::USER_AGENT, "protocol-alpha")
            .header(header::ACCEPT, "*/*")
            .header(header::CONNECTION, "close")
            .body(Empty::<Bytes>::new())
            .map_err(network)?;
        let response = timeout(STALL_TIMEOUT, sender.send_request(request))
            .await
            .map_err(|_| timed_out())?
            .map_err(network)?;
        Ok((response, connection))
    }
}

/// The task that drives an HTTP connection; ends with the answer.
struct Connection(tokio::task::JoinHandle<()>);

impl Drop for Connection {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The body of an answer with status 200.
struct Answer {
    body: Incoming,
    _connection: Connection,
}

impl Answer {
    /// The next piece of the body; `None` at its end. A body cut short
    /// before its `Content-Length` is an error.
    async fn chunk(&mut self) -> Result<Option<Bytes>, FetchError> {
        loop {
            let frame = timeout(STALL_TIMEOUT, self.body.frame())
                .await
                .map_err(|_| timed_out())?;
            match frame {
                None => return Ok(None),
                Some(Err(err)) => return Err(network(err)),
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        return Ok(Some(data));
                    }
                }
            }
        }
    }
}

/// Checks the bytes of a package against the signed length and SHA-256, for
/// a download and for a file already on the disk.
pub struct PackageCheck<'a> {
    package: &'a Package,
    hash: digest::Context,
    len: u64,
}

impl<'a> PackageCheck<'a> {
    /// Starts with no bytes.
    #[must_use]
    pub fn new(package: &'a Package) -> Self {
        Self {
            package,
            hash: digest::Context::new(&digest::SHA256),
            len: 0,
        }
    }

    /// Adds the next bytes.
    ///
    /// # Errors
    ///
    /// [`FetchError::Length`] as soon as there are more than announced.
    pub fn update(&mut self, chunk: &[u8]) -> Result<(), FetchError> {
        self.len = self.len.saturating_add(chunk.len() as u64);
        if self.len > self.package.size {
            return Err(FetchError::Length);
        }
        self.hash.update(chunk);
        Ok(())
    }

    /// Checks everything added.
    ///
    /// # Errors
    ///
    /// [`FetchError::Length`] or [`FetchError::Hash`].
    pub fn finish(self) -> Result<(), FetchError> {
        if self.len != self.package.size {
            return Err(FetchError::Length);
        }
        // A public checksum, not a secret or a MAC: `==` is fine here.
        if self.hash.finish().as_ref() != self.package.sha256 {
            return Err(FetchError::Hash);
        }
        Ok(())
    }
}

fn network(reason: impl fmt::Display) -> FetchError {
    FetchError::Network(reason.to_string())
}

fn timed_out() -> FetchError {
    network("timed out")
}

#[cfg(test)]
pub(crate) mod tests;
