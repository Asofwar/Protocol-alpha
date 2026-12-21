//! One opt-in HTTPS egress check on a stream supplied by the tunnel.
//! No resolver, platform HTTP client, automatic redirects or fallback socket.

use std::net::IpAddr;
use std::time::Duration;

use http_body_util::{BodyExt, Empty, Limited};
use hyper::body::Bytes;
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{rustls::RootCertStore, TlsConnector};

use crate::transport::https_client::client_tls_config_with_roots;

const HOST: &str = "one.one.one.one";
const BODY_LIMIT: usize = 4096;

/// The only fields kept from a successful trace. The country is an IP estimate.
#[derive(serde::Serialize)]
pub struct Exit {
    /// Source address seen by the remote service.
    pub ip: IpAddr,
    /// Two-letter country reported by the remote service.
    pub country: String,
}

/// Accept a bounded trace with exactly one IP and country. Never echo a field on error.
pub fn parse(body: &[u8]) -> Option<Exit> {
    if body.len() > BODY_LIMIT {
        return None;
    }
    let mut ip = None;
    let mut country = None;
    for line in std::str::from_utf8(body).ok()?.lines() {
        if let Some(value) = line.strip_prefix("ip=") {
            let address: IpAddr = value.parse().ok()?;
            if address.is_unspecified()
                || address.is_loopback()
                || address.is_multicast()
                || ip.replace(address).is_some()
            {
                return None;
            }
        } else if let Some(value) = line.strip_prefix("loc=") {
            if value.len() != 2
                || !value.bytes().all(|b| b.is_ascii_uppercase())
                || country.replace(value).is_some()
            {
                return None;
            }
        }
    }
    Some(Exit {
        ip: ip?,
        country: country?.to_owned(),
    })
}

/// Check the exit through an already connected byte stream to the trace endpoint.
/// The caller decides the IP family and supplies the stream exclusively from the tunnel.
pub async fn check<S: AsyncRead + AsyncWrite + Unpin>(stream: S) -> Option<Exit> {
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    tokio::time::timeout(Duration::from_secs(8), query(stream, roots))
        .await
        .ok()?
}

async fn query<S: AsyncRead + AsyncWrite + Unpin>(stream: S, roots: RootCertStore) -> Option<Exit> {
    let connector = TlsConnector::from(client_tls_config_with_roots(roots));
    let tls = connector
        .connect(HOST.try_into().ok()?, stream)
        .await
        .ok()?;
    let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
        .max_buf_size(8192)
        .max_headers(48)
        .handshake(TokioIo::new(tls))
        .await
        .ok()?;
    let request = Request::get("/cdn-cgi/trace")
        .header("host", HOST)
        .header("connection", "close")
        .header("cache-control", "no-store")
        .body(Empty::<Bytes>::new())
        .ok()?;
    let read = async move {
        let response = sender.send_request(request).await.ok()?;
        if response.status() != StatusCode::OK {
            return None;
        }
        let bytes = Limited::new(response.into_body(), BODY_LIMIT)
            .collect()
            .await
            .ok()?
            .to_bytes();
        parse(&bytes)
    };
    // Drive both futures here, so cancellation cannot leave a detached connection.
    tokio::pin!(read);
    tokio::select! {
        result = &mut read => result,
        _ = connection => read.await,
    }
}

#[cfg(test)]
mod tests;
