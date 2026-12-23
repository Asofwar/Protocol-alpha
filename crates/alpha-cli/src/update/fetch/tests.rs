use std::sync::Mutex;

use tokio::io::AsyncReadExt as _;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use super::*;
use crate::update::manifest::tests::{sign, TEST_KEY};
use crate::update::manifest::{ManifestError, WINDOWS_X64_MSI};
use crate::update::{latest, UpdateError};

/// SHA-256 of `abc` (FIPS 180-2).
const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

/// A TLS server on localhost that gives each connection the next answer.
struct Server {
    port: u16,
    fetcher: Fetcher,
    requests: Arc<Mutex<Vec<String>>>,
}

impl Server {
    /// `answers` may use `{port}` for the port of the server.
    async fn start(answers: &[&str]) -> Self {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ck.cert.der().clone()).unwrap();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der());
        let config = rustls::ServerConfig::builder_with_provider(ring_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![ck.cert.der().clone()], key.into())
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let answers: Vec<String> = answers
            .iter()
            .map(|answer| answer.replace("{port}", &port.to_string()))
            .collect();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&requests);
        tokio::spawn(async move {
            for answer in answers {
                let (tcp, _) = listener.accept().await.unwrap();
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    continue;
                };
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    request.push(tls.read_u8().await.unwrap());
                }
                seen.lock()
                    .unwrap()
                    .push(String::from_utf8(request).unwrap());
                let _ = tls.write_all(answer.as_bytes()).await;
                let _ = tls.shutdown().await;
            }
        });
        Self {
            port,
            fetcher: Fetcher::with_roots(roots),
            requests,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("https://localhost:{}{path}", self.port)
    }

    fn package(&self, size: u64) -> Package {
        let json = format!(
            r#"{{"format":1,"version":"9.0.0","automatic":true,"files":{{"x":{{
                "url":"{}","size":{size},"sha256":"{ABC}"}}}}}}"#,
            self.url("/a.msi")
        );
        let manifest = crate::update::manifest::Manifest::parse(json.as_bytes()).unwrap();
        manifest.packages["x"].clone()
    }
}

fn ok(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

const REDIRECT: &str =
    "HTTP/1.1 302 Found\r\nLocation: https://localhost:{port}/moved?x=1\r\nContent-Length: 0\r\n\r\n";

#[tokio::test]
async fn follows_a_redirect_like_the_one_of_github() {
    let server = Server::start(&[REDIRECT, &ok("hello")]).await;
    let file = server.fetcher.manifest(&server.url("/first")).await;
    assert_eq!(file.unwrap(), b"hello");
    let requests = server.requests.lock().unwrap();
    assert!(requests[0].starts_with("GET /first HTTP/1.1\r\n"));
    assert!(requests[1].starts_with("GET /moved?x=1 HTTP/1.1\r\n"));
    let host = format!("\r\nhost: localhost:{}\r\n", server.port);
    assert!(requests[1].to_lowercase().contains(&host));
}

#[tokio::test]
async fn redirects_end_and_never_leave_https() {
    let server = Server::start(&[REDIRECT; MAX_REDIRECTS + 1]).await;
    let endless = server.fetcher.manifest(&server.url("/")).await;
    assert!(matches!(endless, Err(FetchError::Network(_))));
    assert_eq!(server.requests.lock().unwrap().len(), MAX_REDIRECTS + 1);

    for location in [
        "Location: http://localhost/\r\n",
        "Location: /relative\r\n",
        "Location: file:///etc/passwd\r\n",
        "",
    ] {
        let answer = format!("HTTP/1.1 302 Found\r\n{location}Content-Length: 0\r\n\r\n");
        let server = Server::start(&[&answer]).await;
        assert!(server.fetcher.manifest(&server.url("/")).await.is_err());
    }
}

#[tokio::test]
async fn refuses_other_statuses_unknown_certificates_and_broken_answers() {
    let server = Server::start(&["HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"]).await;
    let missing = server.fetcher.manifest(&server.url("/")).await;
    assert!(matches!(missing, Err(FetchError::Status(404))));

    let server = Server::start(&[&ok("hello")]).await;
    let stranger = Fetcher::new().manifest(&server.url("/")).await;
    assert!(matches!(stranger, Err(FetchError::Network(_))));

    for broken in ["", "garbage\r\n\r\n", &ok("hello").replace(": 5", ": 50")] {
        let server = Server::start(&[broken]).await;
        let cut = server.fetcher.manifest(&server.url("/")).await;
        assert!(matches!(cut, Err(FetchError::Network(_))), "{broken:?}");
    }
}

#[tokio::test]
async fn the_update_file_has_a_length_limit() {
    let server = Server::start(&[
        &ok(&"x".repeat(MAX_MANIFEST_LEN)),
        &ok(&"x".repeat(MAX_MANIFEST_LEN + 1)),
    ])
    .await;
    let url = server.url("/");
    let longest = server.fetcher.manifest(&url).await.unwrap();
    assert_eq!(longest.len(), MAX_MANIFEST_LEN);
    let longer = server.fetcher.manifest(&url).await;
    assert!(matches!(longer, Err(FetchError::Length)));
}

#[tokio::test]
async fn a_package_must_match_its_length_and_hash() {
    let server = Server::start(&[&ok("abc"), &ok("abd"), &ok("abcd"), &ok("ab")]).await;
    let package = server.package(3);
    let mut seen = Vec::new();
    let mut out = Vec::new();
    server
        .fetcher
        .package(&package, &mut out, |len| seen.push(len))
        .await
        .unwrap();
    assert_eq!(out, b"abc");
    assert_eq!(seen.last(), Some(&3));

    let download = async || {
        server
            .fetcher
            .package(&package, &mut tokio::io::sink(), |_| {})
            .await
    };
    assert!(matches!(download().await, Err(FetchError::Hash)));
    assert!(matches!(download().await, Err(FetchError::Length)));
    assert!(matches!(download().await, Err(FetchError::Length)));
}

#[tokio::test]
async fn latest_downloads_and_checks_the_signature() {
    let json = format!(
        r#"{{"format":1,"version":"9.0.0","automatic":false,"files":{{"{WINDOWS_X64_MSI}":
            {{"url":"https://example.com/a.msi","size":3,"sha256":"{ABC}"}}}}}}"#
    );
    let file = String::from_utf8(sign(&json)).unwrap();
    let forged = file.replace("9.0.0", "9.0.1");
    let server = Server::start(&[&ok(&file), &ok(&forged)]).await;
    let url = server.url("/clients-v1");
    let manifest = latest(&server.fetcher, &url, &[TEST_KEY]).await.unwrap();
    assert_eq!(manifest.version.to_string(), "9.0.0");
    assert!(!manifest.automatic);

    let forged = latest(&server.fetcher, &url, &[TEST_KEY]).await;
    assert!(matches!(
        forged,
        Err(UpdateError::Manifest(ManifestError::Signature))
    ));
    let no_keys = latest(&server.fetcher, &url, &[]).await;
    assert!(matches!(
        no_keys,
        Err(UpdateError::Manifest(ManifestError::NoKeys))
    ));
    assert_eq!(server.requests.lock().unwrap().len(), 2, "nothing asked");
}
