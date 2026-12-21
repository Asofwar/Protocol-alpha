use super::*;
use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};
use tokio_rustls::{rustls, TlsAcceptor};

#[test]
fn only_the_two_report_fields_leave_the_parser() {
    let r = parse(b"colo=ARN\nip=2001:db8::1\nloc=SE\nuag=hidden\n").unwrap();
    assert_eq!(r.ip, "2001:db8::1".parse::<IpAddr>().unwrap());
    assert_eq!(r.country, "SE");
    assert_eq!(parse(b"ip=192.0.2.1\r\nloc=GB\r\n").unwrap().country, "GB");
    for bad in [
        b"ip=1.2.3.4\n".as_slice(),
        b"loc=GB\n",
        b"ip=x\nloc=FR\n",
        b"ip=1.2.3.4\nloc=GB\nloc=SE\n",
        b"ip=1.2.3.4\nip=5.6.7.8\nloc=SE\n",
        b"ip=1.2.3.4\nloc=U1",
        b"ip=1.2.3.4\nloc=<bad>",
        b"ip=::\nloc=RU",
        b"ip=127.0.0.1\nloc=RU",
        b"ip=192.0.2.2\nloc=SE\n\xff",
    ] {
        assert!(parse(bad).is_none());
    }
    let mut too_long = b"ip=192.0.2.1\nloc=GB\n".to_vec();
    too_long.resize(BODY_LIMIT + 1, b'x');
    assert!(parse(&too_long).is_none());
}

async fn exchange(name: &str, response: &str) -> Option<Exit> {
    let cert = rcgen::generate_simple_self_signed(vec![name.to_owned()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let config =
        rustls::ServerConfig::builder_with_provider(crate::transport::https::ring_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert.der().clone()], key.into())
            .unwrap();
    let (stream, peer) = duplex(2048);
    let server = async {
        let Ok(mut tls) = TlsAcceptor::from(std::sync::Arc::new(config))
            .accept(peer)
            .await
        else {
            return;
        };
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(tls.read_u8().await.unwrap());
            assert!(request.len() < 256);
        }
        let request = String::from_utf8(request).unwrap().to_lowercase();
        assert!(request.starts_with("get /cdn-cgi/trace http/1.1\r\n"));
        assert!(request.contains("\r\nhost: one.one.one.one\r\n"));
        assert!(!request.contains("cookie"));
        let _ = tls.write_all(response.as_bytes()).await;
        let _ = tls.shutdown().await;
    };
    let (_, result) = tokio::join!(server, query(stream, roots));
    result
}

#[tokio::test]
async fn checks_certificate_name_status_and_body_limit() {
    let ok = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nip=192.0.2.5\nloc=SE\n";
    assert_eq!(exchange(HOST, ok).await.unwrap().country, "SE");
    assert!(exchange("other.example", ok).await.is_none());
    assert!(exchange(HOST, &ok.replace("200 OK", "302 Found"))
        .await
        .is_none());
    assert!(exchange(HOST, &format!("{}{}", ok, "x".repeat(BODY_LIMIT)))
        .await
        .is_none());
    let cut = ok.replace("Connection: close", "Content-Length: 2048");
    assert!(exchange(HOST, &cut).await.is_none());
}
