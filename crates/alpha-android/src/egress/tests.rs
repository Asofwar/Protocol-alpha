use super::*;

async fn pair(local: IpAddr, mtu: u16) {
    let (client, server) = UnixDatagram::pair().unwrap();
    let (mut input, left) = duplex(CAPACITY);
    let (mut output, right) = duplex(CAPACITY);
    let payload = vec![42; 17_501];
    let traffic = async {
        input.write_all(&payload).await.unwrap();
        let mut received = vec![0; payload.len()];
        output.read_exact(&mut received).await.unwrap();
        assert_eq!(received, payload);
        output.write_all(b"response").await.unwrap();
        let mut response = [0; 8];
        input.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"response");
        drop(input);
        drop(output);
    };
    tokio::time::timeout(Duration::from_secs(3), async {
        let (sent, received, ()) = tokio::join!(
            transfer(&client, local, Side::Client(17332), mtu, left),
            transfer(
                &server,
                destination(local.is_ipv6()),
                Side::Server,
                mtu,
                right
            ),
            traffic,
        );
        assert!(sent.is_some() && received.is_some());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn packets_cross_only_the_supplied_pair() {
    pair("10.0.0.2".parse().unwrap(), 576).await;
    pair("fd00::2".parse().unwrap(), 1280).await;
}

#[tokio::test]
async fn missing_source_and_closed_channel_do_not_open_a_network_socket() {
    let (link, peer) = UnixDatagram::pair().unwrap();
    assert!(measure(&link, Ipv4Addr::UNSPECIFIED.into(), 17000, 1280)
        .await
        .is_none());
    assert!(measure(&link, Ipv4Addr::BROADCAST.into(), 17000, 1280)
        .await
        .is_none());
    assert!(measure(&link, Ipv6Addr::LOCALHOST.into(), 0, 1280)
        .await
        .is_none());
    assert!(measure(&link, Ipv4Addr::LOCALHOST.into(), 17000, 1)
        .await
        .is_none());
    assert!(peer.try_recv(&mut [0; 1]).is_err());
    drop(peer);
    assert!(measure(&link, "10.0.0.2".parse().unwrap(), 17000, 1280)
        .await
        .is_none());
}
