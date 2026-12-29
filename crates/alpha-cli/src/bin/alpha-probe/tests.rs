use super::*;

#[test]
fn fixed_endpoints_and_interval_are_required() {
    let mut args = [
        "alpha-probe",
        "--server",
        "192.0.2.1",
        "--client",
        "10.77.98.2",
        "--device",
        "alpha0",
        "--server-port",
        "35689",
        "--client-port",
        "35687",
        "--interval",
        "4",
    ];
    assert!(Args::try_parse_from(args).is_ok());
    for (index, bad) in [
        (2, "example.net"),
        (2, "::1"),
        (2, "0.0.0.0"),
        (2, "239.1.1.1"),
        (4, "255.255.255.255"),
        (4, "0.0.0.0"),
        (6, ""),
        (6, "a/b"),
        (6, "alpha0 "),
        (6, "1234567890123456"),
        (8, "0"),
        (10, "0"),
        (12, "0"),
        (12, "1"),
        (12, "5"),
    ] {
        let prev = std::mem::replace(&mut args[index], bad);
        assert!(Args::try_parse_from(args).is_err());
        args[index] = prev;
    }
}

fn pair() -> (Socket, Socket) {
    // Unprivileged datagrams, no network or TUN required.
    Socket::pair(Domain::UNIX, Type::DGRAM, None).unwrap()
}

#[test]
fn malformed_and_oversized_datagrams_cannot_be_truncated_to_a_challenge() {
    let (client, server) = pair();
    for len in [0, 1, 31, 33, 512, 8192] {
        server.send(&vec![0; len]).unwrap();
    }
    let challenge = [7; 32];
    server.send(&challenge).unwrap();
    assert!(receive(&client, Instant::now() + WINDOW).unwrap() == Some(challenge));
}

#[test]
fn expired_and_repeated_challenges_are_drained_before_the_next_request() {
    let (client, server) = pair();
    server.send(&[3; 32]).unwrap();
    assert!(receive(&client, Instant::now()).unwrap().is_none());
    assert!(drain(&client));
    for byte in [11, 22] {
        server.send(&[byte; 32]).unwrap();
    }
    assert!(receive(&client, Instant::now() + WINDOW).unwrap() == Some([11; 32]));
    assert!(drain(&client));
    server.send(&[33; 32]).unwrap();
    assert!(receive(&client, Instant::now() + WINDOW).unwrap() == Some([33; 32]));
}

#[test]
fn a_full_queue_closes_the_reply_window_without_unbounded_work() {
    let (client, server) = pair();
    for _ in 0..LIMIT {
        server.send(&[0]).unwrap();
    }
    server.send(&[1; 32]).unwrap();
    assert!(!drain(&client));
    assert!(drain(&client));
}

#[test]
fn refuse_to_write_when_the_device_binding_is_missing() {
    let (client, server) = pair();
    assert!(send_bound(&client, b"alpha0", &[1]).is_err());
    assert!(matches!(
        recv(server.as_raw_fd(), &mut [0], MsgFlags::MSG_DONTWAIT),
        Err(Errno::EAGAIN)
    ));
}
