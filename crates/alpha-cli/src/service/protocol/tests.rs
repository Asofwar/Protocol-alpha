use super::*;

fn parse(line: &str) -> Result<(u64, Request), BadRequest> {
    parse_request(line.as_bytes())
}

fn bad(line: &str) -> BadRequest {
    match parse(line) {
        Ok(_) => panic!("accepted: {line}"),
        Err(bad) => bad,
    }
}

#[test]
fn simple_methods() {
    for (method, check) in [
        (
            "hello",
            (|r| matches!(r, Request::Hello)) as fn(&Request) -> bool,
        ),
        ("status", |r| matches!(r, Request::Status)),
        ("subscribe", |r| matches!(r, Request::Subscribe)),
        ("down", |r| matches!(r, Request::Down)),
        ("store_list", |r| matches!(r, Request::StoreList)),
    ] {
        for line in [
            format!(r#"{{"id":3,"method":"{method}"}}"#),
            format!(r#"{{"id":3,"method":"{method}","params":{{}}}}"#),
            format!(r#"{{"id":3,"method":"{method}","params":null}}"#),
        ] {
            let (id, request) = parse(&line).unwrap_or_else(|e| panic!("{line}: {e:?}"));
            assert_eq!(id, 3);
            assert!(check(&request), "{line}");
        }
    }
}

#[test]
fn up_decodes_the_profile() {
    let line = format!(
        r#"{{"id":9,"method":"up","params":{{"name":" Дом ","profile_b64":"{}"}}}}"#,
        STANDARD.encode(b"private_key = \"x\"\n")
    );
    let Ok((9, Request::Up { name, profile })) = parse(&line) else {
        panic!("not an up request");
    };
    assert_eq!(name, "Дом");
    assert_eq!(profile.as_slice(), b"private_key = \"x\"\n");
}

#[test]
fn store_requests() {
    let Ok((1, Request::StoreGet { id })) =
        parse(r#"{"id":1,"method":"store_get","params":{"id":"abc"}}"#)
    else {
        panic!("store_get");
    };
    assert_eq!(id, "abc");
    let Ok((2, Request::StoreDelete { id })) =
        parse(r#"{"id":2,"method":"store_delete","params":{"id":"abc"}}"#)
    else {
        panic!("store_delete");
    };
    assert_eq!(id, "abc");
    let line = format!(
        r#"{{"id":3,"method":"store_put","params":{{"id":"abc","data_b64":"{}"}}}}"#,
        STANDARD.encode([0u8, 1, 2, 255])
    );
    let Ok((3, Request::StorePut { id, data })) = parse(&line) else {
        panic!("store_put");
    };
    assert_eq!(id, "abc");
    assert_eq!(data.as_slice(), [0, 1, 2, 255]);
}

#[test]
fn negative_malformed_envelopes_have_no_id() {
    for line in [
        "",
        "not json",
        "{}",
        r#"{"method":"hello"}"#,
        r#"{"id":-1,"method":"hello"}"#,
        r#"{"id":"1","method":"hello"}"#,
        r#"{"id":1.5,"method":"hello"}"#,
        r#"{"id":1}"#,
        r#"{"id":1,"method":"hello","extra":true}"#,
        r#"{"id":1,"method":"hello"} trailing"#,
    ] {
        assert_eq!(bad(line).id, None, "{line}");
    }
}

#[test]
fn negative_bad_requests_keep_the_id() {
    let too_long_name = "n".repeat(MAX_NAME_LEN + 1);
    for line in [
        r#"{"id":5,"method":"reboot"}"#.to_owned(),
        r#"{"id":5,"method":"hello","params":{"x":1}}"#.to_owned(),
        r#"{"id":5,"method":"up"}"#.to_owned(),
        r#"{"id":5,"method":"up","params":{"name":"a"}}"#.to_owned(),
        r#"{"id":5,"method":"up","params":{"name":"a","profile_b64":"!!"}}"#.to_owned(),
        r#"{"id":5,"method":"up","params":{"name":"","profile_b64":""}}"#.to_owned(),
        r#"{"id":5,"method":"up","params":{"name":"a\nb","profile_b64":""}}"#.to_owned(),
        format!(
            r#"{{"id":5,"method":"up","params":{{"name":"{too_long_name}","profile_b64":""}}}}"#
        ),
        r#"{"id":5,"method":"up","params":{"name":"a","profile_b64":"","more":1}}"#.to_owned(),
        r#"{"id":5,"method":"store_get","params":{}}"#.to_owned(),
        r#"{"id":5,"method":"store_get","params":{"id":7}}"#.to_owned(),
        r#"{"id":5,"method":"store_put","params":{"id":"a"}}"#.to_owned(),
    ] {
        assert_eq!(bad(&line).id, Some(5), "{line}");
    }
}

#[test]
fn negative_escaped_base64_is_refused_not_copied() {
    // `\u0041` is "A": valid JSON, but the borrowed field cannot hold it.
    let line = r#"{"id":1,"method":"up","params":{"name":"a","profile_b64":"\u0041AAA"}}"#;
    assert_eq!(bad(line).id, Some(1));
}

#[test]
fn negative_oversized_profile() {
    let big = STANDARD.encode(vec![b'x'; MAX_PROFILE_LEN + 1]);
    let line =
        format!(r#"{{"id":1,"method":"store_put","params":{{"id":"a","data_b64":"{big}"}}}}"#);
    assert_eq!(bad(&line).message, "profile too large");
    let max = STANDARD.encode(vec![b'x'; MAX_PROFILE_LEN]);
    let line =
        format!(r#"{{"id":1,"method":"store_put","params":{{"id":"a","data_b64":"{max}"}}}}"#);
    assert!(parse(&line).is_ok());
    assert!(line.len() < MAX_LINE, "a maximal profile fits in one line");
}

#[test]
fn errors_never_echo_the_input() {
    let secret = "c2VjcmV0LWtleQ";
    for line in [
        format!(r#"{{"id":1,"method":"up","params":{{"name":"a","profile_b64":"{secret}!"}}}}"#),
        format!(
            r#"{{"id":1,"method":"up","params":{{"name":"a","profile_b64":"{secret}","x":"{secret}"}}}}"#
        ),
        format!(r#"{{"id":1,"method":"{secret}"}}"#),
        format!(r#"{{"id":1,"method":"up","params":{{"profile_b64":{secret}}}}}"#),
        format!(r#"{{"id":"{secret}"}}"#),
    ] {
        let err = bad(&line);
        assert!(!err.message.contains(secret), "{}", err.message);
    }
}

#[test]
fn answer_lines() {
    let ok = ok_line(4, &serde_json::json!({"a": 1}));
    assert_eq!(ok.as_slice(), b"{\"id\":4,\"result\":{\"a\":1}}\n");
    assert_eq!(ok.capacity(), ok.len(), "allocated once, at its final size");
    let err = error_line(Some(4), "no such profile");
    assert_eq!(
        err.as_slice(),
        b"{\"id\":4,\"error\":\"no such profile\"}\n"
    );
    let err = error_line(None, "malformed request");
    assert_eq!(
        err.as_slice(),
        b"{\"id\":null,\"error\":\"malformed request\"}\n"
    );
}

#[test]
fn states_and_events() {
    let up = State::Up {
        name: "home".into(),
        transport: TransportName::Https,
    };
    assert_eq!(
        state_event_line(&up).as_slice(),
        b"{\"event\":\"state\",\"state\":{\"state\":\"up\",\"name\":\"home\",\"transport\":\"https\"}}\n"
    );
    assert_eq!(
        serde_json::to_string(&State::Down).expect("json"),
        r#"{"state":"down"}"#
    );
    let back: State =
        serde_json::from_str(r#"{"state":"error","name":"a","message":"m"}"#).expect("json");
    assert_eq!(
        back,
        State::Error {
            name: "a".into(),
            message: "m".into()
        }
    );
}

#[test]
fn stats_from_tunnel_counters() {
    let stats = Stats::from(&TunnelStats {
        rx_bytes: 10,
        tx_bytes: 20,
        last_handshake: Some(std::time::UNIX_EPOCH + std::time::Duration::from_millis(1_500)),
        transport: Some(Transport::Udp),
        endpoint: Some("udp://192.0.2.1:51820".into()),
    });
    assert_eq!(
        serde_json::to_string(&stats).expect("json"),
        r#"{"rx_bytes":10,"tx_bytes":20,"last_handshake_ms":1500,"transport":"udp","endpoint":"udp://192.0.2.1:51820"}"#
    );
    assert_eq!(
        serde_json::to_string(&Stats::default()).expect("json"),
        r#"{"rx_bytes":0,"tx_bytes":0,"last_handshake_ms":null,"transport":null,"endpoint":null}"#
    );
}

#[test]
fn base64_round_trip() {
    let data = [7u8; 100];
    let b64 = encode_b64(&data);
    assert_eq!(b64.capacity(), b64.len());
    assert_eq!(decode_b64(&b64).expect("decode").as_slice(), data);
}
