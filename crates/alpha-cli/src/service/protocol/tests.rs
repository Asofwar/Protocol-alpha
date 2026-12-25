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
        ("journal_clear", |r| matches!(r, Request::JournalClear)),
        ("update_status", |r| {
            matches!(r, Request::Update(UpdateRequest::Status))
        }),
        ("update_check", |r| {
            matches!(r, Request::Update(UpdateRequest::Check))
        }),
        ("update_install", |r| {
            matches!(r, Request::Update(UpdateRequest::Install))
        }),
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
fn journal_requests() {
    let line = r#"{"id":4,"method":"journal","params":{"after":17}}"#;
    assert!(matches!(
        parse(line),
        Ok((4, Request::Journal { after: 17 }))
    ));
    for params in [
        r#"{}"#,
        r#"{"after":-1}"#,
        r#"{"after":"1"}"#,
        r#"{"after":1.5}"#,
        r#"{"after":18446744073709551616}"#,
        r#"{"after":1,"tunnel":"home"}"#,
        "7",
    ] {
        let line = format!(r#"{{"id":4,"method":"journal","params":{params}}}"#);
        let bad = bad(&line);
        assert_eq!(
            (bad.id, bad.message.as_str()),
            (Some(4), "malformed params")
        );
    }
    assert_eq!(
        bad(r#"{"id":4,"method":"journal"}"#).message,
        "missing params"
    );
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
        // Nobody but the release says what is installed.
        r#"{"id":5,"method":"update_install","params":{"version":"1.0.0"}}"#.to_owned(),
        r#"{"id":5,"method":"update_set_automatic"}"#.to_owned(),
        r#"{"id":5,"method":"update_set_automatic","params":{"automatic":1}}"#.to_owned(),
        r#"{"id":5,"method":"update_set_automatic","params":{"automatic":true,"x":1}}"#.to_owned(),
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
        dns_applied: true,
    };
    assert_eq!(
        state_event_line(&up).as_slice(),
        b"{\"event\":\"state\",\"state\":{\"state\":\"up\",\"name\":\"home\",\"transport\":\"https\"}}\n"
    );
    assert_eq!(
        serde_json::to_string(&State::Down).expect("json"),
        r#"{"state":"down"}"#
    );
    // Left out while all is well: an older GUI sees what it always saw.
    let exposed = State::Up {
        name: "home".into(),
        transport: TransportName::Udp,
        dns_applied: false,
    };
    let text = r#"{"state":"up","name":"home","transport":"udp","dns_applied":false}"#;
    assert_eq!(serde_json::to_string(&exposed).expect("json"), text);
    for state in [up, exposed] {
        let text = serde_json::to_string(&state).expect("json");
        assert_eq!(serde_json::from_str::<State>(&text).expect("json"), state);
    }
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
fn updates_and_their_events() {
    for on in [true, false] {
        let line =
            format!(r#"{{"id":6,"method":"update_set_automatic","params":{{"automatic":{on}}}}}"#);
        let Ok((6, Request::Update(UpdateRequest::SetAutomatic(automatic)))) = parse(&line) else {
            panic!("{line}");
        };
        assert_eq!(automatic, on);
    }
    // The desktop app reads these names.
    let status = UpdateStatus {
        installed: "0.1.0".into(),
        available: Some("0.2.0".into()),
        servers_first: false,
        automatic: true,
        can_install: true,
        ready: false,
        phase: UpdatePhase::Downloading,
        progress: Some(42),
        checked_ms: Some(1_700_000_000_000),
        problem: None,
    };
    let line = update_event_line(&status);
    assert_eq!(
        String::from_utf8_lossy(&line),
        concat!(
            r#"{"event":"update","update":{"installed":"0.1.0","available":"0.2.0","#,
            r#""servers_first":false,"automatic":true,"can_install":true,"ready":false,"phase":"downloading","#,
            r#""progress":42,"checked_ms":1700000000000,"problem":null}}"#,
            "\n"
        )
    );
    let names = |values: &[UpdatePhase]| serde_json::to_string(values).expect("json");
    assert_eq!(
        names(&[
            UpdatePhase::Idle,
            UpdatePhase::Checking,
            UpdatePhase::Installing,
            UpdatePhase::Finishing
        ]),
        r#"["idle","checking","installing","finishing"]"#
    );
    assert_eq!(
        serde_json::to_string(&[
            UpdateProblem::Network,
            UpdateProblem::Missing,
            UpdateProblem::Refused,
            UpdateProblem::Disk,
            UpdateProblem::AppOpen,
            UpdateProblem::Busy,
            UpdateProblem::Install
        ])
        .expect("json"),
        r#"["network","missing","refused","disk","app_open","busy","install"]"#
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

#[test]
fn codec_requests() {
    let key = STANDARD.encode([1u8; 32]);
    let seed = STANDARD.encode([2u8; 64]);
    for method in ["key_generate", "pq_key_generate"] {
        let line = format!(r#"{{"id":1,"method":"{method}"}}"#);
        assert!(
            matches!(
                parse(&line),
                Ok((
                    1,
                    Request::Codec(CodecRequest::KeyGenerate | CodecRequest::PqKeyGenerate)
                ))
            ),
            "{line}"
        );
    }
    let line =
        format!(r#"{{"id":2,"method":"key_public","params":{{"private_key_b64":"{key}"}}}}"#);
    let Ok((2, Request::Codec(CodecRequest::KeyPublic { private_key }))) = parse(&line) else {
        panic!("key_public");
    };
    assert_eq!(private_key.as_slice(), [1u8; 32]);
    let line = format!(
        r#"{{"id":3,"method":"pq_key_public","params":{{"pq_private_key_b64":"{seed}"}}}}"#
    );
    let Ok((3, Request::Codec(CodecRequest::PqKeyPublic { pq_private_key }))) = parse(&line) else {
        panic!("pq_key_public");
    };
    assert_eq!(pq_private_key.as_slice(), [2u8; 64]);
    let line = format!(
        r#"{{"id":4,"method":"profile_parse","params":{{"profile_b64":"{}"}}}}"#,
        STANDARD.encode("[interface]\n")
    );
    let Ok((4, Request::Codec(CodecRequest::ProfileParse { profile }))) = parse(&line) else {
        panic!("profile_parse");
    };
    assert_eq!(profile.as_slice(), b"[interface]\n");
}

#[test]
fn profile_build_request_keeps_the_view_raw() {
    let key = STANDARD.encode([1u8; 32]);
    let seed = STANDARD.encode([2u8; 64]);
    let line = format!(
        r#"{{"id":5,"method":"profile_build","params":{{"view":{{"addresses":["x"]}},"private_key_b64":"{key}","psk_b64":"{key}","pq_private_key_b64":"{seed}"}}}}"#
    );
    let Ok((
        5,
        Request::Codec(CodecRequest::ProfileBuild {
            view,
            private_key,
            psk,
            pq_private_key,
        }),
    )) = parse(&line)
    else {
        panic!("profile_build");
    };
    assert_eq!(view, r#"{"addresses":["x"]}"#);
    assert_eq!(private_key.as_slice(), [1u8; 32]);
    assert_eq!(psk.as_deref().map(Vec::as_slice), Some(&[1u8; 32][..]));
    assert_eq!(
        pq_private_key.as_deref().map(Vec::as_slice),
        Some(&[2u8; 64][..])
    );
    // Optional keys may be missing or null.
    let line = format!(
        r#"{{"id":6,"method":"profile_build","params":{{"view":{{}},"private_key_b64":"{key}","psk_b64":null}}}}"#
    );
    let Ok((
        6,
        Request::Codec(CodecRequest::ProfileBuild {
            psk: None,
            pq_private_key: None,
            ..
        }),
    )) = parse(&line)
    else {
        panic!("profile_build without optional keys");
    };
}

#[test]
fn negative_bad_codec_requests_keep_the_id() {
    let key = STANDARD.encode([1u8; 32]);
    let too_long = STANDARD.encode([1u8; MAX_KEY_LEN + 1]);
    for line in [
        r#"{"id":5,"method":"key_generate","params":{"x":1}}"#.to_owned(),
        r#"{"id":5,"method":"pq_key_generate","params":[]}"#.to_owned(),
        r#"{"id":5,"method":"key_public"}"#.to_owned(),
        r#"{"id":5,"method":"key_public","params":{}}"#.to_owned(),
        r#"{"id":5,"method":"key_public","params":{"private_key_b64":"!!"}}"#.to_owned(),
        r#"{"id":5,"method":"key_public","params":{"private_key_b64":7}}"#.to_owned(),
        format!(r#"{{"id":5,"method":"key_public","params":{{"private_key_b64":"{too_long}"}}}}"#),
        format!(
            r#"{{"id":5,"method":"key_public","params":{{"private_key_b64":"{key}","psk_b64":"{key}"}}}}"#
        ),
        format!(r#"{{"id":5,"method":"pq_key_public","params":{{"private_key_b64":"{key}"}}}}"#),
        r#"{"id":5,"method":"profile_parse","params":{"profile_b64":"*"}}"#.to_owned(),
        r#"{"id":5,"method":"profile_parse","params":{"profile":"x"}}"#.to_owned(),
        format!(r#"{{"id":5,"method":"profile_build","params":{{"private_key_b64":"{key}"}}}}"#),
        r#"{"id":5,"method":"profile_build","params":{"view":{}}}"#.to_owned(),
        format!(
            r#"{{"id":5,"method":"profile_build","params":{{"view":{{}},"private_key_b64":"{key}","psk_b64":"{too_long}"}}}}"#
        ),
        format!(
            r#"{{"id":5,"method":"profile_build","params":{{"view":{{}},"private_key_b64":"{key}","pq_private_key_b64":"??"}}}}"#
        ),
        format!(
            r#"{{"id":5,"method":"profile_build","params":{{"view":{{}},"private_key_b64":"{key}","name":"a"}}}}"#
        ),
    ] {
        assert_eq!(bad(&line).id, Some(5), "{line}");
    }
    let line =
        format!(r#"{{"id":5,"method":"key_public","params":{{"private_key_b64":"{too_long}"}}}}"#);
    assert_eq!(bad(&line).message, "key too long");
}

#[test]
fn negative_escaped_key_is_refused_not_copied() {
    // `\u0041` is "A": valid JSON, but the borrowed field cannot hold it.
    for line in [
        r#"{"id":1,"method":"key_public","params":{"private_key_b64":"\u0041AAA"}}"#,
        r#"{"id":1,"method":"profile_build","params":{"view":{},"private_key_b64":"AAAA","psk_b64":"\u0041AAA"}}"#,
    ] {
        assert_eq!(bad(line).id, Some(1), "{line}");
    }
}

#[test]
fn codec_errors_never_echo_the_input() {
    let secret = "c2VjcmV0LWtleQ";
    for line in [
        format!(r#"{{"id":1,"method":"key_public","params":{{"private_key_b64":"{secret}!"}}}}"#),
        format!(
            r#"{{"id":1,"method":"profile_build","params":{{"view":"{secret}","private_key_b64":"{secret}?"}}}}"#
        ),
        format!(r#"{{"id":1,"method":"profile_parse","params":{{"profile_b64":{secret}}}}}"#),
    ] {
        let err = bad(&line);
        assert!(!err.message.contains(secret), "{}", err.message);
    }
}

/// The text of an `auto_set` with one tunnel; `change` edits its params.
fn auto_set(change: impl Fn(&mut serde_json::Value)) -> String {
    let mut params = serde_json::json!({
        "enabled": true, "on_wifi": true, "on_ethernet": false,
        "trusted_wifi": ["Home"], "exact_wifi": [], "use_wildcards": false,
        "stop_on_no_network": false, "wifi_stop_delay_secs": 10,
        "tunnels": [{"id": "a", "name": "vpn", "wifi": ["Office"],
                     "profile_b64": STANDARD.encode("SECRET-KEY")}],
    });
    change(&mut params);
    serde_json::json!({"id": 8, "method": "auto_set", "params": params}).to_string()
}

#[test]
fn rules_by_network() {
    let Ok((8, Request::AutoSet(config, raw))) = parse(&auto_set(|_| {})) else {
        panic!("auto_set");
    };
    assert_eq!(config.rules.trusted_wifi, ["Home"]);
    assert_eq!(config.rules.wifi_stop_delay.as_secs(), 10);
    let tunnel = config.tunnel("a").expect("tunnel");
    assert_eq!(tunnel.name, "vpn");
    assert_eq!(tunnel.profile.as_slice(), b"SECRET-KEY");
    assert!(config.tunnel("b").is_none());
    // The text that is kept says the same.
    assert!(AutoConfig::parse(&raw).is_ok_and(|kept| kept == *config));
}

#[test]
fn negative_bad_rules_do_not_echo_the_input() {
    let bad: [fn(&mut serde_json::Value); 7] = [
        |p| p["surprise"] = "SECRET-KEY".into(),
        |p| p["enabled"] = "SECRET-KEY".into(),
        |p| p["wifi_stop_delay_secs"] = (-1).into(),
        |p| p["tunnels"][0]["profile_b64"] = "SECRET-KEY!".into(),
        |p| p["tunnels"][0]["name"] = "".into(),
        |p| p["tunnels"][0]["id"] = "".into(),
        |p| {
            let twin = p["tunnels"][0].clone();
            p["tunnels"].as_array_mut().expect("list").push(twin);
        },
    ];
    for (i, change) in bad.into_iter().enumerate() {
        let Err(err) = parse(&auto_set(change)) else {
            panic!("case {i} was accepted");
        };
        assert_eq!(err.id, Some(8), "case {i}");
        assert!(!err.message.contains("SECRET"), "case {i}: {}", err.message);
    }
}
