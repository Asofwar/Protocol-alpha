use super::*;

use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;

use zeroize::Zeroizing;

/// The same two socket halves as the app owns after alpha_ios_open.
fn connect() -> (UnixStream, UnixDatagram) {
    let (control, packets) = crate::ios::open().unwrap();
    control.set_read_timeout(Some(WAIT)).unwrap();
    packets.set_read_timeout(Some(WAIT)).unwrap();
    (control, packets)
}

fn send(mut control: &UnixStream, bytes: &[u8]) {
    let size = u32::try_from(bytes.len()).unwrap();
    control.write_all(&size.to_be_bytes()).unwrap();
    control.write_all(bytes).unwrap();
}

fn receive(mut control: &UnixStream) -> Zeroizing<Vec<u8>> {
    let mut header = [0; 4];
    control.read_exact(&mut header).unwrap();
    let n = u32::from_be_bytes(header) as usize;
    assert!((1..=crate::profile::MAX_PROFILE_LEN).contains(&n));
    let mut reply = Zeroizing::new(vec![0; n]);
    control.read_exact(&mut reply).unwrap();
    reply
}

fn ask(control: &UnixStream, bytes: &[u8]) -> Value {
    send(control, bytes);
    serde_json::from_slice(&receive(control)).unwrap()
}

fn toml(view: ProfileView) -> Zeroizing<String> {
    Profile::new(view, &DEVICE_KEY, Some(&TEST_PSK), Some(&DEVICE_PQ_SEED))
        .unwrap()
        .to_toml()
        .unwrap()
}

fn wait_closed(mut control: &UnixStream) {
    assert_eq!(control.read(&mut [0]).unwrap(), 0);
}

#[test]
fn inspection_omits_keys_and_the_custom_https_path() {
    let mut view = pq_client_view(41085);
    view.addresses.push("fd00:77::2/128".parse().unwrap());
    view.peer.allowed_ips.push("fd00:77::2/64".parse().unwrap());
    view.peer.https_endpoint = Some("server.example:443".into());
    view.peer.https_path = Some("/test-only-path".into());
    view.dns = vec!["10.77.0.1".parse().unwrap()];
    let (control, _packets) = connect();
    let summary = ask(&control, toml(view).as_bytes());
    // Avoid printing the response if a future change accidentally includes keys.
    assert!(
        summary
            == json!({
                "addresses":["10.77.0.2/32","fd00:77::2/128"],
                "allowed_ips":["10.77.0.0/24","fd00:77::/64"],
                "endpoint":"127.0.0.1:41085", "https_endpoint":"server.example:443",
                "dns":["10.77.0.1"],"mtu":1380,"transport":"auto","pq":true,
            })
    );
    control.shutdown(Shutdown::Write).unwrap();
    wait_closed(&control);
}

#[test]
fn refuses_profiles_whose_routing_cannot_be_preserved() {
    let mut view = client_view(41085, SERVER_KEY);
    for code in ["apps", "route", "mtu"] {
        match code {
            "apps" => view.included_apps.push("app.example".into()),
            "route" => {
                view.included_apps.clear();
                view.peer.allowed_ips.push("::/0".parse().unwrap());
            }
            _ => {
                view.addresses.push("fd00:77::2/128".parse().unwrap());
                view.mtu = Some(1279);
            }
        }
        let (control, _) = connect();
        assert!(ask(&control, toml(view.clone()).as_bytes()) == json!({"error":code}));
        wait_closed(&control);
    }
}

#[test]
fn rejects_oversized_truncated_and_malformed_input_without_echo() {
    for n in [0_u32, 65537, u32::MAX] {
        let (mut control, _) = connect();
        control.write_all(&n.to_be_bytes()).unwrap();
        wait_closed(&control);
    }
    for partial in [&[0, 0, 0][..], &[0, 0, 0, 2, 0]] {
        let (mut control, _) = connect();
        control.write_all(partial).unwrap();
        control.shutdown(Shutdown::Write).unwrap();
        wait_closed(&control);
    }
    for text in [&[0xff][..], b"[interface]\nprivate_key='private-value'\n"] {
        let (control, _) = connect();
        assert!(ask(&control, text) == json!({"error":"input"}));
        wait_closed(&control);
    }
}

#[test]
fn carries_packets_and_reports_the_live_handshake() {
    let port = free_udp_port();
    let (server, system) = start_server_with(port, true, true);
    let (control, phone) = connect();
    let summary = ask(&control, toml(pq_client_view(port)).as_bytes());
    assert_eq!(summary["transport"], "udp");
    assert_eq!(
        ask(&control, b"S"),
        json!({"ok":true,"remote_ip":"127.0.0.1"})
    );
    let (up, down) = exchange_packets(&phone, &system);
    let deadline = Instant::now() + WAIT;
    let mut events = Vec::new();
    loop {
        let event = ask(&control, b"E");
        if !event.is_null() {
            events.push(event);
        }
        let stats = ask(&control, b"T");
        if stats["rx_bytes"] == down.len()
            && stats["last_handshake_ms"].is_u64()
            && events.len() >= 2
        {
            assert_eq!(stats["tx_bytes"], up.len());
            assert_eq!(stats["transport"], "udp");
            break;
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(events[0], json!({"type":"connecting"}));
    assert_eq!(events[1], json!({"type":"up","transport":"udp"}));
    assert!(ask(&control, b"E").is_null());

    // Reading diagnostics must not consume the worker's health events or
    // reveal the remote address, even after a live exchange.
    let page = ask(&control, b"J");
    let rows = page.as_array().expect("journal must be an array");
    assert_eq!(rows[0]["code"], "connecting");
    assert_eq!(rows[1]["code"], "connected");
    assert_eq!(rows[1]["transport"], "udp");
    assert_eq!(rows[1]["level"], "info");
    assert!(rows[0]["time_ms"].as_u64().unwrap() > 0);
    assert!(!page.to_string().contains("127.0.0.1"));
    assert_eq!(ask(&control, b"J"), json!([]));
    assert!(ask(&control, b"E").is_null());
    for command in [b"4", b"6"] {
        assert_eq!(ask(&control, command), json!({"error":"exit"}));
    }
    assert_eq!(ask(&control, b"X"), json!({"ok":true}));
    wait_closed(&control);
    assert_closed(&phone);
    stop_tunnel(server);
}

#[test]
fn loss_of_control_cancels_an_in_flight_probe_and_stops_the_tunnel() {
    let port = free_udp_port();
    let mut view = client_view(port, SERVER_KEY);
    view.peer.allowed_ips = vec!["0.0.0.0/0".parse().unwrap()];
    let (server, system) = start_server(port, true);
    let (control, phone) = connect();
    assert_eq!(ask(&control, toml(view).as_bytes())["transport"], "udp");
    assert_eq!(
        ask(&control, b"S"),
        json!({"ok":true,"remote_ip":"127.0.0.1"})
    );
    send(&control, b"4");
    let packet = recv_packet(&system);
    assert_eq!(packet[9], 6);
    let start = Instant::now();
    drop(control);
    phone.set_nonblocking(true).unwrap();
    loop {
        match phone.send(b"x") {
            Err(e) if e.kind() != io::ErrorKind::WouldBlock => break,
            _ => {}
        }
        assert!(start.elapsed() < Duration::from_secs(3));
        std::thread::sleep(Duration::from_millis(5));
    }
    stop_tunnel(server);
}
#[test]
fn handshake_start_uses_the_configured_transport() {
    let mut view = client_view(41085, SERVER_KEY);
    view.peer.transport = Some("https".into());
    view.peer.https_endpoint = Some("[::1]:443".into());
    let (control, _phone) = connect();
    assert_eq!(
        ask(&control, toml(view.clone()).as_bytes())["transport"],
        "https"
    );
    assert_eq!(ask(&control, b"S"), json!({"ok":true,"remote_ip":"::1"}));
    assert_eq!(ask(&control, b"X"), json!({"ok":true}));
    view.peer.endpoint = None;
    let invalid =
        Zeroizing::new(toml(view).replace(r#"transport = "https""#, r#"transport = "udp""#));
    let (control, _) = connect();
    assert!(ask(&control, invalid.as_bytes()) == json!({"error":"input"}));
}

#[test]
fn no_stats_before_start_and_no_repeated_start() {
    let data = toml(client_view(free_udp_port(), SERVER_KEY));
    for op in [b"T", b"S"] {
        let (control, phone) = connect();
        assert_eq!(ask(&control, data.as_bytes())["transport"], "udp");
        if op == b"S" {
            assert_eq!(ask(&control, b"S")["ok"], true);
        }
        assert_eq!(ask(&control, op), json!({"error":"input"}));
        wait_closed(&control);
        assert_closed(&phone);
    }
}

#[test]
fn failed_packet_device_reports_a_generic_stop() {
    let (control, phone) = connect();
    let profile = toml(client_view(free_udp_port(), SERVER_KEY));
    assert_eq!(ask(&control, profile.as_bytes())["transport"], "udp");
    assert_eq!(ask(&control, b"S")["ok"], true);
    phone.send(b"").unwrap();
    let deadline = Instant::now() + WAIT;
    loop {
        let event = ask(&control, b"E");
        if event["type"] == "stopped" {
            assert_eq!(event, json!({"type":"stopped","error":"startup"}));
            break;
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(ask(&control, b"X"), json!({"ok":true}));
}
fn update(view: ProfileView, json: &[u8]) -> Zeroizing<Vec<u8>> {
    let (control, _phone) = connect();
    assert!(ask(&control, toml(view).as_bytes())["addresses"].is_array());
    send(&control, b"U");
    send(&control, json);
    let result = receive(&control);
    wait_closed(&control);
    result
}

#[test]
fn edited_settings_preserve_all_keys_and_peer_parameters() {
    let port = free_udp_port();
    let mut view = pq_client_view(port);
    view.peer.https_endpoint = Some("server.example".into());
    view.peer.https_path = Some("/test-only".into());
    view.peer.keepalive = Some(29);
    let edited = update(
        view,
        br#"{"mtu":1340,"dns":["10.77.0.1"],"transport":"udp","allowed_ips":["10.77.0.1/32"]}"#,
    );
    let profile = Profile::from_toml(std::str::from_utf8(&edited).unwrap()).unwrap();
    let settings = profile.view();
    assert_eq!(settings.dns[0].to_string(), "10.77.0.1");
    assert_eq!(settings.mtu, Some(1340));
    assert_eq!(settings.peer.allowed_ips[0].to_string(), "10.77.0.1/32");
    assert_eq!(settings.peer.transport.as_deref(), Some("udp"));
    assert_eq!(settings.peer.keepalive, Some(29));
    assert!(settings.peer.https_path.as_deref() == Some("/test-only"));

    // A full v0.2 exchange needs the original X25519 key, PSK and ML-KEM
    // seed. Do not print any of them, even on a failed assertion.
    let (server, system) = start_server_with(port, true, true);
    let (control, phone) = connect();
    assert_eq!(ask(&control, &edited)["pq"], true);
    assert_eq!(ask(&control, b"S")["ok"], true);
    exchange_packets(&phone, &system);
    assert_eq!(ask(&control, b"X")["ok"], true);
    stop_tunnel(server);
}

#[test]
fn edit_rejects_hidden_fields_incomplete_data_and_invalid_routes() {
    let mut view = client_view(41085, SERVER_KEY);
    let settings = json!({"mtu":1380,"dns":[],"transport":"udp","allowed_ips":["10.77.0.0/24"]});
    for (name, value, code) in [
        ("private_key", json!("replaced"), "input"),
        ("https_path", json!("/other"), "input"),
        ("mtu", json!(-1), "input"),
        ("dns", json!(["bad"]), "input"),
        ("transport", json!("https"), "input"),
        ("allowed_ips", json!([]), "input"),
        ("allowed_ips", json!(["::/0"]), "route"),
    ] {
        let mut invalid = settings.clone();
        invalid[name] = value;
        let bytes = update(view.clone(), invalid.to_string().as_bytes());
        assert!(serde_json::from_slice::<Value>(&bytes).ok() == Some(json!({"error":code})));
    }
    for malformed in [
        b"{}".as_slice(),
        br#"[1380,[],"udp",["0.0.0.0/0"]]"#,
        br#"{"mtu":1380,"mtu":1380,"dns":[],"transport":"udp","allowed_ips":["0.0.0.0/0"]}"#,
    ] {
        assert!(update(view.clone(), malformed).as_slice() == br#"{"error":"input"}"#);
    }
    view.addresses.push("fd00:77::2/128".parse().unwrap());
    let mut invalid = settings;
    invalid["mtu"] = json!(1279);
    assert!(update(view, invalid.to_string().as_bytes()).as_slice() == br#"{"error":"mtu"}"#);
}
