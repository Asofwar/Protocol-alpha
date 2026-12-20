use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value};

use super::*;
use crate::service::protocol::{parse_request, Request};

/// Test-only keys (`CLAUDE.md` §6.11): fixed bytes, never used outside
/// these tests.
const DEVICE_KEY: [u8; 32] = [0x61; 32];
const SERVER_KEY: [u8; 32] = [0x62; 32];
const TEST_PSK: [u8; 32] = [0x63; 32];
const DEVICE_PQ_SEED: [u8; 64] = [0x64; 64];
const SERVER_PQ_SEED: [u8; 64] = [0x65; 64];

/// Sends `request` through the parser of the channel and the codec, as the
/// service does, and returns the answer.
fn call(method: &str, params: Value) -> Value {
    let line = json!({"id": 7, "method": method, "params": params}).to_string();
    let Ok((id, Request::Codec(request))) = parse_request(line.as_bytes()) else {
        panic!("not a codec request: {method}");
    };
    let answer = answer(id, request);
    assert_eq!(answer.last(), Some(&b'\n'));
    assert_eq!(answer.capacity(), answer.len(), "allocated once");
    let value: Value = serde_json::from_slice(&answer).expect("answer is JSON");
    assert_eq!(value["id"], 7);
    value
}

fn result(answer: &Value) -> &Value {
    assert!(answer.get("error").is_none(), "{answer}");
    &answer["result"]
}

fn error(answer: &Value) -> &str {
    answer["error"]
        .as_str()
        .unwrap_or_else(|| panic!("{answer}"))
}

fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

fn unb64(value: &Value) -> Vec<u8> {
    STANDARD
        .decode(value.as_str().expect("base64 string"))
        .expect("base64")
}

/// A hex field of the handshake v0.2 test vector.
fn vector_hex(name: &str) -> Vec<u8> {
    let json: Value = serde_json::from_str(include_str!(
        "../../../../alpha-core/tests/vectors/handshake_v0_2.json"
    ))
    .expect("vector");
    let hex = json[name].as_str().expect("field present");
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
        .collect()
}

fn profile_toml(with_pq: bool, with_psk: bool) -> String {
    let mut text = format!(
        "[interface]\nprivate_key = \"{}\"\naddress = [\"10.77.0.2/32\"]\ndns = [\"1.1.1.1\"]\n",
        b64(&DEVICE_KEY)
    );
    if with_pq {
        text += &format!("pq_private_key = \"{}\"\n", b64(&DEVICE_PQ_SEED));
    }
    text += &format!(
        "\n[[peer]]\npublic_key = \"{}\"\nendpoint = \"203.0.113.10:51820\"\n\
         allowed_ips = [\"0.0.0.0/0\"]\n",
        public_key_of(&SERVER_KEY).expect("key")
    );
    if with_psk {
        text += &format!("psk = \"{}\"\n", b64(&TEST_PSK));
    }
    if with_pq {
        text += &format!(
            "pq_public_key = \"{}\"\n",
            pq_public_key_of(&SERVER_PQ_SEED).expect("key")
        );
    }
    text
}

#[test]
fn key_public_matches_rfc7748_vector() {
    // RFC 7748 §6.1, Alice's key pair.
    let private = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
    let public = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
    let hex = |s: &str| -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    };
    let answer = call("key_public", json!({"private_key_b64": b64(&hex(private))}));
    assert_eq!(result(&answer)["public_key"], b64(&hex(public)));
}

#[test]
fn key_generate_gives_a_matching_pair() {
    let first = call("key_generate", Value::Null);
    let private = unb64(&result(&first)["private_key_b64"]);
    assert_eq!(private.len(), 32);
    assert_eq!(
        result(&first)["public_key"],
        public_key_of(&private).expect("key")
    );
    let second = call("key_generate", json!({}));
    assert_ne!(
        result(&first)["private_key_b64"],
        result(&second)["private_key_b64"]
    );
}

#[test]
fn pq_key_public_matches_handshake_v0_2_vector() {
    for (seed, public) in [
        ("initiator_pq_seed", "initiator_pq_public"),
        ("responder_pq_seed", "responder_pq_public"),
    ] {
        let answer = call(
            "pq_key_public",
            json!({"pq_private_key_b64": b64(&vector_hex(seed))}),
        );
        assert_eq!(result(&answer)["pq_public_key"], b64(&vector_hex(public)));
    }
}

#[test]
fn pq_key_generate_gives_a_matching_pair() {
    let first = call("pq_key_generate", Value::Null);
    let seed = unb64(&result(&first)["pq_private_key_b64"]);
    assert_eq!(seed.len(), 64);
    let public = &result(&first)["pq_public_key"];
    assert_eq!(unb64(public).len(), 1184);
    assert_eq!(*public, pq_public_key_of(&seed).expect("seed"));
    let second = call("pq_key_generate", Value::Null);
    assert_ne!(
        result(&first)["pq_private_key_b64"],
        result(&second)["pq_private_key_b64"]
    );
}

#[test]
fn negative_keys_of_the_wrong_length() {
    for len in [0, 31, 33, 64] {
        let answer = call("key_public", json!({"private_key_b64": b64(&vec![1; len])}));
        assert_eq!(error(&answer), "private key must be 32 bytes");
    }
    for len in [0, 32, 63] {
        let answer = call(
            "pq_key_public",
            json!({"pq_private_key_b64": b64(&vec![1; len])}),
        );
        assert_eq!(error(&answer), "ML-KEM private key must be 64 bytes");
    }
}

#[test]
fn profile_parse_returns_the_view_and_the_keys() {
    let text = profile_toml(true, true);
    let answer = call(
        "profile_parse",
        json!({"profile_b64": b64(text.as_bytes())}),
    );
    let parsed = result(&answer);
    let expected = Profile::from_toml(&text).expect("profile");
    let view: ProfileView = serde_json::from_value(parsed["view"].clone()).expect("view");
    assert_eq!(&view, expected.view());
    assert_eq!(unb64(&parsed["private_key_b64"]), DEVICE_KEY);
    assert_eq!(unb64(&parsed["psk_b64"]), TEST_PSK);
    assert_eq!(unb64(&parsed["pq_private_key_b64"]), DEVICE_PQ_SEED);
}

#[test]
fn profile_parse_without_optional_keys_gives_nulls() {
    let text = profile_toml(false, false);
    let answer = call(
        "profile_parse",
        json!({"profile_b64": b64(text.as_bytes())}),
    );
    let parsed = result(&answer);
    assert_eq!(parsed["psk_b64"], Value::Null);
    assert_eq!(parsed["pq_private_key_b64"], Value::Null);
    assert_eq!(parsed["view"]["peer"]["pq_public_key"], Value::Null);
}

#[test]
fn profile_build_round_trips_through_profile_parse() {
    for (with_pq, with_psk) in [(false, false), (true, true), (false, true)] {
        let text = profile_toml(with_pq, with_psk);
        let parsed = call(
            "profile_parse",
            json!({"profile_b64": b64(text.as_bytes())}),
        );
        let parsed = result(&parsed);
        let built = call(
            "profile_build",
            json!({
                "view": parsed["view"],
                "private_key_b64": parsed["private_key_b64"],
                "psk_b64": parsed["psk_b64"],
                "pq_private_key_b64": parsed["pq_private_key_b64"],
            }),
        );
        let toml = unb64(&result(&built)["profile_b64"]);
        let again = Profile::from_toml(std::str::from_utf8(&toml).expect("UTF-8")).expect("parse");
        let expected = Profile::from_toml(&text).expect("profile");
        assert_eq!(again.view(), expected.view());
        assert_eq!(again.private_key_bytes(), &DEVICE_KEY);
        assert_eq!(again.psk_bytes(), with_psk.then_some(&TEST_PSK));
        assert_eq!(
            again.pq_private_key_bytes(),
            with_pq.then_some(&DEVICE_PQ_SEED)
        );
    }
}

#[test]
fn profile_build_without_optional_fields() {
    let parsed = call(
        "profile_parse",
        json!({"profile_b64": b64(profile_toml(false, false).as_bytes())}),
    );
    let parsed = result(&parsed);
    // `psk_b64` and `pq_private_key_b64` may be left out.
    let built = call(
        "profile_build",
        json!({"view": parsed["view"], "private_key_b64": parsed["private_key_b64"]}),
    );
    assert!(result(&built)["profile_b64"].is_string());
}

#[test]
fn negative_profile_parse_rejects_bad_profiles() {
    let not_toml = call("profile_parse", json!({"profile_b64": b64(b"[interface")}));
    assert!(error(&not_toml).starts_with("invalid profile"));
    let not_utf8 = call("profile_parse", json!({"profile_b64": b64(&[0xff, 0xfe])}));
    assert_eq!(error(&not_utf8), "the profile is not UTF-8 text");
    // Two servers: an app profile has exactly one.
    let text = profile_toml(false, false);
    let two = format!("{text}\n{}", &text[text.find("[[peer]]").expect("peer")..]);
    let answer = call("profile_parse", json!({"profile_b64": b64(two.as_bytes())}));
    assert!(error(&answer).contains("exactly one"), "{answer}");
    // The server's ML-KEM key without the device's own seed.
    let text = profile_toml(true, false).replace("pq_private_key", "# pq_private_key");
    let answer = call(
        "profile_parse",
        json!({"profile_b64": b64(text.as_bytes())}),
    );
    assert!(
        error(&answer).contains("interface.pq_private_key"),
        "{answer}"
    );
}

#[test]
fn negative_profile_build_rejects_bad_views_and_keys() {
    let parsed = call(
        "profile_parse",
        json!({"profile_b64": b64(profile_toml(true, true).as_bytes())}),
    );
    let parsed = result(&parsed).clone();
    let build = |view: &Value, private: &str, pq: &Value| {
        call(
            "profile_build",
            json!({"view": view, "private_key_b64": private, "pq_private_key_b64": pq}),
        )
    };
    let private = parsed["private_key_b64"].as_str().expect("key").to_owned();
    let pq = parsed["pq_private_key_b64"].clone();

    // A typo in an address names the problem.
    let mut view = parsed["view"].clone();
    view["addresses"] = json!(["10.77.0.300/32"]);
    let answer = build(&view, &private, &pq);
    assert!(
        error(&answer).starts_with("invalid profile JSON"),
        "{answer}"
    );

    // Keys of the wrong length.
    let short = b64(&[1; 31]);
    assert_eq!(
        error(&build(&parsed["view"], &short, &pq)),
        "private key must be 32 bytes"
    );
    assert_eq!(
        error(&build(&parsed["view"], &private, &json!(b64(&[1; 32])))),
        "ML-KEM private key must be 64 bytes"
    );
    // The server's ML-KEM key needs the device's seed.
    let answer = build(&parsed["view"], &private, &Value::Null);
    assert!(
        error(&answer).contains("interface.pq_private_key"),
        "{answer}"
    );
    // The server's key equal to the device's own.
    let mut view = parsed["view"].clone();
    view["peer"]["public_key"] = json!(public_key_of(&DEVICE_KEY).expect("key"));
    let answer = build(&view, &private, &pq);
    assert!(error(&answer).contains("own public key"), "{answer}");
    // Unknown fields and a view that is no object.
    let mut view = parsed["view"].clone();
    view["extra"] = json!(1);
    assert!(error(&build(&view, &private, &pq)).starts_with("invalid profile JSON"));
    assert!(error(&build(&json!("x"), &private, &pq)).starts_with("invalid profile JSON"));
}

#[test]
fn errors_never_echo_keys() {
    let secret = b64(&TEST_PSK);
    // A key pasted into the wrong field of the TOML.
    let text = profile_toml(false, false).replace("10.77.0.2/32", &secret);
    let answer = call(
        "profile_parse",
        json!({"profile_b64": b64(text.as_bytes())}),
    );
    assert!(!error(&answer).contains(&secret), "{answer}");
    // And into the wrong field of a view.
    let parsed = call(
        "profile_parse",
        json!({"profile_b64": b64(profile_toml(false, false).as_bytes())}),
    );
    let parsed = result(&parsed).clone();
    let mut view = parsed["view"].clone();
    view["dns"] = json!([secret]);
    let answer = call(
        "profile_build",
        json!({"view": view, "private_key_b64": parsed["private_key_b64"]}),
    );
    assert!(!error(&answer).contains(&secret), "{answer}");
}

/// `count` distinct prefixes for `allowed_ips`.
fn many_prefixes(count: usize) -> Vec<String> {
    (0..count)
        .map(|i| format!("10.{}.{}.0/24", i / 256, i % 256))
        .collect()
}

#[test]
fn largest_profiles_fit_in_one_line() {
    use crate::service::protocol::{MAX_LINE, MAX_PROFILE_LEN};
    // Grow `allowed_ips` until the profile is just below the limit.
    let base = profile_toml(true, true);
    let mut count = 0;
    let text = loop {
        let list = many_prefixes(count + 64)
            .iter()
            .map(|p| format!("\"{p}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let next = base.replace(
            "allowed_ips = [\"0.0.0.0/0\"]",
            &format!("allowed_ips = [{list}]"),
        );
        if next.len() > MAX_PROFILE_LEN - 1024 {
            let list = many_prefixes(count)
                .iter()
                .map(|p| format!("\"{p}\""))
                .collect::<Vec<_>>()
                .join(", ");
            break base.replace(
                "allowed_ips = [\"0.0.0.0/0\"]",
                &format!("allowed_ips = [{list}]"),
            );
        }
        count += 64;
    };
    let request = json!({"id": 1, "method": "profile_parse", "params": {"profile_b64": b64(text.as_bytes())}});
    let Ok((id, Request::Codec(request))) = parse_request(request.to_string().as_bytes()) else {
        panic!("profile_parse");
    };
    let parsed = answer(id, request);
    assert!(parsed.len() <= MAX_LINE, "{} bytes", parsed.len());
    let parsed: Value = serde_json::from_slice(&parsed).expect("JSON");
    let parsed = result(&parsed);
    let request = json!({"id": 2, "method": "profile_build", "params": {
        "view": parsed["view"],
        "private_key_b64": parsed["private_key_b64"],
        "psk_b64": parsed["psk_b64"],
        "pq_private_key_b64": parsed["pq_private_key_b64"],
    }});
    let request = request.to_string();
    assert!(request.len() < MAX_LINE, "the GUI can send it");
    let Ok((id, Request::Codec(request))) = parse_request(request.as_bytes()) else {
        panic!("profile_build");
    };
    let built = answer(id, request);
    assert!(built.len() <= MAX_LINE, "{} bytes", built.len());
    let built: Value = serde_json::from_slice(&built).expect("JSON");
    assert!(result(&built)["profile_b64"].is_string());
}

#[test]
fn negative_profile_build_refuses_a_profile_over_the_limit() {
    // The JSON view is under the limit, its TOML (", " between items) is not.
    let parsed = call(
        "profile_parse",
        json!({"profile_b64": b64(profile_toml(false, false).as_bytes())}),
    );
    let parsed = result(&parsed).clone();
    let limit = crate::service::protocol::MAX_PROFILE_LEN;
    let mut view = parsed["view"].clone();
    let mut count = 0;
    loop {
        view["peer"]["allowed_ips"] = json!(many_prefixes(count + 16));
        if view.to_string().len() > limit - 512 {
            break;
        }
        count += 16;
    }
    view["peer"]["allowed_ips"] = json!(many_prefixes(count));
    assert!(view.to_string().len() < limit);
    let answer = call(
        "profile_build",
        json!({"view": view, "private_key_b64": parsed["private_key_b64"]}),
    );
    assert_eq!(error(&answer), "profile too large");
}
