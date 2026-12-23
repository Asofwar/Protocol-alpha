use super::*;
use crate::system::tests::Temp;
use webauthn_authenticator_rs::{softpasskey::SoftPasskey, WebauthnAuthenticator};

const RP: &str = "panel.example.test";

fn begin(
    keys: &mut Passkeys,
    device: &mut SoftPasskey,
    session: &str,
    origin: &str,
) -> (String, Vec<u8>) {
    let request = keys.start_registration(session, "Телефон").unwrap();
    assert_eq!(
        request["publicKey"]["authenticatorSelection"]["userVerification"],
        "required"
    );
    assert_eq!(request["publicKey"]["rp"]["id"], RP);
    assert!(!request.to_string().contains(session));
    let ticket = request["ticket"].as_str().unwrap().to_owned();
    let answer = device
        .do_registration(
            Url::parse(origin).unwrap(),
            serde_json::from_value(request).unwrap(),
        )
        .unwrap();
    (ticket, serde_json::to_vec(&answer).unwrap())
}

fn register(keys: &mut Passkeys) -> SoftPasskey {
    // A software authenticator reporting successful local user verification.
    let mut device = SoftPasskey::new(true);
    let session = random_token();
    let (ticket, answer) = begin(keys, &mut device, &session, "https://panel.example.test");
    keys.finish_registration(&session, &ticket, &answer)
        .unwrap();
    assert!(keys
        .finish_registration(&session, &ticket, &answer)
        .is_err());
    device
}

fn login(keys: &mut Passkeys, device: &mut SoftPasskey) -> (String, Vec<u8>) {
    let request = keys.start_login(None).unwrap();
    assert_eq!(request["publicKey"]["userVerification"], "required");
    assert_eq!(request["publicKey"]["rpId"], RP);
    let ticket = request["ticket"].as_str().unwrap().to_owned();
    let answer = device
        .do_authentication(
            Url::parse("https://panel.example.test").unwrap(),
            serde_json::from_value(request).unwrap(),
        )
        .unwrap();
    (ticket, serde_json::to_vec(&answer).unwrap())
}

#[test]
fn register_verify_again_after_restart_and_revoke() {
    let dir = Temp::new();
    let mut keys = Passkeys::open(&dir.0, RP).unwrap();
    assert!(keys.start_login(None).is_err());
    let mut device = register(&mut keys);
    let view = serde_json::to_value(keys.list().unwrap()).unwrap();
    assert_eq!(view[0]["name"], "Телефон");
    assert_eq!(view[0].as_object().unwrap().len(), 3);
    let id = view[0]["id"].as_str().unwrap();
    let mut keys = Passkeys::open(&dir.0, RP).unwrap();
    let (ticket, answer) = login(&mut keys, &mut device);
    keys.finish_login(&ticket, &answer).unwrap();
    assert!(keys.finish_login(&ticket, &answer).is_err());
    let mut keys = Passkeys::open(&dir.0, RP).unwrap();
    let (ticket, answer) = login(&mut keys, &mut device);
    keys.remove(id).unwrap();
    assert!(keys.finish_login(&ticket, &answer).is_err());
    assert!(keys.remove(id).is_err());
    assert!(Passkeys::open(&dir.0, RP)
        .unwrap()
        .list()
        .unwrap()
        .is_empty());
}

#[test]
fn only_enrolling_session_and_exact_origin_can_finish() {
    let dir = Temp::new();
    let mut keys = Passkeys::open(&dir.0, RP).unwrap();
    let session = random_token();
    let mut device = SoftPasskey::new(true);
    let (ticket, answer) = begin(
        &mut keys,
        &mut device,
        &session,
        "https://panel.example.test",
    );
    assert!(keys
        .finish_registration(&random_token(), &ticket, &answer)
        .is_err());
    assert!(keys
        .finish_registration(&session, &ticket, &answer)
        .is_err());
    for origin in [
        "https://app.panel.example.test",
        "https://panel.example.test:8443",
    ] {
        let (ticket, answer) = begin(&mut keys, &mut device, &session, origin);
        assert!(keys
            .finish_registration(&session, &ticket, &answer)
            .is_err());
    }
    let (ticket, answer) = begin(
        &mut keys,
        &mut device,
        &session,
        "https://panel.example.test",
    );
    keys.registration.as_mut().unwrap().until = Instant::now();
    assert!(keys
        .finish_registration(&session, &ticket, &answer)
        .is_err());
    assert!(keys.list().unwrap().is_empty());
    assert!(!keys.path.exists());
}

#[test]
fn bad_proofs_consume_only_their_own_challenge() {
    let dir = Temp::new();
    let mut keys = Passkeys::open(&dir.0, RP).unwrap();
    let mut device = register(&mut keys);
    let (valid, answer) = login(&mut keys, &mut device);
    let (other, _) = login(&mut keys, &mut device);
    assert!(keys.finish_login(&other, &answer).is_err());
    for field in ["signature", "id", "userHandle", "truncation", "corruption"] {
        let (ticket, bytes) = login(&mut keys, &mut device);
        let mut proof: PublicKeyCredential = serde_json::from_slice(&bytes).unwrap();
        match field {
            "signature" => proof.response.signature.clear(),
            "id" => proof.id.clear(),
            "userHandle" => proof.response.user_handle = Some(vec![0; 16]),
            "truncation" => proof.response.authenticator_data.truncate(1),
            _ => proof.response.signature[0] ^= 1,
        }
        assert!(keys
            .finish_login(&ticket, &serde_json::to_vec(&proof).unwrap())
            .is_err());
        assert!(keys.finish_login(&ticket, &bytes).is_err());
    }
    keys.finish_login(&valid, &answer).unwrap();
}

#[test]
fn counter_commit_invalidates_parallel_snapshots() {
    let dir = Temp::new();
    let mut keys = Passkeys::open(&dir.0, RP).unwrap();
    let mut device = register(&mut keys);
    let (older, first) = login(&mut keys, &mut device);
    let (later, second) = login(&mut keys, &mut device);
    keys.finish_login(&later, &second).unwrap();
    assert!(keys.finish_login(&older, &first).is_err());
    let store: Value = super::super::read_json(&keys.path).unwrap();
    assert_eq!(store["keys"][0]["key"]["cred"]["counter"], 2);
}

#[test]
fn bounded_challenges_expire_without_sleep() {
    let dir = Temp::new();
    let mut keys = Passkeys::open(&dir.0, RP).unwrap();
    let mut device = register(&mut keys);
    let (ticket, bytes) = login(&mut keys, &mut device);
    keys.logins.front_mut().unwrap().1.until = Instant::now();
    assert!(keys.finish_login(&ticket, &bytes).is_err());
    assert!(keys.start_login(None).is_ok());
    assert_eq!(keys.logins.len(), 1);
}

#[test]
fn anonymous_logins_never_block_another_visitor() {
    let dir = Temp::new();
    let mut keys = Passkeys::open(&dir.0, RP).unwrap();
    let mut device = register(&mut keys);
    // The operator is still confirming on the phone.
    let (ticket, answer) = login(&mut keys, &mut device);
    let noisy = Some("192.0.2.7".parse().unwrap());
    for _ in 0..200 {
        keys.start_login(noisy).unwrap();
    }
    assert_eq!(keys.logins.len(), 1 + VISITOR_LOGINS);
    keys.finish_login(&ticket, &answer).unwrap();

    // Many sources share one bounded list. A new visitor always gets in.
    for n in 0..=MAX_LOGINS as u32 {
        let ip = std::net::Ipv4Addr::from(0x0a00_0000 + n);
        keys.start_login(Some(ip.into())).unwrap();
    }
    assert_eq!(keys.logins.len(), MAX_LOGINS);
    let (ticket, answer) = login(&mut keys, &mut device);
    keys.finish_login(&ticket, &answer).unwrap();
}

#[test]
fn names_and_key_count_are_bounded() {
    let dir = Temp::new();
    let mut keys = Passkeys::open(&dir.0, RP).unwrap();
    let session = random_token();
    for name in ["", " A", "A ", "A\nB", "<key>", &"я".repeat(49)] {
        assert!(keys.start_registration(&session, name).is_err());
    }
    assert!(keys.start_registration(&session, &"я".repeat(48)).is_ok());
    for _ in 0..MAX_KEYS {
        register(&mut keys);
    }
    assert!(keys.start_registration(&session, "Tablet").is_err());
}

/// Moving the panel to its own port and back keeps the keys: browsers bind
/// them to the domain. The origin in an answer still has the exact port.
#[test]
fn keys_stay_when_the_panel_changes_its_port() {
    const AT: &str = "https://panel.example.test:8443";
    let dir = Temp::new();
    let mut device = register(&mut Passkeys::open(&dir.0, RP).unwrap());
    let mut sign = |keys: &mut Passkeys, origin: &str| {
        let request = keys.start_login(None).unwrap();
        assert_eq!(request["publicKey"]["rpId"], RP);
        let ticket = request["ticket"].as_str().unwrap().to_owned();
        let answer = device
            .do_authentication(
                Url::parse(origin).unwrap(),
                serde_json::from_value(request).unwrap(),
            )
            .unwrap();
        keys.finish_login(&ticket, &serde_json::to_vec(&answer).unwrap())
    };
    let mut moved = Passkeys::open(&dir.0, "panel.example.test:8443").unwrap();
    assert!(sign(&mut moved, "https://panel.example.test").is_err());
    sign(&mut moved, AT).unwrap();
    let session = random_token();
    let mut second = SoftPasskey::new(true);
    let (ticket, answer) = begin(&mut moved, &mut second, &session, AT);
    moved
        .finish_registration(&session, &ticket, &answer)
        .unwrap();
    let mut back = Passkeys::open(&dir.0, RP).unwrap();
    assert!(sign(&mut back, AT).is_err());
    sign(&mut back, "https://panel.example.test").unwrap();
}

#[test]
fn non_private_corrupt_or_foreign_files_do_not_reset_keys() {
    use std::{
        fs,
        os::unix::fs::{symlink, PermissionsExt},
    };
    let dir = Temp::new();
    for domain in ["", "127.0.0.1", "localhost", "https://a.test", "a.test:443"] {
        assert!(Passkeys::open(&dir.0, domain).is_err());
    }
    let mut keys = Passkeys::open(&dir.0, RP).unwrap();
    register(&mut keys);
    let path = &keys.path;
    assert_eq!(fs::metadata(path).unwrap().mode() & 0o777, 0o600);
    assert!(Passkeys::open(&dir.0, "elsewhere.example.test").is_err());
    fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(Passkeys::open(&dir.0, RP).is_err());
    atomic(path, b"bad").unwrap();
    assert!(Passkeys::open(&dir.0, RP).is_err());
    fs::remove_file(path).unwrap();
    symlink(dir.0.join("missing"), path).unwrap();
    assert!(Passkeys::open(&dir.0, RP).is_err());
}

#[test]
fn replacing_the_key_file_denies_login_and_changes() {
    let dir = Temp::new();
    let mut keys = Passkeys::open(&dir.0, RP).unwrap();
    let mut device = register(&mut keys);
    let (ticket, bytes) = login(&mut keys, &mut device);
    std::fs::remove_file(&keys.path).unwrap();
    std::fs::create_dir(&keys.path).unwrap();
    assert!(keys.finish_login(&ticket, &bytes).is_err());
    assert!(keys.start_login(None).is_err());
    assert!(keys.start_registration(&random_token(), "Key").is_err());
    assert!(keys.list().is_err());
}

#[test]
fn browser_responses_without_user_verification_are_rejected() {
    let dir = Temp::new();
    let mut keys = Passkeys::open(&dir.0, RP).unwrap();
    let session = random_token();
    let mut request = keys.start_registration(&session, "Phone").unwrap();
    let origin = Url::parse("https://panel.example.test").unwrap();
    let ticket = request["ticket"].as_str().unwrap().to_owned();
    // Ask the test device for a valid user-presence-only response.
    request["publicKey"]["authenticatorSelection"]["userVerification"] = "discouraged".into();
    let answer = SoftPasskey::default()
        .do_registration(origin.clone(), serde_json::from_value(request).unwrap())
        .unwrap();
    assert!(keys
        .finish_registration(&session, &ticket, &serde_json::to_vec(&answer).unwrap())
        .is_err());
    assert!(keys.list().unwrap().is_empty());

    let mut device = register(&mut keys);
    let mut request = keys.start_login(None).unwrap();
    let ticket = request["ticket"].as_str().unwrap().to_owned();
    request["publicKey"]["userVerification"] = "discouraged".into();
    let answer = device
        .do_authentication(origin, serde_json::from_value(request).unwrap())
        .unwrap();
    assert!(keys
        .finish_login(&ticket, &serde_json::to_vec(&answer).unwrap())
        .is_err());
}

#[test]
fn an_unrelated_key_cannot_answer_after_revocation() {
    let dir = Temp::new();
    let mut keys = Passkeys::open(&dir.0, RP).unwrap();
    let mut first = register(&mut keys);
    let id = keys.list().unwrap()[0].id.clone();
    let mut second = register(&mut keys);
    keys.remove(&id).unwrap();
    let request = keys.start_login(None).unwrap();
    let origin = Url::parse("https://panel.example.test").unwrap();
    assert!(first
        .do_authentication(origin, serde_json::from_value(request).unwrap())
        .is_err());
    let (ticket, answer) = login(&mut keys, &mut second);
    keys.finish_login(&ticket, &answer).unwrap();
}

#[test]
fn last_revocation_removes_file_and_allows_reenrollment() {
    let dir = Temp::new();
    let mut keys = Passkeys::open(&dir.0, RP).unwrap();
    register(&mut keys);
    let id = keys.list().unwrap()[0].id.clone();
    keys.remove(&id).unwrap();
    assert!(!keys.path.exists());
    register(&mut keys);
    assert!(keys.path.is_file());
}

#[test]
fn offline_reset_requires_reopening_the_service() {
    let dir = Temp::new();
    let mut keys = Passkeys::open(&dir.0, RP).unwrap();
    let mut device = register(&mut keys);
    let (ticket, proof) = login(&mut keys, &mut device);
    std::fs::remove_file(&keys.path).unwrap();
    assert!(keys.list().is_err());
    assert!(keys.finish_login(&ticket, &proof).is_err());
    assert!(keys.start_login(None).is_err());
    assert!(keys.start_registration(&random_token(), "Phone").is_err());
    assert!(!keys.path.exists());
    drop(keys);
    let mut reset = Passkeys::open(&dir.0, RP).unwrap();
    assert!(reset.start_login(None).is_err());
    register(&mut reset);
}
