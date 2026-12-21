use super::*;
use crate::system::tests::Temp;
use std::os::unix::fs::{symlink, PermissionsExt};

// RFC 6238 appendix B, SHA-1 and the final six digits as displayed by the app.
fn fixture(dir: &Path) -> Totp {
    let otp = generator(Secret::new_stack(*b"12345678901234567890")).unwrap();
    save(&dir.join(FILE), &otp, 0).unwrap();
    Totp::open(dir).unwrap()
}

#[test]
fn standard_codes_with_drift_and_a_monotonic_watermark() {
    let tmp = Temp::new();
    let mut factor = fixture(&tmp.0);
    let time = 1_111_111_109;
    for malformed in [
        "", "81804", " 81804", "+81804", "081804\n", "081805", "０000",
    ] {
        assert!(!factor.verify_at(malformed, time).unwrap());
    }
    assert!(!factor.verify_at("081804", time - 60).unwrap());
    assert!(!factor.verify_at("081804", time + 60).unwrap());
    assert!(factor.verify_at("081804", time - 30).unwrap());
    drop(factor);
    let mut factor = Totp::open(&tmp.0).unwrap();
    assert!(factor.enabled());
    for epoch in [time - 30, time, time + 30] {
        assert!(!factor.verify_at("081804", epoch).unwrap());
    }
    assert!(!factor.verify_at("287082", 59).unwrap());
    assert!(factor.verify_at("050471", 1_111_111_111 + 30).unwrap());
}

#[test]
fn enrollment_bound_to_session_expires_and_is_confirmed_once() {
    let tmp = Temp::new();
    let mut factor = Totp::open(&tmp.0).unwrap();
    assert!(!factor.enabled());
    assert!(!factor.verify("123456").unwrap());
    assert!(!factor.disable("123456").unwrap());
    assert!(factor.begin("").unwrap().is_none());
    factor.begin("first").unwrap().unwrap();
    factor.pending.as_mut().unwrap().since -= LIFETIME;
    assert!(!factor.confirm("first", "123456").unwrap());
    assert!(factor.pending.is_none());
    factor.begin("first").unwrap().unwrap();
    let uri = factor.begin("second").unwrap().unwrap();
    assert!(!tmp.0.join(FILE).exists());
    assert!(!Totp::open(&tmp.0).unwrap().enabled());
    let seed = uri
        .split_once("?secret=")
        .unwrap()
        .1
        .split('&')
        .next()
        .unwrap();
    assert_eq!(seed.len(), 32);
    let auth = generator(Secret::try_from_base32(seed).unwrap()).unwrap();
    let code = Zeroizing::new(auth.generate(seconds().unwrap()).to_string());
    assert!(!factor.confirm("first", &code).unwrap());
    assert!(!factor.confirm("second", "000").unwrap());
    assert!(!factor.enabled());
    assert!(factor.confirm("second", &code).unwrap());
    assert!(factor.enabled());
    assert!(!factor.confirm("second", &code).unwrap());
    assert!(factor.begin("second").unwrap().is_none());
    assert!(!factor.verify(&code).unwrap());
    assert!(!factor.disable(&code).unwrap());
    let md = fs::metadata(tmp.0.join(FILE)).unwrap();
    assert_eq!(md.mode() & 0o777, 0o600);
    assert!(!Totp::open(&tmp.0).unwrap().verify(&code).unwrap());
}

#[test]
fn valid_disable_discards_the_key_and_requires_fresh_enrollment() {
    let tmp = Temp::new();
    let mut factor = fixture(&tmp.0);
    let otp = generator(Secret::new_stack(*b"12345678901234567890")).unwrap();
    let code = Zeroizing::new(otp.generate(seconds().unwrap()).to_string());
    assert!(!factor.disable("bad").unwrap());
    assert!(factor.disable(&code).unwrap());
    assert!(!factor.enabled());
    assert!(!tmp.0.join(FILE).exists());
    assert!(!Totp::open(&tmp.0).unwrap().enabled());
    assert!(!factor.confirm("first", &code).unwrap());
}

#[test]
fn invalid_state_cannot_silently_turn_off_verification() {
    let tmp = Temp::new();
    let mut factor = fixture(&tmp.0);
    let path = tmp.0.join(FILE);
    fs::remove_file(&path).unwrap();
    assert!(factor.verify_at("287082", 59).is_err());
    assert!(factor.enabled());
    symlink(tmp.0.join("missing"), &path).unwrap();
    assert!(Totp::open(&tmp.0).is_err());
    fs::remove_file(&path).unwrap();
    for invalid in [
        b"{}".as_slice(),
        br#"{"secret":"AAAA","last_step":0}"#,
        &[b' '; 257],
    ] {
        super::super::atomic(&path, invalid).unwrap();
        assert!(Totp::open(&tmp.0).is_err());
    }
    fixture(&tmp.0);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(Totp::open(&tmp.0).is_err());
    fs::remove_file(&path).unwrap();
    fs::set_permissions(&tmp.0, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(Totp::open(&tmp.0).is_err());
}
