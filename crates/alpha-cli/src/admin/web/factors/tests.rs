use super::*;
use crate::system::{
    request,
    tests::Temp,
    web::{tests::fixture_in, value},
};
use hyper::header::HeaderValue;
use totp_rs::{Builder, Secret};

fn cookie(response: &Reply) -> HeaderMap {
    assert_eq!(response.status(), StatusCode::OK);
    let cookie = value(response.headers(), "set-cookie")
        .split(';')
        .next()
        .unwrap();
    let mut result = HeaderMap::new();
    result.insert("cookie", HeaderValue::from_str(cookie).unwrap());
    result
}

fn session(app: &State) -> HeaderMap {
    cookie(&app.sign_in(&HeaderMap::new(), &app.admin))
}

#[test]
fn security_updates_are_separate_from_agent_commands() {
    let valid = br#"{"op":"begin","key":"test"}"#;
    assert!(matches!(
        request::security(valid),
        Some(Security::Begin { key: "test" })
    ));
    assert!(request::parse(valid).is_none());
    for invalid in [
        br#"{"op":"begin","key":"test","id":1}"#.as_slice(),
        br#"{"op":"confirm","code":"1","code":"2"}"#,
        br#"{"op":"disable","key":"a"}"#,
        br#"{"op":"disable","key":"a","code":123456}"#,
        &[b'x'; request::LIMIT + 1],
    ] {
        assert!(request::security(invalid).is_none());
    }
    assert_eq!(request::login("token\n"), ("token", ""));
    assert_eq!(request::login("token\n123456"), ("token", "123456"));
}

#[test]
fn enrollment_is_bound_to_the_session_and_replay_never_issues_a_cookie() {
    let dir = Temp::new();
    let app = fixture_in("", &dir.0);
    let first = session(&app);
    let other = session(&app);
    assert_eq!(
        app.security(&HeaderMap::new(), None).status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        app.security(&first, Some(Security::Begin { key: "no" }))
            .status(),
        StatusCode::FORBIDDEN
    );
    let uri = app
        .access
        .lock()
        .unwrap()
        .totp
        .begin(app.session_key(&first))
        .unwrap()
        .unwrap();
    let secret = uri
        .split_once("?secret=")
        .unwrap()
        .1
        .split('&')
        .next()
        .unwrap();
    let generator = Builder::new()
        .with_secret(Secret::try_from_base32(secret).unwrap())
        .build()
        .unwrap();
    let code = generator.generate(crate::system::now()).to_string();
    let confirm = |h| {
        app.security(h, Some(Security::Confirm { code: &code }))
            .status()
    };
    for _ in 0..=LIMIT {
        assert_eq!(confirm(&other), StatusCode::CONFLICT);
    }
    assert!(app.access.lock().unwrap().failures.is_empty());
    assert_eq!(confirm(&first), StatusCode::OK);
    assert!(!app.authorize(&other, false));
    assert!(app.authorize(&first, false));
    let denied = app.sign_in(&HeaderMap::new(), &app.admin);
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert!(!denied.headers().contains_key("set-cookie"));
    let denied = app.sign_in(
        &HeaderMap::new(),
        &format!("{}\n{}", app.admin.as_str(), code),
    );
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert!(!denied.headers().contains_key("set-cookie"));
    let disable = |key| app.security(&first, Some(Security::Disable { key, code: &code }));
    assert_eq!(disable("wrong").status(), StatusCode::FORBIDDEN);
    assert_eq!(disable(app.admin.as_str()).status(), StatusCode::FORBIDDEN);
    assert!(app.access.lock().unwrap().totp.enabled());
}

#[test]
fn only_known_credentials_can_exhaust_the_code_budget() {
    let dir = Temp::new();
    let app = fixture_in("", &dir.0);
    let mut a = app.access.lock().unwrap();
    for _ in 0..LIMIT {
        assert_eq!(
            a.verify_code(|_| Ok(false)).unwrap().status(),
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(
        a.verify_code(|_| panic!()).unwrap().status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    for t in &mut a.failures {
        *t -= WINDOW;
    }
    assert!(a.verify_code(|_| Ok(true)).is_none());
    drop(a);
    for _ in 0..=LIMIT {
        assert_eq!(
            app.sign_in(&HeaderMap::new(), "wrong\n123456").status(),
            StatusCode::UNAUTHORIZED
        );
    }
    assert!(app.access.lock().unwrap().failures.is_empty());
}
