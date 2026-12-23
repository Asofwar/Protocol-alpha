use super::{
    attempts::{Row, LIMIT},
    *,
};
use crate::system::{
    request,
    tests::Temp,
    web::{tests::fixture_in, value},
};
use http_body_util::BodyExt;
use hyper::header::HeaderValue;
use std::time::{Duration, Instant};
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

fn json(reply: Reply) -> serde_json::Value {
    let body = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(reply.into_body().collect())
        .unwrap();
    serde_json::from_slice(&body.to_bytes()).unwrap()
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
    assert!(app.access.lock().unwrap().attempts.untouched());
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
fn every_five_wrong_codes_in_a_row_double_the_pause() {
    let mut row = Row::default();
    let mut at = Instant::now();
    for minutes in [1, 2, 4, 8, 16, 32, 60, 60] {
        for _ in 0..LIMIT {
            assert_eq!(row.wait(at), None);
            row.wrong(at);
        }
        assert_eq!(row.wait(at), Some(minutes * 60));
        // The answer never invites an attempt that would still be refused.
        let half = Duration::from_millis(500);
        assert_eq!(row.wait(at + half), Some(minutes * 60));
        at += Duration::from_secs(minutes * 60);
        assert_eq!(row.wait(at - half), Some(1));
    }
    assert_eq!(row.wait(at), None);
    row = Row::default();
    row.wrong(at);
    assert_eq!(row.wait(at), None);
}

#[test]
fn a_pause_answers_with_its_length_and_leaves_the_other_ways_open() {
    let dir = Temp::new();
    let app = fixture_in("", &dir.0);
    let mut a = app.access.lock().unwrap();
    for _ in 0..LIMIT {
        let denied = a.verify_code(Way::Admin, |_| Ok(false)).unwrap();
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    }
    let paused = a.verify_code(Way::Admin, |_| panic!()).unwrap();
    assert_eq!(paused.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        json(paused),
        serde_json::json!({"error":"attempts","wait":60})
    );
    // Whoever has only the administrator key cannot keep out the owner of a
    // passkey or stop the changes of a signed-in one.
    for way in [Way::Passkey, Way::Session] {
        assert!(a.verify_code(way, |_| Ok(true)).is_none());
    }
    assert!(a.verify_code(Way::Admin, |_| panic!()).is_some());
    drop(a);
    for _ in 0..=LIMIT {
        assert_eq!(
            app.sign_in(&HeaderMap::new(), "wrong\n123456").status(),
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(app.access.lock().unwrap().attempts.report(), LIMIT);
}

#[test]
fn a_login_tells_how_many_wrong_codes_came_before_it() {
    let dir = Temp::new();
    let app = fixture_in("", &dir.0);
    let login = || json(app.sign_in(&HeaderMap::new(), &app.admin));
    assert_eq!(login(), serde_json::json!({"wrong_codes":0}));
    let mut a = app.access.lock().unwrap();
    for way in [Way::Admin, Way::Passkey, Way::Admin] {
        assert!(a.verify_code(way, |_| Ok(false)).is_some());
    }
    // A mistake inside an open session is the operator's own.
    assert!(a.verify_code(Way::Session, |_| Ok(false)).is_some());
    drop(a);
    assert_eq!(login(), serde_json::json!({"wrong_codes":3}));
    assert_eq!(login(), serde_json::json!({"wrong_codes":0}));
}
