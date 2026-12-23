use super::*;
use crate::system::{
    tests::Temp,
    web::{key_request, tests::fixture_in, value},
};
use hyper::header::HeaderValue;
use serde_json::Value;

const RP: &str = "panel.example.test";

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

fn post(app: &State, headers: &HeaderMap, path: &str, body: Value) -> Reply {
    app.keys(headers, path, Some(&serde_json::to_vec(&body).unwrap()))
}

fn read(response: Reply) -> Value {
    use http_body_util::BodyExt;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(response.into_body().collect())
        .unwrap()
        .to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

#[test]
fn only_bounded_objects_with_valid_handles_are_accepted() {
    let id = "k".repeat(43);
    assert!(change(br#"{"op":"login"}"#).is_some());
    for bad in [
        json!({"op":"login","key":"k"}),
        json!({"op":"remove","id":"bad","key":"key"}),
        json!({"op":"add","name":"n".repeat(1024),"key":"key"}),
        json!(["login"]),
    ] {
        assert!(change(&serde_json::to_vec(&bad).unwrap()).is_none());
    }
    let valid = json!({"ticket":id,"credential":{"type":"public-key"}});
    assert!(proof(&serde_json::to_vec(&valid).unwrap()).is_some());
    for bad in [
        json!({"ticket":id, "credential":[]}),
        json!({"ticket":id, "credential":{},"code":"１２３４５６"}),
        json!({"ticket":id, "credential":{},"op":"add"}),
        json!({"ticket":id, "credential":{"body":"a".repeat(key_request::PROOF_LIMIT)}}),
        json!({"ticket":"/".repeat(43), "credential":{}}),
    ] {
        assert!(proof(&serde_json::to_vec(&bad).unwrap()).is_none());
    }
}

#[test]
fn methods_are_https_only_and_changes_need_session_and_fresh_admin_key() {
    let dir = Temp::new();
    let blank = HeaderMap::new();
    let ssh = fixture_in("", &dir.0);
    assert_eq!(
        ssh.keys(&blank, "/methods", None).status(),
        StatusCode::NOT_FOUND
    );
    let app = fixture_in(RP, &dir.0);
    let session = cookie(&app.sign_in(&blank, &app.admin));
    assert_eq!(
        read(app.keys(&blank, "/methods", None)),
        json!({"registered":false,"code":false})
    );
    assert_eq!(
        app.keys(&blank, "/passkeys", None).status(),
        StatusCode::UNAUTHORIZED
    );
    let request = json!({"op":"add","key": app.admin.as_str(),"name":"USB"});
    assert_eq!(
        post(&app, &blank, "/passkeys", request).status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        post(
            &app,
            &session,
            "/passkeys",
            json!({"op":"add","key":"wrong","name":"USB"})
        )
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post(&app, &blank, "/passkeys", json!({"op":"login"})).status(),
        StatusCode::FORBIDDEN
    );
}

#[cfg(feature = "panel-passkeys-tests")]
#[test]
fn device_can_register_once_login_and_be_revoked_with_other_sessions() {
    use webauthn_authenticator_rs::{softpasskey::SoftPasskey, WebauthnAuthenticator};
    use webauthn_rs::prelude::Url;
    let dir = Temp::new();
    let app = fixture_in(RP, &dir.0);
    let blank = HeaderMap::new();
    let session = cookie(&app.sign_in(&blank, &app.admin));
    let other = cookie(&app.sign_in(&blank, &app.admin));
    let mut device = SoftPasskey::new(true);
    let origin = Url::parse("https://panel.example.test").unwrap();
    let request = json!({"op":"add","key":app.admin.as_str(),"name":"Телефон"});
    let challenge = read(post(&app, &session, "/passkeys", request));
    let answer = device
        .do_registration(
            origin.clone(),
            serde_json::from_value(challenge.clone()).unwrap(),
        )
        .unwrap();
    let payload = json!({"ticket":challenge["ticket"],"credential":answer});
    assert_eq!(
        post(&app, &blank, "/passkeys/finish", payload.clone()).status(),
        StatusCode::UNAUTHORIZED
    );
    let list = read(post(&app, &session, "/passkeys/finish", payload.clone()));
    assert_eq!(list["entries"][0]["name"], "Телефон");
    assert_eq!(
        post(&app, &session, "/passkeys/finish", payload).status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.keys(&other, "/passkeys", None).status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        read(app.keys(&blank, "/methods", None)),
        json!({"registered":true,"code":false})
    );
    let challenge = read(post(&app, &blank, "/passkeys", json!({"op":"login"})));
    let signed = device
        .do_authentication(origin, serde_json::from_value(challenge.clone()).unwrap())
        .unwrap();
    let payload = json!({"ticket":challenge["ticket"],"credential":signed});
    let active = cookie(&post(&app, &blank, "/passkeys/signin", payload.clone()));
    assert_eq!(read(app.keys(&active, "/passkeys", None)), list);
    let replay = post(&app, &blank, "/passkeys/signin", payload);
    assert_eq!(replay.status(), StatusCode::FORBIDDEN);
    assert!(replay.headers().get("set-cookie").is_none());
    let remove = json!({"op":"remove","id":list["entries"][0]["id"],"key":app.admin.as_str()});
    let empty = read(post(&app, &session, "/passkeys", remove));
    assert_eq!(empty["entries"], json!([]));
    assert_eq!(
        app.keys(&active, "/passkeys", None).status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        post(&app, &blank, "/passkeys", json!({"op":"login"})).status(),
        StatusCode::FORBIDDEN
    );
}
