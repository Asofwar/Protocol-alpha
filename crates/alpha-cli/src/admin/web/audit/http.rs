//! Exercise HTTP handlers with in-memory request bodies and no live service.
use super::*;
use crate::system::{
    tests::Temp,
    web::{tests::fixture_in, value},
};
use http_body_util::{BodyExt, Full};
use hyper::{body::Bytes, Request};
use serde_json::{json, Value};

const DOMAIN: &str = "panel.example.test";

async fn send(app: &State, cookie: &str, path: &str, body: Option<&str>) -> Reply {
    let content = if matches!(path, "/login" | "/claim" | "/join") {
        "text/plain"
    } else {
        JSON
    };
    let req = Request::builder()
        .method(if body.is_some() { "POST" } else { "GET" })
        .uri(path)
        .header("host", DOMAIN)
        .header("origin", format!("https://{DOMAIN}"))
        .header("x-forwarded-proto", "https")
        .header("content-type", content)
        .header("cookie", cookie)
        .header("user-agent", "private agent")
        .body(Full::new(Bytes::copy_from_slice(
            body.unwrap_or_default().as_bytes(),
        )))
        .unwrap();
    app.answer(req).await
}

fn cookie(reply: Reply) -> String {
    assert_eq!(reply.status(), StatusCode::OK);
    value(reply.headers(), "set-cookie")
        .split_once(';')
        .unwrap()
        .0
        .to_owned()
}

async fn read(reply: Reply) -> Value {
    assert_eq!(reply.status(), StatusCode::OK);
    assert_eq!(value(reply.headers(), "cache-control"), "no-store");
    let data = reply.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&data).unwrap()
}

async fn events(app: &State, key: &str) -> Vec<String> {
    let report = read(send(app, key, "/audit", None).await).await;
    assert_eq!(report["warning"], false);
    report["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            assert_eq!(row.as_object().unwrap().len(), 3);
            assert!(row["at"].as_u64().is_some_and(|n| n > 0));
            let action = row["event"]["action"].as_str().unwrap();
            let result = row["outcome"].as_str().unwrap();
            format!("{action} {result}")
        })
        .collect()
}

#[tokio::test]
async fn apply_prepared_requires_a_session_and_only_reports_acceptance() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let tmp = Temp::new();
    let app = fixture_in(DOMAIN, &tmp.0);
    let listener = tokio::net::UnixListener::bind(&app.agent_socket).unwrap();
    let action = format!(r#"{{"action":"apply_prepared","id":"{}"}}"#, "d".repeat(64));
    assert_eq!(
        send(&app, "", "/api", Some(&action)).await.status(),
        StatusCode::UNAUTHORIZED
    );
    let key = cookie(send(&app, "", "/login", Some(&app.admin)).await);
    let before = events(&app, &key).await;
    let wrong = action.replace('}', r#","hop":1}"#);
    assert_eq!(
        send(&app, &key, "/api", Some(&wrong)).await.status(),
        StatusCode::BAD_REQUEST
    );
    let queued = r#"{"queued":true}"#;
    let changed = r#"{"error":"prepared_changed"}"#;
    let unavailable = r#"{"error":"unavailable"}"#;
    let failed = StatusCode::SERVICE_UNAVAILABLE;
    for (data, status, expected) in [
        (queued, StatusCode::ACCEPTED, queued),
        (changed, StatusCode::CONFLICT, changed),
        (unavailable, failed, unavailable),
        (r#"{"queued":true,"done":true}"#, failed, unavailable),
        (r#"{"error":"private"}"#, failed, unavailable),
        ("123456789012345678901234567890123", failed, unavailable),
    ] {
        let stub = async {
            let (mut conn, _) =
                tokio::time::timeout(std::time::Duration::from_secs(2), listener.accept())
                    .await
                    .unwrap()
                    .unwrap();
            let mut cmd = String::new();
            conn.read_to_string(&mut cmd).await.unwrap();
            assert_eq!(cmd, action);
            conn.write_all(data.as_bytes()).await.unwrap();
        };
        let (reply, ()) = tokio::join!(send(&app, &key, "/api", Some(&action)), stub);
        assert_eq!(reply.status(), status);
        assert_eq!(value(reply.headers(), "cache-control"), "no-store");
        assert_eq!(
            reply.into_body().collect().await.unwrap().to_bytes(),
            expected
        );
    }
    assert_eq!(events(&app, &key).await, before);
    // Revoke after HTTP authentication but before the privileged write.
    let mut headers = HeaderMap::new();
    headers.insert("cookie", key.parse().unwrap());
    assert!(app.authorize(&headers, false));
    read(send(&app, &key, "/logout", Some("{}")).await).await;
    let cmd = crate::system::request::parse(action.as_bytes()).unwrap();
    let reply = tokio::time::timeout(
        Duration::from_secs(2),
        super::super::rpc(cmd, &app, &headers),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(reply.status(), StatusCode::UNAUTHORIZED);
    let (mut conn, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(conn.read(&mut [0; 1]).await.unwrap(), 0);
}

#[tokio::test]
async fn release_status_is_private_and_never_reuses_another_nodes_reply() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let tmp = Temp::new();
    let app = fixture_in(DOMAIN, &tmp.0);
    let listener = tokio::net::UnixListener::bind(&app.agent_socket).unwrap();
    let action = r#"{"action":"release_status","hop":2}"#;
    assert_eq!(
        send(&app, "", "/api", Some(action)).await.status(),
        StatusCode::UNAUTHORIZED
    );
    let key = cookie(send(&app, "", "/login", Some(&app.admin)).await);
    let before = events(&app, &key).await;
    let valid = r#"{"target":2,"release":{"version":"0.1.6","revision":null,"rollback":"none","previous":null}}"#;
    for (data, status) in [
        (valid.to_owned(), StatusCode::OK),
        ("null".into(), StatusCode::OK),
        (r#"{"error":"invalid"}"#.into(), StatusCode::OK),
        (r#"{"error":"release_busy"}"#.into(), StatusCode::CONFLICT),
        (
            valid.replace("target\":2", "target\":1"),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        ("x".repeat(175), StatusCode::SERVICE_UNAVAILABLE),
        (valid.to_owned(), StatusCode::UNAUTHORIZED),
    ] {
        let agent = async {
            let (mut stream, _) =
                tokio::time::timeout(std::time::Duration::from_secs(2), listener.accept())
                    .await
                    .unwrap()
                    .unwrap();
            let mut cmd = String::new();
            stream.read_to_string(&mut cmd).await.unwrap();
            assert_eq!(cmd, action);
            if status == StatusCode::UNAUTHORIZED {
                assert_eq!(events(&app, &key).await, before);
                read(send(&app, &key, "/logout", Some("{}")).await).await;
            }
            stream.write_all(data.as_bytes()).await.unwrap();
        };
        let (response, ()) = tokio::join!(send(&app, &key, "/api", Some(action)), agent);
        assert_eq!(response.status(), status);
        if status == StatusCode::OK {
            let result = read(response).await;
            assert_eq!(result["target"], 2);
            assert_eq!(result["release"].is_null(), data != valid);
        }
    }
}

#[tokio::test]
async fn only_active_sessions_read_the_log_and_routine_requests_never_append() {
    let tmp = Temp::new();
    let app = fixture_in(DOMAIN, &tmp.0);
    for (path, body) in [
        ("/audit", None),
        ("/api", Some(r#"{"action":"speedtest_chain","hops":2}"#)),
        (
            "/api",
            Some(r#"{"action":"client_platform","id":2,"revision":3,"platform":"openwrt"}"#),
        ),
        ("/sessions", Some("\"others\"")),
        ("/security", Some(r#"{"op":"begin","key":"private"}"#)),
        ("/logout", Some("{}")),
        ("/join", Some("bad")),
    ] {
        assert_eq!(
            send(&app, "", path, body).await.status(),
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        send(&app, "", "/claim", Some("bad")).await.status(),
        StatusCode::GONE
    );
    let file = tmp.0.join("audit.json");
    assert!(!file.exists());
    for _ in 0..8 {
        assert_eq!(
            send(&app, "", "/login", Some("bad")).await.status(),
            StatusCode::UNAUTHORIZED
        );
    }
    let first = cookie(send(&app, "", "/login", Some(&app.admin)).await);
    let invalid = r#"{"action":"client_platform","id":2,"revision":3,"platform":"other"}"#;
    assert_eq!(
        send(&app, &first, "/api", Some(invalid)).await.status(),
        StatusCode::BAD_REQUEST
    );
    let second = cookie(send(&app, "", "/login", Some(&app.admin)).await);
    let invitation = read(send(&app, &first, "/issue", Some("2")).await).await;
    read(send(&app, &first, "/cancel", Some("{}")).await).await;
    let before = fs::metadata(&file).unwrap().ino();
    let sessions = read(send(&app, &first, "/sessions", None).await).await;
    read(send(&app, &first, "/security", None).await).await;
    let report = read(send(&app, &first, "/audit", None).await).await;
    assert_eq!(fs::metadata(&file).unwrap().ino(), before);
    assert_eq!(
        report["entries"][1]["event"],
        json!({"action":"issue_server","number":2})
    );
    let other = sessions[1]["id"].as_str().unwrap();
    let body = json!(other).to_string();
    read(send(&app, &first, "/sessions", Some(&body)).await).await;
    assert_eq!(
        send(&app, &second, "/audit", None).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(&app, &first, "/sessions", Some(&body)).await.status(),
        StatusCode::CONFLICT
    );
    read(send(&app, &first, "/sessions", Some("\"others\"")).await).await;
    assert_eq!(
        events(&app, &first).await,
        [
            "revoke_others ok",
            "revoke denied",
            "revoke ok",
            "cancel_server ok",
            "issue_server ok",
            "login_token ok",
            "login_token ok",
            "login_token denied"
        ]
    );
    read(send(&app, &first, "/logout", Some("{}")).await).await;
    assert_eq!(
        send(&app, &first, "/audit", None).await.status(),
        StatusCode::UNAUTHORIZED
    );
    let saved = fs::read_to_string(&file).unwrap();
    assert!(saved.contains("logout"));
    for secret in [
        app.admin.as_str(),
        "private agent",
        other,
        invitation["code"].as_str().unwrap(),
        first.split_once('=').unwrap().1,
        second.split_once('=').unwrap().1,
    ] {
        assert!(!saved.contains(secret));
    }
}

#[test]
fn queued_switches_and_unavailable_rpc_are_not_reported_as_completed() {
    let switch = Event::request(&Action::Transport { hop: 1, tcp: true }).unwrap();
    assert!(matches!(switch.outcome(StatusCode::OK), Outcome::Unknown));
    assert!(matches!(
        switch.outcome(StatusCode::CONFLICT),
        Outcome::Denied
    ));
    assert!(matches!(
        Event::Pause(1).outcome(StatusCode::SERVICE_UNAVAILABLE),
        Outcome::Unknown
    ));
    assert!(matches!(
        Event::Rate(1).outcome(StatusCode::OK),
        Outcome::Ok
    ));
}

#[tokio::test]
async fn a_busy_writer_does_not_hold_the_session_lock() {
    let dir = Temp::new();
    let app = fixture_in(DOMAIN, &dir.0);
    let lock = app.audit.lock().await;
    let login = send(&app, "", "/login", Some(&app.admin));
    tokio::pin!(login);
    tokio::select! {
        biased;
        _ = &mut login => panic!("expected a pending audit write"),
        _ = tokio::task::yield_now() => {}
    }
    assert!(app.access.try_lock().is_ok());
    drop(lock);
    let (first, second) = tokio::join!(login, send(&app, "", "/login", Some(&app.admin)));
    assert_eq!(second.status(), StatusCode::OK);
    let session = cookie(first);
    assert_eq!(events(&app, &session).await.len(), 2);
    assert_eq!(Audit::open(&dir.0).entries.len(), 2);

    let lock = app.audit.lock().await;
    let pending = send(&app, &session, "/audit", None);
    tokio::pin!(pending);
    tokio::select! {
        biased;
        _ = &mut pending => panic!("expected a pending audit read"),
        _ = tokio::task::yield_now() => {}
    }
    let mut h = HeaderMap::new();
    h.insert("cookie", session.parse().unwrap());
    assert!(app.authorize(&h, true));
    drop(lock);
    assert_eq!(pending.await.status(), StatusCode::UNAUTHORIZED);
}

async fn post(app: &State, key: &str, path: &str, body: Value) -> Reply {
    send(app, key, path, Some(&body.to_string())).await
}

async fn enroll(app: &State, key: &str) -> totp_rs::Totp {
    use totp_rs::{Builder, Secret};
    let cmd = json!({"op":"begin","key":app.admin.as_str()});
    let setup = read(post(app, key, "/security", cmd).await).await;
    let seed = setup["uri"]
        .as_str()
        .unwrap()
        .split_once("?secret=")
        .unwrap()
        .1
        .split('&')
        .next()
        .unwrap();
    let otp = Builder::new()
        .with_secret(Secret::try_from_base32(seed).unwrap())
        .build()
        .unwrap();
    let code = otp.generate(now()).to_string();
    let cmd = json!({"op":"confirm","code":code});
    read(post(app, key, "/security", cmd).await).await;
    let report = read(send(app, key, "/audit", None).await).await.to_string();
    assert!(!report.contains(seed) && !report.contains("otpauth"));
    otp
}

#[tokio::test]
async fn totp_prompt_is_not_a_failed_attempt_and_codes_are_never_logged() {
    let tmp = Temp::new();
    let app = fixture_in(DOMAIN, &tmp.0);
    let session = cookie(send(&app, "", "/login", Some(&app.admin)).await);
    let otp = enroll(&app, &session).await;
    assert_eq!(
        send(&app, "", "/login", Some(&app.admin)).await.status(),
        StatusCode::FORBIDDEN
    );
    let invalid = format!("{}\ninvalid", app.admin.as_str());
    assert_eq!(
        send(&app, "", "/login", Some(&invalid)).await.status(),
        StatusCode::FORBIDDEN
    );
    let code = otp.generate(now() + 30).to_string();
    let cmd = json!({"op":"disable","code":code,"key":app.admin.as_str()});
    read(post(&app, &session, "/security", cmd).await).await;
    let fresh = enroll(&app, &session).await;
    let login = format!("{}\n{}", app.admin.as_str(), fresh.generate(now() + 30));
    let active = cookie(send(&app, "", "/login", Some(&login)).await);
    assert_eq!(
        events(&app, &active).await,
        [
            "login_totp ok",
            "enable_totp ok",
            "begin_totp ok",
            "disable_totp ok",
            "login_totp denied",
            "enable_totp ok",
            "begin_totp ok",
            "login_token ok"
        ]
    );
}

#[cfg(feature = "panel-passkeys-tests")]
#[tokio::test]
async fn registration_login_removal_and_passkey_plus_totp_are_distinct() {
    use webauthn_authenticator_rs::{softpasskey::SoftPasskey, WebauthnAuthenticator};
    use webauthn_rs::prelude::Url;
    let tmp = Temp::new();
    let app = fixture_in(DOMAIN, &tmp.0);
    let session = cookie(send(&app, "", "/login", Some(&app.admin)).await);
    let origin = Url::parse(&format!("https://{DOMAIN}")).unwrap();
    let mut current = session;
    for two_factors in [false, true] {
        let mut device = SoftPasskey::new(true);
        let cmd = json!({"op":"add","key":app.admin.as_str(),"name":"private device"});
        let challenge = read(post(&app, &current, "/passkeys", cmd).await).await;
        let answer = device
            .do_registration(
                origin.clone(),
                serde_json::from_value(challenge.clone()).unwrap(),
            )
            .unwrap();
        let cmd = json!({"ticket":challenge["ticket"],"credential":answer});
        let list = read(post(&app, &current, "/passkeys/finish", cmd).await).await;
        let code = if two_factors {
            enroll(&app, &current)
                .await
                .generate(now() + 30)
                .to_string()
        } else {
            String::new()
        };
        let challenge = read(post(&app, "", "/passkeys", json!({"op":"login"})).await).await;
        let signed = device
            .do_authentication(
                origin.clone(),
                serde_json::from_value(challenge.clone()).unwrap(),
            )
            .unwrap();
        let payload = json!({"ticket":challenge["ticket"],"credential":signed,"code":code});
        current = cookie(post(&app, "", "/passkeys/signin", payload).await);
        if !two_factors {
            let cmd = json!({"op":"remove","id":list["entries"][0]["id"],"key":app.admin.as_str()});
            read(post(&app, &current, "/passkeys", cmd).await).await;
        }
    }
    assert_eq!(
        events(&app, &current).await,
        [
            "login_passkey_totp ok",
            "enable_totp ok",
            "begin_totp ok",
            "add_passkey ok",
            "begin_passkey ok",
            "remove_passkey ok",
            "login_passkey ok",
            "add_passkey ok",
            "begin_passkey ok",
            "login_token ok"
        ]
    );
    let saved = fs::read_to_string(tmp.0.join("audit.json")).unwrap();
    for private in [
        "private device",
        "credential",
        "ticket",
        "secret",
        "user-agent",
    ] {
        assert!(!saved.contains(private));
    }
}
