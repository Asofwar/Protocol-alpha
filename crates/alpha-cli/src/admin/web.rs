//! Loopback-only HTTP gateway. Runs without root or permission to read node
//! state. In domain mode only the configured HTTPS origin can sign in.
use std::{
    convert::Infallible,
    fs,
    io::Write,
    net::Ipv4Addr,
    path::Path,
    process::{Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use base64::{engine::general_purpose::STANDARD, Engine};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    body::Body, header, http::HeaderValue, server::conn::http1, service::service_fn, HeaderMap,
    Method, Request, Response, StatusCode,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UnixStream},
    sync::Semaphore,
    time::timeout,
};
use zeroize::Zeroizing;

use super::{
    agent::Changed,
    node, random_token,
    request::{self, Request as Action},
    Result, PORT, SOCKET,
};

type Reply = Response<Full<Bytes>>;
const SESSION: u64 = 8 * 60 * 60;
const JSON: &str = "application/json";

#[path = "web/access.rs"]
mod access;
#[path = "web/audit.rs"]
mod audit;
use audit::{Audit, Event};

#[path = "web/visitors.rs"]
mod visitors;

#[cfg(feature = "panel-passkeys")]
#[path = "web/key_request.rs"]
mod key_request;

/// Connections from Caddy or SSH at a time. Far more than visitors without a
/// session may keep busy, so that the operator always gets through.
const CONNECTIONS: usize = 512;

struct State {
    agent_socket: std::path::PathBuf,
    admin: Zeroizing<String>,
    metrics: Zeroizing<String>,
    domain: String,
    codes: Mutex<super::delivery::Codes>,
    delivery: Mutex<super::delivery::Delivery>,
    access: Mutex<access::Access>,
    audit: Arc<tokio::sync::Mutex<Audit>>,
    visitors: visitors::Visitors,
}

fn eq(a: &str, b: &str) -> bool {
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn value<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
}

impl State {
    // Only the static, unauthenticated landing page can be opened from a
    // cross-site messenger. It cannot issue a profile with a GET request.
    fn invite_page(&self, headers: &HeaderMap) -> bool {
        !self.domain.is_empty()
            && value(headers, "host").eq_ignore_ascii_case(&self.domain)
            && value(headers, "x-forwarded-proto") == "https"
    }

    fn trusted(&self, h: &HeaderMap, write: bool) -> bool {
        let host = value(h, "host");
        let origin = value(h, "origin");
        let local = self.domain.is_empty();
        if local {
            // SSH clients may forward the panel to another local port.
            if !host.split_once(':').is_some_and(|(name, port)| {
                matches!(name, "127.0.0.1" | "localhost")
                    && port
                        .parse::<u16>()
                        .is_ok_and(|p| p > 0 && p.to_string() == port)
            }) {
                return false;
            }
        } else if !host.eq_ignore_ascii_case(&self.domain)
            || value(h, "x-forwarded-proto") != "https"
        {
            return false;
        }
        let scheme = if local { "http" } else { "https" };
        (!write && origin.is_empty() || origin == format!("{scheme}://{host}"))
            && value(h, "sec-fetch-site") != "cross-site"
    }

    fn cookie(&self) -> &'static str {
        if self.domain.is_empty() {
            "alpha_local"
        } else {
            "__Host-alpha"
        }
    }
    fn set_cookie(&self, id: &str, ttl: u64, body: impl Into<Bytes>) -> Reply {
        let suffix = if self.domain.is_empty() {
            ""
        } else {
            "; Secure"
        };
        let cookie = Zeroizing::new(format!(
            "{}={id}; Path=/; HttpOnly; SameSite=Strict; Max-Age={ttl}{suffix}",
            self.cookie()
        ));
        let Ok(mut header) = HeaderValue::from_str(&cookie) else {
            return fail(StatusCode::INTERNAL_SERVER_ERROR, "cookie");
        };
        header.set_sensitive(true);
        let mut reply = respond(StatusCode::OK, JSON, body);
        reply.headers_mut().insert(header::SET_COOKIE, header);
        reply
    }
}

fn respond(status: StatusCode, kind: &'static str, body: impl Into<Bytes>) -> Reply {
    let mut reply = Response::new(Full::new(body.into()));
    *reply.status_mut() = status;
    for (k,v) in [
        ("content-type",kind), ("cache-control","no-store"), ("referrer-policy","no-referrer"),
        ("x-content-type-options","nosniff"),("x-frame-options","DENY"),
        ("permissions-policy","camera=(), microphone=(), geolocation=()"),
        ("content-security-policy","default-src 'none'; script-src 'self'; style-src 'self'; manifest-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"),
    ] {reply.headers_mut().insert(k,HeaderValue::from_static(v));}
    reply
}

fn fail(status: StatusCode, reason: &str) -> Reply {
    respond(
        status,
        JSON,
        serde_json::json!({"error":reason}).to_string(),
    )
}

// Transfer the one-time profile on stdin, never via a command line, a
// public QR service or a file. A missing encoder must not lose the TOML.
fn qr(profile: &str) -> Option<Zeroizing<String>> {
    let mut child = Command::new("qrencode")
        .args(["-l", "L", "-t", "PNG", "-s", "5", "-m", "4", "-o", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let written = child.stdin.take()?.write_all(profile.as_bytes());
    let output = child.wait_with_output().ok()?;
    written.ok()?;
    let png = Zeroizing::new(output.stdout);
    if !output.status.success() || !png.starts_with(b"\x89PNG") {
        return None;
    }
    Some(Zeroizing::new(STANDARD.encode(png.as_slice())))
}

async fn rpc(action: Action, app: &State, headers: &HeaderMap) -> Result<Reply> {
    let mut socket = UnixStream::connect(&app.agent_socket).await?;
    if matches!(action, Action::ApplyPrepared { .. }) && !app.authorize(headers, false) {
        return Ok(fail(StatusCode::UNAUTHORIZED, "login"));
    }
    socket.write_all(&serde_json::to_vec(&action)?).await?;
    socket.shutdown().await?;
    let mut bytes = Zeroizing::new(Vec::new());
    let limit = match action {
        Action::ReleaseStatus { .. } => request::RELEASE_LIMIT,
        Action::ApplyPrepared { .. } => 32,
        _ => 524288,
    };
    socket
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .await?;
    if bytes.is_empty() || bytes.len() > limit {
        return Err("invalid reply".into());
    }
    if matches!(action, Action::ApplyPrepared { .. }) {
        return Ok(match bytes.as_slice() {
            br#"{"queued":true}"# => respond(StatusCode::ACCEPTED, JSON, Bytes::from_owner(bytes)),
            br#"{"error":"prepared_changed"}"# => fail(StatusCode::CONFLICT, "prepared_changed"),
            _ => fail(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
        });
    }
    if let Action::ReleaseStatus { hop } = action {
        return Ok(match bytes.as_slice() {
            br#"{"error":"release_busy"}"# => fail(StatusCode::CONFLICT, "release_busy"),
            // An older local agent also has no data for this operation.
            b"null" | br#"{"error":"invalid"}"# => respond(
                StatusCode::OK,
                JSON,
                serde_json::json!({"target": hop, "release": null}).to_string(),
            ),
            _ => {
                request::release_reply(&bytes, hop).ok_or("invalid release reply")?;
                respond(StatusCode::OK, JSON, Bytes::from_owner(bytes))
            }
        });
    }
    if bytes.starts_with(b"{\"error\":") {
        return Ok(respond(
            StatusCode::CONFLICT,
            JSON,
            Bytes::from_owner(bytes),
        ));
    }
    match action {
        Action::TakeInvite { .. } => Ok(respond(
            StatusCode::OK,
            "text/plain; charset=utf-8",
            Bytes::from_owner(bytes),
        )),
        Action::Metrics {} => Ok(respond(
            StatusCode::OK,
            "text/plain; version=0.0.4; charset=utf-8",
            serde_json::from_slice::<String>(&bytes)?,
        )),
        Action::Snapshot {}
        | Action::History { .. }
        | Action::Speedtest { .. }
        | Action::SpeedtestChain { .. }
        | Action::Transport { .. }
        | Action::SelectExit { .. }
        | Action::LabelNode { .. } => Ok(respond(StatusCode::OK, JSON, Bytes::from_owner(bytes))),
        _ => {
            let mut reply: Changed = serde_json::from_slice(&bytes)?;
            if matches!(action, Action::Offer { enable: true, .. }) {
                let mut codes = app.codes.lock().map_err(|_| "code storage")?;
                let token = codes
                    .issue(reply.id, reply.revision, Instant::now())
                    .ok_or("code rejected")?;
                let result = Zeroizing::new(format!(
                    "{{\"id\":{},\"revision\":{},\"code\":\"{}\",\"ttl\":{}}}",
                    reply.id,
                    reply.revision,
                    token.as_str(),
                    super::delivery::LIFETIME.as_secs()
                ));
                return Ok(respond(StatusCode::OK, JSON, Bytes::from_owner(result)));
            }
            if matches!(
                action,
                Action::Delete { .. }
                    | Action::Reissue { .. }
                    | Action::Access { enabled: false, .. }
                    | Action::Offer { enable: false, .. }
            ) {
                app.codes
                    .lock()
                    .map_err(|_| "code storage")?
                    .invalidate(reply.id, reply.revision);
            }
            if matches!(action, Action::Claim { .. }) {
                let profile = reply.profile.ok_or("missing profile")?;
                return Ok(respond(
                    StatusCode::OK,
                    "application/toml",
                    Bytes::from_owner(Zeroizing::new(profile.as_bytes().to_vec())),
                ));
            }
            if reply.profile.is_some() {
                reply = tokio::task::spawn_blocking(move || {
                    reply.qr = reply.profile.as_deref().and_then(|p| qr(p));
                    reply
                })
                .await?;
            }
            Ok(respond(
                StatusCode::OK,
                JSON,
                Bytes::from_owner(Zeroizing::new(serde_json::to_vec(&reply)?)),
            ))
        }
    }
}

async fn route<B: Body<Data = Bytes>>(req: Request<B>, app: &State) -> Reply
where
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let (head, stream) = req.into_parts();
    let h = &head.headers;
    let write = head.method == Method::POST;
    let path = head.uri.path();
    if head.method == Method::GET
        && path == "/invite"
        && head.uri.query().is_none()
        && app.invite_page(h)
    {
        return respond(
            StatusCode::OK,
            "text/html; charset=utf-8",
            include_str!("web/invite.html"),
        );
    }
    if !app.trusted(h, write) || head.uri.query().is_some() {
        return fail(StatusCode::FORBIDDEN, "origin");
    }
    let auth = || fail(StatusCode::UNAUTHORIZED, "login");
    let invalid = || fail(StatusCode::BAD_REQUEST, "invalid");
    let asset = |kind, contents: &'static str| respond(StatusCode::OK, kind, contents);
    // Decide before the body arrives. A visitor without a session may send
    // one only where they sign in or redeem a code, and only a few at a time.
    let admit = || {
        if app.authorize(h, false) {
            return Ok(None);
        }
        if !matches!(
            path,
            "/login" | "/join" | "/claim" | "/passkeys" | "/passkeys/signin"
        ) {
            return Err(auth());
        }
        match app.visitors.enter(visitors::visitor(h)) {
            Some(slot) => Ok(Some(slot)),
            None => Err(fail(StatusCode::TOO_MANY_REQUESTS, "busy")),
        }
    };
    let action = match (&head.method, path) {
        (&Method::GET, "/") => {
            return asset("text/html; charset=utf-8", include_str!("web/index.html"))
        }
        (&Method::GET, "/style.css") => {
            return asset("text/css; charset=utf-8", include_str!("web/style.css"))
        }
        (&Method::GET, "/topology.mjs") => {
            return asset(
                "text/javascript; charset=utf-8",
                include_str!("web/topology.mjs"),
            )
        }
        (&Method::GET, "/invite.mjs") => {
            return asset(
                "text/javascript; charset=utf-8",
                include_str!("web/invite.mjs"),
            )
        }
        (&Method::GET, "/limits.mjs") => {
            return asset(
                "text/javascript; charset=utf-8",
                include_str!("web/limits.mjs"),
            )
        }
        (&Method::GET, "/history.mjs") => {
            return asset(
                "text/javascript; charset=utf-8",
                include_str!("web/history.mjs"),
            )
        }
        (&Method::GET, "/model.mjs") => {
            return asset(
                "text/javascript; charset=utf-8",
                include_str!("web/model.mjs"),
            )
        }
        (&Method::GET, "/app.js") => {
            return asset("text/javascript; charset=utf-8", include_str!("web/app.js"))
        }
        (&Method::GET, "/manifest.webmanifest") => {
            return asset(
                "application/manifest+json",
                include_str!("web/manifest.webmanifest"),
            )
        }
        (&Method::GET, "/audit.mjs") => {
            return asset(
                "text/javascript; charset=utf-8",
                include_str!("web/audit.mjs"),
            )
        }
        (&Method::GET, "/keys.mjs") => {
            return asset(
                "text/javascript; charset=utf-8",
                include_str!("web/keys.mjs"),
            )
        }
        (&Method::GET, "/passkeys.mjs") => {
            return asset(
                "text/javascript; charset=utf-8",
                include_str!("web/passkeys.mjs"),
            )
        }
        (&Method::GET, "/security.mjs") => {
            return asset(
                "text/javascript; charset=utf-8",
                include_str!("web/security.mjs"),
            )
        }
        (&Method::GET, "/access.mjs") => {
            return asset(
                "text/javascript; charset=utf-8",
                include_str!("web/access.mjs"),
            )
        }
        (&Method::GET, "/install.mjs") => {
            return asset(
                "text/javascript; charset=utf-8",
                include_str!("web/install.mjs"),
            )
        }
        (&Method::GET, "/icon-192.png") => {
            return respond(
                StatusCode::OK,
                "image/png",
                Bytes::from_static(include_bytes!("web/icon-192.png")),
            )
        }
        (&Method::GET, "/icon-512.png") => {
            return respond(
                StatusCode::OK,
                "image/png",
                Bytes::from_static(include_bytes!(
                    "../../../../apps/desktop/icons/protocol-alpha.png"
                )),
            )
        }
        (&Method::GET, "/icon.svg") => {
            return asset(
                "image/svg+xml",
                include_str!("../../../../apps/desktop/icons/protocol-alpha.svg"),
            )
        }
        (&Method::GET, "/metrics") => {
            if !value(h, "authorization")
                .strip_prefix("Bearer ")
                .is_some_and(|v| eq(v, &app.metrics))
            {
                return auth();
            }
            Action::Metrics {}
        }
        #[cfg(feature = "panel-passkeys")]
        (&Method::GET, "/methods" | "/passkeys") => return app.keys(h, path, None),
        #[cfg(feature = "panel-passkeys")]
        (&Method::POST, "/passkeys" | "/passkeys/finish" | "/passkeys/signin") => {
            if app.domain.is_empty() || value(h, "content-type").split(';').next() != Some(JSON) {
                return invalid();
            }
            let slot = match admit() {
                Ok(slot) => slot,
                Err(refusal) => return refusal,
            };
            let limit = if path == "/passkeys" {
                request::LIMIT
            } else {
                key_request::PROOF_LIMIT
            };
            let Ok(Ok(body)) = timeout(
                Duration::from_secs(5),
                Limited::new(stream, limit).collect(),
            )
            .await
            else {
                return fail(StatusCode::PAYLOAD_TOO_LARGE, "invalid");
            };
            drop(slot);
            return app.keys(h, path, Some(&body.to_bytes()));
        }
        (&Method::GET, "/audit") => {
            if !app.authorize(h, false) {
                return auth();
            }
            return app.audit_report(h).await;
        }
        (&Method::GET, "/security") => return app.security(h, None),
        (&Method::GET, "/sessions") => return app.sessions(h, None),
        (&Method::GET, "/api") if app.authorize(h, false) => Action::Snapshot {},
        (&Method::GET, "/api") => return auth(),
        (
            &Method::POST,
            "/login" | "/security" | "/sessions" | "/api" | "/logout" | "/issue" | "/cancel"
            | "/join" | "/claim",
        ) => {
            let login = path == "/login";
            let claim = path == "/claim";
            if claim && app.domain.is_empty() {
                return invalid();
            }
            let join = path == "/join";
            let kind = if login || join || claim {
                "text/plain"
            } else {
                JSON
            };
            if value(h, "content-type").split(';').next() != Some(kind) {
                return invalid();
            }
            let (issue, cancel) = (path == "/issue", path == "/cancel");
            if path == "/logout" {
                if !app.authorize(h, true) {
                    return auth();
                }
                return Event::Logout.mark(app.set_cookie("", 0, "{}"));
            }
            let slot = match admit() {
                Ok(slot) => slot,
                Err(refusal) => return refusal,
            };
            let Ok(Ok(body)) = timeout(
                Duration::from_secs(5),
                Limited::new(stream, request::LIMIT).collect(),
            )
            .await
            else {
                return fail(StatusCode::PAYLOAD_TOO_LARGE, "invalid");
            };
            drop(slot);
            let bytes = body.to_bytes();
            if path == "/security" {
                let Some(change) = request::security(&bytes) else {
                    return invalid();
                };
                let event = match change {
                    request::Security::Begin { .. } => Event::BeginTotp,
                    request::Security::Confirm { .. } => Event::EnableTotp,
                    request::Security::Disable { .. } => Event::DisableTotp,
                };
                return event.mark(app.security(h, Some(change)));
            }
            if path == "/sessions" {
                let Some(target) = request::session_target(&bytes) else {
                    return invalid();
                };
                let event = if target == "others" {
                    Event::RevokeOthers
                } else {
                    Event::Revoke
                };
                return event.mark(app.sessions(h, Some(target)));
            }
            if !login && !join && !claim && !app.authorize(h, false) {
                return auth();
            }
            if issue || cancel {
                let Ok(mut delivery) = app.delivery.lock() else {
                    return fail(StatusCode::SERVICE_UNAVAILABLE, "unavailable");
                };
                if cancel {
                    delivery.cancel();
                    return Event::CancelServer.mark(respond(StatusCode::OK, JSON, "{}"));
                }
                let Some(hop) = request::delivery_hop(&bytes) else {
                    return invalid();
                };
                let token = delivery.issue(Instant::now(), hop);
                let result = Zeroizing::new(format!(
                    "{{\"code\":\"{}\",\"ttl\":{}}}",
                    token.as_str(),
                    super::delivery::LIFETIME.as_secs()
                ));
                return Event::IssueServer(hop).mark(respond(
                    StatusCode::OK,
                    JSON,
                    Bytes::from_owner(result),
                ));
            }
            if login {
                return app.sign_in(h, std::str::from_utf8(&bytes).unwrap_or_default());
            }
            if claim {
                let Some((id, grant)) = app
                    .codes
                    .lock()
                    .ok()
                    .and_then(|mut v| v.claim(&bytes, Instant::now()))
                else {
                    return fail(StatusCode::GONE, "invite");
                };
                Action::Claim { id, grant }
            } else if join {
                let Some(hop) = app
                    .delivery
                    .lock()
                    .ok()
                    .and_then(|mut v| v.claim(&bytes, Instant::now()))
                else {
                    return auth();
                };
                Action::TakeInvite { hop }
            } else {
                match request::parse(&bytes) {
                    None
                    | Some(
                        Action::Snapshot {}
                        | Action::Metrics {}
                        | Action::TakeInvite { .. }
                        | Action::Claim { .. },
                    ) => return invalid(),
                    Some(Action::Offer { .. }) if app.domain.is_empty() => return invalid(),
                    Some(cmd) => cmd,
                }
            }
        }
        _ => return fail(StatusCode::NOT_FOUND, "unknown"),
    };
    let event = Event::request(&action);
    let release = matches!(action, Action::ReleaseStatus { .. });
    let budget = Duration::from_secs(if release { 10 } else { 45 });
    let reply = match timeout(budget, rpc(action, app, h)).await {
        _ if release && !app.authorize(h, false) => return auth(),
        Ok(Ok(reply)) => reply,
        _ => fail(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
    };
    match event {
        Some(event) => event.mark(reply),
        None => reply,
    }
}

impl State {
    /// Answers a request and records what it did. On a domain the browser is
    /// told to use only HTTPS from now on: an old `http://` link must not let
    /// anyone on the way show a login page of their own.
    async fn answer<B: Body<Data = Bytes>>(&self, req: Request<B>) -> Reply
    where
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let mut reply = self.audit_reply(route(req, self).await).await;
        if !self.domain.is_empty() {
            reply.headers_mut().insert(
                header::STRICT_TRANSPORT_SECURITY,
                HeaderValue::from_static("max-age=31536000"),
            );
        }
        reply
    }
}

fn require_absent(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => Err("unsupported panel credentials".into()),
    }
}

pub(super) async fn serve() -> Result<()> {
    let dir = std::path::PathBuf::from(
        std::env::var_os("STATE_DIRECTORY").ok_or("systemd state directory required")?,
    );
    if !dir.is_absolute() || !dir.is_dir() {
        return Err("invalid panel state directory".into());
    }
    let cred = std::env::var_os("CREDENTIALS_DIRECTORY").ok_or("systemd credentials required")?;
    let read = |name: &str| fs::read_to_string(Path::new(&cred).join(name));
    let domain = read("domain")?;
    let access = access::Access::open(&dir, &domain)?;
    let app = Arc::new(State {
        agent_socket: SOCKET.into(),
        admin: Zeroizing::new(read("admin")?),
        metrics: Zeroizing::new(read("metrics")?),
        domain,
        delivery: Mutex::default(),
        codes: Mutex::default(),
        access: Mutex::new(access),
        audit: Arc::new(tokio::sync::Mutex::new(Audit::open(&dir))),
        visitors: visitors::Visitors::default(),
    });
    if app.admin.len() != 43 || app.metrics.len() != 43 || !node::valid_address(&app.domain) {
        return Err("invalid credentials".into());
    }
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, PORT)).await?;
    let limit = Arc::new(Semaphore::new(CONNECTIONS));
    loop {
        let permit = limit.clone().acquire_owned().await?;
        let (stream, _) = listener.accept().await?;
        let app = app.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let service = service_fn(move |req| {
                let app = app.clone();
                async move { Ok::<_, Infallible>(app.answer(req).await) }
            });
            let mut http = http1::Builder::new();
            http.max_buf_size(16384)
                .max_headers(48)
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(8));
            let _ = timeout(
                Duration::from_secs(90),
                http.serve_connection(TokioIo::new(stream), service),
            )
            .await;
        });
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn fixture(domain: &str) -> State {
        fixture_in(domain, &crate::system::tests::Temp::new().0)
    }

    pub(super) fn fixture_in(domain: &str, dir: &Path) -> State {
        State {
            agent_socket: dir.join("control.sock"),
            admin: random_token(),
            metrics: random_token(),
            domain: domain.into(),
            delivery: Mutex::default(),
            codes: Mutex::default(),
            access: Mutex::new(access::Access::open(dir, domain).unwrap()),
            audit: Arc::new(tokio::sync::Mutex::new(Audit::open(dir))),
            visitors: visitors::Visitors::default(),
        }
    }

    #[test]
    fn unsupported_credentials_block_startup_even_if_unreadable() {
        let dir = crate::system::tests::Temp::new();
        let file = dir.0.join("future.json");
        require_absent(&file).unwrap();
        fs::write(&file, b"").unwrap();
        assert!(require_absent(&file).is_err());
        fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink(dir.0.join("missing"), &file).unwrap();
        assert!(require_absent(&file).is_err());
    }

    #[test]
    fn origin_must_match_host_and_tls_mode() {
        let mut headers = HeaderMap::new();
        let app = fixture("");
        headers.insert("host", HeaderValue::from_static("127.0.0.1:8787"));
        assert!(app.trusted(&headers, false));
        assert!(!app.trusted(&headers, true));
        headers.insert(
            "origin",
            HeaderValue::from_static("https://foreign.example"),
        );
        assert!(!app.trusted(&headers, true));
        headers.insert("origin", HeaderValue::from_static("http://127.0.0.1:8787"));
        assert!(app.trusted(&headers, true));
        headers.insert("host", HeaderValue::from_static("127.0.0.1:18787"));
        assert!(!app.trusted(&headers, true));
        headers.insert("origin", HeaderValue::from_static("http://127.0.0.1:18787"));
        assert!(app.trusted(&headers, true));
        headers.insert("host", HeaderValue::from_static("localhost.invalid:18787"));
        assert!(!app.trusted(&headers, false));
        let prod = fixture("admin.example.org");
        assert!(!prod.trusted(&headers, true));
        headers.insert("host", HeaderValue::from_static("admin.example.org"));
        headers.insert(
            "origin",
            HeaderValue::from_static("https://admin.example.org"),
        );
        assert!(!prod.trusted(&headers, true));
        headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        assert!(prod.trusted(&headers, true));
        // A panel on its own port. The site on 443 is another origin.
        let moved = fixture("admin.example.org:8443");
        assert!(!moved.trusted(&headers, false) && !moved.trusted(&headers, true));
        headers.insert("host", HeaderValue::from_static("admin.example.org:8443"));
        assert!(!moved.trusted(&headers, true) && !prod.trusted(&headers, true));
        headers.insert(
            "origin",
            HeaderValue::from_static("https://admin.example.org:8443"),
        );
        assert!(moved.trusted(&headers, true) && !prod.trusted(&headers, true));
    }

    #[test]
    fn messenger_may_open_only_the_public_tls_page() {
        let h = &mut HeaderMap::new();
        h.insert("host", HeaderValue::from_static("alpha.example"));
        h.insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
        let app = fixture("alpha.example");
        assert!(!app.invite_page(h));
        h.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        assert!(app.invite_page(h));
        assert!(!app.trusted(h, false) && !app.trusted(h, true));
        assert!(!fixture("").invite_page(h));
        assert!(!fixture("other.example").invite_page(h));
    }

    /// A request whose body never arrives, as from a deliberately slow client.
    struct Stalled;

    impl Body for Stalled {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<std::result::Result<hyper::body::Frame<Bytes>, Infallible>>>
        {
            std::task::Poll::Pending
        }
    }

    fn stalled(path: &str, from: &str) -> Request<Stalled> {
        let kind = if matches!(path, "/login" | "/join" | "/claim") {
            "text/plain"
        } else {
            JSON
        };
        Request::post(path)
            .header("host", "panel.example.org")
            .header("origin", "https://panel.example.org")
            .header("x-forwarded-proto", "https")
            .header("x-forwarded-for", from)
            .header("content-type", kind)
            .body(Stalled)
            .unwrap()
    }

    /// The status of an answer that is ready without waiting for the body.
    fn at_once(reply: impl std::future::Future<Output = Reply>) -> Option<StatusCode> {
        use std::task::{Context, Poll, Waker};
        match std::pin::pin!(reply).poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(reply) => Some(reply.status()),
            Poll::Pending => None,
        }
    }

    #[tokio::test]
    async fn requests_without_a_session_are_refused_before_their_body() {
        let app = fixture("panel.example.org");
        for path in [
            "/api",
            "/issue",
            "/cancel",
            "/security",
            "/sessions",
            "/logout",
        ] {
            assert_eq!(
                at_once(app.answer(stalled(path, "192.0.2.1"))),
                Some(StatusCode::UNAUTHORIZED),
                "{path}"
            );
        }
        assert_eq!(
            at_once(app.answer(stalled("/nothing", "192.0.2.1"))),
            Some(StatusCode::NOT_FOUND)
        );
    }

    #[tokio::test]
    async fn one_visitor_holds_only_a_few_unfinished_requests() {
        let app = fixture("panel.example.org");
        let mut waiting: Vec<_> = ["/login", "/join", "/claim", "/login"]
            .into_iter()
            .map(|path| Box::pin(app.answer(stalled(path, "2001:db8:0:7::1"))))
            .collect();
        for reply in &mut waiting {
            assert_eq!(at_once(reply.as_mut()), None);
        }
        // Another address of the same customer network does not help.
        assert_eq!(
            at_once(app.answer(stalled("/login", "2001:db8:0:7::2"))),
            Some(StatusCode::TOO_MANY_REQUESTS)
        );
        assert_eq!(
            at_once(app.answer(stalled("/login", "2001:db8:0:8::1"))),
            None
        );
        // Caddy puts the address it saw last.
        assert_eq!(
            at_once(app.answer(stalled("/login", "192.0.2.9, 2001:db8:0:7::3"))),
            Some(StatusCode::TOO_MANY_REQUESTS)
        );
        waiting.pop();
        assert_eq!(
            at_once(app.answer(stalled("/login", "2001:db8:0:7::2"))),
            None
        );
    }

    #[tokio::test]
    async fn a_domain_is_remembered_as_https_only() {
        let page = |host: &str| {
            Request::get("/")
                .header("host", host)
                .header("x-forwarded-proto", "https")
                .body(Full::new(Bytes::new()))
                .unwrap()
        };
        let reply = fixture("panel.example.org")
            .answer(page("panel.example.org"))
            .await;
        assert_eq!(reply.status(), StatusCode::OK);
        assert_eq!(
            value(reply.headers(), "strict-transport-security"),
            "max-age=31536000"
        );
        // Over SSH the panel is plain HTTP on localhost, shared by other services.
        let reply = fixture("").answer(page("127.0.0.1:8787")).await;
        assert_eq!(reply.status(), StatusCode::OK);
        assert!(!reply.headers().contains_key("strict-transport-security"));
    }

    #[test]
    fn separate_credentials_cookie_and_logout() {
        let app = fixture("admin.example.org");
        assert_eq!(
            app.sign_in(&HeaderMap::new(), &app.metrics).status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            app.sign_in(&HeaderMap::new(), "").status(),
            StatusCode::UNAUTHORIZED
        );
        let response = app.sign_in(&HeaderMap::new(), &app.admin);
        let cookie = value(response.headers(), "set-cookie");
        assert!(
            cookie.contains("HttpOnly")
                && cookie.contains("SameSite=Strict")
                && cookie.contains("Secure")
        );
        let mut h = HeaderMap::new();
        assert!(!app.authorize(&h, false));
        h.insert(
            "cookie",
            HeaderValue::from_str(cookie.split(';').next().unwrap()).unwrap(),
        );
        assert!(app.authorize(&h, false));
        assert!(app.authorize(&h, true));
        assert!(!app.authorize(&h, false));
    }
}
