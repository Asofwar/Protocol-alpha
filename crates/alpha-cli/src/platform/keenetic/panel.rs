//! Bounded HTTP/1 control plane for the router. A direct LAN listener is
//! only available with TLS. A plain listener is local to the SSH endpoint.

mod auth;
mod change;
mod request;

use std::{
    convert::Infallible,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use http_body_util::Full;
use hyper::{
    body::Incoming, server::conn::http1, service::service_fn, Method, Request, Response, StatusCode,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::{json, Value};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    sync::{Mutex, Semaphore},
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

use super::{
    store::{check_private, Source},
    supervisor::Service,
    Result,
};

#[derive(Debug, clap::Args)]
pub(crate) struct Options {
    /// Publish the PID for the Entware init script after successful startup.
    #[arg(long)]
    managed: bool,
    /// Bind a specific loopback or private address.
    #[arg(long, default_value = "127.0.0.1:9473")]
    listen: SocketAddr,
    /// PEM certificate chain for direct HTTPS.
    #[arg(long, requires = "key")]
    cert: Option<PathBuf>,
    /// Private key in a file readable only by the service owner.
    #[arg(long, requires = "cert")]
    key: Option<PathBuf>,
    /// Exact DNS name used in the browser (no scheme or port).
    #[arg(long, requires = "cert")]
    domain: Option<String>,
}

impl Options {
    fn listener(&self) -> Result<(String, Option<TlsAcceptor>)> {
        let ip = self.listen.ip();
        let private = match ip {
            std::net::IpAddr::V4(a) => a.is_private(),
            std::net::IpAddr::V6(a) => a.is_unique_local(),
        };
        if self.listen.port() == 0 || (!ip.is_loopback() && !private) {
            return Err("choose a specific loopback or private IP and a nonzero port".into());
        }
        let tls = match (&self.cert, &self.key) {
            (Some(cert), Some(key)) => {
                check_private(key, false)?;
                Some(TlsAcceptor::from(
                    alpha_cli::transport::https::server_tls_config(cert, key)?,
                ))
            }
            (None, None) if ip.is_loopback() && self.domain.is_none() => None,
            _ => return Err("direct panel access requires --cert and --key".into()),
        };
        let mut host = if let Some(domain) = &self.domain {
            let endpoint = alpha_cli::config::HttpsEndpoint::try_from(domain.clone())?;
            if domain.contains(':') || domain.contains('[') || endpoint.host != *domain {
                return Err("specify the DNS name without port".into());
            }
            domain.to_ascii_lowercase()
        } else if ip.is_ipv6() {
            format!("[{ip}]")
        } else {
            ip.to_string()
        };
        if self.listen.port() != if tls.is_some() { 443 } else { 80 } {
            host.push_str(&format!(":{}", self.listen.port()));
        }
        Ok((host, tls))
    }
}

struct Web {
    access: auth::Access,
    service: Arc<Mutex<Service>>,
}

type Reply = Response<Full<Bytes>>;

fn reply(code: StatusCode, kind: &'static str, data: impl Into<Bytes>) -> Reply {
    let mut out = Response::new(Full::new(data.into()));
    *out.status_mut() = code;
    for (key,value) in [
        ("content-type",kind),("cache-control","no-store"),("x-content-type-options","nosniff"),
        ("referrer-policy","no-referrer"),("x-frame-options","DENY"),
        ("content-security-policy","default-src 'none'; style-src 'self'; img-src 'self' data:; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"),
    ] {
        out.headers_mut().insert(key,hyper::header::HeaderValue::from_static(value));
    }
    out
}

fn error(code: StatusCode) -> Reply {
    reply(
        code,
        "application/json",
        format!(r#"{{"error":{}}}"#, code.as_u16()),
    )
}

fn state(service: &Service) -> Value {
    let mut links = Vec::with_capacity(service.entries.len());
    for (&slot, entry) in &service.entries {
        let mut item = json!({
            "slot": slot, "id": entry.id, "name": entry.name,
            "enabled": entry.enabled, "registered": entry.registered,
            "present": nix::net::if_::if_nametoindex(format!("opkgtun{slot}").as_str()).is_ok(),
            "stats": service.workers.get(&slot).map(|worker| &worker.stats),
        });
        match &entry.source {
            Source::Client { view, .. } => {
                let transport = view.peer.transport.as_deref().unwrap_or(
                    match (&view.peer.https_endpoint, view.peer.endpoint) {
                        (Some(_), Some(_)) => "auto",
                        (Some(_), None) => "https",
                        (None, _) => "udp",
                    },
                );
                let addresses: Vec<_> = view.addresses.iter().map(|net| net.addr()).collect();
                item["role"] = json!("client");
                item["addresses"] = json!(addresses);
                item["dns"] = json!(view.dns);
                item["transport"] = json!(transport);
            }
            Source::Server(server) => {
                let s = &server.settings;
                let peers = server
                    .peers
                    .iter()
                    .map(|p| json!({"name": p.name, "id": p.id, "ip": p.ip}));
                item["role"] = json!("server");
                item["addresses"] = json!([s.address]);
                item["transport"] = json!(if server.tls.is_some() { "auto" } else { "udp" });
                item["https"] = json!(server.tls.as_ref().map(|t| &t.endpoint));
                item["custom_ca"] = json!(server.tls.as_ref().is_some_and(|t| t.private_ca));
                item["endpoint"] = json!(s.endpoint);
                item["port"] = json!(s.port.unwrap_or_else(|| s.endpoint.port()));
                item["peers"] = Value::Array(peers.collect());
            }
        }
        links.push(item);
    }
    json!({"links": links, "events": service.events, "ndmc": super::register::tool().is_some(), "version": env!("CARGO_PKG_VERSION")})
}

impl Web {
    async fn answer(&self, req: Request<Incoming>) -> Reply {
        let asset = match (req.method(), req.uri().path()) {
            (&Method::GET, "/") => {
                Some(("text/html; charset=utf-8", include_str!("web/index.html")))
            }
            (&Method::GET, "/style.css") => {
                Some(("text/css; charset=utf-8", include_str!("web/style.css")))
            }
            (&Method::GET, "/app.js") => {
                Some(("text/javascript; charset=utf-8", include_str!("web/app.js")))
            }
            (&Method::GET, "/editor.js") => Some((
                "text/javascript; charset=utf-8",
                include_str!("web/editor.js"),
            )),
            (&Method::GET, "/native.js") => Some((
                "text/javascript; charset=utf-8",
                include_str!("web/native.js"),
            )),
            (&Method::GET, "/devices.js") => Some((
                "text/javascript; charset=utf-8",
                include_str!("web/devices.js"),
            )),
            (&Method::GET, "/status.js") => Some((
                "text/javascript; charset=utf-8",
                include_str!("web/status.js"),
            )),
            (&Method::GET, "/icon.svg") => Some((
                "image/svg+xml",
                include_str!("../../../../../apps/desktop/icons/protocol-alpha.svg"),
            )),
            _ => None,
        };
        if let Err(e) = self.access.check(&req, asset.is_none()) {
            return error(e);
        }
        if let Some((kind, body)) = asset {
            return reply(StatusCode::OK, kind, body);
        }
        if req.method() == Method::POST && req.uri().path() == "/api/change" {
            return change::handle(self, req).await;
        }
        if req.method() == Method::GET && req.uri().path() == "/api/status" {
            let service = self.service.lock().await;
            return reply(
                StatusCode::OK,
                "application/json",
                state(&service).to_string(),
            );
        }
        error(StatusCode::NOT_FOUND)
    }
}

async fn connection<T: AsyncRead + AsyncWrite + Unpin>(io: T, app: Arc<Web>) {
    let handler = service_fn(move |req| {
        let app = app.clone();
        async move { Ok::<_, Infallible>(app.answer(req).await) }
    });
    let mut http = http1::Builder::new();
    http.timer(TokioTimer::new())
        .max_headers(40)
        .max_buf_size(16384)
        .header_read_timeout(Duration::from_secs(5))
        .keep_alive(false);
    let _ = timeout(
        Duration::from_secs(45),
        http.serve_connection(TokioIo::new(io), handler),
    )
    .await;
}

struct Published(PathBuf);

impl Published {
    // Called only by the process that owns the exclusive store lock. A
    // previous hard shutdown can leave the old PID here.
    fn new(root: &Path) -> Result<Self> {
        let path = root.join("service.pid");
        if path.try_exists()? {
            check_private(&path, false)?;
            std::fs::remove_file(&path)?;
        }
        alpha_cli::keys::write_secret_file(&path, &std::process::id().to_string())?;
        Ok(Self(path))
    }
}

impl Drop for Published {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

async fn serve(root: &Path, options: Options) -> Result<()> {
    use tokio::signal::unix::{signal, SignalKind};
    let (host, tls) = options.listener()?;
    let listener = TcpListener::bind(options.listen).await?;
    let mut term = signal(SignalKind::terminate())?;
    let service = Arc::new(Mutex::new(Service::open(root)?));
    let access = auth::Access::open(root, host, tls.is_some())?;
    let _published = options.managed.then(|| Published::new(root)).transpose()?;
    let app = Arc::new(Web {
        access,
        service: service.clone(),
    });
    let capacity = Arc::new(Semaphore::new(8));
    let mut ticks = tokio::time::interval(Duration::from_secs(2));
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _=term.recv()=>break,
            res=tokio::signal::ctrl_c()=>{res?;break;},
            _=ticks.tick()=>{
                if let Ok(mut service)=service.clone().try_lock_owned() {
                    tokio::task::spawn_blocking(move ||service.tick());
                }
            }
            accepted=listener.accept()=>{
                let (stream,_)=accepted?;
                let Ok(permit)=capacity.clone().try_acquire_owned() else {continue};
                let tls=tls.clone();
                let app=app.clone();
                tokio::spawn(async move {
                    let _permit=permit;
                    if let Some(acceptor)=tls {
                        if let Ok(Ok(io))=timeout(Duration::from_secs(5),acceptor.accept(stream)).await {
                            connection(io,app).await;
                        }
                    } else {
                        connection(stream,app).await;
                    }
                });
            }
        }
    }
    Ok(())
}

pub(super) fn run(root: &Path, options: Options) -> Result<()> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(2)
        .build()?
        .block_on(serve(root, options))
}
