//! Only typed actions reach the supervisor. The store lock serializes all
//! changes. A stale tab cannot control a profile that reused a slot.

use std::{fs, path::Path, time::Duration};

use bytes::Bytes;
use http_body_util::{BodyExt, Limited};
use hyper::{body::Incoming, header, Request, StatusCode};
use serde::Serialize;
use zeroize::Zeroizing;

use super::{
    super::{
        ndm, prepare, register,
        server::{self, Settings},
        store::{self, Entry, Source},
    },
    error, reply,
    request::{self, Action, Change, ExitFamily},
    Reply, Service, Web,
};
use crate::platform::router_exit::{self, Family};

#[derive(Default, Serialize)]
struct Outcome {
    #[serde(skip_serializing_if = "Option::is_none")]
    profile: Option<Zeroizing<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    commands: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    qr: Option<Zeroizing<String>>,
    size: usize,
    pending: bool,
}

type ChangeResult<T> = Result<T, &'static str>;

fn success(result: &impl Serialize) -> Reply {
    match serde_json::to_vec(result) {
        Ok(body) => reply(
            StatusCode::OK,
            "application/json",
            Bytes::from_owner(Zeroizing::new(body)),
        ),
        Err(_) => error(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

fn conflict(code: &'static str) -> Reply {
    reply(
        StatusCode::CONFLICT,
        "application/json",
        format!(r#"{{"error":"{code}"}}"#),
    )
}

fn exit_worker(service: &Service, slot: u8, id: Option<&str>) -> ChangeResult<u32> {
    let entry = service.entries.get(&slot).ok_or("stale")?;
    if Some(entry.id.as_str()) != id {
        return Err("stale");
    }
    if !entry.enabled || !matches!(entry.source, Source::Client { .. }) {
        return Err("exit_unavailable");
    }
    service
        .workers
        .get(&slot)
        .and_then(|worker| worker.connected_client_pid())
        .ok_or("exit_unavailable")
}

pub(super) async fn handle(app: &Web, req: Request<Incoming>) -> Reply {
    if !req.headers().contains_key(header::ORIGIN) {
        return error(StatusCode::FORBIDDEN);
    }
    if req.headers().get_all(header::CONTENT_TYPE).iter().count() != 1
        || req.headers()[header::CONTENT_TYPE] != "application/json"
    {
        return error(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let body = Limited::new(req.into_body(), request::LIMIT);
    let change = match tokio::time::timeout(Duration::from_secs(8), body.collect()).await {
        Ok(Ok(data)) => request::parse(&data.to_bytes()),
        Ok(Err(_)) => return error(StatusCode::PAYLOAD_TOO_LARGE),
        Err(_) => return error(StatusCode::REQUEST_TIMEOUT),
    };
    let Some(change) = change else {
        return error(StatusCode::BAD_REQUEST);
    };
    let Ok(mut service) =
        tokio::time::timeout(Duration::from_secs(3), app.service.clone().lock_owned()).await
    else {
        return error(StatusCode::SERVICE_UNAVAILABLE);
    };
    if let Action::CheckExit { family } = change.action {
        let slot = change.slot;
        let id = change.id.as_deref();
        let pid = match exit_worker(&service, slot, id) {
            Ok(pid) => pid,
            Err(code) => return conflict(code),
        };
        // Keep status updates and stop requests available during the network round trip.
        drop(service);
        let family = match family {
            ExitFamily::V4 => Family::V4,
            ExitFamily::V6 => Family::V6,
        };
        let name = format!("opkgtun{slot}");
        let result = router_exit::check("keenetic", &name, family, Some(pid)).await;
        let Ok(service) = tokio::time::timeout(Duration::from_secs(3), app.service.lock()).await
        else {
            return error(StatusCode::SERVICE_UNAVAILABLE);
        };
        if exit_worker(&service, slot, id) != Ok(pid) {
            return conflict("stale");
        }
        return match result {
            Some(exit) => success(&exit),
            None => conflict("exit_unavailable"),
        };
    }
    let result = tokio::task::spawn_blocking(move || {
        let mut output = apply(&mut service, change)?;
        drop(service);
        if let Some((bits, size)) = output
            .profile
            .as_deref()
            .and_then(|p| crate::platform::qr::encode("/opt/bin/qrencode", p))
        {
            output.qr = Some(bits);
            output.size = size;
        }
        Ok::<_, &'static str>(output)
    })
    .await;
    match result {
        Ok(Ok(out)) => success(&out),
        Ok(Err(code)) => conflict(code),
        Err(_) => error(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

fn remove(dir: &Path) -> ChangeResult<()> {
    for item in fs::read_dir(dir).map_err(|_| "storage")? {
        let item = item.map_err(|_| "storage")?;
        if !matches!(
            item.file_name().to_str(),
            Some("profile.json" | "key" | "pq" | "psk")
        ) {
            return Err("unknown_files");
        }
        store::check_private(&item.path(), false).map_err(|_| "storage")?;
    }
    fs::remove_dir_all(dir).map_err(|_| "storage")
}

fn apply(service: &mut Service, change: Change) -> ChangeResult<Outcome> {
    let Change { slot, id, action } = change;
    let dir = store::directory(&service.store.root, slot).map_err(|_| "slot")?;
    if id.as_ref() != service.entries.get(&slot).map(|e| &e.id) {
        return Err("stale");
    }
    let mut out = Outcome::default();
    let Some(id) = id else {
        if dir.try_exists().map_err(|_| "storage")? {
            return Err("occupied");
        }
        match action {
            Action::Import { name, profile } => {
                service.store.import(slot, &name, &profile).map_err(|e| {
                    match e.to_string().as_str() {
                        "remove app filters before importing on a router" => "app_filters",
                        "invalid app profile" | "profile too large" => "profile",
                        _ => "storage",
                    }
                })?;
            }
            Action::Server {
                name,
                address,
                endpoint,
                port,
                dns,
            } => {
                let address = address.parse().map_err(|_| "subnet")?;
                ndm::check_addresses(&[ipnet::IpNet::V4(address)], slot).map_err(|_| "overlap")?;
                Settings {
                    address,
                    endpoint,
                    port,
                    dns,
                }
                .create(&service.store, slot, &name)
                .map_err(|_| "server")?;
            }
            _ => return Err("stale"),
        }
        service
            .entries
            .insert(slot, Entry::load(&dir).map_err(|_| "storage")?);
        service.record(slot, "created");
        return Ok(out);
    };
    let mut entry = Entry::load(&dir).map_err(|_| "storage")?;
    if entry.id != id {
        return Err("stale");
    }
    let active = service.workers.contains_key(&slot);
    let lease = if !active {
        Some(server::lease(&dir).map_err(|_| "occupied")?)
    } else {
        None
    };
    let mut peers_changed = false;
    let event = match action {
        Action::Set { enabled } => {
            if enabled && !active {
                entry.check_addresses(slot).map_err(|_| "overlap")?;
            }
            entry.enabled = enabled;
            if enabled {
                "enabled"
            } else {
                "disabled"
            }
        }
        Action::Rename { name } => {
            entry.name = store::label(&name).map_err(|_| "name")?;
            "renamed"
        }
        Action::Issue { name, transport } => {
            let server = entry.server().map_err(|_| "role")?;
            out.profile = Some(
                server
                    .issue(&dir, &name, transport.as_deref().unwrap_or("udp"))
                    .map_err(|_| "issue")?,
            );
            peers_changed = true;
            "issued"
        }
        Action::Revoke { peer } => {
            entry
                .server()
                .map_err(|_| "role")?
                .revoke(&peer)
                .map_err(|_| "stale")?;
            peers_changed = true;
            "revoked"
        }
        Action::Plan { policy } => {
            entry.check_addresses(slot).map_err(|_| "overlap")?;
            let mut cfg = entry.config(&dir).map_err(|_| "profile")?;
            prepare(&mut cfg).map_err(|_| "profile")?;
            out.commands = Some(ndm::commands(&cfg, slot, policy).map_err(|_| "policy")?);
            return Ok(out);
        }
        Action::Register {}
        | Action::Persistent { .. }
        | Action::Remove {}
        | Action::Https { .. }
            if active || entry.enabled =>
        {
            return Err("active")
        }
        Action::Https {
            endpoint,
            private_ca,
        } => {
            entry.server().map_err(|_| "role")?.tls = endpoint.map(|endpoint| server::Tls {
                endpoint,
                private_ca,
            });
            entry.config(&dir).map_err(|_| "tls")?;
            "https"
        }
        Action::Register {} => {
            entry.check_addresses(slot).map_err(|_| "overlap")?;
            let mut cfg = entry.config(&dir).map_err(|_| "profile")?;
            prepare(&mut cfg).map_err(|_| "profile")?;
            register::create(&cfg, slot).map_err(|_| "ndm")?;
            entry.registered =
                nix::net::if_::if_nametoindex(format!("opkgtun{slot}").as_str()).is_ok();
            "registered"
        }
        Action::Persistent { registered } => {
            entry.registered = registered;
            "mode"
        }
        Action::Remove {} => {
            remove(&dir)?;
            service.stop(slot);
            service.entries.remove(&slot);
            service.record(slot, "removed");
            return Ok(out);
        }
        Action::Import { .. } | Action::Server { .. } | Action::CheckExit { .. } => {
            return Err("stale")
        }
    };
    // Publish before signalling. A failed reload must start from the new keys.
    let enabled = entry.enabled;
    if enabled || peers_changed {
        entry.config(&dir).map_err(|_| "profile")?;
    }
    entry.save(&dir).map_err(|_| "storage")?;
    drop(lease);
    service.entries.insert(slot, entry);
    service.record(slot, event);
    if !enabled
        || (peers_changed
            && service
                .workers
                .get_mut(&slot)
                .is_some_and(|w| w.reload().is_err()))
    {
        service.stop(slot);
    }
    if enabled {
        service.resume(slot);
        out.pending = !service.workers.contains_key(&slot);
    }
    Ok(out)
}
