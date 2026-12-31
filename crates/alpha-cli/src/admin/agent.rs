//! Single writer. The registry contains public peer data only and is the
//! source of truth for ExecStartPre after a restart or interrupted write.
use std::{
    fs::{self, Permissions},
    io::{self, Read, Write},
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    path::Path,
    process::Command,
    thread,
    time::Duration,
};

use alpha_cli::{
    config,
    profile::{self, PeerView, Profile, ProfileView},
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{
    bounded, certificate, checked,
    metrics::Meter,
    node::{self, Node, Public},
    now, read_json,
    request::{self, Platform, Request, Route, Term},
    save_json, Result, SOCKET, USERS,
};

const REGISTRY: &str = "clients.json";
const SERVICE: &str = "alpha-managed@pa-users.service";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Offer {
    serial: u64,
    until: u64,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Client {
    pub(super) id: u64,
    pub(super) name: String,
    pub(super) slot: u8,
    pub(super) enabled: bool,
    pub(super) created: u64,
    pub(super) issued: u64,
    #[serde(default)]
    pub(super) up_mbps: u16,
    #[serde(default)]
    pub(super) down_mbps: u16,
    #[serde(default)]
    pub(super) quota: Option<super::budget::Quota>,
    #[serde(default)]
    pub(super) route: Route,
    #[serde(default)]
    pub(super) group: String,
    #[serde(default)]
    pub(super) platform: Platform,
    #[serde(default)]
    pub(super) expires_at: Option<u64>,
    #[serde(default)]
    pub(super) expired: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    offer: Option<Offer>,
    keys: Public,
}

impl Client {
    pub(super) fn offered_until(&self, at: u64) -> Option<u64> {
        self.offer
            .as_ref()
            .map(|o| o.until)
            .filter(|until| *until > at)
    }

    fn limited(&self) -> bool {
        self.up_mbps != 0 || self.down_mbps != 0
    }

    pub(super) fn active(&self) -> bool {
        self.enabled && !self.expired
    }
}

fn deadline(term: Term, old: Option<u64>, at: u64) -> Outcome<Option<u64>> {
    let days = match term {
        Term::Keep => return Ok(old),
        Term::Unlimited => return Ok(None),
        Term::Day => 1,
        Term::Month => 30,
    };
    old.unwrap_or(at)
        .max(at)
        .checked_add(days * 86_400)
        .filter(|stamp| *stamp <= 253_402_300_799)
        .map(Some)
        .ok_or("invalid")
}

#[derive(Default, Serialize, Deserialize)]
struct Registry {
    revision: u64,
    clients: Vec<Client>,
}

impl Registry {
    fn has_quotas(&self) -> bool {
        self.clients.iter().any(|client| client.quota.is_some())
    }

    fn has_paths(&self) -> bool {
        self.clients.iter().any(|c| c.route != Route::Default)
    }

    fn has_platforms(&self) -> bool {
        self.clients.iter().any(|c| c.platform != Platform::Unknown)
    }

    fn valid_policy(&self, dir: &Path, node: &Node) -> bool {
        let mut serials = std::collections::HashSet::new();
        for client in &self.clients {
            if client.offer.as_ref().is_some_and(|o| {
                o.serial <= client.id
                    || o.serial > self.revision
                    || !client.active()
                    || node.domain.is_empty()
                    || o.until > 253_402_300_799
            }) {
                return false;
            }
            if client.up_mbps.max(client.down_mbps) > request::MAX_RATE {
                return false;
            }
            if let Some(q) = client.quota {
                if q.serial <= client.id
                    || q.serial > self.revision
                    || !(1..=request::MAX_MIB).contains(&q.mib)
                    || !serials.insert(q.serial)
                {
                    return false;
                }
            }
        }
        if self.has_paths() && node.role != node::Role::Entry {
            return false;
        }
        !self.clients.iter().any(|c| c.route == Route::Reserve)
            || dir.join("reserve/port").is_file()
    }

    fn has_terms(&self) -> bool {
        self.clients
            .iter()
            .any(|client| client.expires_at.is_some() || !client.group.is_empty())
    }

    // Persist the transition so winding the clock back cannot reopen access.
    // Manual suspension remains independent from expiration.
    fn expire(&mut self, at: u64) -> Result<bool> {
        let mut changed = false;
        for client in &mut self.clients {
            if !client.expired && client.expires_at.is_some_and(|end| end <= at) {
                client.offer = None;
                client.expired = true;
                changed = true;
            }
        }
        if changed {
            self.revision = self.revision.checked_add(1).ok_or("registry full")?;
        }
        Ok(changed)
    }
}

#[derive(Serialize, Deserialize)]
pub(super) struct Changed {
    pub(super) id: u64,
    pub(super) revision: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) profile: Option<Zeroizing<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) qr: Option<Zeroizing<String>>,
}

fn issue(node: &Node, slot: u8) -> Result<(Public, Zeroizing<String>)> {
    let server = node.server.as_ref().ok_or("not a client listener")?;
    let https = match node::split_address(&node.domain) {
        (host, Some(_)) => Some(format!("{host}:443")),
        _ => None,
    };
    let transport = if https.is_some() { "auto" } else { "udp" };
    let key = profile::generate_private_key();
    let pq = profile::generate_pq_private_key();
    let public = Public {
        key: profile::public_key_of(&*key)?,
        pq: profile::pq_public_key_of(pq.as_bytes())?,
    };
    let profile = Profile::new(
        ProfileView {
            addresses: vec![
                std::net::IpAddr::from(node.ipv4(slot)).into(),
                std::net::IpAddr::from(node.ipv6(slot)).into(),
            ],
            dns: vec![node.dns.into()],
            mtu: Some(1380),
            padding: Some("bucket".into()),
            included_apps: vec![],
            excluded_apps: vec![],
            peer: PeerView {
                public_key: server.key.clone(),
                pq_public_key: Some(server.pq.clone()),
                endpoint: node.endpoint,
                https_endpoint: https,
                https_path: None,
                https_ca_der: None,
                transport: Some(transport.into()),
                allowed_ips: vec!["0.0.0.0/0".parse()?, "::/0".parse()?],
                keepalive: Some(25),
            },
        },
        &*key,
        None,
        Some(pq.as_bytes()),
    )?;
    Ok((public, profile.to_toml()?))
}

fn config_text(dir: &Path, node: &Node, registry: &Registry) -> Result<String> {
    let port = node.endpoint.ok_or("no client port")?.port();
    let mut body = node::interface(
        dir,
        USERS,
        &format!("\"{}/24\", \"{}/80\"", node.ipv4(1), node.ipv6(1)),
        Some(port),
    );
    if node::split_address(&node.domain).1.is_some() {
        let file = certificate::FILE;
        body.push_str(&format!(
            "\n[https]\nlisten = \"[::]:443\"\ncert_file = \"{file}\"\nkey_file = \"{file}\"\n"
        ));
    }
    // Older releases compare the generated profile with the saved one on
    // rollback. Do not let them silently ignore an active subscription.
    if registry.clients.iter().any(Client::limited) {
        body.push_str("# client-rate-v1\n");
    }
    if registry.has_quotas() {
        body.push_str("# client-quota-v1\n");
    }
    if registry.has_paths() {
        body.push_str("# client-path-v1\n");
    }
    if registry.has_terms() {
        body.push_str("# client-terms-v1\n");
    }
    if registry.has_platforms() {
        body.push_str("# client-platform-v1\n");
    }
    for c in registry.clients.iter().filter(|c| c.active()) {
        body += &node::peer(
            &c.keys,
            &format!(
                "\"{}/32\", \"{}/128\"",
                node.ipv4(c.slot),
                node.ipv6(c.slot)
            ),
        );
    }
    config::parse_and_validate_config(&body)?;
    Ok(body)
}

pub(super) fn initialize(dir: &Path, node: &Node) -> Result<()> {
    let state = Registry::default();
    save_json(&dir.join(REGISTRY), &state)?;
    node::tunnel(dir, USERS, &config_text(dir, node, &state)?)
}

pub(super) fn check_registry(dir: &Path, node: &Node) -> Result<()> {
    let state: Registry = read_json(&dir.join(REGISTRY))?;
    if !state.valid_policy(dir, node) {
        return Err("unavailable client route".into());
    }
    let mut slots = std::collections::HashSet::new();
    let mut ids = std::collections::HashSet::new();
    for c in &state.clients {
        if !(2..=254).contains(&c.slot)
            || !request::valid_group(&c.group)
            || c.expires_at.is_some_and(|t| t > 253_402_300_799)
            || (c.expired && c.expires_at.is_none())
            || !slots.insert(c.slot)
            || !ids.insert(c.id)
            || c.id == 0
            || c.id > state.revision
        {
            return Err("invalid address or client id".into());
        }
        alpha_cli::keys::parse_public_key_b64(&c.keys.key)?;
        alpha_cli::keys::parse_pq_public_key_b64(&c.keys.pq)?;
    }
    let expected = config_text(Path::new(super::ROOT), node, &state)?;
    if fs::read_to_string(dir.join("pa-users.toml"))? != expected {
        return Err("inconsistent profile registry".into());
    }
    Ok(())
}

/// Settings for a changed panel address in a copy of the node's directory
/// that is about to take its place.
pub(super) fn relocate(dir: &Path, node: &Node) -> Result<()> {
    let state: Registry = read_json(&dir.join(REGISTRY))?;
    let body = config_text(Path::new(super::ROOT), node, &state)?;
    super::atomic(&dir.join("pa-users.toml"), body.as_bytes())
}

pub(super) fn restore(dir: &Path) -> Result<()> {
    let node = read_json(&dir.join("node.json"))?;
    let mut state: Registry = read_json(&dir.join(REGISTRY))?;
    state.expire(now())?;
    node::tunnel(dir, USERS, &config_text(dir, &node, &state)?)
}

// A stale request cannot silently edit a different person using a freed IP.
// IDs use the monotonic revision, never the slot number.
fn apply(
    node: &Node,
    state: &mut Registry,
    cmd: Request,
) -> std::result::Result<(Changed, bool), &'static str> {
    let revision = state.revision.checked_add(1).ok_or("full")?;
    let clients = &mut state.clients;
    let valid = |rev: u64| {
        if rev == state.revision {
            Ok(())
        } else {
            Err("conflict")
        }
    };
    let mut change = Changed {
        id: 0,
        revision,
        profile: None,
        qr: None,
    };
    let mut restart = true;
    match cmd {
        Request::Create {
            revision: rev,
            name,
            group,
            term,
        } => {
            valid(rev)?;
            let slot = (2..=254)
                .find(|n| !clients.iter().any(|c| c.slot == *n))
                .ok_or("full")?;
            let (keys, profile) = issue(node, slot).map_err(|_| "issue")?;
            let timestamp = now();
            clients.push(Client {
                id: revision,
                name,
                slot,
                keys,
                enabled: true,
                up_mbps: 0,
                down_mbps: 0,
                offer: None,
                quota: None,
                route: Route::Default,
                platform: Platform::Unknown,
                created: timestamp,
                expires_at: deadline(term, None, timestamp)?,
                expired: false,
                group,
                issued: timestamp,
            });
            change.profile = Some(profile);
            change.id = revision;
        }
        Request::Rate {
            revision: rev,
            id,
            up_mbps,
            down_mbps,
        } => {
            valid(rev)?;
            let client = clients.iter_mut().find(|c| c.id == id).ok_or("conflict")?;
            client.up_mbps = up_mbps;
            client.down_mbps = down_mbps;
            change.id = id;
        }
        Request::Quota {
            revision: rev,
            id,
            mib,
        } => {
            valid(rev)?;
            let client = clients.iter_mut().find(|c| c.id == id).ok_or("conflict")?;
            client.quota = (mib != 0).then_some(super::budget::Quota {
                serial: revision,
                mib,
            });
            change.id = id;
        }
        Request::ClientPath {
            revision: rev,
            id,
            route,
        } => {
            valid(rev)?;
            if node.role != node::Role::Entry {
                return Err("invalid");
            }
            let client = clients.iter_mut().find(|c| c.id == id).ok_or("conflict")?;
            client.route = route;
            change.id = id;
        }
        Request::Terms {
            revision: rev,
            id,
            group,
            term,
        } => {
            valid(rev)?;
            let client = clients.iter_mut().find(|c| c.id == id).ok_or("conflict")?;
            let was_active = client.active();
            client.group = group;
            if term != Term::Keep {
                client.expires_at = deadline(term, client.expires_at, now())?;
                client.expired = false;
            }
            restart = was_active != client.active() || term != Term::Keep;
            change.id = id;
        }
        Request::Rename {
            revision: rev,
            id,
            name,
        } => {
            valid(rev)?;
            let client = clients.iter_mut().find(|c| c.id == id).ok_or("conflict")?;
            client.name = name;
            change.id = id;
            restart = false;
        }
        Request::ClientPlatform {
            revision: rev,
            id,
            platform,
        } => {
            valid(rev)?;
            let client = clients.iter_mut().find(|c| c.id == id).ok_or("conflict")?;
            client.platform = platform;
            change.id = id;
            restart = false;
        }
        Request::Access {
            revision: rev,
            id,
            enabled,
        } => {
            valid(rev)?;
            let client = clients.iter_mut().find(|c| c.id == id).ok_or("conflict")?;
            if enabled && client.expired {
                return Err("expired");
            }
            restart = client.enabled != enabled;
            if !enabled {
                client.offer = None;
            }
            client.enabled = enabled;
            change.id = id;
        }
        Request::Offer {
            revision: rev,
            id,
            enable,
        } => {
            valid(rev)?;
            let client = clients.iter_mut().find(|c| c.id == id).ok_or("conflict")?;
            if node.domain.is_empty() || !client.active() {
                return Err("invalid");
            }
            client.offer = enable.then(|| Offer {
                serial: revision,
                until: now() + super::delivery::LIFETIME.as_secs(),
            });
            restart = false;
            change.id = id;
        }
        Request::Claim { id, grant } => {
            let client = clients.iter().find(|c| c.id == id).ok_or("invite")?;
            let at = now();
            if node.domain.is_empty()
                || !client.active()
                || !client
                    .offer
                    .as_ref()
                    .is_some_and(|o| o.serial == grant && at < o.until)
                || client.expires_at.is_some_and(|end| end <= at)
            {
                return Err("invite");
            }
            return apply(
                node,
                state,
                Request::Reissue {
                    revision: state.revision,
                    id,
                },
            );
        }
        Request::Reissue { revision: rev, id } => {
            valid(rev)?;
            let client = clients.iter_mut().find(|c| c.id == id).ok_or("conflict")?;
            let (keys, profile) = issue(node, client.slot).map_err(|_| "issue")?;
            client.offer = None;
            client.keys = keys;
            client.issued = now();
            change.id = id;
            change.profile = Some(profile);
            restart = client.enabled;
        }
        Request::Delete { revision: rev, id } => {
            valid(rev)?;
            let idx = clients.iter().position(|c| c.id == id).ok_or("conflict")?;
            let removed = clients.remove(idx);
            restart = removed.enabled || removed.quota.is_some() || removed.limited();
            change.id = id;
        }
        _ => return Err("invalid"),
    }
    state.revision = revision;
    Ok((change, restart))
}

type Outcome<T> = std::result::Result<T, &'static str>;

fn commit(
    dir: &Path,
    node: &Node,
    previous: &Registry,
    cmd: Request,
    mut reload: impl FnMut() -> Result<()>,
) -> Outcome<(Registry, Changed)> {
    let path = dir.join(REGISTRY);
    let mut candidate: Registry = read_json(&path).map_err(|_| "storage")?;
    if previous.revision != candidate.revision {
        return Err("conflict");
    }
    let (changed, restart) = apply(node, &mut candidate, cmd)?;
    if !candidate.valid_policy(dir, node) {
        return Err("invalid");
    }
    let body = config_text(dir, node, &candidate).map_err(|_| "invalid")?;
    save_json(&path, &candidate).map_err(|_| "storage")?;
    if restart
        || previous.has_terms() != candidate.has_terms()
        || previous.has_paths() != candidate.has_paths()
    {
        if reload().is_err() {
            save_json(&path, previous).map_err(|_| "rollback")?;
            reload().map_err(|_| "rollback")?;
            return Err("reload");
        }
    } else if previous.has_platforms() != candidate.has_platforms() {
        // Only the rollback guard changes. No tunnel or policy reload is needed.
        let config = dir.join("pa-users.toml");
        if super::atomic(&config, body.as_bytes()).is_err() {
            save_json(&path, previous).map_err(|_| "rollback")?;
            // The directory sync can fail after the replacement succeeded.
            if fs::read_to_string(&config).is_ok_and(|stored| stored == body) {
                let old = config_text(dir, node, previous).map_err(|_| "rollback")?;
                super::atomic(&config, old.as_bytes()).map_err(|_| "rollback")?;
            }
            return Err("storage");
        }
    }
    Ok((candidate, changed))
}

fn reload_clients(dir: &Path) -> Result<()> {
    restore(dir)?;
    let mut socket = UnixStream::connect("/run/alpha-network/clients.sock")?;
    socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut answer = [0];
    socket.read_exact(&mut answer)?;
    if answer != [1] {
        return Err("client reload failed".into());
    }
    let node = read_json(&dir.join("node.json"))?;
    let registry: Registry = read_json(&dir.join(REGISTRY))?;
    if !registry.valid_policy(dir, &node) {
        return Err("unavailable client route".into());
    }
    super::policy::sync(dir, &node, &registry.clients)
}

// Local evidence only. A later update or rollback can change the installed
// revision without invalidating the record of the last attempt.
fn last_update(store: &Path, role: node::Role, owner: u32) -> Option<serde_json::Value> {
    use nix::{
        fcntl::{open, openat, OFlag},
        sys::stat::Mode,
    };
    use std::os::unix::fs::MetadataExt;

    if !role.users() {
        return None;
    }
    let flags = OFlag::O_RDONLY | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK;
    let dir = fs::File::from(open(store, flags | OFlag::O_DIRECTORY, Mode::empty()).ok()?);
    let md = dir.metadata().ok()?;
    if md.uid() != owner || md.mode() & 0o7777 != 0o700 {
        return None;
    }
    let file = fs::File::from(openat(&dir, "last-update", flags, Mode::empty()).ok()?);
    let md = file.metadata().ok()?;
    if !md.is_file() || md.uid() != owner || md.mode() & 0o7777 != 0o600 {
        return None;
    }
    // 64 + 40 + 40 + 10 digits, longest outcome (rolled_back), four spaces and LF.
    let bytes = bounded(file, 170).ok()?;
    let line = std::str::from_utf8(&bytes).ok()?.strip_suffix('\n')?;
    let mut fields = line.split(' ');
    let id = fields.next()?;
    let base = fields.next()?;
    let target = fields.next()?;
    let at = fields.next()?;
    let outcome = fields.next()?;
    if fields.next().is_some()
        || !request::valid_package_id(id)
        || !request::valid_revision(base)
        || !request::valid_revision(target)
        || base == target
        || at.len() != 10
        || at.starts_with('0')
        || !at.bytes().all(|c| c.is_ascii_digit())
        || !matches!(
            outcome,
            "started" | "installed" | "rolled_back" | "rejected" | "recovery"
        )
    {
        return None;
    }
    let at = at.parse::<u64>().ok()?;
    Some(serde_json::json!({
        "id": id, "base": base, "target": target, "at": at, "outcome": outcome
    }))
}

fn handle(
    dir: &Path,
    node: &Node,
    state: &mut Registry,
    meter: &mut Meter,
    cmd: Request,
) -> Outcome<Zeroizing<Vec<u8>>> {
    let result = match cmd {
        Request::ApplyPrepared { id } => {
            super::prepared::apply(dir, node.role, &id)?;
            serde_json::to_vec(&serde_json::json!({"queued": true}))
        }
        Request::LabelNode {
            hop,
            name,
            expected,
        } => {
            if hop == super::observation::RESERVE {
                if !dir.join("reserve/port").is_file() {
                    return Err("invalid");
                }
            } else if hop != 0
                && !super::observer::local(0).is_some_and(|items| items.len() > usize::from(hop))
            {
                return Err("invalid");
            }
            super::directory::set(dir, hop, &expected, name).map_err(|_| "label")?;
            serde_json::to_vec(&serde_json::json!({"saved":true}))
        }
        Request::SelectExit { mode, expected } => {
            super::failover::choose(dir, mode, Some(expected)).map_err(|_| "exit")?;
            serde_json::to_vec(&serde_json::json!({"applied":true}))
        }
        Request::TakeInvite {
            hop: super::observation::RESERVE,
        } => {
            if !super::failover::status().is_some_and(|s| !s.reserve_connected) {
                return Err("invite");
            }
            return node::take_invite(&dir.join("reserve")).map_err(|_| "invite");
        }
        Request::Transport { hop, tcp } => {
            super::links::switch(node, 0, hop, tcp).map_err(|_| "transport")?;
            serde_json::to_vec(&serde_json::json!({"queued":true}))
        }
        Request::TakeInvite { hop } => {
            return super::links::collect(dir, node, 0, hop).map_err(|_| "invite")
        }
        Request::History { id } => {
            let c = state
                .clients
                .iter()
                .find(|c| c.id == id)
                .ok_or("conflict")?;
            return meter.days(c).map(Zeroizing::new).map_err(|_| "storage");
        }
        Request::Snapshot {} => {
            #[derive(Serialize)]
            struct PanelSnapshot<'a> {
                #[serde(flatten)]
                snapshot: super::metrics::Snapshot<'a>,
                release: super::release::Release,
                prepared: Option<super::prepared::Prepared>,
                last_update: Option<serde_json::Value>,
            }
            serde_json::to_vec(&PanelSnapshot {
                snapshot: meter.snapshot(node, &state.clients, state.revision),
                release: super::release::local(dir),
                prepared: super::prepared::local(dir, node.role),
                last_update: last_update(Path::new(super::release::STORE), node.role, 0),
            })
        }
        Request::Metrics {} => serde_json::to_vec(
            &meter
                .snapshot(node, &state.clients, state.revision)
                .prometheus(),
        ),
        cmd => {
            if let Request::Quota {
                revision,
                id,
                mib: 1..,
            } = cmd
            {
                if revision != state.revision || !state.clients.iter().any(|c| c.id == id) {
                    return Err("conflict");
                }
                meter
                    .prepare(dir, revision.checked_add(1).ok_or("full")?)
                    .map_err(|_| "storage")?;
            }
            let deleted = matches!(cmd, Request::Delete { .. });
            let created = matches!(cmd, Request::Create { .. });
            let (new, reply) = commit(dir, node, state, cmd, || reload_clients(dir))?;
            if created {
                if let Some(client) = new.clients.last() {
                    meter.register(node, client);
                }
            }
            if deleted {
                meter.forget(reply.id);
            }
            if (created || deleted) && meter.flush(dir, true).is_err() {
                eprintln!("usage checkpoint failed");
            }
            *state = new;
            serde_json::to_vec(&reply)
        }
    };
    result.map(Zeroizing::new).map_err(|_| "storage")
}

fn connection(
    dir: &Path,
    node: &Node,
    state: &mut Registry,
    meter: &mut Meter,
    mut conn: UnixStream,
    jobs: &mut super::links::Jobs,
) -> Result<()> {
    conn.set_read_timeout(Some(Duration::from_secs(2)))?;
    conn.set_write_timeout(Some(Duration::from_secs(3)))?;
    let bytes = bounded(&conn, request::LIMIT)?;
    let cmd = request::parse(&bytes);
    if let Some(Request::ReleaseStatus { hop }) = cmd {
        return jobs.release(dir, node, 0, hop, conn);
    }
    if let Some(Request::Speedtest { hop }) = cmd {
        return jobs.measurement.start(dir, 0, hop, conn);
    }
    if let Some(Request::SpeedtestChain { hops }) = cmd {
        return jobs.measurement.start_chain(dir, hops, conn);
    }
    let result = cmd
        .ok_or("invalid")
        .and_then(|cmd| handle(dir, node, state, meter, cmd));
    match result {
        Ok(reply) => conn.write_all(&reply)?,
        Err(reason) => {
            if reason == "rollback" {
                let _ = checked(Command::new("systemctl").args(["stop", SERVICE]));
                eprintln!("client restore failed; check the client service");
            }
            conn.write_all(&serde_json::to_vec(&serde_json::json!({"error":reason}))?)?;
        }
    }
    Ok(())
}

fn enforce_terms(
    dir: &Path,
    registry: &mut Registry,
    at: u64,
    mut reload: impl FnMut() -> Result<()>,
) -> Result<()> {
    if registry.expire(at)? {
        save_json(&dir.join(REGISTRY), registry)?;
        reload()?;
    }
    Ok(())
}

pub(super) fn serve(dir: &Path) -> Result<()> {
    let node: Node = read_json(&dir.join("node.json"))?;
    if !node.role.users() {
        return Err("node has no clients".into());
    }
    let mut state: Registry = read_json(&dir.join(REGISTRY))?;
    if state.expire(now())? {
        save_json(&dir.join(REGISTRY), &state)?;
    }
    // A crash after committing clients.json but before the acknowledgement
    // must not leave revoked clients online until the next change.
    reload_clients(dir)?;
    let mut refreshed = std::time::Instant::now();
    let mut meter = Meter::resume(dir, Path::new("/run/alpha-network"))?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_io()
        .build()?;
    let _entered = runtime.enter();
    let mut signal = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let exit = runtime.spawn(async move {
        signal.recv().await;
    });
    if node.next.is_some() {
        meter.watch_routes(dir);
    }
    let path = Path::new(SOCKET);
    if path.try_exists()? {
        fs::remove_file(path)?;
    }
    let mut jobs = super::links::Jobs::default();
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, Permissions::from_mode(0o660))?;
    listener.set_nonblocking(true)?;
    loop {
        if let Err(err) = enforce_terms(dir, &mut state, now(), || reload_clients(dir)) {
            let _ = checked(Command::new("systemctl").args(["stop", SERVICE]));
            return Err(err);
        }
        if refreshed.elapsed() >= Duration::from_secs(3600) {
            super::policy::sync(dir, &node, &state.clients)?;
            refreshed = std::time::Instant::now();
        }
        if exit.is_finished() {
            return meter.finish(dir, &node, &state.clients);
        }
        meter.sample(&node, &state.clients);
        if meter.flush(dir, false).is_err() {
            eprintln!("usage checkpoint failed");
        }
        match listener.accept() {
            Ok((conn, _)) => {
                if connection(dir, &node, &mut state, &mut meter, conn, &mut jobs).is_err() {
                    eprintln!("admin RPC interrupted");
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(50))
            }
            Err(e) => return Err(e.into()),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::super::{node::Role, tests::Temp};
    use super::*;

    fn fixture() -> (Temp, Node, Registry) {
        let tmp = Temp::new();
        node::create(&tmp.0, node::sample(Role::Server), &[][..]).unwrap();
        let node = read_json(&tmp.0.join("node.json")).unwrap();
        (tmp, node, Registry::default())
    }

    fn add() -> Request {
        Request::Create {
            revision: 0,
            group: String::new(),
            term: Term::Unlimited,
            name: "Телефон".into(),
        }
    }

    #[test]
    fn release_status_returns_no_data_without_a_downstream_node() {
        let (tmp, node, mut state) = fixture();
        let (mut client, server) = UnixStream::pair().unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        client
            .write_all(br#"{"action":"release_status","hop":2}"#)
            .unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        let mut meter = Meter::new();
        let mut jobs = Default::default();
        connection(&tmp.0, &node, &mut state, &mut meter, server, &mut jobs).unwrap();
        let mut reply = String::new();
        client.read_to_string(&mut reply).unwrap();
        assert_eq!(reply, "null");
        assert_eq!(state.revision, 0);
    }

    #[test]
    fn last_update_requires_exact_local_evidence_but_may_be_historical() {
        let tmp = Temp::new();
        let path = tmp.0.join("last-update");
        let owner = nix::unistd::Uid::effective().as_raw();
        let id = "a".repeat(64);
        let base = "b".repeat(40);
        let target = "c".repeat(40);
        let record = format!("{id} {base} {target} 1730000000");
        let write = |text: &str| super::super::atomic(&path, text.as_bytes()).unwrap();
        let read = |role| last_update(&tmp.0, role, owner);
        assert!(read(Role::Entry).is_none());
        for outcome in [
            "started",
            "installed",
            "rolled_back",
            "rejected",
            "recovery",
        ] {
            write(&format!("{record} {outcome}\n"));
            for role in [Role::Entry, Role::Server] {
                assert_eq!(
                    read(role),
                    Some(serde_json::json!({
                        "id": id, "base": base, "target": target, "at": 1730000000, "outcome": outcome
                    }))
                );
            }
        }
        assert!(read(Role::Exit).is_none() && read(Role::Relay).is_none());
        assert!(last_update(&tmp.0, Role::Server, owner ^ 1).is_none());
        let text = format!("{record} started\n");
        for invalid in [
            text.replace(&id, &id.to_uppercase()),
            text.replace(&base, "b"),
            text.replace(&target, &base),
            text.replace(&target, &"g".repeat(40)),
            text.replace("started", "done"),
            text.replace("started", "started extra"),
            text.replace(' ', "\t"),
            text.trim().to_owned(),
            text.repeat(2),
        ] {
            write(&invalid);
            assert!(read(Role::Server).is_none());
        }
        for bad in [
            "173000000",
            "17300000000",
            "0730000000",
            "+730000000",
            "17300000x0",
        ] {
            write(&text.replace("1730000000", bad));
            assert!(read(Role::Entry).is_none());
        }
    }

    #[test]
    fn last_update_rejects_links_fifos_and_loose_permissions() {
        use std::os::unix::fs::symlink;
        let store = Temp::new();
        let file = store.0.join("last-update");
        let read =
            |dir: &Path| last_update(dir, Role::Server, nix::unistd::Uid::effective().as_raw());
        let data = format!(
            "{} {} {} 9999999999 rolled_back\n",
            "a".repeat(64),
            "b".repeat(40),
            "c".repeat(40)
        );
        super::super::atomic(&file, data.as_bytes()).unwrap();
        assert!(read(&store.0).is_some());
        let other = Temp::new();
        symlink(&store.0, other.0.join("linked")).unwrap();
        assert!(read(&other.0.join("linked")).is_none());
        symlink(&file, other.0.join("last-update")).unwrap();
        assert!(read(&other.0).is_none());
        fs::set_permissions(&store.0, Permissions::from_mode(0o750)).unwrap();
        assert!(read(&store.0).is_none());
        fs::set_permissions(&store.0, Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&file, Permissions::from_mode(0o640)).unwrap();
        assert!(read(&store.0).is_none());
        fs::remove_file(&file).unwrap();
        nix::unistd::mkfifo(
            &file,
            nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
        )
        .unwrap();
        assert!(read(&store.0).is_none());
    }

    #[test]
    fn snapshot_adds_release_without_changing_the_legacy_fields_or_metrics() {
        let (tmp, node, mut state) = fixture();
        let revision = "a".repeat(40);
        super::super::atomic(&tmp.0.join("version"), revision.as_bytes()).unwrap();
        let mut meter = Meter::new();
        let mut request = |cmd| {
            let bytes = handle(&tmp.0, &node, &mut state, &mut meter, cmd).unwrap();
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()
        };
        let snapshot = request(Request::Snapshot {});
        assert!(snapshot["version"].is_string());
        assert_eq!(snapshot["revision"], 0);
        assert!(snapshot["clients"].is_array());
        assert!(snapshot["network"].is_array());
        assert_eq!(snapshot["release"]["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(snapshot["release"]["revision"], revision);
        assert_eq!(snapshot.get("prepared"), Some(&serde_json::Value::Null));
        assert!(snapshot.get("last_update").is_some());
        assert!(snapshot["release"].get("last_update").is_none());
        let metrics = request(Request::Metrics {});
        assert!(!metrics.as_str().unwrap().contains(&revision));
    }

    #[test]
    fn an_invite_rotates_only_on_claim_and_never_comes_back_after_pause() {
        let (_, mut node, mut state) = fixture();
        apply(&node, &mut state, add()).unwrap();
        let offer = |revision, enable| Request::Offer {
            revision,
            id: 1,
            enable,
        };
        let claim = |grant| Request::Claim { id: 1, grant };
        assert!(apply(&node, &mut state, offer(1, true)).is_err());
        node.domain = "test.example".into();
        let key = state.clients[0].keys.key.clone();
        let (reply, reload) = apply(&node, &mut state, offer(1, true)).unwrap();
        assert!(!reload && reply.profile.is_none());
        assert_eq!(state.clients[0].keys.key, key);
        apply(&node, &mut state, offer(2, true)).unwrap();
        assert!(apply(&node, &mut state, claim(2)).is_err());
        apply(&node, &mut state, offer(3, false)).unwrap();
        assert!(apply(&node, &mut state, claim(3)).is_err());
        apply(&node, &mut state, offer(4, true)).unwrap();
        apply(
            &node,
            &mut state,
            Request::Access {
                revision: 5,
                id: 1,
                enabled: false,
            },
        )
        .unwrap();
        apply(
            &node,
            &mut state,
            Request::Access {
                revision: 6,
                id: 1,
                enabled: true,
            },
        )
        .unwrap();
        assert!(apply(&node, &mut state, claim(5)).is_err());
        assert_eq!(state.clients[0].keys.key, key);
        apply(&node, &mut state, offer(7, true)).unwrap();
        apply(
            &node,
            &mut state,
            Request::Rename {
                revision: 8,
                id: 1,
                name: "B".into(),
            },
        )
        .unwrap();
        let (reply, reload) = apply(&node, &mut state, claim(8)).unwrap();
        assert!(reload && reply.profile.is_some());
        assert_ne!(state.clients[0].keys.key, key);
        assert!(apply(&node, &mut state, claim(8)).is_err());
        apply(&node, &mut state, offer(10, true)).unwrap();
        state.clients[0].offer.as_mut().unwrap().until = now();
        assert!(apply(&node, &mut state, claim(11)).is_err());
    }

    #[test]
    fn profiles_offer_https_only_when_the_tunnel_has_port_443() {
        let (_tmp, mut node, _) = fixture();
        let peer = |node: &Node| {
            let (_, text) = issue(node, 2).unwrap();
            let profile = Profile::from_toml(&text).unwrap();
            let peer = &profile.view().peer;
            (peer.transport.clone(), peer.https_endpoint.clone())
        };
        assert_eq!(peer(&node), (Some("udp".into()), None));
        node.domain = "panel.example.org".into();
        assert_eq!(peer(&node), (Some("udp".into()), None));
        node.domain = "panel.example.org:8443".into();
        assert_eq!(
            peer(&node),
            (Some("auto".into()), Some("panel.example.org:443".into()))
        );
    }

    #[test]
    fn rate_limits_are_per_direction_and_leave_the_quota_and_key_intact() {
        let (tmp, node, mut state) = fixture();
        apply(&node, &mut state, add()).unwrap();
        apply(
            &node,
            &mut state,
            Request::Quota {
                revision: 1,
                id: 1,
                mib: 20,
            },
        )
        .unwrap();
        let rate = |revision, up_mbps, down_mbps| Request::Rate {
            revision,
            id: 1,
            up_mbps,
            down_mbps,
        };
        let (reply, reload) = apply(&node, &mut state, rate(2, 0, 8)).unwrap();
        assert!(reply.profile.is_none() && reload);
        assert!(apply(&node, &mut state, rate(2, 0, 0)).is_err());
        assert_eq!(state.clients[0].quota.unwrap().serial, 2);
        let script = super::super::budget::speeds(&node, &state.clients, &Default::default());
        assert!(script.contains("rate over 1000000 bytes/second"));
        assert!(script.contains("ip6 daddr") && script.contains("ip daddr"));
        assert!(!script.contains("saddr"));
        assert!(config_text(&tmp.0, &node, &state)
            .unwrap()
            .contains("# client-rate"));
        apply(&node, &mut state, rate(3, 4, 8)).unwrap();
        let live = [String::from("rx1_8")].into_iter().collect();
        let script = super::super::budget::speeds(&node, &state.clients, &live);
        assert!(!script.contains("add limit inet pa_usage rx"));
        assert!(script.contains("add limit inet pa_usage tx1_4"));
        apply(&node, &mut state, rate(4, 0, 0)).unwrap();
        assert!(!config_text(&tmp.0, &node, &state)
            .unwrap()
            .contains("# client-rate"));
        assert!(super::super::budget::speeds(&node, &state.clients, &live)
            .contains("delete limit inet pa_usage rx1_8"));
    }

    #[test]
    fn quota_is_stable_across_renewal_pause_and_reissue() {
        let (tmp, node, mut state) = fixture();
        apply(&node, &mut state, add()).unwrap();
        let quota = |revision, mib| Request::Quota {
            revision,
            id: 1,
            mib,
        };
        let (change, reload) = apply(&node, &mut state, quota(1, 10)).unwrap();
        assert!(change.profile.is_none() && reload);
        assert_eq!(
            apply(&node, &mut state, quota(1, 0)).err(),
            Some("conflict")
        );
        apply(
            &node,
            &mut state,
            Request::Terms {
                revision: 2,
                id: 1,
                group: "Home".into(),
                term: Term::Day,
            },
        )
        .unwrap();
        apply(
            &node,
            &mut state,
            Request::Access {
                revision: 3,
                id: 1,
                enabled: false,
            },
        )
        .unwrap();
        apply(
            &node,
            &mut state,
            Request::Access {
                revision: 4,
                id: 1,
                enabled: true,
            },
        )
        .unwrap();
        apply(&node, &mut state, Request::Reissue { revision: 5, id: 1 }).unwrap();
        let quota_id = state.clients[0].quota.unwrap().serial;
        assert_eq!(quota_id, 2);
        assert!(config_text(&tmp.0, &node, &state)
            .unwrap()
            .contains("# client-quota"));
        apply(&node, &mut state, quota(6, 10)).unwrap();
        assert_eq!(state.clients[0].quota.unwrap().serial, 7);
        apply(&node, &mut state, quota(7, 0)).unwrap();
        assert!(state.clients[0].quota.is_none());
    }

    #[test]
    fn client_platform_defaults_to_unknown_in_legacy_registries() {
        let (_, node, mut state) = fixture();
        apply(&node, &mut state, add()).unwrap();
        let mut legacy = serde_json::json!(state);
        let client = &mut legacy["clients"][0];
        client.as_object_mut().unwrap().remove("platform");
        client["name"] = "Keenetic".into();
        client["group"] = "OpenWrt".into();
        let restored: Registry = serde_json::from_value(legacy.clone()).unwrap();
        let meter = Meter::new();
        let view = meter.snapshot(&node, &restored.clients, restored.revision);
        assert_eq!(serde_json::json!(view)["clients"][0]["platform"], "unknown");
        for invalid in [
            serde_json::json!("other"),
            serde_json::json!({"openwrt":null}),
        ] {
            legacy["clients"][0]["platform"] = invalid;
            assert!(serde_json::from_value::<Registry>(legacy.clone()).is_err());
        }
    }

    #[test]
    fn client_platform_changes_only_metadata_and_follows_the_profile() {
        let (tmp, node, state) = fixture();
        let dir = &tmp.0;
        let reload = || restore(dir);
        let (state, _) = commit(dir, &node, &state, add(), reload).unwrap();
        let before = config_text(dir, &node, &state).unwrap();
        let command = |id, revision| Request::ClientPlatform {
            id,
            revision,
            platform: Platform::RouterOs,
        };
        let no_restart = || panic!("metadata must not restart the tunnel");
        for stale in [command(1, 0), command(2, 1)] {
            assert_eq!(
                commit(dir, &node, &state, stale, no_restart).err(),
                Some("conflict")
            );
        }
        let (_, reply) = commit(dir, &node, &state, command(1, 1), no_restart).unwrap();
        assert!(reply.profile.is_none() && reply.qr.is_none());
        assert_eq!((reply.id, reply.revision), (1, 2));
        let saved: Registry = read_json(&dir.join(REGISTRY)).unwrap();
        let marked = fs::read_to_string(dir.join("pa-users.toml")).unwrap();
        assert!(marked.contains("# client-platform-v1\n"));
        assert!(marked.replace("# client-platform-v1\n", "") == before);
        let mut expected = serde_json::json!(state);
        expected["revision"] = 2.into();
        expected["clients"][0]["platform"] = "routeros".into();
        assert!(serde_json::json!(saved) == expected);

        let terms = Request::Terms {
            revision: 2,
            id: 1,
            group: "OpenWrt".into(),
            term: Term::Keep,
        };
        let (state, _) = commit(dir, &node, &saved, terms, reload).unwrap();
        let reissue = Request::Reissue { revision: 3, id: 1 };
        let (state, _) = commit(dir, &node, &state, reissue, reload).unwrap();
        let meter = Meter::new();
        let view = meter.snapshot(&node, &state.clients, state.revision);
        assert_eq!(
            serde_json::json!(view)["clients"][0]["platform"],
            "routeros"
        );
        let delete = Request::Delete { revision: 4, id: 1 };
        let (state, _) = commit(dir, &node, &state, delete, reload).unwrap();
        let create = Request::Create {
            revision: 5,
            name: "New owner".into(),
            group: String::new(),
            term: Term::Unlimited,
        };
        let (state, _) = commit(dir, &node, &state, create, reload).unwrap();
        assert_eq!(state.clients[0].slot, 2);
        let view = meter.snapshot(&node, &state.clients, state.revision);
        assert_eq!(serde_json::json!(view)["clients"][0]["platform"], "unknown");
    }

    #[test]
    fn client_platform_guard_changes_only_at_the_first_and_last_label() {
        use std::os::unix::fs::MetadataExt;
        let (tmp, node, state) = fixture();
        let dir = &tmp.0;
        let config = dir.join("pa-users.toml");
        let reload = || restore(dir);
        let (state, _) = commit(dir, &node, &state, add(), reload).unwrap();
        let original = fs::read(&config).unwrap();
        let set = |state: &Registry, platform| {
            let cmd = Request::ClientPlatform {
                revision: state.revision,
                id: 1,
                platform,
            };
            commit(dir, &node, state, cmd, || panic!("unnecessary restart"))
                .unwrap()
                .0
        };
        let state = set(&state, Platform::OpenWrt);
        let marked = fs::metadata(&config).unwrap().ino();
        assert!(fs::read_to_string(&config)
            .unwrap()
            .contains("# client-platform-v1\n"));
        let state = set(&state, Platform::Keenetic);
        assert_eq!(fs::metadata(&config).unwrap().ino(), marked);
        assert_eq!(state.clients[0].platform, Platform::Keenetic);
        let state = set(&state, Platform::Unknown);
        assert!(fs::read(&config).unwrap() == original);

        let pause = Request::Access {
            revision: 4,
            id: 1,
            enabled: false,
        };
        let (state, _) = commit(dir, &node, &state, pause, reload).unwrap();
        let disabled = fs::read(&config).unwrap();
        let state = set(&state, Platform::RouterOs);
        assert!(fs::read_to_string(&config)
            .unwrap()
            .contains("# client-platform-v1\n"));
        let delete = Request::Delete { revision: 6, id: 1 };
        let (state, _) = commit(dir, &node, &state, delete, || panic!("inactive client")).unwrap();
        assert!(state.clients.is_empty());
        assert!(fs::read(&config).unwrap() == disabled);
    }

    #[test]
    fn client_platform_guard_write_failure_rolls_back_the_registry() {
        let (tmp, node, state) = fixture();
        let dir = &tmp.0;
        let (state, _) = commit(dir, &node, &state, add(), || restore(dir)).unwrap();
        let before = fs::read(dir.join(REGISTRY)).unwrap();
        let config = dir.join("pa-users.toml");
        fs::rename(&config, dir.join("original.toml")).unwrap();
        fs::create_dir(&config).unwrap();
        let cmd = Request::ClientPlatform {
            revision: 1,
            id: 1,
            platform: Platform::OpenWrt,
        };
        let result = commit(dir, &node, &state, cmd, || panic!("unnecessary restart"));
        assert_eq!(result.err(), Some("storage"));
        assert!(fs::read(dir.join(REGISTRY)).unwrap() == before);
    }

    #[test]
    fn path_follows_the_client_not_an_address_or_stale_tab() {
        let (tmp, mut node, mut state) = fixture();
        apply(&node, &mut state, add()).unwrap();
        let path = |route| Request::ClientPath {
            revision: 1,
            id: 1,
            route,
        };
        assert_eq!(
            apply(&node, &mut state, path(Route::Local)).err(),
            Some("invalid")
        );
        node.role = Role::Entry;
        save_json(&tmp.0.join(REGISTRY), &state).unwrap();
        assert_eq!(
            commit(&tmp.0, &node, &state, path(Route::Reserve), || Ok(())).err(),
            Some("invalid")
        );
        let key = state.clients[0].keys.key.clone();
        let (mut state, change) =
            commit(&tmp.0, &node, &state, path(Route::Primary), || Ok(())).unwrap();
        assert!(change.profile.is_none());
        assert_eq!(state.clients[0].keys.key, key);
        assert_eq!(
            apply(&node, &mut state, path(Route::Local)).err(),
            Some("conflict")
        );
        assert!(config_text(&tmp.0, &node, &state)
            .unwrap()
            .contains("# client-path-v1"));
        let c = &mut state.clients[0];
        c.expires_at = Some(85);
        c.name = "bad { directive }".into();
        let rules = super::super::policy::rules(&node, &state.clients, 70);
        assert!(rules.contains("allow4 { 10.84.0.2 timeout 15s }"));
        assert!(rules.contains(&format!("main6 {{ {} }}", node.ipv6(2))));
        assert!(!rules.contains("directive"));
        assert!(!super::super::policy::rules(&node, &state.clients, 85).contains("add element"));
        apply(&node, &mut state, Request::Delete { revision: 2, id: 1 }).unwrap();
        apply(
            &node,
            &mut state,
            Request::Create {
                revision: 3,
                name: "B".into(),
                term: Term::Unlimited,
                group: String::new(),
            },
        )
        .unwrap();
        assert_eq!(state.clients[0].slot, 2);
        assert_eq!(state.clients[0].route, Route::Default);
        assert!(!config_text(&tmp.0, &node, &state)
            .unwrap()
            .contains("# client-path"));
    }

    #[test]
    fn terms_extend_without_reissue_and_expire_only_once() {
        let (tmp, node, state) = fixture();
        let cmd = Request::Create {
            revision: 0,
            name: "Phone".into(),
            group: "Family".into(),
            term: Term::Day,
        };
        let (mut state, change) = commit(&tmp.0, &node, &state, cmd, || restore(&tmp.0)).unwrap();
        let client = &state.clients[0];
        let first = client.expires_at.unwrap();
        assert_eq!(first, client.created + 86_400);
        assert_eq!(client.group, "Family");
        let public = client.keys.key.clone();
        assert_eq!(
            deadline(Term::Month, Some(first), first - 10).unwrap(),
            Some(first + 30 * 86_400)
        );
        assert_eq!(
            deadline(Term::Month, Some(first), first + 10).unwrap(),
            Some(first + 10 + 30 * 86_400)
        );
        assert!(deadline(Term::Day, Some(u64::MAX), 0).is_err());
        assert!(change.profile.is_some());
        let mut calls = 0;
        for time in [first - 1, first, first + 1, first - 20] {
            enforce_terms(&tmp.0, &mut state, time, || {
                calls += 1;
                restore(&tmp.0)
            })
            .unwrap();
        }
        assert_eq!(calls, 1);
        let stored: Registry = read_json(&tmp.0.join(REGISTRY)).unwrap();
        assert_eq!(stored.revision, 2);
        assert!(stored.clients[0].expired && !stored.clients[0].active());
        let cfg = || fs::read_to_string(tmp.0.join("pa-users.toml")).unwrap();
        assert!(!cfg().contains(&public));
        assert_eq!(
            apply(
                &node,
                &mut state,
                Request::Access {
                    revision: 2,
                    id: 1,
                    enabled: true
                }
            )
            .err(),
            Some("expired")
        );
        let cmd = Request::Terms {
            revision: 2,
            id: 1,
            group: String::new(),
            term: Term::Unlimited,
        };
        let (state, change) = commit(&tmp.0, &node, &state, cmd, || restore(&tmp.0)).unwrap();
        assert!(change.profile.is_none());
        assert!(state.clients[0].active());
        assert!(cfg().contains(&public));
        assert!(!cfg().contains("# client-terms"));
    }

    #[test]
    fn renew_never_cancels_a_manual_block_or_replays_a_stale_change() {
        let (_tmp, node, mut state) = fixture();
        apply(&node, &mut state, add()).unwrap();
        apply(
            &node,
            &mut state,
            Request::Access {
                revision: 1,
                id: 1,
                enabled: false,
            },
        )
        .unwrap();
        let terms = || Request::Terms {
            revision: 2,
            id: 1,
            group: "Team".into(),
            term: Term::Month,
        };
        apply(&node, &mut state, terms()).unwrap();
        assert_eq!(apply(&node, &mut state, terms()).err(), Some("conflict"));
        assert!(!state.clients[0].active());
        assert!(state.clients[0].expires_at.is_some());
        assert_eq!(state.clients[0].group, "Team");
    }

    #[test]
    fn overdue_keys_are_excluded_before_the_agent_starts() {
        let (tmp, node, mut state) = fixture();
        apply(&node, &mut state, add()).unwrap();
        state.clients[0].expires_at = Some(1);
        save_json(&tmp.0.join(REGISTRY), &state).unwrap();
        restore(&tmp.0).unwrap();
        assert!(!fs::read_to_string(tmp.0.join("pa-users.toml"))
            .unwrap()
            .contains("[[peer]]"));
        assert!(enforce_terms(&tmp.0, &mut state, 2, || Err("offline".into())).is_err());
        let stored: Registry = read_json(&tmp.0.join(REGISTRY)).unwrap();
        assert!(stored.clients[0].expired);
    }

    #[test]
    fn full_client_lifecycle_and_no_private_key_at_rest() {
        let (tmp, node, state) = fixture();
        let dir = &tmp.0;
        let reload = || restore(dir);
        let (state, change) = commit(dir, &node, &state, add(), reload).unwrap();
        let profile = Profile::from_toml(change.profile.as_ref().unwrap()).unwrap();
        assert!(change.profile.as_ref().unwrap().len() < 2953);
        assert_eq!(profile.view().addresses.len(), 2);
        assert!(profile.pq_private_key_bytes().is_some());
        let active = || {
            config::load_and_check_config(&dir.join("pa-users.toml"))
                .unwrap()
                .peers
        };
        assert_eq!(active().len(), 1);
        assert!(active()[0].pq_public_key.is_some());
        assert_eq!(
            profile::public_key_of(profile.private_key_bytes()).unwrap(),
            active()[0].public_key
        );
        let persisted = fs::read_to_string(dir.join(REGISTRY)).unwrap();
        assert!(!persisted.contains("private") && !persisted.contains("profile"));
        assert!(matches!(
            commit(dir, &node, &state, add(), reload),
            Err("conflict")
        ));
        let (state, _) = commit(
            dir,
            &node,
            &state,
            Request::Rename {
                revision: 1,
                id: 1,
                name: "Ноутбук".into(),
            },
            || panic!("unnecessary restart"),
        )
        .unwrap();
        let (state, _) = commit(
            dir,
            &node,
            &state,
            Request::Access {
                revision: 2,
                id: 1,
                enabled: false,
            },
            reload,
        )
        .unwrap();
        assert!(active().is_empty());
        let (state, new) = commit(
            dir,
            &node,
            &state,
            Request::Reissue { revision: 3, id: 1 },
            reload,
        )
        .unwrap();
        assert!(new.profile.is_some());
        assert!(active().is_empty());
        let (state, _) = commit(
            dir,
            &node,
            &state,
            Request::Access {
                revision: 4,
                id: 1,
                enabled: true,
            },
            reload,
        )
        .unwrap();
        assert_ne!(
            profile::public_key_of(profile.private_key_bytes()).unwrap(),
            active()[0].public_key
        );
        let (state, _) = commit(
            dir,
            &node,
            &state,
            Request::Delete { revision: 5, id: 1 },
            reload,
        )
        .unwrap();
        assert!(state.clients.is_empty() && active().is_empty());
        let (state, reply) = commit(
            dir,
            &node,
            &state,
            Request::Create {
                revision: 6,
                group: String::new(),
                term: Term::Unlimited,
                name: "Office".into(),
            },
            reload,
        )
        .unwrap();
        assert_eq!(reply.id, 7);
        assert_eq!(state.clients[0].slot, 2);
    }

    #[test]
    fn failed_reload_restores_the_previous_generation() {
        let (tmp, node, state) = fixture();
        let mut tries = 0;
        let result = commit(&tmp.0, &node, &state, add(), || {
            tries += 1;
            restore(&tmp.0)?;
            if tries == 1 {
                return Err("testing".into());
            }
            Ok(())
        });
        assert!(matches!(result, Err("reload")));
        assert_eq!(tries, 2);
        let restored: Registry = read_json(&tmp.0.join(REGISTRY)).unwrap();
        assert!(restored.clients.is_empty());
        assert!(config::load_and_check_config(&tmp.0.join("pa-users.toml"))
            .unwrap()
            .peers
            .is_empty());
    }
}
