//! Linux adapter for OpenWrt netifd and rpcd. The protocol itself is unchanged.

mod enroll;
mod profiles;
mod settings;
mod status;
#[cfg(test)]
mod tests;
mod vault;

use std::io::{self, Read};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use serde::Deserialize;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use super::{dataplane::Shared, linux, managed::Pool};
use crate::config::{check_config_files, Config};
use vault::Vault;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Debug, clap::Subcommand)]
pub(crate) enum Action {
    /// Check the public IP via this running client only (one HTTPS request to Cloudflare).
    CheckExit {
        interface: String,
        family: super::router_exit::Family,
    },
    /// Check the saved UCI settings and referenced files without opening a tunnel.
    Check { interface: String },
    /// Run a tunnel as the supervised netifd process.
    Run { interface: String },
    /// Check the firewall policy for the next profile without changing it.
    CheckAccess {
        interface: String,
        #[arg(long)]
        home: bool,
    },
    /// Prepare an unregistered app profile and its public keys on stdout (private JSON).
    Prepare {
        interface: String,
        transport: String,
    },
    /// Register a client and write its one-time TOML profile to a private file.
    Issue {
        interface: String,
        name: String,
        transport: String,
        #[arg(long)]
        home: bool,
    },
    /// Revoke a previously issued profile, leaving manual peers untouched.
    Revoke { interface: String, id: String },
    /// rpcd executable plug-in entry point.
    Rpc {
        operation: String,
        method: Option<String>,
    },
}

pub(super) struct Link {
    names: Vec<String>,
    routes: bool,
    default_route: bool,
    uplink: Option<String>,
    pub(super) transit: Option<std::net::Ipv4Addr>,
}

fn ubus(object: &str, method: &str, message: &Value) -> Result<Value> {
    let out = Command::new("/bin/ubus")
        .args(["-S", "call", object, method, &message.to_string()])
        .output()?;
    if !out.status.success() {
        return Err(format!("ubus {object} {method} failed ({})", out.status).into());
    }
    if out.stdout.is_empty() {
        return Ok(Value::Null);
    }
    Ok(serde_json::from_slice(&out.stdout)?)
}

fn notify(message: &Value) -> Result<()> {
    ubus("network.interface", "notify_proto", message).map(|_| ())
}

// Only opt in servers with a dedicated profile generator and an explicit
// allocation range. Manual servers and transit links keep their old routing.
pub(super) fn pool(name: &str, cfg: &Config) -> Option<Pool> {
    let settings = ubus(
        "uci",
        "get",
        &json!({"config":"alpha_profiles", "section":name}),
    )
    .ok()?;
    let section = &settings["values"];
    if section[".type"] != "server" || section[".anonymous"] != false {
        return None;
    }
    let range = section["pool"].as_str()?.parse::<ipnet::Ipv4Net>().ok()?;
    if !(16..=30).contains(&range.prefix_len()) || range.addr() != range.network() {
        return None;
    }
    Pool::router(cfg, range)
}

impl Link {
    /// netifd requires *all* declared dependencies. Do the same route lookup
    /// before pinning a multi-address HTTPS host, e.g. A + AAAA on IPv4 WAN.
    pub(super) fn https_addresses(&self, answers: Vec<SocketAddr>) -> Vec<SocketAddr> {
        alpha_cli::client::select_https_addresses(answers, |addr| {
            let ip = addr.ip();
            if ip.is_loopback() {
                return true;
            }
            let mut route = json!({"target":ip,"v6":ip.is_ipv6()});
            if let Some(uplink) = &self.uplink {
                route["interface"] = json!(uplink);
            }
            ubus("network", "add_host_route", &route).is_ok()
        })
    }

    /// Install the bypass for the exact addresses resolved by the HTTPS
    /// client, before publishing any routes that could capture the tunnel.
    pub(super) fn ready(
        self,
        name: &str,
        cfg: &Config,
        endpoints: &[IpAddr],
        shared: Arc<Shared>,
        pool: Option<Pool>,
    ) -> Result<status::Socket> {
        for host in endpoints {
            if host.is_loopback() {
                continue;
            }
            let mut dep = json!({"action":6, "interface":name, "host":host});
            if let Some(uplink) = &self.uplink {
                dep["ifname"] = json!(uplink);
            }
            notify(&dep)?;
        }
        let update = self.update(name, cfg);
        let socket = status::listen(name, cfg, self.names, shared, pool)?;
        notify(&update)?;
        Ok(socket)
    }
}

fn fixed_port(cfg: &Config) -> bool {
    cfg.interface.listen_port.is_some() || cfg.interface.udp_source_port.is_some()
}

// A fixed port conflict persists until the operator frees or changes the port.
// Let netifd retry transient failures (e.g. uplink not ready).
fn start_failure(fixed: bool, err: &(dyn std::error::Error + 'static)) -> (&'static str, bool) {
    if fixed
        && err
            .downcast_ref::<std::io::Error>()
            .is_some_and(|e| e.kind() == std::io::ErrorKind::AddrInUse)
    {
        ("ALPHA_PORT", true)
    } else {
        ("ALPHA_START", false)
    }
}

fn report_failure(name: &str, code: &str, block_restart: bool) {
    let _ = notify(&json!({"action":3,"interface":name,"error":[code]}));
    if block_restart {
        let _ = notify(&json!({"action":4,"interface":name}));
    }
}

pub(crate) fn run(action: Action) -> Result<()> {
    let vault = Vault(Path::new("/etc/alpha/keys"));
    let name = match &action {
        Action::CheckExit { interface, family } => {
            return super::router_exit::run("openwrt", interface, *family);
        }
        Action::Check { interface } | Action::Run { interface } => interface,
        Action::CheckAccess { interface, home } => return profiles::check_access(interface, *home),
        Action::Prepare {
            interface,
            transport,
        } => return profiles::prepare(&vault, interface, transport),
        Action::Issue {
            interface,
            name,
            transport,
            home,
        } => {
            use std::io::{IsTerminal, Write};
            if io::stdout().is_terminal() {
                return Err("redirect the private profile to a protected file".into());
            }
            let access = if *home { "home" } else { "internet" };
            let delivery = profiles::issue(&vault, interface, name, transport, access)?;
            io::stdout().lock().write_all(delivery.profile.as_bytes())?;
            return Ok(());
        }
        Action::Revoke { interface, id } => {
            profiles::revoke(&vault, interface, id)?;
            return Ok(());
        }
        Action::Rpc { operation, method } => return rpc(&vault, operation, method.as_deref()),
    };
    linux::validate_ifname(name)?;
    let loaded = settings::load(name, &vault).and_then(|(cfg, link)| {
        check_config_files(&cfg)?;
        Ok((cfg, link))
    });
    if matches!(action, Action::Check { .. }) {
        let (cfg, _) = loaded?;
        println!(
            "config OK ({} peer(s), mtu={})",
            cfg.peers.len(),
            cfg.interface.effective_mtu()
        );
        return Ok(());
    }
    let (cfg, link) = loaded.inspect_err(|_| {
        report_failure(name, "ALPHA_CONFIG", true);
    })?;
    if Path::new("/sys/class/net").join(name).exists() {
        report_failure(name, "ALPHA_DEVICE", true);
        return Err("interface already exists".into());
    }
    crate::init_logging();
    let fixed = fixed_port(&cfg);
    linux::run_up(cfg, name, linux::Network::Netifd(link)).inspect_err(|err| {
        let (code, block_restart) = start_failure(fixed, err.as_ref());
        report_failure(name, code, block_restart);
    })
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Request {
    interface: String,
    name: String,
    transport: String,
    access: String,
    id: String,
    kind: String,
    value: Zeroizing<String>,
    profile: Zeroizing<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExitRequest {
    interface: String,
    family: String,
    // The HTTP-to-ubus bridge can supply session metadata. rpcd enforces the ACL.
    #[serde(default, rename = "ubus_rpc_session")]
    _session: Option<serde::de::IgnoredAny>,
}

fn rpc(vault: &Vault<'_>, operation: &str, method: Option<&str>) -> Result<()> {
    if operation == "list" {
        println!(
            "{}",
            json!({
                "store":{"kind":"","value":""}, "public":{"id":""}, "import":{"profile":""},
                "psk":{}, "status":{}, "profiles":{},
                "check_exit":{"interface":"","family":""},
                "issue":{"interface":"","name":"","transport":"","access":""},
                "revoke":{"interface":"","id":""}
            })
        );
        return Ok(());
    }
    if operation != "call" {
        return Err("unknown rpcd operation".into());
    }
    // rpcd passes inputs on stdin. Never echo input or a parser error.
    let mut input = Zeroizing::new(String::new());
    const LIMIT: u64 = 128 * 1024;
    io::stdin().take(LIMIT + 1).read_to_string(&mut input)?;
    if method == Some("check_exit") && input.len() <= LIMIT as usize {
        use clap::ValueEnum;
        if let Ok(r) = serde_json::from_str::<ExitRequest>(&input) {
            if let (Ok(()), Ok(family)) = (
                linux::validate_ifname(&r.interface),
                super::router_exit::Family::from_str(&r.family, false),
            ) {
                // The CLI prints only the validated result on success.
                if super::router_exit::run("openwrt", &r.interface, family).is_err() {
                    println!(r#"{{"error":"EXIT_UNAVAILABLE"}}"#);
                }
                return Ok(());
            }
        }
        println!(r#"{{"error":"BAD_REQUEST"}}"#);
        return Ok(());
    }
    let req = if input.len() <= LIMIT as usize {
        serde_json::from_str::<Request>(&input).ok()
    } else {
        None
    };
    let reply = match (method, req) {
        (Some("store"), Some(r)) => vault
            .store(&r.kind, r.value.trim())
            .map(|id| json!({"id":id}))
            .unwrap_or_else(|_| json!({"error":"INVALID_KEY"})),
        (Some("public"), Some(r)) => vault
            .public(&r.id)
            .map(|key| json!({"public_key":key}))
            .unwrap_or_else(|_| json!({"error":"MISSING_KEY"})),
        (Some("import"), Some(r)) => vault
            .import(&r.profile)
            .map(|settings| json!({"settings":settings}))
            .unwrap_or_else(|_| json!({"error":"INVALID_PROFILE"})),
        (Some("psk"), Some(_)) => {
            // A fresh PSK for copying once. No method reads back a saved PSK.
            let key = crate::keys::generate_psk_b64();
            println!("{{\"psk\":\"{}\"}}", key.as_str());
            return Ok(());
        }
        (Some("status"), Some(_)) => json!({"interfaces":status::snapshots()}),
        (Some("profiles"), Some(_)) => {
            profiles::list().unwrap_or_else(|_| json!({"error":"NOT_CONFIGURED"}))
        }
        (Some("issue"), Some(r)) => {
            match profiles::issue(vault, &r.interface, &r.name, &r.transport, &r.access) {
                Ok(delivery) => return profiles::reply(delivery),
                Err(error) => json!({"error":error}),
            }
        }
        (Some("revoke"), Some(r)) => match profiles::revoke(vault, &r.interface, &r.id) {
            Ok(()) => json!({"ok":true}),
            Err(error) => json!({"error":error}),
        },
        _ => json!({"error":"BAD_REQUEST"}),
    };
    println!("{reply}");
    Ok(())
}
