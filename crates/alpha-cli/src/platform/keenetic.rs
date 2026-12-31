//! KeeneticOS assigns policies to OpkgTun<N>. The Linux TUN can be
//! ephemeral (owned by Alpha) or persistent (owned by KeeneticOS).

mod monitor;
mod ndm;
mod panel;
mod register;
mod server;
mod store;
mod supervisor;

use std::{
    io::Read,
    path::{Path, PathBuf},
};

use alpha_cli::profile::MAX_PROFILE_LEN;
use zeroize::Zeroizing;

use crate::config::{load_and_check_config, Config};

use super::linux::{run_up, Network};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Debug, clap::Subcommand)]
pub(crate) enum Action {
    /// Check the public IP via this running client only (one HTTPS request to Cloudflare).
    CheckExit {
        #[arg(long, value_parser = clap::value_parser!(u8).range(0..=15))]
        slot: u8,
        family: super::router_exit::Family,
    },
    /// Run the profile supervisor and authenticated local control panel.
    Panel(panel::Options),
    /// Supervise enabled profiles, without any HTTP listener.
    Service,
    /// Configure startup for a saved link while the service is stopped.
    Autostart {
        #[arg(long, value_parser = clap::value_parser!(u8).range(0..=15))]
        slot: u8,
        #[arg(long, action = clap::ArgAction::Set)]
        enabled: bool,
        /// Use a persistent TUN already configured in KeeneticOS.
        #[arg(long)]
        registered: bool,
    },
    /// Create a server with an independent key pair and subnet.
    Server {
        #[arg(long, value_parser = clap::value_parser!(u8).range(0..=15))]
        slot: u8,
        #[arg(long)]
        name: String,
        #[command(flatten)]
        settings: server::Settings,
    },
    /// Configure HTTPS for a stopped server, using the files in tls-N/.
    Https {
        #[arg(long, value_parser = clap::value_parser!(u8).range(0..=15))]
        slot: u8,
        /// Name or IP and external TCP port, e.g. alpha.example.org:8443.
        #[arg(long, required_unless_present = "disable", conflicts_with = "disable")]
        endpoint: Option<String>,
        /// Embed ca.der as the sole trust anchor in issued HTTPS profiles.
        #[arg(long, requires = "endpoint")]
        private_ca: bool,
        /// Stop offering HTTPS. Existing UDP access remains available.
        #[arg(long)]
        disable: bool,
    },
    /// Issue a new client profile. The output file must not already exist.
    Issue {
        #[arg(long, value_parser = clap::value_parser!(u8).range(0..=15))]
        slot: u8,
        #[arg(long)]
        name: String,
        #[arg(short, long)]
        output: PathBuf,
        #[arg(long, default_value="udp",value_parser=["udp","https","auto"])]
        transport: String,
    },
    /// List client IDs, names and addresses without keys.
    Peers {
        #[arg(long, value_parser = clap::value_parser!(u8).range(0..=15))]
        slot: u8,
    },
    /// Remove the selected public keys from a stopped server.
    Revoke {
        #[arg(long, value_parser = clap::value_parser!(u8).range(0..=15))]
        slot: u8,
        #[arg(long)]
        id: String,
    },
    /// Import an app profile from standard input into an empty slot.
    Import {
        #[arg(long, value_parser = clap::value_parser!(u8).range(0..=15))]
        slot: u8,
        #[arg(long)]
        name: String,
    },
    /// Start a saved profile in the foreground.
    Start {
        #[arg(long, value_parser = clap::value_parser!(u8).range(0..=15))]
        slot: u8,
        #[arg(long)]
        registered: bool,
        /// Read '?' requests on stdin. Stop on EOF. Used by the local panel.
        #[arg(long)]
        monitor: bool,
    },
    /// Run a client or server in the foreground without installing peer routes.
    Run {
        /// CLI configuration with keys in separate files.
        file: PathBuf,
        /// N in OpkgTunN. Pick an unused interface number.
        #[arg(long, value_parser = clap::value_parser!(u8).range(0..=15))]
        slot: u8,
        /// Attach to an existing persistent OpkgTun configured in KeeneticOS.
        #[arg(long)]
        registered: bool,
    },
    /// Preview commands, or create a new OpkgTun via ndmc with --apply.
    Ndm {
        file: PathBuf,
        #[arg(long, value_parser = clap::value_parser!(u8).range(0..=15))]
        slot: u8,
        /// Include client Internet access commands. Check the WAN route first.
        #[arg(long)]
        policy: bool,
        /// Create an unused interface. No default route or persistent save.
        #[arg(long, conflicts_with = "policy")]
        apply: bool,
    },
}

pub(crate) fn run(root: &Path, action: Action) -> Result<()> {
    match action {
        Action::CheckExit { slot, family } => {
            super::router_exit::run("keenetic", &format!("opkgtun{slot}"), family)
        }
        Action::Panel(options) => panel::run(root, options),
        Action::Service => supervisor::run(root),
        Action::Autostart {
            slot,
            enabled,
            registered,
        } => {
            let _store = store::Store::open(root)?;
            let dir = store::directory(root, slot)?;
            let _lease = server::lease(&dir)?;
            let mut entry = store::Entry::load(&dir)?;
            entry.enabled = enabled;
            entry.registered = registered;
            entry.save(&dir)
        }
        Action::Server {
            slot,
            name,
            settings,
        } => settings.create(&store::Store::open(root)?, slot, &name),
        Action::Https {
            slot,
            endpoint,
            private_ca,
            ..
        } => server::change(root, slot, |server, _| {
            server.tls = endpoint.map(|endpoint| server::Tls {
                endpoint,
                private_ca,
            });
            Ok(())
        }),
        Action::Issue {
            slot,
            name,
            output,
            transport,
        } => server::change(root, slot, |server, dir| {
            let profile = server.issue(dir, &name, &transport)?;
            alpha_cli::keys::write_secret_file(&output, profile.trim_end())?;
            Ok(())
        }),
        Action::Revoke { slot, id } => server::change(root, slot, |server, _| server.revoke(&id)),
        Action::Peers { slot } => {
            let mut entry = store::Entry::load(&store::directory(root, slot)?)?;
            for peer in &entry.server()?.peers {
                println!("{}\t{}\t{}", peer.id, peer.ip, peer.name);
            }
            Ok(())
        }
        Action::Import { slot, name } => {
            let mut input = Zeroizing::new(String::with_capacity(MAX_PROFILE_LEN + 1));
            std::io::stdin()
                .take(MAX_PROFILE_LEN as u64 + 1)
                .read_to_string(&mut input)?;
            store::Store::open(root)?.import(slot, &name, &input)?;
            println!("Saved client for OpkgTun{slot}");
            Ok(())
        }
        Action::Start {
            slot,
            registered,
            monitor,
        } => {
            let dir = store::directory(root, slot)?;
            let _lease = server::lease(&dir)?;
            let cfg = store::Entry::load(&dir)?.config(&dir)?;
            start(cfg, slot, registered, monitor.then_some(dir))
        }
        Action::Run {
            file,
            slot,
            registered,
        } => start(load_and_check_config(&file)?, slot, registered, None),
        Action::Ndm {
            file,
            slot,
            policy,
            apply,
        } => {
            let mut cfg = load_and_check_config(&file)?;
            prepare(&mut cfg)?;
            if apply {
                register::create(&cfg, slot)?;
                println!("Created OpkgTun{slot} in the running configuration");
                return Ok(());
            }
            for command in ndm::commands(&cfg, slot, policy)? {
                println!("{command}");
            }
            Ok(())
        }
    }
}

pub(super) use monitor::{watch, Session};
pub(super) use ndm::attach;

fn start(mut cfg: Config, slot: u8, registered: bool, monitor: Option<PathBuf>) -> Result<()> {
    prepare(&mut cfg)?;
    let name = format!("opkgtun{slot}");
    // A second multiqueue opener must not join another application's TUN.
    if !registered && nix::net::if_::if_nametoindex(name.as_str()).is_ok() {
        return Err(format!("{name} already exists").into());
    }
    ndm::check_addresses(&cfg.interface.address, slot)?;
    run_up(
        cfg,
        &name,
        Network::Keenetic {
            registered,
            monitor,
        },
    )
}

fn prepare(cfg: &mut Config) -> Result<()> {
    if cfg.interface.listen_port.is_none() {
        if cfg.peers.len() != 1 {
            return Err("a Keenetic client needs one server".into());
        }
        // A client address must not introduce a connected route to the LAN,
        // the uplink or the remote endpoint. Keep prefixes in allowed_ips only.
        for address in &mut cfg.interface.address {
            *address = address.addr().into();
        }
    } else if cfg.interface.address.iter().any(|a| a.prefix_len() == 0) {
        return Err("a server address must not install a default route".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(port: &str) -> Config {
        let key = alpha_cli::keys::generate_private_key_b64();
        let public = alpha_cli::keys::derive_public_key_b64(&key).unwrap();
        let endpoint = if port.is_empty() {
            r#"endpoint = "192.0.2.1:51720""#
        } else {
            ""
        };
        crate::config::parse_and_validate_config(&format!(
            r#"[interface]
private_key_file = "unused"
address = ["10.71.9.2/24", "fd77:71::2/64"]
{port}
[[peer]]
public_key = "{public}"
allowed_ips = ["0.0.0.0/0", "::/0"]
{endpoint}"#
        ))
        .unwrap()
    }

    #[test]
    fn client_takes_only_host_addresses_and_keeps_peer_prefixes() {
        let mut cfg = config("");
        prepare(&mut cfg).unwrap();
        assert_eq!(cfg.interface.address[0].prefix_len(), 32);
        assert_eq!(cfg.interface.address[1].prefix_len(), 128);
        assert!(cfg.peers[0].allowed_ips.iter().all(|a| a.prefix_len() == 0));
        cfg.peers.clear();
        assert!(prepare(&mut cfg).is_err());
    }

    #[test]
    fn server_retains_its_subnet_but_never_a_default_route() {
        let mut cfg = config("listen_port = 51720");
        prepare(&mut cfg).unwrap();
        assert_eq!(cfg.interface.address[0].prefix_len(), 24);
        cfg.interface.address.push("::/0".parse().unwrap());
        assert!(prepare(&mut cfg).is_err());
    }
}
