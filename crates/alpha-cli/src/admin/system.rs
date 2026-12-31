//! The installer, the local privileged agent and the sandboxed HTTP service.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use clap::{Parser, Subcommand};
use rand_core::{OsRng, RngCore};
use serde::{de::DeserializeOwned, Serialize};
use zeroize::Zeroizing;

#[path = "agent.rs"]
mod agent;
#[path = "budget.rs"]
mod budget;
#[path = "certificate.rs"]
mod certificate;
#[path = "delivery.rs"]
mod delivery;
#[path = "directory.rs"]
mod directory;
#[path = "failover.rs"]
mod failover;
#[path = "links.rs"]
mod links;
#[path = "measure.rs"]
mod measure;
#[path = "metrics.rs"]
mod metrics;
#[path = "node.rs"]
mod node;
#[path = "observation.rs"]
mod observation;
#[path = "observer.rs"]
mod observer;
#[cfg(feature = "panel-passkeys")]
#[path = "passkeys.rs"]
mod passkeys;
#[path = "policy.rs"]
mod policy;
#[path = "prepared.rs"]
mod prepared;
#[path = "recovery.rs"]
mod recovery;
#[path = "release.rs"]
mod release;
#[path = "request.rs"]
mod request;
#[path = "speed.rs"]
mod speed;
#[path = "totp.rs"]
mod totp;
#[path = "web.rs"]
mod web;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
const ROOT: &str = "/etc/alpha-console";
const SOCKET: &str = "/run/alpha-console/control.sock";
const USERS: &str = "pa-users";
const PORT: u16 = 8787;

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    mode: Mode,
}

#[derive(Subcommand)]
enum Mode {
    /// Create a new node in the empty, root-only state directory.
    Init(node::Options),
    /// Observe primary and reserve exits and apply the operator's policy.
    WatchExits,
    /// Pin an available exit or enable automatic failover.
    ChooseExit { mode: failover::Choice },
    /// Serve the optional, peer-bound relay control socket.
    Links,
    /// Coordinate a transport change with a directly attached peer.
    LinkRequest {
        #[arg(value_enum)]
        operation: links::Operation,
    },
    /// Collect link samples outside the HTTP and forwarding processes.
    Observe,
    /// Measure a tunnel segment or the primary cascade, never an external host.
    Speedtest {
        #[arg(long)]
        reserve: bool,
        #[arg(long,conflicts_with="reserve",value_parser=clap::value_parser!(u8).range(1..=8))]
        segment: Option<u8>,
        /// Require the complete primary route, optionally checking its length.
        #[arg(long, conflicts_with_all = ["reserve", "segment"], value_name = "HOPS",
            value_parser = clap::value_parser!(u8).range(1..=8))]
        chain: Option<Option<u8>>,
    },
    /// Check local and downstream status.
    Doctor,
    /// Run the local command socket. No TCP listener or HTTP parsing.
    Agent,
    /// Serve embedded assets and the authenticated API on loopback.
    Web,
    /// Print supported panel state formats without reading any credentials.
    WebCapabilities,
    /// Print licenses and source locations for the panel's WebAuthn libraries.
    #[cfg(feature = "panel-passkeys")]
    WebLicenses,
    /// Replace both access tokens. Requires a web service restart.
    ResetTokens,
    /// Render a checked tunnel configuration from the committed registry.
    Render,
    /// Keep a copy of the domain's certificate for the tunnel over HTTPS.
    Certificate {
        /// Return after the first look.
        #[arg(long)]
        once: bool,
        /// Print the systemd unit of this service.
        #[arg(long, conflicts_with = "once")]
        unit: bool,
    },
    /// Move the panel to its own port, so the tunnel takes port 443, or back
    /// to port 443. Changes a copy of the node's directory.
    MovePanel {
        path: std::path::PathBuf,
        #[arg(long)]
        port: Option<u16>,
    },
    /// Inspect an isolated copy before it can replace the working configuration.
    CheckArchive {
        path: std::path::PathBuf,
        #[arg(long)]
        tokens: bool,
        #[arg(long)]
        ports: bool,
    },
    /// Swap two managed directory trees as one Linux filesystem operation.
    #[cfg(target_env = "gnu")]
    SwapArchive { path: std::path::PathBuf },
    /// Validate and normalize an IPv4/IPv6 prefix list for the entry node.
    Prefixes {
        /// Prepare empty sets for a full cascade.
        #[arg(long)]
        empty: bool,
    },
}

pub(super) fn run() -> Result<()> {
    let mode = Cli::parse().mode;
    if matches!(mode, Mode::Web) {
        return tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?
            .block_on(web::serve());
    }
    let dir = Path::new(ROOT);
    match mode {
        Mode::Init(options) => {
            let invite = node::create(dir, options, io::stdin().lock())?;
            if let Some(token) = invite {
                writeln!(io::stdout().lock(), "{}", token.as_str())?;
            }
            Ok(())
        }
        Mode::LinkRequest { operation } => links::send(dir, operation),
        Mode::WatchExits => failover::watch(dir),
        Mode::ChooseExit { mode } => failover::choose(dir, mode, None),
        Mode::Links => links::serve(dir),
        Mode::Observe => observer::serve(),
        Mode::Speedtest { reserve, segment, chain } => {
            if (segment.is_some() || chain.is_some()) && !dir.join("pa-users.toml").is_file() {
                return Err("Выбрать участок или весь каскад можно только на входе.".into());
            }
            if let Some(hops) = chain {
                return measure::command_chain(dir, hops);
            }
            measure::command(
                dir,
                if reserve {
                    observation::RESERVE
                } else {
                    segment.unwrap_or(1) - 1
                },
            )
        }
        Mode::Doctor => observer::doctor(dir),
        Mode::Agent => agent::serve(dir),
        Mode::WebCapabilities => {
            writeln!(io::stdout().lock(), "state-v1\ntotp-v1")?;
            #[cfg(feature = "panel-passkeys")]
            writeln!(io::stdout().lock(), "passkeys-v1")?;
            Ok(())
        }
        #[cfg(feature = "panel-passkeys")]
        Mode::WebLicenses => {
            io::stdout()
                .lock()
                .write_all(include_bytes!("../../../../docs/panel-licenses.txt"))?;
            Ok(())
        }
        Mode::Web => unreachable!(),
        Mode::ResetTokens => tokens(dir),
        Mode::Render => agent::restore(dir),
        Mode::Certificate { unit: true, .. } => {
            io::stdout()
                .lock()
                .write_all(certificate::UNIT.as_bytes())?;
            Ok(())
        }
        Mode::Certificate { once, .. } => certificate::serve(once),
        Mode::MovePanel { path, port } => node::move_panel(&path, port)
            .map_err(|_| "Выберите для панели другой свободный порт от 1024. Порты вроде 5060, 6000 и 10080 не открывают браузеры.".into()),
        #[cfg(target_env = "gnu")]
        Mode::SwapArchive { path } => recovery::swap(dir, &path),
        Mode::CheckArchive {
            path,
            tokens: rotate,
            ports,
        } => {
            recovery::check(&path)
                .map_err(|_| "Архив не прошёл проверку конфигурации и ключей.")?;
            if ports {
                let node: node::Node = read_json(&path.join("node.json"))?;
                println!(
                    "{} {}",
                    node.endpoint.map_or(0, |e| e.port()),
                    node.next.map_or(0, |e| e.port())
                );
            }
            if rotate {
                if path.join("admin.token").exists() || path.join("metrics.token").exists() {
                    return Err("Ключи уже существуют.".into());
                }
                tokens(&path)?;
            }
            Ok(())
        }
        Mode::Prefixes { empty } => {
            let list = if empty {
                node::sets(&[], &[])
            } else {
                node::prefixes(io::stdin().lock())?
            };
            io::stdout().lock().write_all(list.as_bytes())?;
            Ok(())
        }
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn random_token() -> Zeroizing<String> {
    let mut bytes = Zeroizing::new([0; 32]);
    OsRng.fill_bytes(&mut *bytes);
    Zeroizing::new(URL_SAFE_NO_PAD.encode(*bytes))
}

fn tokens(dir: &Path) -> Result<()> {
    for filename in ["admin.token", "metrics.token"] {
        atomic(&dir.join(filename), random_token().as_bytes())?;
    }
    Ok(())
}

// Always replace a regular file in a private directory on the same filesystem.
// Readers (including systemd during boot) see either entire generation.
fn atomic(path: &Path, data: &[u8]) -> Result<()> {
    let parent = path.parent().ok_or("missing parent")?;
    let tmp = parent.join(format!(".new-{:016x}", OsRng.next_u64()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let mut write = || -> io::Result<()> {
        file.write_all(data)?;
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        File::open(parent)?.sync_all()
    };
    if let Err(err) = write() {
        let _ = fs::remove_file(tmp);
        return Err(err.into());
    }
    Ok(())
}

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    Ok(serde_json::from_reader(File::open(path)?)?)
}

fn save_json(path: &Path, data: &impl Serialize) -> Result<()> {
    atomic(path, &serde_json::to_vec(data)?)
}

fn bounded(input: impl Read, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(limit.min(4096)));
    input.take((limit + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err("input too large".into());
    }
    Ok(bytes)
}

fn checked(cmd: &mut Command) -> Result<()> {
    if !cmd.status()?.success() {
        return Err("system command failed".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{os::unix::fs::DirBuilderExt, path::PathBuf};

    #[test]
    fn speedtest_chain_accepts_only_a_bounded_primary_route() {
        let accepts = |args: &[&str]| {
            Cli::try_parse_from(
                ["alpha-admin", "speedtest"]
                    .into_iter()
                    .chain(args.iter().copied()),
            )
            .is_ok()
        };
        for valid in [
            &["--chain"][..],
            &["--chain", "1"],
            &["--chain", "8"],
            &["--segment", "8"],
            &["--reserve"],
        ] {
            assert!(accepts(valid));
        }
        for bad in [
            &["--chain", "0"][..],
            &["--chain", "9"],
            &["--chain", "example.org"],
            &["--chain", "--reserve"],
            &["--chain", "--segment", "2"],
        ] {
            assert!(!accepts(bad));
        }
    }

    pub(super) struct Temp(pub PathBuf);
    impl Temp {
        pub(super) fn new() -> Self {
            let path = std::env::temp_dir().join(format!("alpha-admin-{:016x}", OsRng.next_u64()));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}
