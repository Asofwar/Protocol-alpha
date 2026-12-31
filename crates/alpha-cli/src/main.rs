//! `alpha` command-line tool for Protocol Alpha (`ROADMAP.md` T-06, T-07).

#![forbid(unsafe_code)]

mod platform;
mod service_cmd;
mod update_cmd;

// Shared with the library (and through it with other clients, such as the
// Android bridge); `crate::config` and friends keep working in `platform`.
#[cfg(target_os = "linux")]
use alpha_cli::routing;
use alpha_cli::{config, keys};

use std::fmt;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use alpha_cli::diagnose;
use alpha_cli::transport::https_client::HttpsFraming;
use clap::{Parser, Subcommand};
use zeroize::Zeroizing;

use config::{load_and_check_config, peer_pq_public_keys};
use keys::{
    derive_pq_public_key_b64, derive_public_key_b64, generate_pq_private_key_b64,
    generate_private_key_b64, generate_psk_b64, parse_public_key_b64, read_pq_private_key_file,
    read_private_key_file, read_psk_file, write_secret_file,
};
use platform::DEFAULT_INTERFACE_NAME;

/// Exit code when stdout is closed early (`alpha diagnose | head`): the
/// code a shell shows for a process killed by SIGPIPE (128 + 13).
const EXIT_STDOUT_CLOSED: u8 = 141;

/// `println!` that returns an error instead of panicking when stdout is
/// closed; use it with `?`.
macro_rules! outln {
    ($($arg:tt)*) => {
        writeln!(io::stdout(), $($arg)*).map_err(stdout_error)
    };
}

/// The reader of stdout has gone away: nothing more can be printed. Ends
/// the program quietly with [`EXIT_STDOUT_CLOSED`].
#[derive(Debug)]
struct StdoutClosed;

impl fmt::Display for StdoutClosed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("stdout is closed")
    }
}

impl std::error::Error for StdoutClosed {}

/// An error writing to stdout, with a closed pipe told apart.
fn stdout_error(err: io::Error) -> Box<dyn std::error::Error> {
    if err.kind() == io::ErrorKind::BrokenPipe {
        Box::new(StdoutClosed)
    } else {
        err.into()
    }
}

/// Protocol Alpha CLI.
#[derive(Debug, Parser)]
#[command(name = "alpha", version, about = "Protocol Alpha CLI")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Check the running client inside a MikroTik RouterOS container.
    #[cfg(all(target_os = "linux", feature = "routeros"))]
    Routeros {
        #[command(subcommand)]
        action: platform::routeros::Action,
    },
    /// KeeneticOS integration for Entware.
    #[cfg(all(target_os = "linux", feature = "keenetic"))]
    Keenetic {
        /// Private directory of saved router profiles.
        #[arg(long, default_value = "/opt/etc/alpha-keenetic", global = true)]
        root: std::path::PathBuf,
        #[command(subcommand)]
        action: platform::keenetic::Action,
    },
    /// OpenWrt integration for netifd and rpcd.
    #[cfg(all(target_os = "linux", feature = "openwrt"))]
    Openwrt {
        #[command(subcommand)]
        action: platform::openwrt::Action,
    },
    /// Generate a new X25519 private key in base64.
    Genkey {
        /// Write the key to a file (mode 0600 on Unix) instead of stdout.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Derive the public key from a base64 private key read from stdin.
    Pubkey,
    /// Generate a new 32-byte preshared key (PSK) in base64.
    Genpsk {
        /// Write the PSK to a file (mode 0600 on Unix) instead of stdout.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Generate a new ML-KEM-768 private key (its 64-byte seed) in base64,
    /// for the post-quantum handshake (SPEC.md §4.7).
    Genpqkey {
        /// Write the key to a file (mode 0600 on Unix) instead of stdout.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Derive the ML-KEM-768 public key from a base64 ML-KEM private key
    /// read from stdin.
    Pqpubkey,
    /// Parse and validate a TOML configuration file and its referenced key files.
    CheckConfig {
        /// Path to the TOML configuration file.
        file: PathBuf,
        #[cfg(target_os = "linux")]
        #[command(flatten)]
        channels: platform::channels::Options,
    },
    /// Run the installed client listener with root-only peer updates.
    #[cfg(target_os = "linux")]
    #[command(hide = true)]
    ManagedClients,
    /// Bring up a TUN interface and run the Protocol Alpha tunnel.
    Up {
        /// Path to the TOML configuration file.
        file: PathBuf,
        /// TUN interface name (defaults to `alpha0`).
        #[arg(short, long, default_value = DEFAULT_INTERFACE_NAME)]
        interface: String,
        #[cfg(target_os = "linux")]
        #[command(flatten)]
        channels: platform::channels::Options,
    },
    /// Stop a running `alpha up` tunnel instance.
    Down {
        /// TUN interface name (defaults to `alpha0`).
        #[arg(short, long, default_value = DEFAULT_INTERFACE_NAME)]
        interface: String,
    },
    /// Check the way to the server: tell a blocked address or route from a
    /// blocked protocol (SPEC.md §12.9). Needs no root and no TUN.
    ///
    /// Measures DNS, TCP, TLS and a plain HTTPS GET of the decoy site, then
    /// tries the protocol handshake over UDP and over HTTPS, and prints a
    /// verdict. Exits with 0 if at least one handshake succeeded.
    Diagnose {
        /// Path to the client TOML configuration file (first [[peer]] is the server).
        file: PathBuf,
        /// HTTPS transport server, for example alpha.example.com:443 (defaults
        /// to https_endpoint of the peer).
        #[arg(long, value_name = "HOST:PORT")]
        https: Option<String>,
        /// Custom secret path of the WebSocket and the HTTP/2 stream (defaults
        /// to https_path of the peer, else the one derived from the server
        /// key).
        #[arg(long, value_name = "PATH")]
        path: Option<String>,
        /// Framing of the HTTPS handshake: auto, h2 or websocket (defaults to
        /// https_framing of the peer, else auto).
        #[arg(long, value_name = "FRAMING", value_parser = diagnose::parse_framing)]
        https_framing: Option<HttpsFraming>,
        /// An https:// URL to download directly, for comparison.
        #[arg(long, value_name = "URL")]
        url: Option<String>,
        /// Time limit of each step in seconds.
        #[arg(long, value_name = "N", default_value_t = 10,
              value_parser = clap::value_parser!(u64).range(1..=300))]
        timeout_secs: u64,
    },
    /// The background service of the desktop app: keeps the profiles and
    /// runs the tunnel the app asks for (docs/desktop-service.md).
    Service {
        #[command(subcommand)]
        command: service_cmd::ServiceCommand,
    },
    /// Look for a new version, or check a signed update file
    /// (docs/updates.md).
    Update {
        #[command(subcommand)]
        command: update_cmd::UpdateCommand,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli.command) {
        Ok(code) => code,
        Err(err) if err.is::<StdoutClosed>() => ExitCode::from(EXIT_STDOUT_CLOSED),
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Sends `tracing` events of the running tunnel to stderr.
///
/// The level comes from `RUST_LOG` (for example `RUST_LOG=debug`) and
/// defaults to `info`. Log lines never contain keys, PSKs or packet
/// contents (`CLAUDE.md` §6.6).
fn init_logging() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(io::stderr)
        .try_init();
}

fn run(cmd: Command) -> Result<ExitCode, Box<dyn std::error::Error>> {
    match cmd {
        #[cfg(all(target_os = "linux", feature = "routeros"))]
        Command::Routeros { action } => {
            init_logging();
            platform::routeros::run(action)?;
        }
        #[cfg(all(target_os = "linux", feature = "keenetic"))]
        Command::Keenetic { root, action } => {
            init_logging();
            platform::keenetic::run(&root, action)?;
        }
        #[cfg(all(target_os = "linux", feature = "openwrt"))]
        Command::Openwrt { action } => platform::openwrt::run(action)?,
        Command::Genkey { output } => {
            let key = generate_private_key_b64();
            if let Some(path) = output {
                write_secret_file(&path, &key)?;
            } else {
                outln!("{}", key.as_str())?;
            }
        }
        Command::Pubkey => {
            let mut input = Zeroizing::new(String::new());
            io::stdin().read_to_string(&mut input)?;
            let pub_b64 = derive_public_key_b64(&input)?;
            outln!("{pub_b64}")?;
        }
        Command::Genpsk { output } => {
            let psk = generate_psk_b64();
            if let Some(path) = output {
                write_secret_file(&path, &psk)?;
            } else {
                outln!("{}", psk.as_str())?;
            }
        }
        Command::Genpqkey { output } => {
            let key = generate_pq_private_key_b64();
            if let Some(path) = output {
                write_secret_file(&path, &key)?;
            } else {
                outln!("{}", key.as_str())?;
            }
        }
        Command::Pqpubkey => {
            let mut input = Zeroizing::new(String::new());
            io::stdin().read_to_string(&mut input)?;
            let pub_b64 = derive_pq_public_key_b64(&input)?;
            outln!("{pub_b64}")?;
        }
        Command::CheckConfig {
            file,
            #[cfg(target_os = "linux")]
            channels,
        } => {
            let cfg = load_and_check_config(&file)?;
            #[cfg(target_os = "linux")]
            {
                if channels.validate(&cfg)?.is_some() {
                    outln!(
                        "config OK ({} HTTP/2 channels, mtu={}, padding={:?})",
                        channels.count(),
                        cfg.interface.effective_mtu(),
                        cfg.interface.effective_padding()
                    )?;
                    return Ok(ExitCode::SUCCESS);
                }
            }
            let pq_peers = cfg
                .peers
                .iter()
                .filter(|p| p.pq_public_key.is_some())
                .count();
            outln!(
                "config OK ({} peer(s), {pq_peers} post-quantum, mtu={}, padding={:?})",
                cfg.peers.len(),
                cfg.interface.effective_mtu(),
                cfg.interface.effective_padding()
            )?;
        }
        #[cfg(target_os = "linux")]
        Command::ManagedClients => {
            init_logging();
            platform::managed::run()?;
        }
        Command::Up {
            file,
            interface,
            #[cfg(target_os = "linux")]
            channels,
        } => {
            init_logging();
            let cfg = load_and_check_config(&file)?;
            #[cfg(target_os = "linux")]
            let group = channels.validate(&cfg)?;
            platform::up(
                cfg,
                &interface,
                #[cfg(target_os = "linux")]
                group,
            )?;
        }
        Command::Down { interface } => {
            platform::down(&interface)?;
        }
        Command::Diagnose {
            file,
            https,
            path,
            https_framing,
            url,
            timeout_secs,
        } => {
            let flags = DiagnoseFlags {
                https,
                path,
                https_framing,
                url,
                timeout_secs,
            };
            return run_diagnose(&file, flags);
        }
        Command::Service { command } => {
            // Logging is set up by the command: a Windows service has no
            // stderr and logs to a file.
            service_cmd::run(command)?;
        }
        Command::Update { command } => {
            outln!("{}", update_cmd::run(command)?)?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Command-line options of `alpha diagnose` besides the config file.
struct DiagnoseFlags {
    /// `--https HOST:PORT`.
    https: Option<String>,
    /// `--path`: custom secret path.
    path: Option<String>,
    /// `--https-framing`: overrides `https_framing` of the peer.
    https_framing: Option<HttpsFraming>,
    /// `--url`: direct download for comparison.
    url: Option<String>,
    /// `--timeout-secs`: time limit of each step.
    timeout_secs: u64,
}

/// The HTTPS server that `alpha diagnose` checks (`SPEC.md` §12.9): the
/// one given by `--https`, else `https_endpoint` of the peer, the server
/// the tunnel itself would fall back to. `--path` and `--https-framing`
/// override `https_path` and `https_framing` of the peer.
fn diagnose_https_target(
    peer: &config::PeerFileConfig,
    https: Option<String>,
    path: Option<String>,
    framing: Option<HttpsFraming>,
) -> Result<Option<diagnose::HttpsTarget>, Box<dyn std::error::Error>> {
    if let Some(p) = &path {
        diagnose::validate_ws_path(p)?;
    }
    let (host, port) = match (https, &peer.https_endpoint) {
        (Some(s), _) => diagnose::parse_host_port(&s, 443).map_err(|e| format!("--https: {e}"))?,
        (None, Some(endpoint)) => (endpoint.host.clone(), endpoint.port),
        (None, None) if path.is_some() => {
            return Err("--path needs --https or https_endpoint in the config".into());
        }
        (None, None) if framing.is_some() => {
            return Err("--https-framing needs --https or https_endpoint in the config".into());
        }
        (None, None) => return Ok(None),
    };
    Ok(Some(diagnose::HttpsTarget {
        host,
        port,
        path: path.or_else(|| peer.https_path.clone()),
        // SPEC §12.8: test the framing the tunnel would use.
        framing: framing.unwrap_or_else(|| peer.effective_https_framing()),
    }))
}

/// `alpha diagnose` (`SPEC.md` §12.9): reads the client config, runs the
/// steps and prints the table and the verdict. Prints no keys, PSK or path.
fn run_diagnose(file: &Path, flags: DiagnoseFlags) -> Result<ExitCode, Box<dyn std::error::Error>> {
    let DiagnoseFlags {
        https,
        path,
        https_framing,
        url,
        timeout_secs,
    } = flags;
    let cfg = load_and_check_config(file)?;
    if cfg.interface.listen_port.is_some() {
        return Err(
            "alpha diagnose needs a client config (one without interface.listen_port)".into(),
        );
    }
    let peer = cfg.peers.first().ok_or("the config has no [[peer]]")?;
    let https = diagnose_https_target(peer, https, path, https_framing)?;
    let target = diagnose::DiagnoseTarget {
        local_static: read_private_key_file(&cfg.interface.private_key_file)?,
        server_public: parse_public_key_b64(&peer.public_key)?,
        psk: peer.psk_file.as_deref().map(read_psk_file).transpose()?,
        udp_endpoint: peer.endpoint,
        local_pq: cfg
            .interface
            .pq_private_key_file
            .as_deref()
            .map(read_pq_private_key_file)
            .transpose()?,
        server_pq: peer_pq_public_keys(&cfg)?.into_iter().next().flatten(),
    };
    let tls = peer.tls_config()?;
    let mut opts = diagnose::DiagnoseOptions::new(tls);
    opts.https = https;
    opts.url = url;
    opts.step_timeout = Duration::from_secs(timeout_secs);

    match &peer.endpoint {
        Some(ep) => outln!("UDP endpoint: {ep}")?,
        None => outln!("UDP endpoint: none")?,
    }
    if peer.pq_public_key.is_some() {
        outln!("Handshake: v0.2 (post-quantum, SPEC.md §4.7)")?;
    } else {
        outln!("Handshake: v0.1")?;
    }
    match &opts.https {
        Some(h) => {
            let label = if h.path.is_some() {
                "custom"
            } else {
                "derived"
            };
            outln!(
                "HTTPS server: {}:{} (path {label}, framing {})",
                h.host,
                h.port,
                diagnose::framing_name(h.framing)
            )?;
        }
        None => outln!("HTTPS server: none (no https_endpoint in the config, no --https)")?,
    }
    outln!()?;
    outln!("{}", diagnose::table_header())?;

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    // The steps run to the end; a closed stdout is reported after them.
    let mut row_error = None;
    let report = runtime.block_on(diagnose::run(target, &opts, &mut |row| {
        if row_error.is_none() {
            row_error = outln!("{}", diagnose::format_row(row)).err();
        }
    }));
    if let Some(err) = row_error {
        return Err(err);
    }
    outln!()?;
    outln!("Verdict: {}", report.verdict().message())?;
    Ok(if report.success() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_logging_can_run_twice() {
        // `alpha up` may be reached after a subscriber exists (tests, embedding);
        // a second init must not panic.
        init_logging();
        init_logging();
        tracing::info!("logging initialised");
    }

    /// The first `[[peer]]` of a client config with `peer_extra` lines.
    fn client_peer(peer_extra: &str) -> config::PeerFileConfig {
        use base64::Engine as _;
        let pk = base64::engine::general_purpose::STANDARD.encode([0x22; 32]);
        let toml = format!(
            r#"
[interface]
private_key_file = "/etc/alpha/client.key"
address = ["10.77.0.2/32"]

[[peer]]
public_key = "{pk}"
allowed_ips = ["0.0.0.0/0"]
endpoint = "203.0.113.10:51820"
{peer_extra}
"#
        );
        let mut cfg = config::parse_and_validate_config(&toml).unwrap();
        cfg.peers.remove(0)
    }

    #[test]
    fn diagnose_takes_the_https_server_from_the_config() {
        // The server the tunnel itself falls back to (SPEC §12.9).
        let peer = client_peer(
            r#"https_endpoint = "vpn.example.com:8443"
https_path = "/custom/path"
https_framing = "websocket""#,
        );
        let target = diagnose_https_target(&peer, None, None, None)
            .unwrap()
            .unwrap();
        assert_eq!(target.host, "vpn.example.com");
        assert_eq!(target.port, 8443);
        assert_eq!(target.path.as_deref(), Some("/custom/path"));
        assert_eq!(target.framing, HttpsFraming::WebSocket);
    }

    #[test]
    fn diagnose_flags_override_the_config() {
        let peer = client_peer(
            r#"https_endpoint = "vpn.example.com"
https_path = "/custom/path""#,
        );
        let target = diagnose_https_target(
            &peer,
            Some("other.example.net:443".to_owned()),
            Some("/other".to_owned()),
            Some(HttpsFraming::H2),
        )
        .unwrap()
        .unwrap();
        assert_eq!(target.host, "other.example.net");
        assert_eq!(target.port, 443);
        assert_eq!(target.path.as_deref(), Some("/other"));
        assert_eq!(target.framing, HttpsFraming::H2);
    }

    #[test]
    fn diagnose_without_any_https_server() {
        let peer = client_peer("");
        assert!(diagnose_https_target(&peer, None, None, None)
            .unwrap()
            .is_none());
        let target = diagnose_https_target(&peer, Some("[2001:db8::1]:443".to_owned()), None, None)
            .unwrap()
            .unwrap();
        assert_eq!(target.host, "2001:db8::1");
        // Derived from the server key.
        assert_eq!(target.path, None);
    }

    #[test]
    fn negative_diagnose_https_flags_need_a_server() {
        let peer = client_peer("");
        for (path, framing) in [
            (Some("/p".to_owned()), None),
            (None, Some(HttpsFraming::H2)),
        ] {
            let err = diagnose_https_target(&peer, None, path, framing)
                .err()
                .unwrap()
                .to_string();
            assert!(err.contains("needs --https or https_endpoint"), "{err}");
        }
    }

    #[test]
    fn negative_diagnose_rejects_a_bad_path_flag() {
        let peer = client_peer(r#"https_endpoint = "vpn.example.com""#);
        assert!(diagnose_https_target(&peer, None, Some("no-slash".to_owned()), None).is_err());
    }

    fn diagnose_framing(args: &[&str]) -> Result<Option<HttpsFraming>, clap::Error> {
        let mut argv = vec![
            "alpha",
            "diagnose",
            "client.toml",
            "--https",
            "vpn.example.com",
        ];
        argv.extend_from_slice(args);
        match Cli::try_parse_from(argv)?.command {
            Command::Diagnose { https_framing, .. } => Ok(https_framing),
            other => panic!("parsed as {other:?}"),
        }
    }

    #[test]
    fn diagnose_https_framing_flag() {
        assert_eq!(diagnose_framing(&[]).unwrap(), None);
        for (text, want) in [
            ("auto", HttpsFraming::Auto),
            ("h2", HttpsFraming::H2),
            ("websocket", HttpsFraming::WebSocket),
        ] {
            assert_eq!(
                diagnose_framing(&["--https-framing", text]).unwrap(),
                Some(want)
            );
        }
    }

    #[test]
    fn service_run_parses() {
        let cli = Cli::try_parse_from(["alpha", "service", "run"]).expect("parse");
        assert!(matches!(cli.command, Command::Service { .. }));
        assert!(Cli::try_parse_from(["alpha", "service"]).is_err());
        assert!(Cli::try_parse_from(["alpha", "service", "run", "--unknown"]).is_err());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn service_run_takes_a_group() {
        let cli =
            Cli::try_parse_from(["alpha", "service", "run", "--group", "staff"]).expect("parse");
        let Command::Service {
            command: service_cmd::ServiceCommand::Run(args),
        } = cli.command
        else {
            panic!("parsed as {:?}", cli.command);
        };
        assert_eq!(args.group.as_deref(), Some("staff"));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn service_run_takes_sids() {
        let user = "S-1-5-21-3623811015-3361044348-30300820-1013";
        let cli = Cli::try_parse_from([
            "alpha",
            "service",
            "run",
            "--allow-sid",
            user,
            "--allow-sid",
            "S-1-5-32-545",
        ])
        .expect("parse");
        let Command::Service {
            command: service_cmd::ServiceCommand::Run(args),
        } = cli.command
        else {
            panic!("parsed as {:?}", cli.command);
        };
        let sids: Vec<&str> = args.allow_sid.iter().map(|s| s.as_str()).collect();
        assert_eq!(sids, [user, "S-1-5-32-545"]);
    }

    #[test]
    fn service_install_and_uninstall_parse() {
        let cli = Cli::try_parse_from(["alpha", "service", "install"]).expect("parse");
        assert!(matches!(
            cli.command,
            Command::Service {
                command: service_cmd::ServiceCommand::Install(_)
            }
        ));
        let cli = Cli::try_parse_from(["alpha", "service", "uninstall"]).expect("parse");
        assert!(matches!(
            cli.command,
            Command::Service {
                command: service_cmd::ServiceCommand::Uninstall
            }
        ));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn service_run_console_flag() {
        let parse = |args: &[&str]| {
            let mut argv = vec!["alpha", "service", "run"];
            argv.extend_from_slice(args);
            match Cli::try_parse_from(argv).expect("parse").command {
                Command::Service {
                    command: service_cmd::ServiceCommand::Run(args),
                } => args.console,
                other => panic!("parsed as {other:?}"),
            }
        };
        assert!(!parse(&[]));
        assert!(parse(&["--console"]));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn negative_service_run_refuses_bad_sids() {
        for bad in ["S-1-5-1)(A;;GA;;;WD", "WD", "S-1-1-0", ""] {
            for command in ["run", "install"] {
                assert!(
                    Cli::try_parse_from(["alpha", "service", command, "--allow-sid", bad]).is_err(),
                    "{command} accepted {bad:?}"
                );
            }
        }
    }

    #[test]
    fn negative_diagnose_https_framing_flag_rejects_unknown_names() {
        for bad in ["", "H2", "http2", "ws"] {
            assert!(
                diagnose_framing(&["--https-framing", bad]).is_err(),
                "accepted {bad:?}"
            );
        }
    }
}
