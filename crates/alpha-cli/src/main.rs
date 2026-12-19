//! `alpha` command-line tool for Protocol Alpha (`ROADMAP.md` T-06, T-07).

#![forbid(unsafe_code)]

mod platform;

// Shared with the library (and through it with other clients, such as the
// Android bridge); `crate::config` and friends keep working in `platform`.
#[cfg(target_os = "linux")]
use alpha_cli::routing;
use alpha_cli::{config, keys};

use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use alpha_cli::diagnose;
use alpha_cli::transport::https_client::client_tls_config;
use clap::{Parser, Subcommand};
use zeroize::Zeroizing;

use config::{load_and_check_config, peer_pq_public_keys};
use keys::{
    derive_pq_public_key_b64, derive_public_key_b64, generate_pq_private_key_b64,
    generate_private_key_b64, generate_psk_b64, parse_public_key_b64, read_pq_private_key_file,
    read_private_key_file, read_psk_file, write_secret_file,
};
use platform::DEFAULT_INTERFACE_NAME;

/// Protocol Alpha CLI.
#[derive(Debug, Parser)]
#[command(name = "alpha", version, about = "Protocol Alpha VPN CLI")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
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
    },
    /// Bring up a TUN interface and run the Protocol Alpha tunnel.
    Up {
        /// Path to the TOML configuration file.
        file: PathBuf,
        /// TUN interface name (defaults to `alpha0`).
        #[arg(short, long, default_value = DEFAULT_INTERFACE_NAME)]
        interface: String,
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
        /// HTTPS transport server, for example vpn.example.com:443.
        #[arg(long, value_name = "HOST:PORT")]
        https: Option<String>,
        /// Custom secret WebSocket path (defaults to the one derived from the server key).
        #[arg(long, value_name = "PATH")]
        path: Option<String>,
        /// An https:// URL to download directly, for comparison.
        #[arg(long, value_name = "URL")]
        url: Option<String>,
        /// Time limit of each step in seconds.
        #[arg(long, value_name = "N", default_value_t = 10,
              value_parser = clap::value_parser!(u64).range(1..=300))]
        timeout_secs: u64,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli.command) {
        Ok(code) => code,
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
        Command::Genkey { output } => {
            let key = generate_private_key_b64();
            if let Some(path) = output {
                write_secret_file(&path, &key)?;
            } else {
                println!("{}", key.as_str());
            }
        }
        Command::Pubkey => {
            let mut input = Zeroizing::new(String::new());
            io::stdin().read_to_string(&mut input)?;
            let pub_b64 = derive_public_key_b64(&input)?;
            println!("{pub_b64}");
        }
        Command::Genpsk { output } => {
            let psk = generate_psk_b64();
            if let Some(path) = output {
                write_secret_file(&path, &psk)?;
            } else {
                println!("{}", psk.as_str());
            }
        }
        Command::Genpqkey { output } => {
            let key = generate_pq_private_key_b64();
            if let Some(path) = output {
                write_secret_file(&path, &key)?;
            } else {
                println!("{}", key.as_str());
            }
        }
        Command::Pqpubkey => {
            let mut input = Zeroizing::new(String::new());
            io::stdin().read_to_string(&mut input)?;
            let pub_b64 = derive_pq_public_key_b64(&input)?;
            println!("{pub_b64}");
        }
        Command::CheckConfig { file } => {
            let cfg = load_and_check_config(&file)?;
            let pq_peers = cfg
                .peers
                .iter()
                .filter(|p| p.pq_public_key.is_some())
                .count();
            println!(
                "config OK ({} peer(s), {pq_peers} post-quantum, mtu={}, padding={:?})",
                cfg.peers.len(),
                cfg.interface.effective_mtu(),
                cfg.interface.effective_padding()
            );
        }
        Command::Up { file, interface } => {
            init_logging();
            let cfg = load_and_check_config(&file)?;
            platform::up(cfg, &interface)?;
        }
        Command::Down { interface } => {
            platform::down(&interface)?;
        }
        Command::Diagnose {
            file,
            https,
            path,
            url,
            timeout_secs,
        } => return run_diagnose(&file, https, path, url, timeout_secs),
    }
    Ok(ExitCode::SUCCESS)
}

/// `alpha diagnose` (`SPEC.md` §12.9): reads the client config, runs the
/// steps and prints the table and the verdict. Prints no keys, PSK or path.
fn run_diagnose(
    file: &Path,
    https: Option<String>,
    path: Option<String>,
    url: Option<String>,
    timeout_secs: u64,
) -> Result<ExitCode, Box<dyn std::error::Error>> {
    let cfg = load_and_check_config(file)?;
    if cfg.interface.listen_port.is_some() {
        return Err(
            "alpha diagnose needs a client config (one without interface.listen_port)".into(),
        );
    }
    let peer = cfg.peers.first().ok_or("the config has no [[peer]]")?;
    if let Some(p) = &path {
        diagnose::validate_ws_path(p)?;
    }
    let https = match https {
        Some(s) => {
            let (host, port) =
                diagnose::parse_host_port(&s, 443).map_err(|e| format!("--https: {e}"))?;
            Some(diagnose::HttpsTarget { host, port, path })
        }
        None if path.is_some() => return Err("--path needs --https".into()),
        None => None,
    };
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
    let mut opts = diagnose::DiagnoseOptions::new(client_tls_config());
    opts.https = https;
    opts.url = url;
    opts.step_timeout = Duration::from_secs(timeout_secs);

    match &peer.endpoint {
        Some(ep) => println!("UDP endpoint: {ep}"),
        None => println!("UDP endpoint: none"),
    }
    if peer.pq_public_key.is_some() {
        println!("Handshake: v0.2 (post-quantum, SPEC.md §4.7)");
    } else {
        println!("Handshake: v0.1");
    }
    match &opts.https {
        Some(h) => {
            let label = if h.path.is_some() {
                "custom"
            } else {
                "derived"
            };
            println!("HTTPS server: {}:{} (path {label})", h.host, h.port);
        }
        None => println!("HTTPS server: not given (--https HOST:PORT)"),
    }
    println!();
    println!("{}", diagnose::table_header());

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let report = runtime.block_on(diagnose::run(target, &opts, &mut |row| {
        println!("{}", diagnose::format_row(row));
    }));
    println!();
    println!("Verdict: {}", report.verdict().message());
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
}
