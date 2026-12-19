//! `alpha` command-line tool for Protocol Alpha (`ROADMAP.md` T-06, T-07).

#![forbid(unsafe_code)]

mod config;
mod keys;
mod platform;
mod routing;
mod transport;

use std::io::{self, Read};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use zeroize::Zeroizing;

use config::load_and_check_config;
use keys::{derive_public_key_b64, generate_private_key_b64, generate_psk_b64, write_secret_file};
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
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli.command) {
        Ok(()) => ExitCode::SUCCESS,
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

fn run(cmd: Command) -> Result<(), Box<dyn std::error::Error>> {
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
        Command::CheckConfig { file } => {
            let cfg = load_and_check_config(&file)?;
            println!(
                "config OK ({} peer(s), mtu={}, padding={:?})",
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
    }
    Ok(())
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
