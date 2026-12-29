//! Check two isolated Alpha responders for one UDP/IPv4 to HTTPS/IPv6 route.

#![forbid(unsafe_code)]

use std::{fs, path::PathBuf};

use alpha_cli::config::parse_and_validate_config;
use clap::Parser;
use zeroize::Zeroizing;

pub mod bridge;
pub mod policy;
mod setup;

type Error = Box<dyn std::error::Error + Send + Sync>;

#[derive(Parser)]
#[command(version, about = "Validate one UDP/IPv4 to HTTPS/IPv6 Alpha bridge")]
struct Args {
    /// Server configuration for the router's UDP/IPv4 session.
    #[arg(long)]
    udp: PathBuf,

    /// Server configuration for the exit's incoming HTTPS/IPv6 session.
    #[arg(long)]
    https: PathBuf,

    /// Validate the route, keys and TLS certificate without binding sockets.
    #[arg(long, required = true)]
    check: bool,
}

fn main() -> Result<(), Error> {
    let args = Args::parse();
    let udp = parse_and_validate_config(&Zeroizing::new(fs::read_to_string(args.udp)?))?;
    let https = parse_and_validate_config(&Zeroizing::new(fs::read_to_string(args.https)?))?;
    let _policy = policy::Policy::new(&udp, &https)?;
    let _responders = setup::responders(&udp, &https)?;
    println!("Bridge configuration valid");
    Ok(())
}
