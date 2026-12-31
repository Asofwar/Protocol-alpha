//! Forward one authorized route between UDP/IPv4 and HTTPS/IPv6 responders.

#![forbid(unsafe_code)]

use std::{fs, path::PathBuf};

use alpha_cli::config::parse_and_validate_config;
use clap::Parser;
use zeroize::Zeroizing;

pub mod bridge;
pub mod policy;
#[cfg(target_os = "linux")]
mod runtime;
mod setup;

type Error = Box<dyn std::error::Error + Send + Sync>;

#[derive(Parser)]
#[command(version, about = "Forward one UDP/IPv4 to HTTPS/IPv6 Alpha route")]
struct Args {
    /// Server configuration for the router's UDP/IPv4 session.
    #[arg(long)]
    udp: PathBuf,

    /// Server configuration for the exit's incoming HTTPS/IPv6 session.
    #[arg(long)]
    https: PathBuf,

    /// Validate the route, keys and TLS certificate without binding sockets.
    #[arg(long)]
    check: bool,

    #[cfg(target_os = "linux")]
    #[command(flatten)]
    buffers: alpha_cli::udp_family::TransitBuffers,
}

fn main() -> Result<(), Error> {
    let args = Args::parse();
    let udp = parse_and_validate_config(&Zeroizing::new(fs::read_to_string(args.udp)?))?;
    let https = parse_and_validate_config(&Zeroizing::new(fs::read_to_string(args.https)?))?;
    let policy = policy::Policy::new(&udp, &https)?;
    let responders = setup::responders(&udp, &https)?;
    if args.check {
        println!("Bridge configuration valid");
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        let port = udp.interface.listen_port.ok_or("missing UDP port")?;
        let (udp, https, settings) = responders;
        runtime::run(
            port,
            args.buffers,
            settings,
            bridge::Bridge::new(udp, https, policy),
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (policy, responders);
        Err("forwarding requires Linux".into())
    }
}
