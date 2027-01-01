//! Relay opaque Alpha datagrams between one UDP endpoint and one HTTPS server.
//! The endpoints alone run the handshake and authenticate packets (SPEC §§4–6).

#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
mod settings;

#[cfg(target_os = "linux")]
mod relay;

#[cfg(target_os = "linux")]
mod stats;

#[cfg(all(test, target_os = "linux"))]
mod tests;

#[cfg(target_os = "linux")]
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), alpha_cli::client::ClientError> {
    use clap::Parser;
    let args = settings::Args::parse();
    let https = args.settings()?;
    let udp = std::net::UdpSocket::bind(args.udp_bind)?;
    let stats = args
        .stats_interval_secs
        .map(stats::Stats::start)
        .transpose()?;
    relay::forward(udp, args.udp_peer, https, args.buffers, stats).await
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("alpha-relay requires Linux");
    std::process::exit(1);
}
