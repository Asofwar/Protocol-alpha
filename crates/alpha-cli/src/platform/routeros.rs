//! Entry point and local exit check for the RouterOS client image.

use super::{linux, router_exit, DEFAULT_INTERFACE_NAME};

#[derive(Debug, clap::Subcommand)]
pub(crate) enum Action {
    /// Start the client from the container's profile directory.
    #[command(hide = true)]
    Client,
    /// Check the public IP through the active client only (one HTTPS request to Cloudflare).
    CheckExit { family: router_exit::Family },
}

pub(crate) fn run(action: Action) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        Action::Client => {
            let config = crate::config::load_and_check_config("client.toml".as_ref())?;
            if config.interface.listen_port.is_some() {
                return Err("RouterOS client image requires a client profile".into());
            }
            linux::run_up(
                config,
                DEFAULT_INTERFACE_NAME,
                linux::Network::RouterOsClient,
            )
        }
        Action::CheckExit { family } => {
            router_exit::run("routeros", DEFAULT_INTERFACE_NAME, family)
        }
    }
}
