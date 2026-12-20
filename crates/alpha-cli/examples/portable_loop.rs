//! Runs the portable client loop (`alpha_cli::client`, the one Windows,
//! macOS and Android use) on Linux, so it can be measured with
//! `scripts/bench-pair.sh` against the Linux data plane (`ROADMAP.md`
//! T-14.7). Linux only, needs root. The tunnel is a client of the config's
//! single server; the routes to its `allowed_ips` point at the interface.
//!
//! ```text
//! portable_loop up <config> --interface <name>
//! ALPHA_LOOP=async portable_loop up ...   # the one-task loop, `client::run`
//! ```
//!
//! By default it runs `client::run_threaded` over a blocking TUN device.

#[cfg(target_os = "linux")]
mod linux {
    use std::io;
    use std::process::Command;
    use std::sync::Arc;

    use alpha_cli::client::{self, Control, InterruptibleTun, TunnelSetup};
    use tun_rs::DeviceBuilder;

    pub fn main() -> Result<(), Box<dyn std::error::Error>> {
        let args: Vec<String> = std::env::args().collect();
        let [_, up, cfg, flag, ifname] = args.as_slice() else {
            return Err("usage: portable_loop up <config> --interface <name>".into());
        };
        if up != "up" || flag != "--interface" {
            return Err("usage: portable_loop up <config> --interface <name>".into());
        }
        let config = alpha_cli::config::load_and_check_config(std::path::Path::new(cfg))?;
        let setup = TunnelSetup::load(&config).map_err(|e| e as Box<dyn std::error::Error>)?;
        let mut builder = DeviceBuilder::new().name(ifname).mtu(setup.mtu());
        for net in &config.interface.address {
            if let ipnet::IpNet::V4(net) = net {
                builder = builder.ipv4(net.addr(), net.prefix_len(), None);
            }
        }
        let threaded = std::env::var("ALPHA_LOOP").as_deref() != Ok("async");
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;
        runtime.block_on(async move {
            let control = Control::new();
            let stopper = Arc::clone(&control);
            let mut term =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
            tokio::spawn(async move {
                term.recv().await;
                stopper.stop();
            });
            let add_routes = |setup: &TunnelSetup| -> io::Result<()> {
                for net in setup.allowed_ips().iter().flatten() {
                    Command::new("ip")
                        .args(["route", "replace", &net.to_string(), "dev", ifname])
                        .status()?;
                }
                Ok(())
            };
            let result = if threaded {
                let tun = Arc::new(InterruptibleTun::new(builder.build_sync()?)?);
                add_routes(&setup)?;
                client::run_threaded(setup, tun, &control).await
            } else {
                let dev = builder.build_async()?;
                add_routes(&setup)?;
                client::run(setup, &dev, &control).await
            };
            result.map_err(|e| e as Box<dyn std::error::Error>)
        })
    }
}

#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    linux::main()
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("portable_loop runs on Linux only");
}
