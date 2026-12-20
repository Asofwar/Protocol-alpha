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

    use alpha_cli::client::{self, BlockingTun, Control, TunnelSetup};
    use tun_rs::{DeviceBuilder, InterruptEvent, SyncDevice};

    /// A Linux TUN device read with interruptible blocking calls.
    struct LinuxTun {
        dev: SyncDevice,
        stop: InterruptEvent,
    }

    impl BlockingTun for LinuxTun {
        fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
            self.dev.recv_intr(buf, &self.stop)
        }

        fn try_recv(&self, buf: &mut [u8]) -> io::Result<usize> {
            // The device is non-blocking: a read fails with `WouldBlock`
            // when nothing is queued.
            self.dev.recv(buf)
        }

        fn send(&self, packet: &[u8]) -> io::Result<usize> {
            loop {
                match self.dev.send(packet) {
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => std::thread::yield_now(),
                    other => return other,
                }
            }
        }

        fn close(&self) {
            let _ = self.stop.trigger();
        }
    }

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
                let dev = builder.build_sync()?;
                dev.set_nonblocking(true)?;
                add_routes(&setup)?;
                let tun = Arc::new(LinuxTun {
                    dev,
                    stop: InterruptEvent::new()?,
                });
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
