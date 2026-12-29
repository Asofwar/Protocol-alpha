//! Check the return path through the router's tunnel, never the WAN route.

#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
mod probe;

#[cfg(target_os = "linux")]
fn main() -> std::io::Result<()> {
    use clap::Parser;

    probe::run(probe::Args::parse())
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("alpha-probe requires Linux SO_BINDTODEVICE");
    std::process::exit(1);
}
