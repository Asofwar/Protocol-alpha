//! Local control plane for managed Linux installations. No changes to the
//! packet format, client import format or unprivileged desktop services.

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("alpha-admin requires Linux");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
#[path = "system.rs"]
mod system;

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    match system::run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("alpha-admin: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}
