//! In-process bridge to the iOS app and Packet Tunnel extension.
//!
//! One connected Unix stream controls one profile. The second socket carries
//! one IP packet per datagram, just like the Android descriptor (§2 of SPEC.md).
//! Neither side needs access to the other's memory or to a private iOS API.

use std::io::{self, Read, Write};
use std::os::fd::IntoRawFd;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use alpha_cli::journal::{Journal, TunnelJournal};
use alpha_cli::transport::select::TransportMode;
use ipnet::IpNet;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::profile::{Profile, MAX_PROFILE_LEN};
use crate::tunnel;

mod diagnostics;

const OK: &[u8] = br#"{"ok":true}"#;
const INPUT: &[u8] = br#"{"error":"input"}"#;
const STARTUP: &[u8] = br#"{"error":"startup"}"#;
const EXIT: &str = r#"{"error":"exit"}"#;

/// Transfer two descriptors to Swift (control in the high word), or return -1.
/// The caller must close both. See apps/ios/Bridge/AlphaBridge.h.
// SAFETY: This crate is the sole provider of this prefixed C symbol.
#[unsafe(no_mangle)]
pub extern "C" fn alpha_ios_open() -> i64 {
    match std::panic::catch_unwind(open) {
        Ok(Ok((control, packets))) => {
            (i64::from(control.into_raw_fd()) << 32) | i64::from(packets.into_raw_fd())
        }
        _ => -1,
    }
}

pub(crate) fn open() -> io::Result<(UnixStream, UnixDatagram)> {
    let (control, worker) = UnixStream::pair()?;
    let (packets, tun) = UnixDatagram::pair()?;
    #[cfg(target_vendor = "apple")]
    {
        use socket2::SockRef;
        for stream in [&control, &worker] {
            SockRef::from(stream).set_nosigpipe(true)?;
        }
        // Darwin's default local datagram send/receive buffers are only
        // 2/4 KiB. Allow full-sized IP packets and a bounded burst.
        for socket in [&packets, &tun] {
            let socket = SockRef::from(socket);
            socket.set_nosigpipe(true)?;
            socket.set_send_buffer_size(64 * 1024)?;
            socket.set_recv_buffer_size(128 * 1024)?;
        }
    }
    worker.set_read_timeout(Some(Duration::from_secs(30)))?;
    worker.set_write_timeout(Some(Duration::from_secs(5)))?;
    thread::Builder::new()
        .name("alpha-ios".into())
        .spawn(move || {
            let _ = serve(worker, tun);
        })?;
    Ok((control, packets))
}

fn length(stream: &mut UnixStream, limit: usize) -> io::Result<usize> {
    let mut head = [0; 4];
    stream.read_exact(&mut head)?;
    let size = u32::from_be_bytes(head) as usize;
    if !(1..=limit).contains(&size) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(size)
}

fn read_data(stream: &mut UnixStream) -> io::Result<Zeroizing<Vec<u8>>> {
    let n = length(stream, MAX_PROFILE_LEN)?;
    let mut data = Zeroizing::new(vec![0; n]);
    stream.read_exact(&mut data)?;
    Ok(data)
}

fn command(stream: &mut UnixStream) -> io::Result<u8> {
    length(stream, 1)?;
    let mut byte = [0];
    stream.read_exact(&mut byte)?;
    Ok(byte[0])
}

fn reply(mut stream: &UnixStream, bytes: &[u8]) -> io::Result<()> {
    let data = if bytes.len() > MAX_PROFILE_LEN {
        INPUT
    } else {
        bytes
    };
    let len = u32::try_from(data.len()).map_err(|_| io::ErrorKind::InvalidData)?;
    stream.write_all(&len.to_be_bytes())?;
    stream.write_all(data)
}

// Only the fields needed for UI and NEPacketTunnelNetworkSettings. The
// serialized ProfileView would also include the secret HTTPS path (§12.3).
fn summary(profile: &Profile) -> Result<String, &'static [u8]> {
    let view = profile.view();
    if !view.included_apps.is_empty() || !view.excluded_apps.is_empty() {
        return Err(br#"{"error":"apps"}"#);
    }
    let config = profile.to_config().map_err(|_| INPUT)?;
    let mtu = config.interface.effective_mtu();
    let v6 = view.addresses.iter().any(|a| a.addr().is_ipv6());
    if v6 && mtu < 1280 {
        return Err(br#"{"error":"mtu"}"#);
    }
    let peer = config.peers.first().ok_or(INPUT)?;
    let v4 = view.addresses.iter().any(|a| a.addr().is_ipv4());
    if peer.allowed_ips.iter().any(|route| match route {
        IpNet::V4(_) => !v4,
        IpNet::V6(_) => !v6,
    }) {
        return Err(br#"{"error":"route"}"#);
    }
    let mode = match peer.effective_transport() {
        TransportMode::Https => "https",
        TransportMode::Udp if peer.endpoint.is_none() => return Err(INPUT),
        TransportMode::Udp => "udp",
        TransportMode::Auto => "auto",
    };
    let routes: Vec<_> = peer.allowed_ips.iter().map(IpNet::trunc).collect();
    let data = json!({
        "addresses": view.addresses, "dns":view.dns, "mtu":mtu, "allowed_ips":routes,
        "endpoint":peer.endpoint, "https_endpoint":view.peer.https_endpoint,
        "transport":mode, "pq":peer.pq_public_key.is_some()
    })
    .to_string();
    if data.len() > MAX_PROFILE_LEN {
        return Err(INPUT);
    }
    Ok(data)
}

// The app may change settings, never the account, keys or server address.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    mtu: u16,
    dns: Vec<std::net::IpAddr>,
    transport: String,
    allowed_ips: Vec<IpNet>,
}

fn edit(profile: &Profile, data: &[u8]) -> Result<Zeroizing<String>, &'static [u8]> {
    // Serde also accepts structs as positional arrays. Require named fields.
    if !data.trim_ascii_start().starts_with(b"{") {
        return Err(INPUT);
    }
    let settings: Settings = serde_json::from_slice(data).map_err(|_| INPUT)?;
    let mut view = profile.view().clone();
    view.mtu = Some(settings.mtu);
    view.dns = settings.dns;
    view.peer.transport = Some(settings.transport);
    view.peer.allowed_ips = settings.allowed_ips;
    let updated = Profile::new(
        view,
        profile.private_key_bytes(),
        profile.psk_bytes().map(|p| p.as_slice()),
        profile.pq_private_key_bytes().map(|p| p.as_slice()),
    )
    .map_err(|_| INPUT)?;
    summary(&updated)?;
    updated.to_toml().map_err(|_| INPUT)
}

fn serve(mut stream: UnixStream, tun: UnixDatagram) -> io::Result<()> {
    let raw = read_data(&mut stream)?;
    let parsed = std::str::from_utf8(&raw)
        .ok()
        .and_then(|text| Profile::from_toml(text).ok());
    drop(raw);
    let Some(profile) = parsed else {
        return reply(&stream, INPUT);
    };
    match summary(&profile) {
        Ok(data) => reply(&stream, data.as_bytes())?,
        Err(code) => return reply(&stream, code),
    }
    match command(&mut stream)? {
        b'U' => {
            let data = read_data(&mut stream)?;
            return match edit(&profile, &data) {
                Ok(toml) => reply(&stream, toml.as_bytes()),
                Err(code) => reply(&stream, code),
            };
        }
        b'S' => {}
        _ => return reply(&stream, INPUT),
    }
    let journal = Arc::new(Journal::new());
    let log = TunnelJournal::new(Arc::clone(&journal), "ios");
    let started = tunnel::start_resolved(tun.into(), &profile, Some(log));
    drop(profile);
    let Ok((handle, remote)) = started else {
        return reply(&stream, STARTUP);
    };
    commands(stream, Running(handle), remote, &journal)
}

// Keep the guard until the last reply has been written. EOF, an invalid
// frame, an I/O failure or a panic must never leave a registered tunnel.
struct Running(i64);

impl Drop for Running {
    fn drop(&mut self) {
        tunnel::stop_tunnel(self.0);
    }
}

fn event(handle: i64) -> io::Result<String> {
    let Some(raw) = tunnel::next_event(handle, Duration::ZERO) else {
        return Ok("null".into());
    };
    let mut data: Value = serde_json::from_str(&raw)?;
    if let Some(error) = data.get_mut("error").filter(|e| !e.is_null()) {
        *error = Value::String("startup".into());
    }
    Ok(data.to_string())
}

fn finish(probe: Option<JoinHandle<io::Result<()>>>) -> io::Result<()> {
    if let Some(thread) = probe {
        thread.join().map_err(|_| io::ErrorKind::Other)??;
    }
    Ok(())
}

fn commands(
    mut stream: UnixStream,
    tunnel: Running,
    remote: std::net::IpAddr,
    journal: &Journal,
) -> io::Result<()> {
    // An idle tunnel has no control traffic. Closing the stream wakes the
    // reader even during an exit check and dropping Running cancels the check.
    stream.set_read_timeout(None)?;
    reply(
        &stream,
        json!({"ok":true,"remote_ip":remote}).to_string().as_bytes(),
    )?;
    let handle = tunnel.0;
    let mut probe = None;
    let mut after = 0;
    loop {
        let op = command(&mut stream)?;
        if op == b'X' {
            drop(tunnel);
            finish(probe)?;
            return reply(&stream, OK);
        }
        // Serial requests. Only the explicit exit check can outlive a read.
        finish(probe.take())?;
        match op {
            b'T' => match tunnel::tunnel_stats(handle) {
                Some(stats) => reply(&stream, stats.as_bytes())?,
                None => return reply(&stream, STARTUP),
            },
            b'E' => reply(&stream, event(handle)?.as_bytes())?,
            b'J' => diagnostics::send(&stream, journal, &mut after)?,
            b'4' | b'6' => {
                let stream = stream.try_clone()?;
                probe = Some(thread::Builder::new().name("alpha-ios-exit".into()).spawn(
                    move || {
                        let result = tunnel::check_exit(handle, op == b'6');
                        reply(&stream, result.as_deref().unwrap_or(EXIT).as_bytes())
                    },
                )?);
            }
            _ => return reply(&stream, INPUT),
        }
    }
}
