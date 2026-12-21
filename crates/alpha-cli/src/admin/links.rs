//! Opt-in delegation between directly connected nodes only. The caller
//! cannot provide an address, path, or shell command. The endpoint of every
//! request is the next managed peer, bound to its authenticated tunnel.
use std::{
    fs,
    io::{Read, Write},
    net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream},
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

use zeroize::Zeroizing;

use super::{
    node, observer, read_json,
    request::{self, LinkOp},
    Result,
};

const PORT: u16 = 41086;

pub(super) fn forward(here: u8, op: u8, target: u8) -> Result<Zeroizing<Vec<u8>>> {
    if here >= 8 || request::decode_link(here + 1, &[op, target]).is_none() {
        return Err("invalid hop".into());
    }
    let next = SocketAddr::from(([10, 253, here + 1, 2], PORT));
    let socket = observer::socket(b"pa-down")?;
    socket.connect_timeout(&next.into(), Duration::from_secs(3))?;
    let mut stream: TcpStream = socket.into();
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    stream.write_all(&[op, target])?;
    stream.shutdown(Shutdown::Write)?;
    let mut reply = Zeroizing::new(Vec::with_capacity(4002));
    let mut chunk = Zeroizing::new([0; 1024]);
    let budget = u64::from(9 - here) * 3 + if op == 8 { 15 } else { 0 };
    let end = Instant::now() + Duration::from_secs(budget);
    loop {
        stream.set_read_timeout(Some(
            end.checked_duration_since(Instant::now())
                .ok_or("timeout")?,
        ))?;
        let n = stream.read(&mut *chunk)?;
        if n == 0 {
            return Ok(reply);
        }
        if reply.len() + n > 4002 {
            return Err("oversize reply".into());
        }
        reply.extend_from_slice(&chunk[..n]);
    }
}

pub(super) fn collect(
    dir: &Path,
    node: &node::Node,
    here: u8,
    target: u8,
) -> Result<Zeroizing<Vec<u8>>> {
    if !request::valid_target(here, target) || node.next.is_none() {
        return Err("not a relay".into());
    }
    if here == target {
        if observer::local(here).and_then(|route| route.first()?.next.as_ref().map(|v| v.reached))
            == Some(true)
        {
            return Err("already connected".into());
        }
        let result = node::take_invite(dir)?;
        if here > 0 {
            let _ = fs::remove_file("/run/alpha-links/available");
        }
        return Ok(result);
    }
    let reply = forward(here, 1, target)?;
    node::check_invite(&reply, node, target + 1)?;
    Ok(reply)
}

// A queued request is not a successful switch. The panel waits for the
// observer on the affected server to publish the committed transport.
pub(super) fn switch(node: &node::Node, here: u8, target: u8, tcp: bool) -> Result<()> {
    if !request::valid_target(here, target) || node.next.is_none() {
        return Err("invalid link".into());
    }
    if here != target {
        if forward(here, if tcp { 6 } else { 7 }, target)?.as_slice() != [1] {
            return Err("not scheduled".into());
        }
        return Ok(());
    }
    let route = observer::local(here).ok_or("missing route")?;
    if !route.get(1).is_some_and(|peer| peer.managed)
        || !route
            .first()
            .and_then(|hop| hop.next.as_ref())
            .is_some_and(|link| link.reached && link.tcp != tcp)
    {
        return Err("link unavailable or already changed".into());
    }
    let unit = if tcp {
        "alpha-transport@down-tcp.service"
    } else {
        "alpha-transport@down-udp.service"
    };
    super::checked(Command::new("systemctl").args(["start", "--no-block", unit]))
}

fn answer(
    dir: &Path,
    node: &node::Node,
    here: u8,
    mut stream: TcpStream,
    job: &mut super::measure::Job,
) -> Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(1)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    let mut frame = [0; 3];
    stream.read_exact(&mut frame[..2])?;
    if stream.read(&mut frame[2..])? != 0 {
        return Err("invalid length".into());
    }
    match request::decode_link(here, &frame[..2]).ok_or("invalid operation")? {
        LinkOp::Take(target) => stream.write_all(&collect(dir, node, here, target)?)?,
        LinkOp::Speedtest(target) => return job.start(dir, here, target, stream),
        LinkOp::Switch { target, tcp } => {
            switch(node, here, target, tcp)?;
            stream.write_all(&[1])?;
        }
        LinkOp::Prepare { tcp } => {
            let (profile, unit) = if tcp {
                ("pa-up-tcp.toml", "alpha-transport@up-tcp.service")
            } else {
                ("pa-up-udp.toml", "alpha-transport@up-udp.service")
            };
            if !dir.join(profile).is_file() {
                return Err("profile missing".into());
            }
            super::checked(Command::new("systemctl").args(["start", "--no-block", unit]))?;
            stream.write_all(&[1])?;
        }
        LinkOp::Confirm { tcp } => {
            confirm(dir, Path::new("/run/alpha-network"), tcp)?;
            stream.write_all(&[1])?;
        }
    }
    Ok(())
}

// Accept a repeated confirmation after a lost reply. A pending switch may
// be committed only if systemd has finished starting the requested profile.
fn confirm(dir: &Path, run: &Path, tcp: bool) -> Result<()> {
    let guard = fs::File::open(run)?;
    guard.lock()?;
    let name = if tcp { "tcp" } else { "udp" };
    let active = dir.join("pa-up.toml");
    let profile = fs::read(dir.join(format!("pa-up-{name}.toml")))?;
    if fs::read(&active)? == profile && !run.join("pa-up.toml").exists() {
        return Ok(());
    }
    if !run.join(format!("ready-{name}")).is_file() || fs::read(run.join("pa-up.toml"))? != profile
    {
        return Err("not ready".into());
    }
    super::atomic(&active, &profile)
}

#[derive(Clone, clap::ValueEnum)]
pub(super) enum Operation {
    PrepareTcp,
    PrepareUdp,
    ConfirmTcp,
    ConfirmUdp,
}

pub(super) fn send(dir: &Path, operation: Operation) -> Result<()> {
    let here = position(dir)?;
    if here >= 8 || !dir.join("pa-down.toml").is_file() {
        return Err("no downstream".into());
    }
    let op = match operation {
        Operation::PrepareTcp => 2,
        Operation::PrepareUdp => 3,
        Operation::ConfirmTcp => 4,
        Operation::ConfirmUdp => 5,
    };
    if forward(here, op, here + 1)?.as_slice() != [1] {
        return Err("no confirmation".into());
    }
    Ok(())
}

fn position(dir: &Path) -> Result<u8> {
    Ok(fs::read_to_string(dir.join("network"))?
        .split_whitespace()
        .nth(3)
        .ok_or("missing hop")?
        .parse()?)
}

fn neighbour(here: u8, peer: std::net::IpAddr) -> bool {
    peer == Ipv4Addr::new(10, 253, here, 1)
}

pub(super) fn serve(dir: &Path) -> Result<()> {
    let node: node::Node = read_json(&dir.join("node.json"))?;
    let here = position(dir)?;
    if node.role.users() || !(1..=8).contains(&here) || !dir.join("delegated").is_file() {
        return Err("not delegated".into());
    }
    let sock = observer::socket(b"pa-up")?;
    sock.set_reuse_address(true)?;
    sock.bind(&SocketAddr::from(([10, 253, here, 2], PORT)).into())?;
    sock.listen(4)?;
    if dir.join("pa-up-tcp.toml").is_file() && dir.join("pa-up-udp.toml").is_file() {
        fs::write("/run/alpha-links/managed", b"")?;
    }
    if dir.join("next.invite").is_file() {
        fs::write("/run/alpha-links/available", b"")?;
    }
    let listener: TcpListener = sock.into();
    let mut job = super::measure::Job::default();
    for stream in listener.incoming() {
        let stream = stream?;
        if neighbour(here, stream.peer_addr()?.ip()) {
            // Never echo diagnostics or peer-supplied bytes on errors.
            let _ = answer(dir, &node, here, stream, &mut job);
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::super::{
        node::{Link, Node, Role},
        tests::Temp,
    };
    use super::*;

    #[test]
    fn only_the_direct_neighbour_can_control_a_link() {
        assert!(neighbour(3, [10, 253, 3, 1].into()));
        for addr in [
            [10, 253, 3, 2],
            [10, 253, 2, 1],
            [10, 84, 0, 2],
            [127, 0, 0, 1],
        ] {
            assert!(!neighbour(3, addr.into()));
        }
        let dir = Temp::new();
        let mut node = Node {
            role: Role::Exit,
            pool: "10.84.0.0/24".parse().unwrap(),
            dns: Ipv4Addr::LOCALHOST,
            endpoint: None,
            server: None,
            next: None,
            link: Link::Udp,
            domain: String::new(),
        };
        fs::write(dir.0.join("next.invite"), b"untouched").unwrap();
        assert!(collect(&dir.0, &node, 2, 2).is_err());
        node.next = Some("192.0.2.2:8443".parse().unwrap());
        assert!(collect(&dir.0, &node, 2, 1).is_err());
        assert!(dir.0.join("next.invite").exists());
    }

    #[test]
    fn only_a_running_matching_trial_can_replace_the_boot_profile() {
        let dir = Temp::new();
        let run = Temp::new();
        let active = dir.0.join("pa-up.toml");
        let trial = run.0.join("pa-up.toml");
        fs::write(&active, b"udp").unwrap();
        fs::write(dir.0.join("pa-up-tcp.toml"), b"tls").unwrap();
        fs::write(dir.0.join("pa-up-udp.toml"), b"udp").unwrap();
        fs::write(&trial, b"tls").unwrap();
        assert!(confirm(&dir.0, &run.0, true).is_err());
        fs::write(run.0.join("ready-udp"), b"").unwrap();
        assert!(confirm(&dir.0, &run.0, false).is_err());
        assert_eq!(fs::read(&active).unwrap(), b"udp");
        fs::write(run.0.join("ready-tcp"), b"").unwrap();
        confirm(&dir.0, &run.0, true).unwrap();
        fs::remove_file(trial).unwrap();
        confirm(&dir.0, &run.0, true).unwrap();
        assert_eq!(fs::read(&active).unwrap(), b"tls");
    }
}
