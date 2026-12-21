//! Opt-in delegation between directly connected nodes only. The caller
//! cannot provide an address, path, or shell command. The endpoint of every
//! request is the next managed peer, bound to its authenticated tunnel.
use std::{
    fs,
    io::{Read, Write},
    net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream},
    path::Path,
    time::{Duration, Instant},
};

use zeroize::Zeroizing;

use super::{node, observer, read_json, request, Result};

const PORT: u16 = 41086;

fn forward(here: u8, target: u8) -> Result<Zeroizing<Vec<u8>>> {
    if !request::valid_target(here, target) || here == target {
        return Err("invalid hop".into());
    }
    let next = SocketAddr::from(([10, 253, here + 1, 2], PORT));
    let socket = observer::socket(b"pa-down")?;
    socket.connect_timeout(&next.into(), Duration::from_secs(3))?;
    let mut stream: TcpStream = socket.into();
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    stream.write_all(&[1, target])?;
    stream.shutdown(Shutdown::Write)?;
    let mut reply = Zeroizing::new(Vec::with_capacity(4002));
    let mut chunk = Zeroizing::new([0; 1024]);
    let end = Instant::now() + Duration::from_secs(u64::from(9 - here) * 3);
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
    let reply = forward(here, target)?;
    node::check_invite(&reply, node, target + 1)?;
    Ok(reply)
}

fn answer(dir: &Path, node: &node::Node, here: u8, mut stream: TcpStream) -> Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(1)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    let mut frame = [0; 3];
    stream.read_exact(&mut frame[..2])?;
    if stream.read(&mut frame[2..])? != 0 {
        return Err("invalid length".into());
    }
    let target = request::decode_link(here, &frame[..2]).ok_or("invalid operation")?;
    let result = collect(dir, node, here, target)?;
    stream.write_all(&result)?;
    Ok(())
}

pub(super) fn serve(dir: &Path) -> Result<()> {
    let node: node::Node = read_json(&dir.join("node.json"))?;
    let here: u8 = fs::read_to_string(dir.join("network"))?
        .split_whitespace()
        .nth(3)
        .ok_or("missing hop")?
        .parse()?;
    if node.role.users() || !(1..=8).contains(&here) || !dir.join("delegated").is_file() {
        return Err("not delegated".into());
    }
    let sock = observer::socket(b"pa-up")?;
    sock.set_reuse_address(true)?;
    sock.bind(&SocketAddr::from(([10, 253, here, 2], PORT)).into())?;
    sock.listen(4)?;
    if dir.join("next.invite").is_file() {
        fs::write("/run/alpha-links/available", b"")?;
    }
    let listener: TcpListener = sock.into();
    for stream in listener.incoming() {
        let stream = stream?;
        if stream.peer_addr()?.ip() == Ipv4Addr::new(10, 253, here, 1) {
            // Never echo diagnostics or peer-supplied bytes on errors.
            let _ = answer(dir, &node, here, stream);
        }
    }
    Ok(())
}
