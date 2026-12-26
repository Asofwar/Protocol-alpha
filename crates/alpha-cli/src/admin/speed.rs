//! One bounded stream across adjacent Alpha peers. Only a delegated relay
//! may continue a test, over its own downstream tunnel to a fixed neighbour.
use std::{
    fs,
    io::{Read, Write},
    net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream},
    path::Path,
    thread,
    time::{Duration, Instant},
};

use super::{
    observation::{chain_request, complete, sample_chunk, BLOCK, LIMIT, RESERVE},
    observer, Result,
};

const PORT: u16 = 41087;
const READY: &[u8; 4] = b"PA1\n";
const SAMPLE: Duration = Duration::from_secs(2);
const DEADLINE: Duration = Duration::from_secs(7);
const COOLDOWN: Duration = Duration::from_secs(60);

fn remaining(end: Instant) -> Result<Duration> {
    end.checked_duration_since(Instant::now())
        .filter(|t| !t.is_zero())
        .ok_or_else(|| "measurement timed out".into())
}

fn read_fixed<const N: usize>(stream: &mut TcpStream, end: Instant) -> Result<[u8; N]> {
    let mut bytes = [0; N];
    for byte in &mut bytes {
        stream.set_read_timeout(Some(remaining(end)?))?;
        stream.read_exact(std::slice::from_mut(byte))?;
    }
    Ok(bytes)
}

// A peer may read just enough to extend a per-write timeout.
fn write_before(stream: &mut TcpStream, mut bytes: &[u8], end: Instant) -> Result<()> {
    while !bytes.is_empty() {
        stream.set_write_timeout(Some(remaining(end)?.min(Duration::from_secs(2))))?;
        let n = stream.write(bytes)?;
        if n == 0 {
            return Err("closed measurement".into());
        }
        bytes = &bytes[n..];
    }
    Ok(())
}

fn finish(stream: &mut TcpStream, end: Instant) -> Result<()> {
    write_before(stream, &[0xff], end)?;
    stream.shutdown(Shutdown::Write)?;
    Ok(())
}

fn send(stream: &mut TcpStream, limit: usize) -> Result<usize> {
    let start = Instant::now();
    let end = start + SAMPLE + Duration::from_secs(2);
    let mut sent = 0;
    while sent < limit && start.elapsed() < SAMPLE {
        write_before(stream, &[0; BLOCK], end)?;
        sent += BLOCK;
    }
    finish(stream, end)?;
    Ok(sent)
}

fn transfer(
    stream: &mut TcpStream,
    end: Instant,
    mut total: usize,
    mut relay: Option<&mut TcpStream>,
) -> Result<usize> {
    let mut data = [0; BLOCK];
    let mut last = 0;
    loop {
        stream.set_read_timeout(Some(remaining(end)?))?;
        let n = stream.read(&mut data)?;
        if n == 0 {
            let count = complete(total, last).ok_or("incomplete sample")?;
            // A relay never commits even a block-aligned sample before EOF.
            if let Some(out) = relay {
                finish(out, end)?;
            }
            return Ok(count);
        }
        let payload = sample_chunk(&data[..n]).ok_or("invalid sample")?;
        if last == 0xff || total + payload.len() > LIMIT {
            return Err("invalid sample length".into());
        }
        if let Some(out) = relay.as_deref_mut() {
            write_before(out, payload, end)?;
        }
        total += n;
        last = data[n - 1];
    }
}

fn receive(stream: &mut TcpStream, end: Instant) -> Result<usize> {
    transfer(stream, end, 0, None)
}

fn confirm(stream: &mut TcpStream, sent: usize, end: Instant) -> Result<()> {
    if u64::from_be_bytes(read_fixed(stream, end)?) != sent as u64 {
        return Err("unconfirmed sample".into());
    }
    Ok(())
}

fn answer(
    mut stream: TcpStream,
    limit: usize,
    here: u8,
    relay: bool,
    managed: bool,
    dial: impl FnOnce(u8) -> Result<TcpStream>,
) -> Result<()> {
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    stream.set_nodelay(true)?;
    stream.write_all(READY)?;
    let mut end = Instant::now() + DEADLINE;
    let header = read_fixed(&mut stream, end)?;
    let mut next = None;
    let prefix = if header == [0, 0] {
        // A legacy single-leg sender starts immediately with zero blocks.
        header.len()
    } else {
        let hops = chain_request(&header, here, relay, managed).ok_or("invalid cascade")?;
        if relay {
            let mut peer = dial(here + 1)?;
            open(&mut peer, Some(hops))?;
            next = Some(peer);
        }
        stream.write_all(&[b'E', hops])?;
        end = Instant::now() + DEADLINE;
        0
    };
    let count = transfer(&mut stream, end, prefix, next.as_mut())?;
    if let Some(peer) = next.as_mut() {
        confirm(peer, count, end)?;
    }
    write_before(&mut stream, &(count as u64).to_be_bytes(), end)?;
    if let Some(mut peer) = next {
        transfer(&mut peer, Instant::now() + DEADLINE, 0, Some(&mut stream))?;
    } else {
        send(&mut stream, limit)?;
    }
    Ok(())
}

fn managed() -> bool {
    Path::new("/run/alpha-links").is_dir()
}

// Linux reports time since boot, including suspend, in hundredths of a second.
// The grant lives in /run and must not depend on adjustments to wall time.
fn uptime_ticks(value: &str) -> Option<u64> {
    let (seconds, fraction) = value.split_once('.')?;
    if fraction.len() != 2
        || !seconds
            .bytes()
            .chain(fraction.bytes())
            .all(|b| b.is_ascii_digit())
    {
        return None;
    }
    seconds
        .parse::<u64>()
        .ok()?
        .checked_mul(100)?
        .checked_add(fraction.parse().ok()?)
}

fn grant_active(grant: &str, uptime: &str) -> bool {
    let Some(start) = grant.strip_suffix('\n').and_then(uptime_ticks) else {
        return false;
    };
    uptime
        .split_whitespace()
        .next()
        .and_then(uptime_ticks)
        .and_then(|now| now.checked_sub(start))
        .is_some_and(|age| age < 120 * 100)
}

fn allowed() -> bool {
    if managed() {
        return true;
    }
    let Ok(grant) = fs::read_to_string("/run/alpha-speedtest.allow") else {
        return false;
    };
    fs::read_to_string("/proc/uptime").is_ok_and(|uptime| grant_active(&grant, &uptime))
}

fn listen(index: u8, relay: bool, last: &mut Option<Instant>) -> Result<()> {
    let id = || fs::read_to_string("/sys/class/net/pa-up/ifindex");
    let initial = id()?;
    let sock = observer::socket(b"pa-up")?;
    sock.set_reuse_address(true)?;
    sock.bind(&SocketAddr::from(([10, 253, index, 2], PORT)).into())?;
    sock.listen(2)?;
    sock.set_nonblocking(true)?;
    let listener: TcpListener = sock.into();
    while allowed() && id()? == initial {
        match listener.accept() {
            Ok((stream, peer)) if peer.ip() == Ipv4Addr::new(10, 253, index, 1) => {
                if last.is_none_or(|at| at.elapsed() >= COOLDOWN) {
                    *last = Some(Instant::now());
                    let _ = answer(stream, LIMIT, index, relay, managed(), connect);
                }
            }
            Ok(_) => (),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(100));
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

pub(super) fn serve(index: u8, relay: bool) {
    let mut last = None;
    loop {
        if allowed() {
            let _ = listen(index, relay, &mut last);
        }
        thread::sleep(Duration::from_secs(1));
    }
}

pub(super) struct Sample {
    pub bytes: usize,
    pub duration: Duration,
}

pub(super) struct Report {
    pub up: Sample,
    pub down: Sample,
}

fn open(stream: &mut TcpStream, chain: Option<u8>) -> Result<()> {
    stream.set_nodelay(true)?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    if &read_fixed(stream, Instant::now() + Duration::from_secs(2))? != READY {
        return Err("unsupported measurement".into());
    }
    if let Some(hops) = chain {
        stream.write_all(&[b'C', hops])?;
        // Old peers wait for data. Never fall back to a shorter measurement.
        if read_fixed(stream, Instant::now() + DEADLINE)? != [b'E', hops] {
            return Err("unconfirmed cascade".into());
        }
    }
    Ok(())
}

fn exchange(mut stream: TcpStream, limit: usize, chain: Option<u8>) -> Result<Report> {
    open(&mut stream, chain)?;
    let tx = Instant::now();
    let sent = send(&mut stream, limit)?;
    confirm(&mut stream, sent, tx + DEADLINE)?;
    let up = Sample {
        bytes: sent,
        duration: tx.elapsed(),
    };
    let rx = Instant::now();
    let bytes = receive(&mut stream, rx + DEADLINE)?;
    Ok(Report {
        up,
        down: Sample {
            bytes,
            duration: rx.elapsed(),
        },
    })
}

fn connect(peer: u8) -> Result<TcpStream> {
    let socket = match peer {
        1..=8 => observer::socket(b"pa-down")?,
        RESERVE => observer::socket(b"pa-spare")?,
        _ => return Err("invalid peer".into()),
    };
    let addr = SocketAddr::from(([10, 253, peer, 2], PORT));
    socket.connect_timeout(&addr.into(), Duration::from_secs(3))?;
    Ok(socket.into())
}

pub(super) fn run(dir: &Path, reserve: bool, chain: Option<u8>) -> Result<Report> {
    let here: u8 = fs::read_to_string(dir.join("network"))?
        .split_whitespace()
        .nth(3)
        .ok_or("missing hop")?
        .parse()?;
    if chain.is_some_and(|n| reserve || here != 0 || !(1..=8).contains(&n)) {
        return Err("invalid cascade".into());
    }
    let peer = if reserve && here == 0 && dir.join("reserve/pa-down.toml").is_file() {
        RESERVE
    } else if !reserve && here < 8 && dir.join("pa-down.toml").is_file() {
        here + 1
    } else {
        return Err("Нет такого участка каскада.".into());
    };
    exchange(connect(peer)?, LIMIT, chain)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let server = listener.accept().unwrap().0;
        (client, server)
    }

    #[test]
    fn temporary_grant_is_bounded_by_boot_time() {
        let grant = "123.45\n";
        assert!(grant_active(grant, "123.45 0.00\n"));
        assert!(grant_active(grant, "243.44 54321.00\n"));
        assert!(!grant_active(grant, "243.45 0.00\n"));
        assert!(!grant_active(grant, "600.00 0.00\n"));
        assert!(!grant_active(grant, "123.44 0.00\n"));
        assert!(!grant_active(grant, "0.01 0.00\n"));
        for bad in [
            "",
            "123",
            "123.4",
            "123.450",
            "123.+4",
            "+123.45",
            ".45",
            "123.45 0.00",
            "184467440737095516.16",
            "18446744073709551615.00",
        ] {
            assert!(!grant_active(&format!("{bad}\n"), "124.00 0.00\n"));
        }
        assert!(!grant_active("123.45", "124.00 0.00\n"));
        assert!(!grant_active(grant, ""));
        assert!(!grant_active(grant, "invalid 124.00\n"));
    }

    #[test]
    fn only_complete_bounded_samples_count() {
        assert_eq!(complete(BLOCK + 1, 255), Some(BLOCK));
        assert_eq!(complete(LIMIT + 1, 255), Some(LIMIT));
        for (len, marker) in [
            (0, 255),
            (1, 255),
            (BLOCK + 1, 0),
            (BLOCK, 255),
            (LIMIT + BLOCK + 1, 255),
            (usize::MAX, 255),
        ] {
            assert_eq!(complete(len, marker), None);
        }
        assert!(remaining(Instant::now() - Duration::from_secs(1)).is_err());
    }

    #[test]
    fn each_direction_reports_only_confirmed_payload() {
        let (client, server) = pair();
        let task = thread::spawn(move || answer(server, 3 * BLOCK, 1, true, true, |_| panic!()));
        let report = exchange(client, 2 * BLOCK, None).unwrap();
        assert_eq!((report.up.bytes, report.down.bytes), (2 * BLOCK, 3 * BLOCK));
        task.join().unwrap().unwrap();
    }

    #[test]
    fn stale_peer_or_truncated_transfer_cannot_report_a_rate() {
        for ack in [0, BLOCK as u64] {
            let (client, mut server) = pair();
            let task = thread::spawn(move || {
                server.write_all(READY).unwrap();
                assert_eq!(
                    receive(&mut server, Instant::now() + DEADLINE).unwrap(),
                    BLOCK
                );
                server.write_all(&ack.to_be_bytes()).unwrap();
                if ack != 0 {
                    server.write_all(&[0; BLOCK]).unwrap();
                }
            });
            assert!(exchange(client, BLOCK, None).is_err());
            task.join().unwrap();
        }
        let (client, mut server) = pair();
        server.write_all(b"noop").unwrap();
        assert!(exchange(client, BLOCK, None).is_err());
    }

    #[test]
    fn diagnostic_streams_do_not_carry_application_data() {
        let (mut sender, mut receiver) = pair();
        sender.write_all(&[1; BLOCK]).unwrap();
        sender.write_all(&[0xff]).unwrap();
        sender.shutdown(Shutdown::Write).unwrap();
        assert!(receive(&mut receiver, Instant::now() + DEADLINE).is_err());
    }

    #[test]
    fn cascade_counts_only_the_exit_and_checks_each_neighbour() {
        for hops in [1, 3, 8] {
            let (client, mut server) = pair();
            let mut workers = Vec::new();
            for here in 1..hops {
                let (next, downstream) = pair();
                workers.push(thread::spawn(move || {
                    answer(server, BLOCK, here, true, true, |peer| {
                        assert_eq!(peer, here + 1);
                        Ok(next)
                    })
                }));
                server = downstream;
            }
            workers.push(thread::spawn(move || {
                answer(server, 5 * BLOCK, hops, false, false, |_| panic!())
            }));
            let result = exchange(client, 3 * BLOCK, Some(hops)).unwrap();
            assert_eq!((result.up.bytes, result.down.bytes), (3 * BLOCK, 5 * BLOCK));
            for worker in workers {
                worker.join().unwrap().unwrap();
            }
        }
    }

    #[test]
    fn an_unmanaged_relay_or_unexpected_exit_never_dials_or_downgrades() {
        for (here, relay, managed, hops) in [
            (1, true, false, 2),
            (1, true, true, 1),
            (1, false, true, 2),
            (2, true, true, 1),
            (7, true, true, 9),
            (9, false, true, 9),
        ] {
            let (client, server) = pair();
            let task =
                thread::spawn(move || answer(server, BLOCK, here, relay, managed, |_| panic!()));
            assert!(exchange(client, BLOCK, Some(hops)).is_err());
            assert!(task.join().unwrap().is_err());
        }
    }

    #[test]
    fn a_relay_cannot_complete_a_partial_or_unconfirmed_transfer() {
        for ack in [0, BLOCK as u64] {
            let (client, server) = pair();
            let (next, mut exit) = pair();
            let relay = thread::spawn(move || answer(server, BLOCK, 1, true, true, |_| Ok(next)));
            let responder = thread::spawn(move || {
                let end = Instant::now() + DEADLINE;
                exit.write_all(READY).unwrap();
                assert_eq!(read_fixed(&mut exit, end).unwrap(), [b'C', 2]);
                exit.write_all(&[b'E', 2]).unwrap();
                assert_eq!(receive(&mut exit, end).unwrap(), BLOCK);
                exit.write_all(&ack.to_be_bytes()).unwrap();
                if ack != 0 {
                    exit.write_all(&[0; BLOCK]).unwrap();
                }
            });
            assert!(exchange(client, BLOCK, Some(2)).is_err());
            assert!(relay.join().unwrap().is_err());
            responder.join().unwrap();
        }
    }

    #[test]
    fn no_payload_before_a_matching_exit_acknowledgement() {
        let (client, mut server) = pair();
        let task = thread::spawn(move || {
            let end = Instant::now() + DEADLINE;
            server.write_all(READY).unwrap();
            assert_eq!(read_fixed(&mut server, end).unwrap(), [b'C', 2]);
            server.write_all(&[b'E', 1]).unwrap();
            assert_eq!(server.read(&mut [0; 1]).unwrap(), 0);
        });
        assert!(exchange(client, BLOCK, Some(2)).is_err());
        task.join().unwrap();
    }
}
