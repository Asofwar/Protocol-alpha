//! A single TCP stream between adjacent Alpha tunnel addresses. No external
//! endpoint, command execution, free-form arguments or application data.
use std::{
    fs,
    io::{Read, Write},
    net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream},
    path::Path,
    thread,
    time::{Duration, Instant},
};

use super::{
    observation::{complete, BLOCK, LIMIT, RESERVE},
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

fn send(stream: &mut TcpStream, limit: usize) -> Result<usize> {
    let start = Instant::now();
    let mut sent = 0;
    while sent < limit && start.elapsed() < SAMPLE {
        let mut block = &[0; BLOCK][..];
        while !block.is_empty() {
            // A peer may read just enough to extend a per-write timeout.
            remaining(start + SAMPLE + Duration::from_secs(2))?;
            let n = stream.write(block)?;
            if n == 0 {
                return Err("closed measurement".into());
            }
            block = &block[n..];
        }
        sent += BLOCK;
    }
    // A partial transfer, even if it ends on a block boundary, is not a sample.
    stream.write_all(&[0xff])?;
    stream.shutdown(Shutdown::Write)?;
    Ok(sent)
}

fn receive(stream: &mut TcpStream, end: Instant) -> Result<usize> {
    let mut data = [0; BLOCK];
    let (mut total, mut last) = (0, 0);
    loop {
        stream.set_read_timeout(Some(remaining(end)?))?;
        let n = stream.read(&mut data)?;
        if n == 0 {
            return complete(total, last).ok_or_else(|| "incomplete sample".into());
        }
        total += n;
        if total > LIMIT + 1 {
            return Err("sample too large".into());
        }
        last = data[n - 1];
    }
}

fn answer(mut stream: TcpStream, limit: usize) -> Result<()> {
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    stream.set_nodelay(true)?;
    stream.write_all(READY)?;
    let count = receive(&mut stream, Instant::now() + DEADLINE)?;
    stream.write_all(&(count as u64).to_be_bytes())?;
    send(&mut stream, limit)?;
    Ok(())
}

fn allowed() -> bool {
    Path::new("/run/alpha-links").is_dir()
        || fs::metadata("/run/alpha-speedtest.allow")
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age < Duration::from_secs(120))
}

fn listen(index: u8, last: &mut Option<Instant>) -> Result<()> {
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
                    let _ = answer(stream, LIMIT);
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

pub(super) fn serve(index: u8) {
    let mut last = None;
    loop {
        if allowed() {
            let _ = listen(index, &mut last);
        }
        thread::sleep(Duration::from_secs(1));
    }
}

pub(super) struct Sample {
    pub bytes: usize,
    pub duration: Duration,
}

impl Sample {
    fn print(&self, label: &str) {
        println!(
            "{} · {:.2} Мбит/с · {} байт за {:.3} с",
            label,
            self.bytes as f64 * 8e-6 / self.duration.as_secs_f64(),
            self.bytes,
            self.duration.as_secs_f64()
        );
    }
}

pub(super) struct Report {
    pub up: Sample,
    pub down: Sample,
}

fn exchange(mut stream: TcpStream, limit: usize) -> Result<Report> {
    stream.set_nodelay(true)?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut start = [0; 4];
    stream.read_exact(&mut start)?;
    if &start != READY {
        return Err("unsupported measurement".into());
    }
    let tx = Instant::now();
    let sent = send(&mut stream, limit)?;
    let mut ack = [0; 8];
    let deadline = tx + DEADLINE;
    for b in &mut ack {
        stream.set_read_timeout(Some(remaining(deadline)?))?;
        stream.read_exact(std::slice::from_mut(b))?;
    }
    if u64::from_be_bytes(ack) != sent as u64 {
        return Err("unconfirmed sample".into());
    }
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

pub(super) fn run(dir: &Path, reserve: bool) -> Result<Report> {
    let here: u8 = fs::read_to_string(dir.join("network"))?
        .split_whitespace()
        .nth(3)
        .ok_or("missing hop")?
        .parse()?;
    let (device, peer) = if reserve && here == 0 && dir.join("reserve/pa-down.toml").is_file() {
        (b"pa-spare".as_slice(), RESERVE)
    } else if !reserve && here < 8 && dir.join("pa-down.toml").is_file() {
        (b"pa-down".as_slice(), here + 1)
    } else {
        return Err("Нет такого участка каскада.".into());
    };
    let socket = observer::socket(device)?;
    let addr = SocketAddr::from(([10, 253, peer, 2], PORT));
    socket.connect_timeout(&addr.into(), Duration::from_secs(3))?;
    exchange(socket.into(), LIMIT)
}

pub(super) fn command(dir: &Path, reserve: bool) -> Result<()> {
    let result = run(dir, reserve).map_err(|_| "Не удалось завершить замер.")?;
    result.up.print("К соседу");
    result.down.print("Обратно");
    Ok(())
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
        let task = thread::spawn(move || answer(server, 3 * BLOCK));
        let report = exchange(client, 2 * BLOCK).unwrap();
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
            assert!(exchange(client, BLOCK).is_err());
            task.join().unwrap();
        }
        let (client, mut server) = pair();
        server.write_all(b"noop").unwrap();
        assert!(exchange(client, BLOCK).is_err());
    }
}
