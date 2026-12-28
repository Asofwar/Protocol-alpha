//! Unprivileged sampler. Only the adjacent transiting peer can read the
//! cached public measurements. A request cannot cause an outbound probe.
use std::{
    env, fs,
    io::Write,
    net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream},
    os::unix::{fs::PermissionsExt, net::UnixStream},
    path::Path,
    process::Command,
    sync::{Arc, RwLock},
    thread,
    time::{Duration, Instant},
};

use socket2::{Domain, Socket, Type};
use tokio::io::AsyncReadExt;

use super::{
    bounded, failover,
    node::Node,
    now,
    observation::{parse, Hop, Internet, Link, MAX},
    read_json, Result,
};

#[path = "observer/process.rs"]
mod process;

const PORT: u16 = 41085;
const IPC: &str = "/run/alpha-observer/status";
const TIMEOUT: Duration = Duration::from_millis(1200);

pub(super) fn local(first: u8) -> Option<Vec<Hop>> {
    let stream = UnixStream::connect(IPC).ok()?;
    let _ = stream.shutdown(Shutdown::Write);
    stream
        .set_read_timeout(Some(Duration::from_millis(200)))
        .ok()?;
    parse(&bounded(stream, MAX).ok()?, first, now())
}

pub(super) fn socket(device: &[u8]) -> Result<Socket> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None)?;
    socket.bind_device(Some(device))?;
    Ok(socket)
}

pub(super) fn downstream(index: u8) -> Option<Vec<Hop>> {
    let sock = if index == super::observation::RESERVE {
        socket(b"pa-spare")
    } else {
        socket(b"pa-down")
    }
    .ok()?;
    let addr = SocketAddr::from(([10, 253, index, 2], PORT));
    sock.connect_timeout(&addr.into(), TIMEOUT).ok()?;
    let stream: TcpStream = sock.into();
    let _ = stream.shutdown(Shutdown::Write);
    stream.set_read_timeout(Some(TIMEOUT)).ok()?;
    // Enforce an absolute deadline even when a peer trickles data.
    let expires = Instant::now() + TIMEOUT;
    let mut bytes = Vec::new();
    let mut part = [0; 1024];
    let mut input = &stream;
    loop {
        use std::io::Read;
        stream
            .set_read_timeout(Some(expires.checked_duration_since(Instant::now())?))
            .ok()?;
        let len = input.read(&mut part).ok()?;
        if len == 0 {
            return parse(&bytes, index, now());
        }
        if bytes.len() + len > MAX {
            return None;
        }
        bytes.extend_from_slice(&part[..len]);
    }
}

// Older clients reject unknown fields. A new reader half-closes immediately,
// without sending any bytes, so it can also read from an old observer. A late
// FIN merely selects the original report for this sampling interval.
#[derive(Default)]
struct Reports {
    legacy: Vec<u8>,
    detailed: Vec<u8>,
}

impl Reports {
    fn encode(mut route: Vec<Hop>) -> Self {
        let detailed = serde_json::to_vec(&route).unwrap_or_default();
        for hop in &mut route {
            hop.alpha.clear();
        }
        let legacy = serde_json::to_vec(&route).unwrap_or_default();
        Self { legacy, detailed }
    }
}

type Cache = Arc<RwLock<Reports>>;

fn report(cache: &Cache, extended: bool) -> Vec<u8> {
    let data = cache
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if extended && data.detailed.len() <= MAX {
        data.detailed.clone()
    } else {
        data.legacy.clone()
    }
}

fn write_report(socket: &mut TcpStream, cache: &Cache) -> std::io::Result<()> {
    socket.set_read_timeout(Some(Duration::from_millis(80)))?;
    socket.set_write_timeout(Some(Duration::from_millis(200)))?;
    socket.write_all(&report(cache, matches!(socket.peek(&mut [0]), Ok(0))))
}

fn listen(index: u8, cache: Cache) -> Result<()> {
    let sock = socket(b"pa-up")?;
    sock.set_reuse_address(true)?;
    sock.bind(&SocketAddr::from(([10, 253, index, 2], PORT)).into())?;
    sock.listen(8)?;
    sock.set_nonblocking(true)?;
    let listener: TcpListener = sock.into();
    let id = || fs::read_to_string("/sys/class/net/pa-up/ifindex");
    let initial = id()?;
    while id()? == initial {
        match listener.accept() {
            Ok((mut socket, peer)) if peer.ip() == Ipv4Addr::new(10, 253, index, 1) => {
                let _ = write_report(&mut socket, &cache);
            }
            Ok(_) => (),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(80));
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

// Per-interface bytes, converted to bits/s. A restart invalidates the
// previous sample even if the new tunnel has already carried more traffic.
fn counts() -> Option<(u64, u64, u64)> {
    let read = |suffix: &str| {
        fs::read_to_string(format!("/sys/class/net/pa-down/{suffix}"))
            .ok()?
            .trim()
            .parse()
            .ok()
    };
    Some((
        read("ifindex")?,
        read("statistics/tx_bytes")?,
        read("statistics/rx_bytes")?,
    ))
}

fn rate(last: u64, current: u64, elapsed: Duration) -> Option<u64> {
    let bits = u128::from(current.checked_sub(last)?) * 8_000_000_000;
    bits.checked_div(elapsed.as_nanos())?.try_into().ok()
}

fn echo_sample(line: &str, at: u64) -> Option<(bool, Option<u32>, u8, u8)> {
    let mut words = line.split_whitespace();
    let stamp: u64 = words.next()?.parse().ok()?;
    let failed: u16 = words.next()?.parse().ok()?;
    let samples: u8 = words.next()?.parse().ok()?;
    if at.abs_diff(stamp) > 8 || !(1..=10).contains(&samples) || failed >= 1 << samples {
        return None;
    }
    let echo = failed & 1 == 0;
    let rtt = words
        .next()?
        .parse::<f64>()
        .ok()
        .filter(|ms| echo && (0.0..=60000.).contains(ms))
        .map(|ms| (ms * 1000.).round() as u32);
    Some((echo, rtt, samples, failed.count_ones() as u8))
}

#[derive(Default)]
struct Window {
    previous: Option<((u64, u64, u64), Instant)>,
}

impl Window {
    fn measure(&mut self, index: u8, tcp: bool) -> (Link, Vec<Hop>) {
        let (echo, rtt_us, attempts, missed) = fs::read_to_string("/run/alpha-echo/sample")
            .ok()
            .and_then(|line| echo_sample(&line, now()))
            .unwrap_or_default();
        let peers = downstream(index).unwrap_or_default();
        let mut link = Link {
            tcp,
            rtt_us,
            reached: echo || !peers.is_empty(),
            attempts,
            missed,
            tx_bps: None,
            rx_bps: None,
        };
        let current = counts().map(|n| (n, Instant::now()));
        if let (Some(((id, tx, rx), start)), Some(((id2, new_tx, new_rx), end))) =
            (self.previous, current)
        {
            if id == id2 {
                link.tx_bps = rate(tx, new_tx, end - start);
                link.rx_bps = rate(rx, new_rx, end - start);
            }
        }
        self.previous = current;
        (link, peers)
    }
}

fn probe<T: std::str::FromStr>(host: &str, family: &str) -> Option<T> {
    let out = Command::new("/usr/bin/curl")
        .args([
            "-qfs",
            family,
            "--noproxy",
            "*",
            "--proto",
            "=https",
            "--max-time",
            "5",
            "--max-filesize",
            "128",
            "--url",
            &format!("https://{host}/"),
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    std::str::from_utf8(&out.stdout).ok()?.trim().parse().ok()
}

// When a probe is enabled, a missing or expired result is not equivalent
// to opting out. Failover must wait for a successful sample.
fn missing_probe(mode: &str, at: u64) -> Option<Internet> {
    (mode != "off").then_some(Internet {
        at,
        check4: mode != "v6",
        check6: mode != "v4",
        ipv4: None,
        ipv6: None,
    })
}

fn check(config: &str) -> Option<Internet> {
    let (mode, host) = config.trim().split_once(' ')?;
    if !matches!(mode, "v4" | "v6" | "both") || !super::node::valid_domain(host) {
        return None;
    }
    let (check4, check6) = (mode != "v6", mode != "v4");
    Some(Internet {
        check4,
        check6,
        ipv4: check4.then(|| probe(host, "-4")).flatten(),
        ipv6: check6.then(|| probe(host, "-6")).flatten(),
        at: now(),
    })
}
fn cpu_totals(line: &str) -> Option<(u64, u64)> {
    let mut fields = line.split_whitespace();
    if fields.next()? != "cpu" {
        return None;
    }
    let mut counts = [0u64; 8];
    for value in &mut counts {
        *value = fields.next()?.parse().ok()?;
    }
    // guest and guest_nice are already included in user and nice.
    let total = counts.iter().try_fold(0u64, |a, n| a.checked_add(*n))?;
    Some((total, total.checked_sub(counts[3])?.checked_sub(counts[4])?))
}

fn percent(part: u64, whole: u64) -> Option<u8> {
    if whole == 0 || part > whole {
        return None;
    }
    Some(((u128::from(part) * 100 + u128::from(whole / 2)) / u128::from(whole)) as u8)
}

fn resources(previous: &mut Option<(u64, u64)>) -> Option<super::observation::Resources> {
    let stat = fs::read_to_string("/proc/stat").ok()?;
    let (total, busy) = cpu_totals(stat.lines().next()?)?;
    let cpu = previous
        .replace((total, busy))
        .and_then(|(t, b)| percent(busy.checked_sub(b)?, total.checked_sub(t)?));
    let mem = fs::read_to_string("/proc/meminfo").ok()?;
    let field = |key: &str| {
        mem.lines()
            .find_map(|line| line.strip_prefix(key))?
            .split_whitespace()
            .next()?
            .parse::<u64>()
            .ok()
    };
    let capacity = field("MemTotal:")?;
    let memory = percent(capacity.checked_sub(field("MemAvailable:")?)?, capacity)?;
    let uptime = fs::read_to_string("/proc/uptime")
        .ok()?
        .split('.')
        .next()?
        .parse()
        .ok()?;
    Some(super::observation::Resources {
        uptime,
        cpu,
        memory,
    })
}

pub(super) fn serve() -> Result<()> {
    let dir = std::path::PathBuf::from(
        env::var_os("CREDENTIALS_DIRECTORY").ok_or("missing credentials")?,
    );
    let node: Node = read_json(&dir.join("node"))?;
    let network = fs::read_to_string(dir.join("network"))?;
    let tcp = network
        .split_whitespace()
        .nth(4)
        .ok_or("missing port")?
        .parse::<u16>()?
        != 0;
    let index: u8 = network
        .split_whitespace()
        .nth(3)
        .ok_or("missing hop")?
        .parse()?;
    if index > super::observation::RESERVE
        || (index == 0) != node.role.users()
        || node.role.downstream() != node.next.is_some()
        || (index >= 8 && node.next.is_some())
    {
        return Err("invalid hop".into());
    }
    let config = fs::read_to_string(dir.join("probe"))?;
    let cache = Cache::default();
    if index != 0 {
        let relay = node.next.is_some();
        thread::spawn(move || super::speed::serve(index, relay));
        let tx = cache.clone();
        thread::spawn(move || loop {
            let _ = listen(index, tx.clone());
            thread::sleep(Duration::from_secs(2));
        });
    }
    let result: Arc<RwLock<Option<Internet>>> = Arc::default();
    let mode = config
        .split_whitespace()
        .next()
        .ok_or("empty probe mode")?
        .to_string();
    if config.trim() != "off" {
        let tx = result.clone();
        thread::spawn(move || loop {
            let sample = check(&config);
            *tx.write()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = sample;
            thread::sleep(Duration::from_secs(30));
        });
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    rt.block_on(async move {
        if Path::new(IPC).exists() {
            fs::remove_file(IPC)?;
        }
        let socket = tokio::net::UnixListener::bind(IPC)?;
        fs::set_permissions(IPC, fs::Permissions::from_mode(0o666))?;
        let samples = process::Samples::start(index, node.next.is_some());
        let dest = cache.clone();
        thread::spawn(move || {
            let mut previous_cpu = None;
            let mut window = Window::default();
            loop {
                let (next, mut peers) = if node.next.is_some() {
                    let (link, peers) = window.measure(index + 1, tcp);
                    (Some(link), peers)
                } else {
                    (None, Vec::new())
                };
                let internet = result
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone()
                    .filter(|v| v.valid(now()))
                    .or_else(|| missing_probe(&mode, now()));
                let managed = index > 0 && Path::new("/run/alpha-links/managed").is_file();
                let at = now();
                let (resources, alpha) = if managed || index == 0 {
                    (resources(&mut previous_cpu), samples.current(at))
                } else {
                    (None, Vec::new())
                };
                peers.insert(
                    0,
                    Hop {
                        managed,
                        resources,
                        alpha,
                        available: Path::new("/run/alpha-links/available").is_file(),
                        index,
                        at,
                        next,
                        internet,
                    },
                );
                let reports = Reports::encode(peers);
                *dest
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = reports;
                thread::sleep(Duration::from_secs(4));
            }
        });
        loop {
            let (mut socket, _) = socket.accept().await?;
            if socket.peer_cred()?.uid() == 0 {
                let fin =
                    tokio::time::timeout(Duration::from_millis(10), socket.read(&mut [0])).await;
                let bytes = report(&cache, matches!(fin, Ok(Ok(0))));
                // A local reader must never stall sample publication.
                if socket.writable().await.is_ok() {
                    let _ = socket.try_write(&bytes);
                }
            }
        }
    })
}

// The controller and the local observer sample independently. Keep the
// primary summary consistent with the hop list printed by this invocation.
fn exit_summary(route: &[Hop], state: Option<&failover::Status>, at: u64) -> (String, bool) {
    let Some(status) = state else {
        return (
            "Нет свежих данных о выбранном пути. Проверьте службу alpha-exit.".into(),
            false,
        );
    };
    let primary = failover::primary_available(route);
    let label = |ok| {
        if ok {
            "доступен"
        } else {
            "недоступен"
        }
    };
    let mut summary = format!(
        "Режим {} · выбран {}\nПо отчётам узлов основной {}\nРезерв {} · проверка alpha-exit {} с назад",
        status.mode.label(),
        status.active.label(),
        label(primary),
        label(status.reserve_ok),
        at.saturating_sub(status.at),
    );
    if status.primary_ok != primary {
        summary.push_str(
            "\nДанные alpha-exit и узлов об основном пути расходятся. Повторите проверку через несколько секунд.",
        );
    }
    let active_ok = match status.active {
        failover::Choice::Primary => primary,
        failover::Choice::Reserve => status.reserve_ok,
        failover::Choice::Auto => false,
    };
    (summary, active_ok)
}

pub(super) fn doctor(dir: &Path) -> Result<()> {
    let index = fs::read_to_string(dir.join("network"))?
        .split_whitespace()
        .nth(3)
        .ok_or("missing hop")?
        .parse()?;
    let route = local(index)
        .ok_or("Нет свежих данных. Проверьте службу alpha-observer и время на узлах.")?;
    let mut ok = true;
    if dir.join("reserve/port").try_exists()? {
        let (summary, active_ok) = exit_summary(&route, failover::status().as_ref(), now());
        println!("{summary}");
        ok &= active_ok;
    }
    for (i, hop) in route.iter().enumerate() {
        println!(
            "{} · отчёту {} с",
            if hop.index == super::observation::RESERVE {
                "Резервный выход".to_string()
            } else {
                format!("Узел {}", hop.index + 1)
            },
            now().saturating_sub(hop.at)
        );
        if let Some(link) = &hop.next {
            let state = if !link.reached {
                "нет ответа"
            } else if i + 1 == route.len() {
                "отвечает без отчёта"
            } else {
                "на связи"
            };
            ok &= link.reached && i + 1 < route.len();
            let rtt = link
                .rtt_us
                .map_or_else(|| "—".into(), |us| format!("{:.2} мс", us as f64 / 1000.));
            println!(
                "  {} → узел {} · {state} · {rtt} · потери ICMP {}/{}",
                if link.tcp { "TCP" } else { "UDP" },
                hop.index + 2,
                link.missed,
                link.attempts
            );
        }
        if let Some(test) = &hop.internet {
            for (on, family, ip) in [
                (test.check4, 4, test.ipv4.map(|v| v.to_string())),
                (test.check6, 6, test.ipv6.map(|v| v.to_string())),
            ] {
                if on {
                    ok &= ip.is_some();
                    println!(
                        "  IPv{family} · {}",
                        ip.as_deref().unwrap_or("проверка выхода не прошла")
                    );
                }
            }
        } else {
            println!("  Внешний IP не проверялся.");
        }
    }
    if !ok {
        return Err("Часть проверок не прошла.".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_half_closed_readers_receive_the_extended_report() {
        let sample = br#"[{"index":1,"at":100,"next":null,"internet":null,"managed":true,
            "alpha":[{"name":"pa-up","at":100,"queue_drops":5}]}]"#;
        let cache = Arc::new(RwLock::new(Reports::encode(parse(sample, 1, 101).unwrap())));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        for current in [false, true] {
            let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            client.set_read_timeout(Some(TIMEOUT)).unwrap();
            if current {
                client.shutdown(Shutdown::Write).unwrap();
            }
            let mut server = listener.accept().unwrap().0;
            write_report(&mut server, &cache).unwrap();
            drop(server);
            let bytes = bounded(client, MAX).unwrap();
            let route = parse(&bytes, 1, 101).unwrap();
            if current {
                assert_eq!(route[0].alpha[0].queue_drops, Some(5));
            } else {
                assert!(!std::str::from_utf8(&bytes).unwrap().contains("alpha"));
            }
        }
        cache.write().unwrap().detailed.resize(MAX + 1, 0);
        assert_eq!(report(&cache, true), report(&cache, false));
    }

    #[test]
    fn utilization_excludes_idle_wait_and_duplicate_guest_time() {
        assert_eq!(cpu_totals("cpu 14 1 5 72 3 1 3 1 10 1"), Some((100, 25)));
        assert!(cpu_totals("cpu0 14 1 5 72 3 1 3 1").is_none());
        assert_eq!(percent(1, 3), Some(33));
        assert_eq!(percent(u64::MAX, u64::MAX), Some(100));
        assert!(percent(2, 1).is_none() && percent(0, 0).is_none());
    }

    fn full_path() -> Vec<Hop> {
        serde_json::from_str(
            r#"[{"index":0,"at":50,"next":{"tcp":true,"rtt_us":30,"reached":true,"attempts":1,"missed":0}},
                {"index":1,"at":48}]"#,
        )
        .unwrap()
    }

    fn exits() -> failover::Status {
        failover::Status {
            at: 47,
            since: 20,
            mode: failover::Choice::Auto,
            active: failover::Choice::Primary,
            primary_ok: true,
            reserve_connected: false,
            reserve_ok: false,
            reserve_exit: None,
        }
    }

    #[test]
    fn doctor_rejects_a_failed_active_reserve_and_missing_controller() {
        let path = full_path();
        let mut state = exits();
        assert!(!exit_summary(&path, None, 50).1);
        assert!(exit_summary(&path, Some(&state), 50).1);
        state.active = failover::Choice::Reserve;
        assert!(!exit_summary(&path, Some(&state), 50).1);
        state.mode = failover::Choice::Reserve;
        assert!(!exit_summary(&path, Some(&state), 50).1);
        state.reserve_connected = true;
        assert!(!exit_summary(&path, Some(&state), 50).1);
        state.reserve_ok = true;
        assert!(exit_summary(&path, Some(&state), 50).1);
    }

    #[test]
    fn doctor_uses_the_same_primary_report_as_the_hop_listing() {
        let path = full_path();
        let mut state = exits();
        let (line, ok) = exit_summary(&path[..1], Some(&state), 50);
        assert!(!ok);
        assert!(line.contains("основной недоступен"));
        state.primary_ok = false;
        let (line, ok) = exit_summary(&path, Some(&state), 50);
        assert!(ok);
        assert!(line.contains("основной доступен"));
        assert!(line.contains("alpha-exit 3 с назад"));
        assert!(line.contains("расходятся"));
        state.primary_ok = true;
        assert!(!exit_summary(&path, Some(&state), 50)
            .0
            .contains("расходятся"));
    }

    #[test]
    fn enabled_probe_requires_a_result() {
        assert!(missing_probe("off", 10).is_none());
        let pending = missing_probe("v6", 10).unwrap();
        assert!(pending.valid(10) && pending.check6 && !pending.check4 && pending.ipv6.is_none());
    }

    #[test]
    fn ignore_stale_echo_and_keep_loss_window() {
        assert_eq!(
            echo_sample("55 6 4 2.03", 56),
            Some((true, Some(2030), 4, 2))
        );
        assert_eq!(echo_sample("55 7 4 -", 56), Some((false, None, 4, 3)));
        assert_eq!(echo_sample("55 7 4 -", 64), None);
        assert_eq!(echo_sample("55 7 2 -", 56), None);
    }

    #[test]
    fn rate_in_bits_discards_reset_and_zero_time() {
        assert_eq!(rate(3, 1003, Duration::from_millis(500)), Some(16000));
        assert_eq!(rate(3, 1, Duration::from_secs(1)), None);
        assert_eq!(rate(3, 4, Duration::ZERO), None);
    }
    #[test]
    fn no_custom_urls_or_shell_words() {
        for item in [
            "off",
            "v4 ",
            "v4 host.example:8080",
            "both test.org/path",
            "v4 --bad",
            "v4 x@y.org",
        ] {
            assert!(check(item).is_none());
        }
    }
}
