//! Optional telemetry from one alpha-managed instance to the local observer.
//! The panel cannot send commands to this socket or access the tunnel process.
use std::{
    fs, io,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::Path,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use alpha_cli::transport::HttpsCounters;
use nix::{net::if_::if_nametoindex, time::ClockId, unistd::Uid};
use tokio::{io::AsyncWriteExt, net::UnixStream, time};

const IPC: &str = "/run/alpha-observer/transport";

pub(super) struct Observer {
    name: String,
    https: Option<&'static HttpsCounters>,
}

#[derive(serde::Serialize)]
struct Sample<'a> {
    name: &'a str,
    at: u64,
    ifindex: u32,
    cpu: Option<u16>,
    rss_bytes: Option<u64>,
    queue_drops: Option<u64>,
    tcp_retrans: Option<u64>,
}

fn managed(name: &str, instance: Option<&str>) -> bool {
    matches!(name, "pa-up" | "pa-down" | "pa-spare" | "pa-users") && instance == Some(name)
}

impl Observer {
    pub(super) fn new(name: &str, https: bool) -> Option<Self> {
        let instance = std::env::var("ALPHA_OBSERVE").ok();
        (managed(name, instance.as_deref()) && Uid::effective().is_root()).then(|| Self {
            name: name.to_owned(),
            https: https.then(HttpsCounters::enable),
        })
    }

    // Runs on the signal runtime, separate from both the data plane and TLS.
    pub(super) async fn run(self) {
        let Ok(ifindex) = if_nametoindex(self.name.as_str()) else {
            return;
        };
        let mut previous = None;
        let mut ticks = time::interval(Duration::from_secs(4));
        ticks.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
        loop {
            ticks.tick().await;
            let Ok(at) = SystemTime::now().duration_since(UNIX_EPOCH) else {
                continue;
            };
            let now = Instant::now();
            let used = ClockId::CLOCK_PROCESS_CPUTIME_ID
                .now()
                .ok()
                .map(Duration::from);
            let cpu = used.zip(previous).and_then(|(next, (start, last))| {
                percent(next.checked_sub(last)?, now.checked_duration_since(start)?)
            });
            previous = used.map(|used| (now, used));
            let totals = self.https.map(HttpsCounters::snapshot);
            let sample = Sample {
                name: &self.name,
                at: at.as_secs(),
                ifindex,
                cpu,
                rss_bytes: fs::read_to_string("/proc/self/status")
                    .ok()
                    .and_then(|s| rss(&s)),
                queue_drops: totals.map(|(n, _)| n),
                tcp_retrans: totals.and_then(|(_, n)| n),
            };
            let _ = time::timeout(Duration::from_millis(200), post(Path::new(IPC), &sample)).await;
        }
    }
}

// One fully occupied logical CPU = 100%, regardless of host core count.
fn percent(cpu: Duration, elapsed: Duration) -> Option<u16> {
    let n = (cpu.as_nanos() * 100).checked_div(elapsed.as_nanos())?;
    u16::try_from(n).ok()
}

fn rss(status: &str) -> Option<u64> {
    let value = status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))?;
    value
        .trim()
        .strip_suffix(" kB")?
        .trim()
        .parse::<u64>()
        .ok()?
        .checked_mul(1024)
}

async fn post(path: &Path, sample: &Sample<'_>) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_socket() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut stream = UnixStream::connect(path).await?;
    if stream.peer_cred()?.uid() != meta.uid() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    stream.write_all(&serde_json::to_vec(sample)?).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[test]
    fn only_explicit_managed_names_match() {
        assert!(managed("pa-spare", Some("pa-spare")));
        assert!(!managed("pa-users", Some("pa-up")));
        assert!(!managed("pa-up", None));
        assert!(!managed("alpha0", Some("alpha0")));
        assert!(!managed("../pa-up", Some("../pa-up")));
    }

    #[test]
    fn cpu_and_memory_represent_one_process() {
        let sec = Duration::from_secs;
        assert_eq!(percent(sec(5), sec(4)), Some(125));
        assert_eq!(percent(sec(0), sec(4)), Some(0));
        assert_eq!(percent(sec(1), sec(0)), None);
        assert_eq!(rss("VmSize:\t10 kB\nVmRSS:\t5 kB\n"), Some(5120));
        assert_eq!(rss("VmRSS: 18446744073709551615 kB\n"), None);
        assert_eq!(rss("VmRSS: 3 MB\n"), None);
        assert_eq!(rss("VmHWM: 4 kB\n"), None);
    }

    #[tokio::test]
    async fn local_report_is_bounded_and_has_no_addresses() {
        let path = std::env::temp_dir().join(format!("alpha-observer-test-{}", std::process::id()));
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let sample = Sample {
            name: "pa-up",
            at: 1,
            ifindex: 2,
            cpu: None,
            rss_bytes: Some(4096),
            queue_drops: Some(3),
            tcp_retrans: Some(4),
        };
        post(&path, &sample).await.unwrap();
        let (mut stream, _) = listener.accept().await.unwrap();
        std::fs::remove_file(&path).unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.unwrap();
        assert!(bytes.len() <= 512);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
            serde_json::json!({
                "name":"pa-up", "at":1, "ifindex":2, "cpu":null, "rss_bytes":4096,
                "queue_drops":3, "tcp_retrans":4,
            })
        );
        assert!(post(&path, &sample).await.is_err());
    }
}
