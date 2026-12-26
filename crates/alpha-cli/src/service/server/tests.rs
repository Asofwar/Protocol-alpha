use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex as StdMutex};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, BufReader, DuplexStream};

use super::super::rules::Network;
use super::super::updates::{InstallError, Installer, Source};
use super::*;
use crate::client::Transport;
use crate::update::manifest::tests::{sign, TEST_KEY};
use crate::update::manifest::Version;

/// A tunnel that "connects" at once and runs until stopped.
#[derive(Default)]
struct FakeTunnel {
    stopped: StdMutex<bool>,
    wake: Condvar,
    transport: StdMutex<Option<Transport>>,
    dns_ignored: AtomicBool,
}

impl Tunnel for FakeTunnel {
    fn stop(&self) {
        *self.stopped.lock().expect("lock") = true;
        self.wake.notify_all();
    }

    fn stats(&self) -> TunnelStats {
        TunnelStats {
            rx_bytes: 1,
            tx_bytes: 2,
            transport: *self.transport.lock().expect("lock"),
            ..TunnelStats::default()
        }
    }

    fn dns_applied(&self) -> bool {
        !self.dns_ignored.load(Ordering::SeqCst)
    }
}

/// Profiles it understands: `fail` fails at once, `stuck` ignores `stop`
/// until released, `offline` fails until `online` is set, anything else
/// comes up on UDP, `no-dns` without the DNS servers of the profile. A
/// tunnel that is up fails once when `cut` is set.
#[derive(Default)]
struct FakeRunner {
    log: Arc<StdMutex<Vec<String>>>,
    release: Arc<AtomicBool>,
    recovered: Arc<AtomicBool>,
    online: Arc<AtomicBool>,
    cut: Arc<AtomicBool>,
}

impl TunnelRunner for FakeRunner {
    type Tunnel = FakeTunnel;

    fn recover(&self) {
        self.recovered.store(true, Ordering::SeqCst);
    }

    fn prepare(&self, _journal: TunnelJournal) -> Arc<FakeTunnel> {
        Arc::new(FakeTunnel::default())
    }

    fn run(
        &self,
        profile: Zeroizing<Vec<u8>>,
        tunnel: &Arc<FakeTunnel>,
    ) -> Result<(), ClientError> {
        let text = String::from_utf8_lossy(&profile).into_owned();
        drop(profile);
        self.log.lock().expect("lock").push(format!("run {text}"));
        match text.as_str() {
            "fail" => return Err("server unreachable".into()),
            "offline" if !self.online.load(Ordering::SeqCst) => {
                return Err("no default route".into());
            }
            "stuck" => {
                while !self.release.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
            _ => {
                tunnel.dns_ignored.store(text == "no-dns", Ordering::SeqCst);
                *tunnel.transport.lock().expect("lock") = Some(Transport::Udp);
                let mut stopped = tunnel.stopped.lock().expect("lock");
                while !*stopped {
                    if self.cut.swap(false, Ordering::SeqCst) {
                        return Err("the adapter is gone".into());
                    }
                    let tick = Duration::from_millis(5);
                    stopped = tunnel.wake.wait_timeout(stopped, tick).expect("wait").0;
                }
            }
        }
        self.log.lock().expect("lock").push(format!("stop {text}"));
        Ok(())
    }
}

struct Rig {
    service: Arc<Service<FakeRunner>>,
    log: Arc<StdMutex<Vec<String>>>,
    release: Arc<AtomicBool>,
    recovered: Arc<AtomicBool>,
    online: Arc<AtomicBool>,
    cut: Arc<AtomicBool>,
    dir: TempDir,
}

impl Rig {
    fn new() -> Self {
        Self::on(TempDir::new())
    }

    /// The service of a computer that has just started, with the files of
    /// this one.
    async fn reboot(mut self) -> Self {
        self.service.shutdown().await;
        let dir = std::mem::replace(&mut self.dir, TempDir::new());
        Self::on(dir)
    }

    fn on(dir: TempDir) -> Self {
        let runner = FakeRunner::default();
        let log = Arc::clone(&runner.log);
        let release = Arc::clone(&runner.release);
        let recovered = Arc::clone(&runner.recovered);
        let online = Arc::clone(&runner.online);
        let cut = Arc::clone(&runner.cut);
        let store = ProfileStore::open(dir.0.join("profiles")).expect("store");
        Self {
            service: Service::with_limits(
                runner,
                store,
                Duration::from_millis(300),
                Duration::from_millis(10),
            ),
            log,
            release,
            recovered,
            online,
            cut,
            dir,
        }
    }

    fn connect(&self) -> Client {
        let (ours, theirs) = tokio::io::duplex(4 * MAX_LINE);
        tokio::spawn(serve_connection(Arc::clone(&self.service), theirs));
        Client::new(ours)
    }

    fn log(&self) -> Vec<String> {
        self.log.lock().expect("lock").clone()
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.release.store(true, Ordering::SeqCst);
        // Ends a tunnel that is still up: the runtime waits for its thread.
        self.cut.store(true, Ordering::SeqCst);
    }
}

struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new() -> Self {
        use rand_core::{OsRng, RngCore};
        let path = std::env::temp_dir().join(format!("alpha-service-{:016x}", OsRng.next_u64()));
        std::fs::create_dir_all(&path).expect("temp dir");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Client {
    reader: BufReader<tokio::io::ReadHalf<DuplexStream>>,
    writer: tokio::io::WriteHalf<DuplexStream>,
    next_id: u64,
    // Events that arrived while `call` waited for its answer.
    events: std::collections::VecDeque<Value>,
}

impl Client {
    fn new(stream: DuplexStream) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Self {
            reader: BufReader::new(reader),
            writer,
            next_id: 1,
            events: std::collections::VecDeque::new(),
        }
    }

    async fn send_raw(&mut self, bytes: &[u8]) {
        self.writer.write_all(bytes).await.expect("write");
    }

    async fn recv(&mut self) -> Option<Value> {
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(5), self.reader.read_line(&mut line))
            .await
            .expect("answer in time")
            .expect("read");
        (n > 0).then(|| serde_json::from_str(&line).expect("answer is JSON"))
    }

    /// Calls `method` and returns its answer; events that come first are
    /// kept for [`Client::event`].
    async fn call(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let line = json!({"id": id, "method": method, "params": params}).to_string() + "\n";
        self.send_raw(line.as_bytes()).await;
        loop {
            let answer = self.recv().await.expect("connection open");
            if answer.get("event").is_none() {
                assert_eq!(answer["id"], id);
                return answer;
            }
            self.events.push_back(answer);
        }
    }

    async fn up(&mut self, name: &str, profile: &str) -> Value {
        self.call(
            "up",
            json!({"name": name, "profile_b64": STANDARD.encode(profile)}),
        )
        .await
    }

    /// Waits for a state event and returns the state.
    async fn event(&mut self) -> Value {
        let answer = match self.events.pop_front() {
            Some(event) => event,
            None => self.recv().await.expect("connection open"),
        };
        assert_eq!(answer["event"], "state", "{answer}");
        answer["state"].clone()
    }
}

async fn wait_for_state(service: &Service<FakeRunner>, want: impl Fn(&State) -> bool) {
    let mut states = service.watch_state();
    tokio::time::timeout(Duration::from_secs(5), states.wait_for(|s| want(s)))
        .await
        .expect("state in time")
        .expect("service alive");
}

#[tokio::test]
async fn hello_and_idle_status() {
    let rig = Rig::new();
    let mut client = rig.connect();
    let hello = client.call("hello", Value::Null).await;
    assert_eq!(hello["result"]["protocol"], PROTOCOL_VERSION);
    let status = client.call("status", Value::Null).await;
    assert_eq!(status["result"]["state"], json!({"state": "down"}));
    assert_eq!(status["result"]["stats"]["rx_bytes"], 0);
}

/// A killed service cannot take its DNS settings back; the next one does.
#[tokio::test]
async fn a_new_service_first_clears_what_a_killed_one_left() {
    let rig = Rig::new();
    assert!(rig.recovered.load(Ordering::SeqCst));
    assert!(rig.log().is_empty());
}

#[tokio::test]
async fn the_state_tells_when_the_dns_of_the_profile_is_not_used() {
    let rig = Rig::new();
    let mut client = rig.connect();
    client.call("subscribe", Value::Null).await;
    client.up("home", "no-dns").await;
    let mut state = client.event().await;
    if state["state"] == "connecting" {
        state = client.event().await;
    }
    assert_eq!(
        state,
        json!({"state": "up", "name": "home", "transport": "udp", "dns_applied": false})
    );
    client.call("down", Value::Null).await;
}

#[tokio::test]
async fn up_down_with_events() {
    let rig = Rig::new();
    let mut client = rig.connect();
    let sub = client.call("subscribe", Value::Null).await;
    assert_eq!(sub["result"]["state"], json!({"state": "down"}));

    assert_eq!(client.up("home", "profile-a").await["result"], json!({}));
    // `connecting` first, unless the fake came up so fast that the two
    // changes merged into one event.
    let up = json!({"state": "up", "name": "home", "transport": "udp"});
    let mut state = client.event().await;
    if state != up {
        assert_eq!(state, json!({"state": "connecting", "name": "home"}));
        state = client.event().await;
    }
    assert_eq!(state, up);
    let status = client.call("status", Value::Null).await;
    assert_eq!(status["result"]["stats"]["tx_bytes"], 2);
    assert_eq!(status["result"]["stats"]["transport"], "udp");

    assert_eq!(client.call("down", Value::Null).await["result"], json!({}));
    assert_eq!(client.event().await, json!({"state": "down"}));
    assert_eq!(rig.log(), ["run profile-a", "stop profile-a"]);
    // A second `down` is harmless.
    assert_eq!(client.call("down", Value::Null).await["result"], json!({}));
}

fn is_up(state: &State, tunnel: &str) -> bool {
    matches!(state, State::Up { name, .. } if name == tunnel)
}

#[tokio::test]
async fn the_tunnel_comes_back_after_a_restart() {
    let rig = Rig::new();
    let mut client = rig.connect();
    client.up("home", "profile-a").await;
    wait_for_state(&rig.service, |s| is_up(s, "home")).await;

    let rig = rig.reboot().await;
    assert!(rig.log().is_empty());
    rig.service.restore().await;
    wait_for_state(&rig.service, |s| is_up(s, "home")).await;
    assert_eq!(rig.log(), ["run profile-a"]);

    // Turned off by the user, it stays off.
    let mut client = rig.connect();
    client.call("down", Value::Null).await;
    let rig = rig.reboot().await;
    rig.service.restore().await;
    assert_eq!(rig.service.state(), State::Down);
    assert!(rig.log().is_empty());
}

/// Right after the start of the computer there may be no network yet.
#[tokio::test]
async fn a_restored_tunnel_waits_for_the_network() {
    let rig = Rig::new();
    rig.online.store(true, Ordering::SeqCst);
    let mut client = rig.connect();
    client.up("home", "offline").await;
    wait_for_state(&rig.service, |s| is_up(s, "home")).await;

    let rig = rig.reboot().await;
    let mut states = rig.service.watch_state();
    rig.service.restore().await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while rig.log().len() < 3 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("tried again");
    assert_eq!(
        *states.borrow_and_update(),
        State::Connecting {
            name: "home".into()
        }
    );
    rig.online.store(true, Ordering::SeqCst);
    wait_for_state(&rig.service, |s| is_up(s, "home")).await;
    rig.service.shutdown().await;
}

#[tokio::test]
async fn a_tunnel_that_worked_comes_back_after_a_failure() {
    let rig = Rig::new();
    let mut client = rig.connect();
    client.up("home", "profile-a").await;
    wait_for_state(&rig.service, |s| is_up(s, "home")).await;
    rig.cut.store(true, Ordering::SeqCst);
    tokio::time::timeout(Duration::from_secs(5), async {
        while rig.log().len() < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("started again");
    wait_for_state(&rig.service, |s| is_up(s, "home")).await;
    assert_eq!(rig.log(), ["run profile-a", "run profile-a"]);
    // The new tunnel is the one that `down` stops and `status` counts.
    let status = client.call("status", Value::Null).await;
    assert_eq!(status["result"]["stats"]["tx_bytes"], 2);
    client.call("down", Value::Null).await;
    assert_eq!(rig.service.state(), State::Down);
    assert_eq!(rig.log().last().map(String::as_str), Some("stop profile-a"));
}

#[tokio::test]
async fn down_ends_the_wait_for_the_network() {
    let rig = Rig::new();
    rig.online.store(true, Ordering::SeqCst);
    rig.connect().up("home", "offline").await;
    wait_for_state(&rig.service, |s| is_up(s, "home")).await;
    let rig = rig.reboot().await;
    rig.service.restore().await;
    let mut client = rig.connect();
    assert_eq!(client.call("down", Value::Null).await["result"], json!({}));
    assert_eq!(rig.service.state(), State::Down);
    let runs = rig.log().len();
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(rig.log().len(), runs, "no more attempts");
}

/// The user saw the error and the switch went off.
#[tokio::test]
async fn negative_a_tunnel_that_never_worked_does_not_come_back() {
    let rig = Rig::new();
    let mut client = rig.connect();
    client.up("work", "fail").await;
    wait_for_state(&rig.service, |s| matches!(s, State::Error { .. })).await;
    let rig = rig.reboot().await;
    rig.service.restore().await;
    assert_eq!(rig.service.state(), State::Down);
    assert!(rig.log().is_empty());
}

#[tokio::test]
async fn up_replaces_the_running_tunnel_after_it_stopped() {
    let rig = Rig::new();
    let mut client = rig.connect();
    client.up("a", "profile-a").await;
    wait_for_state(
        &rig.service,
        |s| matches!(s, State::Up { name, .. } if name == "a"),
    )
    .await;
    client.up("b", "profile-b").await;
    wait_for_state(
        &rig.service,
        |s| matches!(s, State::Up { name, .. } if name == "b"),
    )
    .await;
    assert_eq!(
        rig.log(),
        ["run profile-a", "stop profile-a", "run profile-b"]
    );
    rig.service.shutdown().await;
    assert_eq!(rig.service.state(), State::Down);
}

#[tokio::test]
async fn negative_up_after_shutdown_is_refused() {
    let rig = Rig::new();
    // Connected before the shutdown, like a client whose connection the
    // accept loop handed over just before it was stopped.
    let mut client = rig.connect();
    client.up("a", "profile-a").await;
    wait_for_state(
        &rig.service,
        |s| matches!(s, State::Up { name, .. } if name == "a"),
    )
    .await;
    rig.service.shutdown().await;
    assert_eq!(rig.service.state(), State::Down);

    // `fail` ends at once, so without the check this test fails instead of
    // hanging on a tunnel that nobody stops.
    let answer = client.up("b", "fail").await;
    assert_eq!(answer["error"], "the service is stopping", "{answer}");
    assert_eq!(rig.service.state(), State::Down);
    assert_eq!(rig.log(), ["run profile-a", "stop profile-a"]);
    // Status still answers.
    let status = client.call("status", Value::Null).await;
    assert_eq!(status["result"]["state"], json!({"state": "down"}));
}

#[tokio::test]
async fn failed_tunnel_reports_its_error_until_down() {
    let rig = Rig::new();
    let mut client = rig.connect();
    client.up("work", "fail").await;
    wait_for_state(&rig.service, |s| matches!(s, State::Error { .. })).await;
    let status = client.call("status", Value::Null).await;
    assert_eq!(
        status["result"]["state"],
        json!({"state": "error", "name": "work", "message": "server unreachable"})
    );
    assert_eq!(
        status["result"]["stats"]["tx_bytes"], 0,
        "no counters of a dead tunnel"
    );
    client.call("down", Value::Null).await;
    assert_eq!(rig.service.state(), State::Down);
}

#[tokio::test]
async fn negative_stuck_tunnel_blocks_a_second_one() {
    let rig = Rig::new();
    let mut client = rig.connect();
    client.up("a", "stuck").await;
    let answer = client
        .call(
            "up",
            json!({"name": "b", "profile_b64": STANDARD.encode("profile-b")}),
        )
        .await;
    assert_eq!(answer["error"], "the running tunnel did not stop in time");
    let answer = client.call("down", Value::Null).await;
    assert!(answer.get("error").is_some(), "{answer}");
    assert_eq!(
        rig.log(),
        ["run stuck"],
        "no second tunnel next to a stuck one"
    );
    rig.release.store(true, Ordering::SeqCst);
    assert_eq!(client.call("down", Value::Null).await["result"], json!({}));
    assert_eq!(rig.log(), ["run stuck", "stop stuck"]);
}

#[tokio::test]
async fn status_answers_while_a_tunnel_is_being_stopped() {
    let rig = Rig::new();
    let mut first = rig.connect();
    first.up("a", "stuck").await;
    // The second `up` waits for the stuck tunnel until the stop timeout.
    let replacing = tokio::spawn(async move {
        first
            .call(
                "up",
                json!({"name": "b", "profile_b64": STANDARD.encode("profile-b")}),
            )
            .await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut second = rig.connect();
    let status = second.call("status", Value::Null).await;
    assert!(status.get("result").is_some(), "{status}");
    assert!(
        !replacing.is_finished(),
        "status waited for the tunnel to stop"
    );
    let answer = replacing.await.expect("task");
    assert_eq!(answer["error"], "the running tunnel did not stop in time");
    rig.release.store(true, Ordering::SeqCst);
}

/// Codes of the journal entries, oldest first.
async fn journal(client: &mut Client) -> Vec<String> {
    let page = client.call("journal", json!({"after": 0})).await;
    let entries = page["result"]["entries"].as_array().expect("entries");
    let mut entries = entries.clone();
    entries.sort_by_key(|e| e["seq"].as_u64());
    let code = |e: &Value| e["event"]["code"].as_str().expect("code").to_owned();
    entries.iter().map(code).collect()
}

#[tokio::test]
async fn the_journal_tells_how_a_tunnel_went() {
    let rig = Rig::new();
    let mut client = rig.connect();
    client.up("home", "profile-a").await;
    wait_for_state(&rig.service, |s| is_up(s, "home")).await;
    rig.cut.store(true, Ordering::SeqCst);
    wait_for_state(&rig.service, |s| matches!(s, State::Connecting { .. })).await;
    wait_for_state(&rig.service, |s| is_up(s, "home")).await;
    client.call("down", Value::Null).await;
    assert_eq!(
        journal(&mut client).await,
        ["service_started", "start", "failed", "retry", "stopped"]
    );
    let page = client.call("journal", json!({"after": 2})).await;
    let failed = &page["result"]["entries"][0];
    assert_eq!(failed["tunnel"], "home");
    assert_eq!(failed["level"], "error");
    assert_eq!(failed["event"]["error"], "the adapter is gone");

    // The next service goes on with the same journal.
    client.up("home", "profile-a").await;
    let rig = rig.reboot().await;
    rig.service.restore().await;
    let mut client = rig.connect();
    let codes = journal(&mut client).await;
    assert_eq!(
        codes[5..],
        [
            "start",
            "stopped",
            "service_stopped",
            "service_started",
            "start"
        ]
    );
    assert_eq!(
        client.call("journal_clear", Value::Null).await["result"],
        json!({})
    );
    assert!(journal(&mut client).await.is_empty());
    client.call("down", Value::Null).await;
    assert_eq!(journal(&mut client).await, ["stopped"]);
}

#[tokio::test]
async fn negative_the_journal_is_no_profile_and_holds_none() {
    let rig = Rig::new();
    let mut client = rig.connect();
    client.up("home", "fail").await;
    wait_for_state(&rig.service, |s| matches!(s, State::Error { .. })).await;
    client.up("home", "secret-profile").await;
    client.call("down", Value::Null).await;
    let list = client.call("store_list", Value::Null).await;
    assert_eq!(list["result"]["ids"], json!([]));
    let file = std::fs::read_to_string(rig.dir.0.join("profiles/journal")).expect("journal");
    assert!(file.contains("server unreachable"));
    assert!(!file.contains("secret-profile"));
    assert!(!file.contains(&STANDARD.encode("secret-profile")));
}

#[tokio::test]
async fn store_over_the_channel() {
    let rig = Rig::new();
    let mut client = rig.connect();
    let data = "[interface]\nprivate_key = \"test vector only\"\n";
    let put = client
        .call(
            "store_put",
            json!({"id": "t1", "data_b64": STANDARD.encode(data)}),
        )
        .await;
    assert_eq!(put["result"], json!({}));
    let list = client.call("store_list", Value::Null).await;
    assert_eq!(list["result"]["ids"], json!(["t1"]));
    let get = client.call("store_get", json!({"id": "t1"})).await;
    let back = STANDARD
        .decode(get["result"]["data_b64"].as_str().expect("data"))
        .expect("base64");
    assert_eq!(back, data.as_bytes());
    let bad = client.call("store_get", json!({"id": "../t1"})).await;
    assert_eq!(bad["error"], "bad profile id");
    let missing = client.call("store_delete", json!({"id": "t2"})).await;
    assert_eq!(missing["error"], "no such profile");
    client.call("store_delete", json!({"id": "t1"})).await;
    assert_eq!(
        client.call("store_list", Value::Null).await["result"]["ids"],
        json!([])
    );
}

#[tokio::test]
async fn negative_garbage_gets_errors_and_the_connection_survives() {
    let rig = Rig::new();
    let mut client = rig.connect();
    client.send_raw(b"garbage\n").await;
    assert_eq!(
        client.recv().await,
        Some(json!({"id": null, "error": "malformed request"}))
    );
    client
        .send_raw(b"{\"id\":8,\"method\":\"format_disk\"}\r\n")
        .await;
    assert_eq!(
        client.recv().await,
        Some(json!({"id": 8, "error": "unknown method"}))
    );
    client.send_raw(b"\n").await;
    assert_eq!(
        client.recv().await.expect("answer")["error"],
        "malformed request"
    );
    assert_eq!(
        client.call("hello", Value::Null).await["result"]["protocol"],
        1
    );
}

#[tokio::test]
async fn negative_line_too_long_closes_the_connection() {
    let rig = Rig::new();
    let mut client = rig.connect();
    client.send_raw(&vec![b'x'; MAX_LINE + 1]).await;
    assert_eq!(
        client.recv().await,
        Some(json!({"id": null, "error": "line too long"}))
    );
    assert_eq!(client.recv().await, None, "closed");
}

#[tokio::test]
async fn pipelined_requests_in_one_write() {
    let rig = Rig::new();
    let mut client = rig.connect();
    client
        .send_raw(b"{\"id\":1,\"method\":\"hello\"}\n{\"id\":2,\"method\":\"status\"}\n{\"id\":3,")
        .await;
    assert_eq!(client.recv().await.expect("1")["id"], 1);
    assert_eq!(client.recv().await.expect("2")["id"], 2);
    client.send_raw(b"\"method\":\"hello\"}\n").await;
    assert_eq!(client.recv().await.expect("3")["id"], 3);
}

#[tokio::test]
async fn line_reader_zeroizes_consumed_lines() {
    let (mut ours, theirs) = tokio::io::duplex(1024);
    ours.write_all(b"secret-one\nrest").await.expect("write");
    let mut reader = LineReader::new(theirs);
    let len = reader.next_line().await.expect("read").expect("line");
    assert_eq!(reader.line(len), b"secret-one");
    reader.consume(len);
    assert_eq!(reader.filled, 4);
    assert_eq!(&reader.buf[..4], b"rest");
    assert!(
        reader.buf[4..].iter().all(|&b| b == 0),
        "no trace of the old line"
    );
}

/// Runs each tunnel on a runtime of its own, as the platform runners of
/// Windows and macOS do.
struct OwnRuntimeRunner;

impl TunnelRunner for OwnRuntimeRunner {
    type Tunnel = Control;

    fn prepare(&self, journal: TunnelJournal) -> Arc<Control> {
        Control::with_journal(journal)
    }

    fn run(&self, _profile: Zeroizing<Vec<u8>>, tunnel: &Arc<Control>) -> Result<(), ClientError> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;
        runtime.block_on(async {
            while !tunnel.is_stopping() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        Ok(())
    }
}

#[tokio::test]
async fn runner_may_start_a_runtime_of_its_own() {
    let dir = TempDir::new();
    let store = ProfileStore::open(dir.0.join("profiles")).expect("store");
    let service = Service::new(OwnRuntimeRunner, store);
    service
        .up("own".into(), Zeroizing::new(b"x".to_vec()))
        .await
        .expect("up");
    tokio::time::sleep(Duration::from_millis(50)).await;
    service.down().await.expect("down");
    assert_eq!(service.state(), State::Down, "stopped cleanly, no panic");
}

#[tokio::test]
async fn codec_over_the_channel() {
    let rig = Rig::new();
    let mut client = rig.connect();
    let pair = client.call("key_generate", Value::Null).await;
    let private = pair["result"]["private_key_b64"].as_str().expect("key");
    let public = client
        .call("key_public", json!({"private_key_b64": private}))
        .await;
    assert_eq!(public["result"]["public_key"], pair["result"]["public_key"]);
    let bad = client
        .call(
            "profile_parse",
            json!({"profile_b64": STANDARD.encode("[interface")}),
        )
        .await;
    assert!(bad["error"].as_str().is_some(), "{bad}");
    // Nothing reached the store or the tunnel.
    assert_eq!(
        client.call("store_list", Value::Null).await["result"]["ids"],
        json!([])
    );
    assert_eq!(rig.service.state(), State::Down);
}

/// An installer that cannot install, but could.
struct NoInstaller;

impl Installer for NoInstaller {
    fn target(&self) -> &'static str {
        "windows-x64-msi"
    }

    fn is_safe(&self) -> bool {
        true
    }

    fn installed(&self) -> std::io::Result<Version> {
        "0.1.0".parse().map_err(std::io::Error::other)
    }

    fn app_is_open(&self) -> bool {
        false
    }

    fn app_is_open_in(&self, _: u32) -> bool {
        false
    }

    fn is_busy(&self) -> bool {
        true
    }

    fn install(&self, _: &std::path::Path, _: &std::path::Path) -> Result<(), InstallError> {
        unreachable!("the system is busy")
    }

    fn open_app(&self, _: u32) -> std::io::Result<()> {
        Ok(())
    }

    fn uptime(&self) -> Duration {
        Duration::ZERO
    }
}

/// Puts version 9.0.0 into a folder of `rig` and lets its service take new
/// versions from there.
fn with_updates(rig: Rig, installer: Option<Box<dyn Installer>>) -> Rig {
    let dir = rig.dir.0.join("updates");
    std::fs::create_dir_all(&dir).expect("dir");
    let json = concat!(
        r#"{"format":1,"version":"9.0.0","automatic":true,"files":{"windows-x64-msi":"#,
        r#"{"url":"https://example.com/a.msi","size":3,"sha256":"#,
        r#""ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}}}"#
    );
    std::fs::write(dir.join("clients-v1"), sign(json)).expect("write");
    std::fs::write(dir.join("a.msi"), "abc").expect("write");
    let updates = Updates::new(Source::folder(dir.clone(), TEST_KEY), installer, dir);
    let _ = Arc::clone(&rig.service).with_updates(updates);
    rig
}

/// The next update event that `want` is true for.
async fn update_event(client: &mut Client, want: impl Fn(&Value) -> bool) -> Value {
    loop {
        let event = match client.events.pop_front() {
            Some(event) => event,
            None => client.recv().await.expect("connection open"),
        };
        assert_eq!(event["event"], "update", "{event}");
        if want(&event["update"]) {
            return event["update"].clone();
        }
    }
}

#[tokio::test]
async fn an_app_follows_a_check_and_an_installation() {
    let rig = with_updates(Rig::new(), Some(Box::new(NoInstaller)));
    let mut client = rig.connect();
    let first = client.call("subscribe", Value::Null).await;
    assert_eq!(first["result"]["state"], json!({"state": "down"}));
    let update = &first["result"]["update"];
    assert_eq!(update["installed"], "0.1.0");
    assert_eq!(update["available"], Value::Null);
    assert_eq!(update["phase"], "idle");

    let answer = client.call("update_check", Value::Null).await;
    assert_eq!(answer["result"]["update"]["installed"], "0.1.0");
    let found = update_event(&mut client, |u| {
        u["phase"] == "idle" && u["checked_ms"].is_u64()
    })
    .await;
    assert_eq!(found["available"], "9.0.0");
    assert_eq!(found["can_install"], true);

    client.call("update_install", Value::Null).await;
    let busy = update_event(&mut client, |u| u["phase"] == "idle").await;
    assert_eq!(busy["problem"], "busy");
    assert_eq!(busy["ready"], true, "downloaded all the same");
    let status = client.call("update_status", Value::Null).await;
    assert_eq!(status["result"]["update"], busy);
}

/// The installation that started the service fails: the service has to end at
/// once, and the old one brings the tunnel back.
#[tokio::test]
async fn an_installer_can_stop_the_service_before_the_tunnel_is_back() {
    let rig = Rig::new();
    rig.connect().up("home", "profile-a").await;
    wait_for_state(&rig.service, |s| is_up(s, "home")).await;

    let rig = with_updates(rig.reboot().await, Some(Box::new(NoInstaller)));
    let log = Arc::clone(&rig.log);
    let resume = tokio::spawn(Arc::clone(&rig.service).resume());
    tokio::time::sleep(Duration::from_millis(100)).await;
    resume.abort();
    let rig = rig.reboot().await;
    assert_eq!(*log.lock().expect("lock"), [""; 0], "no tunnel was made");

    Arc::clone(&rig.service).resume().await;
    wait_for_state(&rig.service, |s| is_up(s, "home")).await;
    rig.service.shutdown().await;
}

#[tokio::test]
async fn the_setting_reaches_every_app() {
    let rig = with_updates(Rig::new(), Some(Box::new(NoInstaller)));
    let mut one = rig.connect();
    let mut other = rig.connect();
    other.call("subscribe", Value::Null).await;
    let answer = one
        .call("update_set_automatic", json!({"automatic": false}))
        .await;
    assert_eq!(answer["result"]["update"]["automatic"], false);
    let seen = update_event(&mut other, |_| true).await;
    assert_eq!(seen["automatic"], false);
}

#[tokio::test]
async fn negative_updates_that_the_service_cannot_install() {
    // It only tells about them.
    let rig = with_updates(Rig::new(), None);
    let mut client = rig.connect();
    let answer = client.call("update_install", Value::Null).await;
    assert_eq!(answer["error"], "this service cannot install updates");

    // It knows nothing of them, and does not mention them either.
    let rig = Rig::new();
    let mut client = rig.connect();
    for method in ["update_status", "update_check", "update_install"] {
        let answer = client.call(method, Value::Null).await;
        assert_eq!(
            answer["error"], "this service does not look for updates",
            "{method}"
        );
    }
    let sub = client.call("subscribe", Value::Null).await;
    assert_eq!(sub["result"], json!({"state": {"state": "down"}}));
}

#[tokio::test]
async fn a_connected_client_counts_until_it_leaves() {
    let rig = Rig::new();
    let (ours, theirs) = tokio::io::duplex(1024);
    let session = tokio::spawn(serve_session(Arc::clone(&rig.service), theirs, Some(3)));
    let mut client = Client::new(ours);
    client.call("hello", Value::Null).await;
    let usage = rig.service.usage();
    assert_eq!(usage.clients.sessions(), [3].into());
    drop(client);
    session.await.expect("session");
    assert_eq!(usage.clients.sessions(), [].into());
}

/// A service whose network the test picks, and its rules as `auto_set`
/// takes them: "Home" is trusted, "Office" has the tunnel `work`.
struct AutoRig {
    rig: Rig,
    network: Arc<StdMutex<Option<Network>>>,
    resumed: JoinHandle<()>,
}

impl AutoRig {
    fn new() -> Self {
        Self::of(Rig::new(), wifi("Cafe"))
    }

    fn of(mut rig: Rig, network: Option<Network>) -> Self {
        let network = Arc::new(StdMutex::new(network));
        let seen = Arc::clone(&network);
        let reader = Box::new(move || Ok(seen.lock().expect("lock").clone()));
        rig.service =
            Arc::clone(&rig.service).with_networks_every(reader, Some(Duration::from_millis(5)));
        let resumed = tokio::spawn(Arc::clone(&rig.service).resume());
        Self {
            rig,
            network,
            resumed,
        }
    }

    async fn reboot(self, network: Option<Network>) -> Self {
        self.resumed.abort();
        Self::of(self.rig.reboot().await, network)
    }

    fn join(&self, network: Option<Network>) {
        *self.network.lock().expect("lock") = network;
    }

    async fn wait(&self, want: impl Fn(&State) -> bool) {
        wait_for_state(&self.rig.service, want).await;
    }

    /// Long enough for the rules to have acted if they wanted to.
    async fn settle(&self) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn wifi(ssid: &str) -> Option<Network> {
    Some(Network::Wifi {
        ssid: Some(ssid.into()),
        bssid: None,
    })
}

fn auto_rules(enabled: bool) -> Value {
    let tunnel = |id: &str, name: &str, wifi: &[&str], profile: &str| json!({"id": id, "name": name, "wifi": wifi, "profile_b64": STANDARD.encode(profile)});
    json!({
        "enabled": enabled, "on_wifi": true, "on_ethernet": false,
        "trusted_wifi": ["Home"], "exact_wifi": [], "use_wildcards": false,
        "stop_on_no_network": false, "wifi_stop_delay_secs": 0,
        "default_tunnel": null, "wifi_tunnel": null, "ethernet_tunnel": null,
        "tunnels": [
            tunnel("a", "vpn", &[], "profile-vpn"),
            tunnel("b", "work", &["Office"], "profile-work"),
        ],
    })
}

#[tokio::test]
async fn the_rules_switch_the_tunnel_by_network() {
    let auto = AutoRig::new();
    let mut client = auto.rig.connect();
    let answer = client.call("auto_set", auto_rules(true)).await;
    assert_eq!(answer["result"]["auto"]["enabled"], true, "{answer}");
    auto.wait(|s| is_up(s, "vpn")).await;
    auto.join(wifi("Office"));
    auto.wait(|s| is_up(s, "work")).await;
    auto.join(wifi("Home"));
    auto.wait(|s| *s == State::Down).await;
    let status = client.call("auto_status", Value::Null).await;
    assert_eq!(
        status["result"]["auto"],
        json!({"enabled": true, "held": false, "network": "wifi", "ssid": "Home"})
    );
    // Stopped by the rules: it does not come back after a restart.
    assert!(auto.rig.service.store.remembered().expect("read").is_none());
    let want = [
        "run profile-vpn",
        "stop profile-vpn",
        "run profile-work",
        "stop profile-work",
    ];
    assert_eq!(auto.rig.log(), want);
}

#[tokio::test]
async fn the_rules_leave_a_manual_change_alone_until_another_network() {
    let auto = AutoRig::new();
    let mut client = auto.rig.connect();
    client.call("auto_set", auto_rules(true)).await;
    auto.wait(|s| is_up(s, "vpn")).await;
    client.call("down", Value::Null).await;
    auto.settle().await;
    assert_eq!(auto.rig.service.state(), State::Down);
    let status = client.call("auto_status", Value::Null).await;
    assert_eq!(status["result"]["auto"]["held"], true);
    auto.join(wifi("Bar"));
    auto.wait(|s| is_up(s, "vpn")).await;
    // By hand on a trusted network, too.
    auto.join(wifi("Home"));
    auto.wait(|s| *s == State::Down).await;
    client.up("mine", "profile-mine").await;
    auto.wait(|s| is_up(s, "mine")).await;
    auto.settle().await;
    assert!(is_up(&auto.rig.service.state(), "mine"));
}

#[tokio::test]
async fn unnamed_wifi_keeps_a_manual_stop_until_ethernet_takes_over() {
    use super::super::protocol::AutoNetwork;

    // Down alone cannot tell us whether the service has seen a new network.
    async fn check(auto: &AutoRig, network: Option<AutoNetwork>, ssid: Option<&str>, held: bool) {
        let mut changes = auto.rig.service.auto.get().expect("auto").watch();
        let status = tokio::time::timeout(
            Duration::from_secs(5),
            changes.wait_for(|s| s.network == network && s.ssid.as_deref() == ssid),
        )
        .await
        .expect("network in time")
        .expect("service alive");
        assert_eq!(status.held, held);
    }

    let auto = AutoRig::of(Rig::new(), wifi("Home"));
    let mut client = auto.rig.connect();
    let mut rules = auto_rules(true);
    rules["on_ethernet"] = json!(true);
    rules["wifi_tunnel"] = json!("a");
    rules["ethernet_tunnel"] = json!("b");
    client.call("auto_set", rules).await;
    check(&auto, Some(AutoNetwork::Wifi), Some("Home"), false).await;
    assert_eq!(auto.rig.service.state(), State::Down);

    // Without a name, Wi-Fi no longer inherits the trust of Home.
    let unnamed = Some(Network::Wifi {
        ssid: None,
        bssid: None,
    });
    auto.join(unnamed.clone());
    auto.wait(|s| is_up(s, "vpn")).await;
    client.call("down", Value::Null).await;
    drop(client);
    check(&auto, Some(AutoNetwork::Wifi), None, true).await;

    auto.join(None);
    check(&auto, None, None, true).await;
    auto.join(unnamed);
    check(&auto, Some(AutoNetwork::Wifi), None, true).await;
    assert_eq!(auto.rig.service.state(), State::Down);

    auto.join(Some(Network::Ethernet));
    check(&auto, Some(AutoNetwork::Ethernet), None, false).await;
    auto.wait(|s| is_up(s, "work")).await;
    auto.join(wifi("Home"));
    auto.wait(|s| *s == State::Down).await;
    assert_eq!(
        auto.rig.log(),
        [
            "run profile-vpn",
            "stop profile-vpn",
            "run profile-work",
            "stop profile-work"
        ]
    );
}

#[tokio::test]
async fn the_rules_survive_a_restart() {
    let auto = AutoRig::new();
    let mut client = auto.rig.connect();
    client.call("auto_set", auto_rules(true)).await;
    auto.wait(|s| is_up(s, "vpn")).await;
    drop(client);
    // The tunnel of before, on a network that needs none.
    let auto = auto.reboot(wifi("Home")).await;
    auto.wait(|s| *s != State::Down).await;
    auto.wait(|s| *s == State::Down).await;
    // Without a tunnel before, on one that needs it.
    let auto = auto.reboot(wifi("Office")).await;
    auto.wait(|s| is_up(s, "work")).await;
    // Turned off, they do nothing.
    let mut client = auto.rig.connect();
    client.call("auto_set", auto_rules(false)).await;
    auto.join(wifi("Home"));
    auto.settle().await;
    assert!(is_up(&auto.rig.service.state(), "work"));
}

/// The network may appear before it works.
#[tokio::test]
async fn a_tunnel_started_by_the_rules_keeps_trying() {
    let auto = AutoRig::new();
    let mut client = auto.rig.connect();
    let mut rules = auto_rules(true);
    rules["tunnels"][0]["profile_b64"] = STANDARD.encode("offline").into();
    client.call("auto_set", rules).await;
    auto.settle().await;
    let state = auto.rig.service.state();
    assert!(matches!(state, State::Connecting { .. }), "{state:?}");
    auto.rig.online.store(true, Ordering::SeqCst);
    auto.wait(|s| is_up(s, "vpn")).await;
}

#[tokio::test]
async fn a_subscriber_learns_the_network() {
    let auto = AutoRig::new();
    let mut client = auto.rig.connect();
    auto.settle().await;
    let first = client.call("subscribe", Value::Null).await;
    assert_eq!(first["result"]["auto"]["ssid"], "Cafe", "{first}");
    auto.join(Some(Network::Ethernet));
    let event = client.recv().await.expect("event");
    assert_eq!(
        event,
        json!({"event": "auto", "auto": {
            "enabled": false, "held": false, "network": "ethernet", "ssid": null,
        }})
    );
}

/// One reading may catch the computer between two networks.
#[tokio::test]
async fn a_network_seen_once_does_not_count() {
    let auto = AutoRig::new();
    let service = Arc::clone(&auto.rig.service);
    let mut client = auto.rig.connect();
    client.call("auto_set", auto_rules(true)).await;
    auto.wait(|s| is_up(s, "vpn")).await;
    auto.resumed.abort();
    service.see(wifi("Home")).await;
    service.see(wifi("Cafe")).await;
    service.see(wifi("Home")).await;
    assert!(is_up(&service.state(), "vpn"));
    service.see(wifi("Home")).await;
    assert_eq!(service.state(), State::Down);
}

/// Drive readings by hand so that none arrive between a change and its confirmation.
async fn on_cafe(rules: Value) -> Rig {
    let mut rig = Rig::new();
    rig.service = Arc::clone(&rig.service).with_networks(Box::new(|| unreachable!()));
    rig.connect().call("auto_set", rules).await;
    rig.service.see(wifi("Cafe")).await;
    rig.service.see(wifi("Cafe")).await;
    wait_for_state(&rig.service, |s| is_up(s, "vpn")).await;
    rig
}

#[tokio::test]
async fn pending_network_suspends_a_due_stop() {
    let mut rules = auto_rules(true);
    rules["wifi_stop_delay_secs"] = json!(1);
    let rig = on_cafe(rules).await;
    let service = &rig.service;
    service.see(wifi("Home")).await;
    service.see(wifi("Home")).await;
    assert!(is_up(&service.state(), "vpn"));
    // No background reader: the next reading is the first one after the deadline.
    tokio::time::sleep(Duration::from_secs(1)).await;
    service.see(wifi("Cafe")).await;
    assert!(is_up(&service.state(), "vpn"));
    service.see(wifi("Cafe")).await;
    assert_eq!(rig.log(), ["run profile-vpn"]);
}

#[tokio::test]
async fn pending_network_defers_rule_edits_until_the_previous_network_returns() {
    let mut rules = auto_rules(true);
    let rig = on_cafe(rules.clone()).await;
    let mut client = rig.connect();
    rig.service.see(wifi("Office")).await;
    rules["trusted_wifi"] = json!(["Cafe"]);
    for _ in 0..2 {
        let answer = client.call("auto_set", rules.clone()).await;
        assert_eq!(answer["result"]["auto"]["ssid"], "Cafe");
        assert!(is_up(&rig.service.state(), "vpn"));
    }
    rig.service.see(wifi("Cafe")).await;
    assert_eq!(rig.service.state(), State::Down);
}

#[tokio::test]
async fn negative_rules_are_refused() {
    // Not a service that sees the network.
    let rig = Rig::new();
    let mut client = rig.connect();
    for (method, params) in [("auto_status", Value::Null), ("auto_set", auto_rules(true))] {
        let answer = client.call(method, params).await;
        assert_eq!(answer["error"], NO_AUTO);
    }
    let first = client.call("subscribe", Value::Null).await;
    assert!(first["result"].get("auto").is_none(), "{first}");

    // Damaged on the disk: the service starts without them.
    let rig = Rig::new();
    let file = rig.dir.0.join("profiles").join("auto");
    std::fs::write(&file, b"{\"enabled\": tru").expect("write");
    let auto = AutoRig::of(rig, wifi("Cafe"));
    auto.settle().await;
    assert_eq!(auto.rig.service.state(), State::Down);
}
