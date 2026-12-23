use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex as StdMutex};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, BufReader, DuplexStream};

use super::*;
use crate::client::Transport;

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
