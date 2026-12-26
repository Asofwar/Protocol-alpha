//! Keep measurement work off the registry and relay event loops. A worker
//! owns just its response socket. It can never mutate a client or a route.
use std::{
    io::Write,
    path::Path,
    thread::{self, JoinHandle},
};

use serde::Serialize;

use super::{
    links,
    observation::{measurement, Measurement, Throughput, RESERVE},
    observer, request, speed, Result,
};

fn sample(value: speed::Sample) -> Throughput {
    Throughput {
        bytes: value.bytes,
        us: value.duration.as_micros().max(1) as u64,
    }
}

fn measure(dir: &Path, here: u8, target: u8) -> Result<Measurement> {
    let reserve = here == 0 && target == RESERVE;
    if !reserve && !request::valid_target(here, target) {
        return Err("invalid target".into());
    }
    if here != target && !reserve {
        let reply = links::forward(here, 8, target)?;
        return measurement(&reply, target).ok_or_else(|| "invalid speed report".into());
    }
    let result = speed::run(dir, reserve, None)?;
    Ok(Measurement {
        hop: target,
        up: sample(result.up),
        down: sample(result.down),
    })
}

pub(super) fn command(dir: &Path, hop: u8) -> Result<()> {
    let result = measure(dir, 0, hop).map_err(|_| "Не удалось завершить замер.")?;
    print_rates("К соседу", result.up, result.down);
    Ok(())
}

#[derive(Serialize)]
struct ChainMeasurement {
    hops: u8,
    up: Throughput,
    down: Throughput,
}

fn measure_chain(dir: &Path, hops: u8) -> Result<ChainMeasurement> {
    let result = speed::run(dir, false, Some(hops))?;
    Ok(ChainMeasurement {
        hops,
        up: sample(result.up),
        down: sample(result.down),
    })
}

pub(super) fn command_chain(dir: &Path, hops: Option<u8>) -> Result<()> {
    // The cached length is only a hint. Each peer checks its own role before sending data.
    let hops = hops
        .or_else(|| {
            let route = observer::local(0)?;
            let exit = route.last()?;
            (exit.index > 0 && exit.next.is_none()).then_some(exit.index)
        })
        .ok_or("Нет полного отчёта о каскаде. Проверьте узлы командой alphactl doctor.")?;
    let result =
        measure_chain(dir, hops).map_err(|_| "Не удалось завершить замер по всему каскаду.")?;
    println!("Основной маршрут · узел 1 → узел {}", hops + 1);
    print_rates("К выходу", result.up, result.down);
    Ok(())
}

fn print_rates(forward: &str, up: Throughput, down: Throughput) {
    for (label, sample) in [(forward, up), ("Обратно", down)] {
        println!(
            "{} · {:.2} Мбит/с · {} байт за {:.3} с",
            label,
            sample.bytes as f64 * 8.0 / sample.us as f64,
            sample.bytes,
            sample.us as f64 * 1e-6
        );
    }
}

#[derive(Default)]
pub(super) struct Job(Option<JoinHandle<()>>);

impl Job {
    pub(super) fn start(
        &mut self,
        dir: &Path,
        here: u8,
        target: u8,
        reply: impl Write + Send + 'static,
    ) -> Result<()> {
        self.spawn(dir, reply, move |dir| measure(dir, here, target))
    }

    pub(super) fn start_chain(
        &mut self,
        dir: &Path,
        hops: u8,
        reply: impl Write + Send + 'static,
    ) -> Result<()> {
        self.spawn(dir, reply, move |dir| measure_chain(dir, hops))
    }

    fn spawn<T: Serialize>(
        &mut self,
        dir: &Path,
        mut reply: impl Write + Send + 'static,
        run: impl FnOnce(&Path) -> Result<T> + Send + 'static,
    ) -> Result<()> {
        if self.0.as_ref().is_some_and(|thread| !thread.is_finished()) {
            reply.write_all(br#"{"error":"speed_busy"}"#)?;
            return Ok(());
        }
        let dir = dir.to_owned();
        self.0 = Some(
            thread::Builder::new()
                .name("alpha-measure".into())
                .spawn(move || {
                    let bytes = run(&dir)
                        .and_then(|report| Ok(serde_json::to_vec(&report)?))
                        .unwrap_or_else(|_| br#"{"error":"speedtest"}"#.to_vec());
                    let _ = reply.write_all(&bytes);
                })?,
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Read, os::unix::net::UnixStream, sync::mpsc};

    #[test]
    fn forwarded_samples_must_match_request_and_transfer_limits() {
        let input = r#"{"hop":1,"up":{"bytes":65536,"us":12},"down":{"bytes":32768,"us":2}}"#;
        assert!(measurement(input.as_bytes(), 1).is_some());
        assert!(measurement(input.as_bytes(), 2).is_none());
        for bad in [
            input.replace("65536", "1"),
            input.replace("65536", "134217728"),
            input.replace(":12", ":0"),
            input.replace(":12", ":15000001"),
            input.replace("\"hop\"", "\"more\":1,\"hop\""),
        ] {
            assert!(measurement(bad.as_bytes(), 1).is_none());
        }
        assert!(measurement(&[b' '; 257], 1).is_none());
    }

    #[test]
    fn repeated_requests_do_not_create_queued_workers() {
        let (tx, rx) = mpsc::channel();
        let mut job = Job(Some(thread::spawn(move || rx.recv().unwrap())));
        let (mut reader, writer) = UnixStream::pair().unwrap();
        job.start(Path::new("/unused"), 0, 0, writer).unwrap();
        let mut result = String::new();
        reader.read_to_string(&mut result).unwrap();
        assert_eq!(result, r#"{"error":"speed_busy"}"#);
        let (mut reader, writer) = UnixStream::pair().unwrap();
        job.start_chain(Path::new("/unused"), 8, writer).unwrap();
        result.clear();
        reader.read_to_string(&mut result).unwrap();
        assert_eq!(result, r#"{"error":"speed_busy"}"#);
        tx.send(()).unwrap();
        job.0.take().unwrap().join().unwrap();
        assert!(measure(Path::new("/unused"), 2, 9).is_err());
        assert!(measure(Path::new("/unused"), 2, 1).is_err());
        let (mut reader, writer) = UnixStream::pair().unwrap();
        job.start(Path::new("/unused"), 0, 0, writer).unwrap();
        result.clear();
        reader.read_to_string(&mut result).unwrap();
        assert_eq!(result, r#"{"error":"speedtest"}"#);
    }
}
