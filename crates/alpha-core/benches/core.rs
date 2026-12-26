//! Criterion benchmarks for the hot paths of `alpha-core` (ROADMAP T-10).
//!
//! Run with `cargo bench -p alpha-core`. Keys are random per run and never
//! leave the process.

#![allow(missing_docs)]

use std::hint::black_box;
use std::time::{Duration, Instant};

use alpha_core::constants::{HEADER_SAMPLE_LEN, KEY_LEN, REPLAY_WINDOW_SIZE};
use alpha_core::endpoint::{
    Action, Endpoint, EndpointConfig, EndpointRole, PeerAddr, PeerConfig, PeerId,
};
use alpha_core::{
    compute_header_mask, derive_obfs_key, respond, unwrap_handshake, wrap_handshake, Initiator,
    PeerHandshakeState, ReplayWindow, Session, SessionKey, StaticKeyPair, Tai64n, MSG_TYPE_INIT,
    SEAL_HEADROOM,
};
use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use rand_core::{OsRng, RngCore};

/// IP packet sizes: a TCP ACK, a typical mixed packet and a full-MTU packet.
const SIZES: [usize; 3] = [64, 512, 1380];

/// Packets pre-encrypted per decrypt batch; each needs a fresh counter.
const DECRYPT_BATCH: usize = 4096;

/// Raw key material for one direction pair, so both ends can be rebuilt.
struct KeyMaterial([[u8; KEY_LEN]; 4]);

impl KeyMaterial {
    fn random() -> Self {
        let mut keys = [[0u8; KEY_LEN]; 4];
        for key in &mut keys {
            OsRng.fill_bytes(key);
        }
        Self(keys)
    }

    fn sender(&self) -> Session {
        let [k_tx, k_rx, hp_tx, hp_rx] = self.0;
        Session::new(
            1,
            2,
            SessionKey::from_bytes(k_tx),
            SessionKey::from_bytes(k_rx),
            SessionKey::from_bytes(hp_tx),
            SessionKey::from_bytes(hp_rx),
        )
    }

    fn receiver(&self) -> Session {
        let [k_tx, k_rx, hp_tx, hp_rx] = self.0;
        Session::new(
            2,
            1,
            SessionKey::from_bytes(k_rx),
            SessionKey::from_bytes(k_tx),
            SessionKey::from_bytes(hp_rx),
            SessionKey::from_bytes(hp_tx),
        )
    }
}

fn bench_replay(c: &mut Criterion) {
    let mut group = c.benchmark_group("replay");
    for step in [1, 63, REPLAY_WINDOW_SIZE - 1] {
        group.bench_function(BenchmarkId::new("step", step), |b| {
            let mut window = ReplayWindow::new();
            let mut counter = 0;
            b.iter(|| {
                counter += step;
                window.update(black_box(counter)).unwrap();
                black_box(&window);
            });
        });
    }
    group.finish();
}

fn bench_data(c: &mut Criterion) {
    let mut group = c.benchmark_group("data");
    for size in SIZES {
        let packet = vec![0x42u8; size];
        group.throughput(Throughput::Bytes(size as u64));

        group.bench_with_input(BenchmarkId::new("encrypt", size), &packet, |b, packet| {
            let mut tx = KeyMaterial::random().sender();
            let mut wire = Vec::with_capacity(2048);
            b.iter(|| {
                tx.encrypt_packet(black_box(packet), 0, &mut wire).unwrap();
                black_box(&wire);
            });
        });

        group.bench_with_input(BenchmarkId::new("decrypt", size), &packet, |b, packet| {
            let keys = KeyMaterial::random();
            let mut tx = keys.sender();
            let wires: Vec<Vec<u8>> = (0..DECRYPT_BATCH)
                .map(|_| {
                    let mut wire = Vec::new();
                    tx.encrypt_packet(packet, 0, &mut wire).unwrap();
                    wire
                })
                .collect();
            let mut plain = Vec::with_capacity(2048);
            b.iter_custom(|iters| {
                let mut total = Duration::ZERO;
                let mut left = iters;
                while left > 0 {
                    // A fresh receiver per batch keeps every counter new for
                    // the replay window; building it is outside the timing.
                    let mut rx = keys.receiver();
                    let n = left.min(DECRYPT_BATCH as u64);
                    let start = Instant::now();
                    for wire in wires.iter().take(n as usize) {
                        rx.decrypt_packet(black_box(wire), &mut plain).unwrap();
                    }
                    total += start.elapsed();
                    left -= n;
                }
                total
            });
        });

        group.bench_with_input(
            BenchmarkId::new("seal_in_place", size),
            &packet,
            |b, packet| {
                let mut tx = KeyMaterial::random().sender();
                let cipher = tx.send_cipher();
                let mut buf = Vec::with_capacity(2048);
                buf.resize(SEAL_HEADROOM, 0);
                buf.extend_from_slice(packet);
                b.iter(|| {
                    // The previous ciphertext becomes the next IP packet: the
                    // same length and work as a fresh packet, with no copy.
                    buf.truncate(SEAL_HEADROOM + packet.len());
                    let counter = tx.reserve_send_counters(1).unwrap().next().unwrap();
                    cipher.seal_in_place(counter, &mut buf, 0).unwrap();
                    black_box(&buf);
                });
            },
        );

        group.bench_with_input(
            BenchmarkId::new("open_in_place", size),
            &packet,
            |b, packet| {
                let keys = KeyMaterial::random();
                let mut tx = keys.sender();
                let wires: Vec<Vec<u8>> = (0..DECRYPT_BATCH)
                    .map(|_| {
                        let mut wire = Vec::new();
                        tx.encrypt_packet(packet, 0, &mut wire).unwrap();
                        wire
                    })
                    .collect();
                let mut bufs = wires.clone();
                b.iter_custom(|iters| {
                    let mut total = Duration::ZERO;
                    let mut left = iters;
                    while left > 0 {
                        // Opening in place consumes the datagrams, so each
                        // batch restores them first; that copy, like the fresh
                        // receiver, is outside the timing.
                        let mut rx = keys.receiver();
                        let recv = rx.recv_cipher();
                        let n = left.min(DECRYPT_BATCH as u64);
                        for (buf, wire) in bufs.iter_mut().zip(&wires).take(n as usize) {
                            buf.copy_from_slice(wire);
                        }
                        // Same work as `decrypt`: header lookup, AEAD and
                        // frame check, replay window update.
                        let start = Instant::now();
                        for buf in bufs.iter_mut().take(n as usize) {
                            let header = recv.unmasked_header(black_box(buf)).unwrap();
                            let (counter, ip) = recv.open_in_place(&header, buf).unwrap();
                            rx.commit_received(counter).unwrap();
                            black_box(&buf[ip]);
                        }
                        total += start.elapsed();
                        left -= n;
                    }
                    total
                });
            },
        );
    }
    group.finish();

    let mut hp = [0u8; KEY_LEN];
    OsRng.fill_bytes(&mut hp);
    let hp = SessionKey::from_bytes(hp);
    let mut sample = [0u8; HEADER_SAMPLE_LEN];
    OsRng.fill_bytes(&mut sample);
    c.bench_function("data/header_mask", |b| {
        b.iter(|| black_box(compute_header_mask(&hp, black_box(&sample)).unwrap()));
    });
}

fn bench_handshake(c: &mut Criterion) {
    let s_i = StaticKeyPair::generate(&mut OsRng);
    let s_r = StaticKeyPair::generate(&mut OsRng);
    let s_i_pub = s_i.public_bytes();
    let now = Tai64n::from_unix(1_700_000_000, 0).unwrap();

    c.bench_function("handshake/full_round_trip", |b| {
        b.iter(|| {
            let (state, init) =
                Initiator::initiate(&s_i, s_r.public_bytes(), None, 7, now, &mut OsRng).unwrap();
            let (resp, _r_res, _) = respond(&s_r, &init, 9, now, 180, &mut OsRng, |pk| {
                (pk == &s_i_pub).then_some(PeerHandshakeState {
                    psk: None,
                    last_timestamp: None,
                    pq_public_key: None,
                })
            })
            .unwrap();
            black_box(state.complete(&s_i, &resp).unwrap());
        });
    });

    let (_, init) =
        Initiator::initiate(&s_i, s_r.public_bytes(), None, 7, now, &mut OsRng).unwrap();
    let obfs_key = derive_obfs_key(&s_r.public_bytes());
    c.bench_function("handshake/wrap_init", |b| {
        b.iter(|| black_box(wrap_handshake(&obfs_key, MSG_TYPE_INIT, &init, &mut OsRng).unwrap()));
    });
    let wrapped = wrap_handshake(&obfs_key, MSG_TYPE_INIT, &init, &mut OsRng).unwrap();
    c.bench_function("handshake/unwrap_init", |b| {
        b.iter(|| black_box(unwrap_handshake(&obfs_key, black_box(&wrapped)).is_ok()));
    });
}

/// Unix time for endpoint calls at monotonic `now`.
fn unix_at(now: Duration) -> Tai64n {
    Tai64n::from_unix(1_700_000_000 + now.as_secs(), now.subsec_nanos()).unwrap()
}

/// Datagrams among endpoint actions.
fn datagrams(actions: Vec<Action>) -> Vec<Vec<u8>> {
    actions
        .into_iter()
        .filter_map(|a| match a {
            Action::SendDatagram { bytes, .. } => Some(bytes),
            _ => None,
        })
        .collect()
}

/// A client and a server that has `extra` idle peers besides the client,
/// with a confirmed session. Returns them and the client's address.
fn crowded_pair(extra: usize, now: Duration) -> (Endpoint, Endpoint, PeerAddr) {
    let c_addr = PeerAddr::Udp("192.0.2.10:40000".parse().unwrap());
    let s_addr = PeerAddr::Udp("203.0.113.1:51820".parse().unwrap());
    let client_static = StaticKeyPair::generate(&mut OsRng);
    let server_static = StaticKeyPair::generate(&mut OsRng);
    let peer = |public_key, endpoint| PeerConfig {
        public_key,
        psk: None,
        endpoint,
        keepalive_secs: None,
    };
    let mut peers: Vec<PeerConfig> = (0..extra)
        .map(|_| peer(StaticKeyPair::generate(&mut OsRng).public_bytes(), None))
        .collect();
    peers.push(peer(client_static.public_bytes(), None));
    let server_pub = server_static.public_bytes();
    let mut server = Endpoint::new(
        EndpointConfig::new(EndpointRole::Responder, server_static),
        peers,
    );
    let mut client = Endpoint::new(
        EndpointConfig::new(EndpointRole::Initiator, client_static),
        vec![peer(server_pub, Some(s_addr))],
    );

    let Err(init) = client.prepare_send(now, unix_at(now), PeerId(0), &[b"x"], &mut OsRng) else {
        panic!("no session yet");
    };
    for init in datagrams(init) {
        let resp = server.handle_datagram(now, unix_at(now), c_addr, &init, &mut OsRng);
        for resp in datagrams(resp) {
            let flushed = client.handle_datagram(now, unix_at(now), s_addr, &resp, &mut OsRng);
            for data in datagrams(flushed) {
                // Confirms the responder's session.
                server.handle_datagram(now, unix_at(now), c_addr, &data, &mut OsRng);
            }
        }
    }
    (client, server, c_addr)
}

/// The receive path of one data packet on a server with many configured
/// peers: session lookup, open, commit (ROADMAP T-14.2).
fn bench_endpoint(c: &mut Criterion) {
    let mut group = c.benchmark_group("endpoint");
    let packet = vec![0x42u8; 1380];
    for extra in [0usize, 1000] {
        let now = Duration::from_secs(1);
        let (mut client, mut server, c_addr) = crowded_pair(extra, now);
        group.bench_function(BenchmarkId::new("receive/idle_peers", extra), |b| {
            let mut plain = Vec::with_capacity(2048);
            b.iter_custom(|iters| {
                let mut total = Duration::ZERO;
                let mut left = iters;
                while left > 0 {
                    // Fresh counters for the replay window, sealed outside
                    // the timing.
                    let n = left.min(DECRYPT_BATCH as u64) as usize;
                    let batch: Vec<&[u8]> = vec![&packet[..]; n];
                    let prepared = client
                        .prepare_send(now, unix_at(now), PeerId(0), &batch, &mut OsRng)
                        .unwrap_or_else(|_| panic!("session expected"));
                    let wires: Vec<Vec<u8>> = prepared
                        .slots
                        .into_iter()
                        .map(|(counter, pad)| {
                            let mut wire = Vec::new();
                            prepared
                                .cipher
                                .seal(counter, &packet, pad, &mut wire)
                                .unwrap();
                            wire
                        })
                        .collect();
                    let start = Instant::now();
                    for wire in &wires {
                        let target = server.data_target(now, c_addr, black_box(wire)).unwrap();
                        let counter = target
                            .cipher
                            .open_with_header(&target.header, wire, &mut plain)
                            .unwrap();
                        assert!(server.commit_data(now, &target, counter, c_addr, false));
                    }
                    total += start.elapsed();
                    left -= n as u64;
                }
                total
            });
        });
    }
    group.finish();
}

criterion_group!(
    benches,
    bench_replay,
    bench_data,
    bench_handshake,
    bench_endpoint
);
criterion_main!(benches);
