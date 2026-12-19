//! Reassembly of the two-part handshake v0.2 messages (`SPEC.md` §6.2.1).
//!
//! [`InitAssembler`] is the responder's bounded table of incomplete `Init2`
//! messages. [`Resp2Collector`] holds the `Resp2` parts of one pending
//! handshake on the initiator side.
//!
//! Neither type reads the system clock: callers pass monotonic virtual time
//! (`now: Duration`) like everywhere else in this crate. Parts reach these
//! types only after the obfuscation wrapper has been verified
//! ([`crate::obfs::unwrap_handshake`]), so only a holder of `obfs_key` can
//! create entries (`SPEC.md` §8).

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::time::Duration;

use crate::addr::PeerAddr;
use crate::constants::{
    HANDSHAKE_PART_TIMEOUT_SECS, INIT2_CHUNK_LEN, INIT2_LEN, MAX_PART_ASSEMBLIES,
    MAX_PART_ASSEMBLIES_PER_IP, RESP2_CHUNK_LEN, RESP2_LEN,
};

// Two chunks fill a message exactly, so joining them cannot go out of bounds.
const _: () = assert!(INIT2_CHUNK_LEN * 2 == INIT2_LEN);
const _: () = assert!(RESP2_CHUNK_LEN * 2 == RESP2_LEN);

/// One `Init2` chunk as carried by a part.
type Init2Chunk = Box<[u8; INIT2_CHUNK_LEN]>;

/// One `Resp2` chunk as carried by a part.
type Resp2Chunk = Box<[u8; RESP2_CHUNK_LEN]>;

/// Assembly table key: sender address (with transport) and `msg_id`.
type AssemblyKey = (PeerAddr, u32);

/// Responder-side table of incomplete `Init2` messages (`SPEC.md` §6.2.1,
/// "Сборка у ответчика").
///
/// Entries are keyed by the sender address (transport, IP address and port)
/// and `msg_id`, so parts from different addresses or transports never mix.
/// The table is bounded:
///
/// - an entry lives at most `HANDSHAKE_PART_TIMEOUT_SECS` (5 s);
/// - at most `MAX_PART_ASSEMBLIES_PER_IP` (8) entries per exact IP address,
///   counted across UDP and HTTPS (IPv6 is not aggregated by prefix);
/// - at most `MAX_PART_ASSEMBLIES` (1024) entries in total.
///
/// On overflow the oldest entry of the sender's IP address is removed or, if
/// the whole table is full, the oldest entry overall. The table never answers
/// anything; a completed `Init2` goes on to the handshake rate limit and
/// `SPEC.md` §4.7.2.
#[derive(Default)]
pub struct InitAssembler {
    /// Incomplete messages by key.
    entries: HashMap<AssemblyKey, Init2Entry>,
    /// Keys in insertion order (oldest first); `seq` is unique per entry.
    order: BTreeMap<u64, AssemblyKey>,
    /// Number of entries per IP address; zero counts are removed.
    per_ip: HashMap<IpAddr, usize>,
    /// Sequence number of the next new entry.
    next_seq: u64,
    /// Latest `now` seen, so creation times never go backwards even if the
    /// caller's clock does; this keeps `order` sorted by creation time.
    last_now: Duration,
}

struct Init2Entry {
    created: Duration,
    seq: u64,
    parts: [Option<Init2Chunk>; 2],
}

impl InitAssembler {
    /// Creates an empty table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Stores one `Init2` part from `addr` and returns the whole `Init2` once
    /// both parts of `(addr, msg_id)` are present (`SPEC.md` §6.2.1).
    ///
    /// `second` selects the part (`false` for type `0x03`, `true` for
    /// `0x04`) and `chunk` is its payload, as returned by
    /// [`crate::obfs::unwrap_handshake`]. A repeat of an already stored part
    /// is ignored and the first copy kept. When the message completes, its
    /// entry is removed. Expired entries are dropped first, and a new entry
    /// may evict an older one to stay within the limits.
    pub fn insert(
        &mut self,
        now: Duration,
        addr: PeerAddr,
        msg_id: u32,
        second: bool,
        chunk: Init2Chunk,
    ) -> Option<Box<[u8; INIT2_LEN]>> {
        self.expire(now);
        let key = (addr, msg_id);
        let slot = usize::from(second);

        if let Some(entry) = self.entries.get_mut(&key) {
            let part = entry.parts.get_mut(slot)?;
            if part.is_some() {
                return None;
            }
            *part = Some(chunk);
            let [Some(head), Some(tail)] = &entry.parts else {
                return None;
            };
            let full = join_init2(head, tail);
            self.remove(&key);
            return Some(full);
        }

        self.make_room(addr.ip());
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        let mut parts = [None, None];
        if let Some(part) = parts.get_mut(slot) {
            *part = Some(chunk);
        }
        self.entries.insert(
            key,
            Init2Entry {
                created: self.last_now,
                seq,
                parts,
            },
        );
        self.order.insert(seq, key);
        let count = self.per_ip.entry(addr.ip()).or_insert(0);
        *count = count.saturating_add(1);
        None
    }

    /// Drops every entry that has lived `HANDSHAKE_PART_TIMEOUT_SECS` or
    /// longer at `now` (`SPEC.md` §6.2.1).
    pub fn expire(&mut self, now: Duration) {
        self.last_now = self.last_now.max(now);
        let timeout = Duration::from_secs(HANDSHAKE_PART_TIMEOUT_SECS);
        while let Some((&seq, &key)) = self.order.first_key_value() {
            match self.entries.get(&key) {
                Some(entry) if now.saturating_sub(entry.created) < timeout => break,
                Some(_) => self.remove(&key),
                // Unreachable while the bookkeeping is consistent; dropping
                // the stray key keeps the loop finite regardless.
                None => {
                    self.order.remove(&seq);
                }
            }
        }
    }

    /// Time at which the oldest entry expires, or `None` if the table is
    /// empty. Callers schedule a timer and call [`Self::expire`] then.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Duration> {
        let (_, key) = self.order.first_key_value()?;
        let entry = self.entries.get(key)?;
        Some(
            entry
                .created
                .saturating_add(Duration::from_secs(HANDSHAKE_PART_TIMEOUT_SECS)),
        )
    }

    /// Number of incomplete messages in the table.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the table holds no incomplete message.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Frees a slot for a new entry from `ip`: removes the oldest entry of
    /// `ip` if it is at its limit, otherwise the oldest entry overall if the
    /// table is full (`SPEC.md` §6.2.1).
    fn make_room(&mut self, ip: IpAddr) {
        let ip_count = self.per_ip.get(&ip).copied().unwrap_or(0);
        let victim = if ip_count >= MAX_PART_ASSEMBLIES_PER_IP {
            self.order
                .values()
                .find(|(addr, _)| addr.ip() == ip)
                .copied()
        } else if self.entries.len() >= MAX_PART_ASSEMBLIES {
            self.order.values().next().copied()
        } else {
            None
        };
        if let Some(key) = victim {
            self.remove(&key);
        }
    }

    /// Removes the entry for `key` and its bookkeeping.
    fn remove(&mut self, key: &AssemblyKey) {
        let Some(entry) = self.entries.remove(key) else {
            return;
        };
        self.order.remove(&entry.seq);
        let ip = key.0.ip();
        if let Some(count) = self.per_ip.get_mut(&ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.per_ip.remove(&ip);
            }
        }
    }
}

/// Initiator-side holder of the `Resp2` parts of one pending handshake
/// (`SPEC.md` §6.2.1, "Сборка у инициатора").
///
/// The caller feeds only parts whose `msg_id` equals the pending handshake's
/// `local_index`. The first copy of each part is kept and repeats are
/// ignored. Parts stay stored after the message completes: if the assembled
/// `Resp2` fails verification (`SPEC.md` §4.7.3), the caller calls
/// [`Self::clear`] and keeps the pending handshake.
#[derive(Default)]
pub struct Resp2Collector {
    parts: [Option<Resp2Chunk>; 2],
}

impl Resp2Collector {
    /// Stores one `Resp2` part (`second`: `false` for type `0x05`, `true` for
    /// `0x06`) and returns the whole `Resp2` when this part completes it.
    /// A repeat of an already stored part is ignored and returns `None`.
    pub fn insert(&mut self, second: bool, chunk: Resp2Chunk) -> Option<Box<[u8; RESP2_LEN]>> {
        let part = self.parts.get_mut(usize::from(second))?;
        if part.is_some() {
            return None;
        }
        *part = Some(chunk);
        let [Some(head), Some(tail)] = &self.parts else {
            return None;
        };
        Some(join_resp2(head, tail))
    }

    /// Drops the collected parts, after a failed verification of the
    /// assembled `Resp2` (`SPEC.md` §6.2.1).
    pub fn clear(&mut self) {
        self.parts = [None, None];
    }
}

fn join_init2(
    first: &[u8; INIT2_CHUNK_LEN],
    second: &[u8; INIT2_CHUNK_LEN],
) -> Box<[u8; INIT2_LEN]> {
    let mut out = Box::new([0u8; INIT2_LEN]);
    let (head, tail) = out.split_at_mut(INIT2_CHUNK_LEN);
    head.copy_from_slice(first);
    tail.copy_from_slice(second);
    out
}

fn join_resp2(
    first: &[u8; RESP2_CHUNK_LEN],
    second: &[u8; RESP2_CHUNK_LEN],
) -> Box<[u8; RESP2_LEN]> {
    let mut out = Box::new([0u8; RESP2_LEN]);
    let (head, tail) = out.split_at_mut(RESP2_CHUNK_LEN);
    head.copy_from_slice(first);
    tail.copy_from_slice(second);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::KEY_LEN;
    use crate::obfs::{unwrap_handshake, wrap_init2, wrap_resp2, UnwrappedHandshake};
    use crate::ObfsKey;
    use rand_core::OsRng;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    fn udp(ip: [u8; 4], port: u16) -> PeerAddr {
        PeerAddr::Udp(SocketAddr::from((ip, port)))
    }

    fn ms(millis: u64) -> Duration {
        Duration::from_millis(millis)
    }

    fn chunk(fill: u8) -> Init2Chunk {
        Box::new([fill; INIT2_CHUNK_LEN])
    }

    fn resp_chunk(fill: u8) -> Resp2Chunk {
        Box::new([fill; RESP2_CHUNK_LEN])
    }

    fn has(table: &InitAssembler, addr: PeerAddr, msg_id: u32) -> bool {
        table.entries.contains_key(&(addr, msg_id))
    }

    fn ip_count(table: &InitAssembler, ip: IpAddr) -> usize {
        table.per_ip.get(&ip).copied().unwrap_or(0)
    }

    /// Checks that the three internal maps agree and the limits hold.
    fn assert_consistent(table: &InitAssembler) {
        assert_eq!(table.entries.len(), table.order.len());
        assert_eq!(table.per_ip.values().sum::<usize>(), table.entries.len());
        assert!(table.len() <= MAX_PART_ASSEMBLIES);
        for &count in table.per_ip.values() {
            assert!((1..=MAX_PART_ASSEMBLIES_PER_IP).contains(&count));
        }
        for (seq, key) in &table.order {
            assert_eq!(table.entries.get(key).map(|e| e.seq), Some(*seq));
        }
    }

    fn test_init2(seed: u8) -> Box<[u8; INIT2_LEN]> {
        let mut msg = Box::new([0u8; INIT2_LEN]);
        for (i, b) in msg.iter_mut().enumerate() {
            *b = (i % 251) as u8 ^ seed;
        }
        msg
    }

    fn test_resp2(seed: u8) -> Box<[u8; RESP2_LEN]> {
        let mut msg = Box::new([0u8; RESP2_LEN]);
        for (i, b) in msg.iter_mut().enumerate() {
            *b = ((i * 7 + 3) % 256) as u8 ^ seed;
        }
        msg
    }

    #[test]
    fn init2_round_trip_in_both_orders() {
        let obfs_key = ObfsKey::from_bytes([0x61u8; KEY_LEN]);
        let addr = udp([198, 51, 100, 7], 40_000);
        for order in [[0usize, 1], [1, 0]] {
            let msg = test_init2(order[0] as u8);
            let wire = wrap_init2(&obfs_key, &msg, &mut OsRng).unwrap();
            let mut table = InitAssembler::new();
            let mut assembled = None;
            for (step, &idx) in order.iter().enumerate() {
                let Ok(UnwrappedHandshake::Init2Part {
                    msg_id,
                    second,
                    chunk,
                }) = unwrap_handshake(&obfs_key, &wire[idx])
                else {
                    panic!("expected Init2Part");
                };
                assert_eq!(msg_id.to_le_bytes(), msg[..4]);
                let out = table.insert(ms(10 * step as u64), addr, msg_id, second, chunk);
                assert_eq!(out.is_some(), step == 1);
                assembled = assembled.or(out);
            }
            assert_eq!(assembled.as_deref(), Some(&*msg));
            assert!(table.is_empty());
            assert!(table.per_ip.is_empty() && table.order.is_empty());
            assert_eq!(table.next_deadline(), None);
        }
    }

    #[test]
    fn resp2_round_trip_in_both_orders() {
        let obfs_key = ObfsKey::from_bytes([0x62u8; KEY_LEN]);
        for order in [[0usize, 1], [1, 0]] {
            let msg = test_resp2(order[0] as u8);
            let wire = wrap_resp2(&obfs_key, &msg, &mut OsRng).unwrap();
            let mut collector = Resp2Collector::default();
            let mut assembled = None;
            for (step, &idx) in order.iter().enumerate() {
                let Ok(UnwrappedHandshake::Resp2Part {
                    msg_id,
                    second,
                    chunk,
                }) = unwrap_handshake(&obfs_key, &wire[idx])
                else {
                    panic!("expected Resp2Part");
                };
                assert_eq!(msg_id.to_le_bytes(), msg[4..8]);
                let out = collector.insert(second, chunk);
                assert_eq!(out.is_some(), step == 1);
                assembled = assembled.or(out);
            }
            assert_eq!(assembled.as_deref(), Some(&*msg));
        }
    }

    #[test]
    fn duplicate_part_is_ignored_and_first_copy_kept() {
        let mut table = InitAssembler::new();
        let addr = udp([198, 51, 100, 1], 1000);
        assert!(table.insert(ms(0), addr, 9, false, chunk(0xA1)).is_none());
        assert!(table.insert(ms(1), addr, 9, false, chunk(0xB2)).is_none());
        assert_eq!(table.len(), 1);
        assert_eq!(ip_count(&table, addr.ip()), 1);

        let full = table.insert(ms(2), addr, 9, true, chunk(0xC3)).unwrap();
        assert!(full[..INIT2_CHUNK_LEN].iter().all(|&b| b == 0xA1));
        assert!(full[INIT2_CHUNK_LEN..].iter().all(|&b| b == 0xC3));
        assert!(table.is_empty());

        // The same holds for a repeated second part.
        assert!(table.insert(ms(3), addr, 9, true, chunk(0x01)).is_none());
        assert!(table.insert(ms(4), addr, 9, true, chunk(0x02)).is_none());
        let full = table.insert(ms(5), addr, 9, false, chunk(0x03)).unwrap();
        assert!(full[..INIT2_CHUNK_LEN].iter().all(|&b| b == 0x03));
        assert!(full[INIT2_CHUNK_LEN..].iter().all(|&b| b == 0x01));
        assert_consistent(&table);
    }

    #[test]
    fn entries_expire_after_part_timeout() {
        let timeout = Duration::from_secs(HANDSHAKE_PART_TIMEOUT_SECS);
        let addr = udp([198, 51, 100, 2], 2000);

        // Completes just before the timeout.
        let mut table = InitAssembler::new();
        assert!(table.insert(ms(0), addr, 1, false, chunk(1)).is_none());
        assert_eq!(table.next_deadline(), Some(timeout));
        assert!(table
            .insert(timeout - ms(1), addr, 1, true, chunk(2))
            .is_some());

        // Expired by an explicit call at the deadline, not before.
        let mut table = InitAssembler::new();
        table.insert(ms(100), addr, 2, false, chunk(1));
        table.insert(ms(200), addr, 3, false, chunk(1));
        assert_eq!(table.next_deadline(), Some(ms(100) + timeout));
        table.expire(ms(100) + timeout - ms(1));
        assert_eq!(table.len(), 2);
        table.expire(ms(100) + timeout);
        assert_eq!(table.len(), 1);
        assert!(!has(&table, addr, 2) && has(&table, addr, 3));
        assert_eq!(table.next_deadline(), Some(ms(200) + timeout));
        table.expire(ms(200) + timeout);
        assert!(table.is_empty());
        assert!(table.per_ip.is_empty());
        assert_eq!(table.next_deadline(), None);

        // Expired lazily by insert: a late second part starts a new entry.
        let mut table = InitAssembler::new();
        table.insert(ms(0), addr, 4, false, chunk(1));
        assert!(table.insert(timeout, addr, 4, true, chunk(2)).is_none());
        assert_eq!(table.len(), 1);
        assert_eq!(table.next_deadline(), Some(timeout + timeout));
        assert_consistent(&table);
    }

    #[test]
    fn clock_going_backwards_does_not_extend_or_break_the_table() {
        let timeout = Duration::from_secs(HANDSHAKE_PART_TIMEOUT_SECS);
        let addr = udp([198, 51, 100, 3], 3000);
        let mut table = InitAssembler::new();
        table.insert(Duration::from_secs(10), addr, 1, false, chunk(1));
        // An earlier `now` is clamped, so the newer entry is not older.
        table.insert(Duration::from_secs(8), addr, 2, false, chunk(1));
        assert_eq!(
            table.next_deadline(),
            Some(Duration::from_secs(10) + timeout)
        );
        table.expire(Duration::from_secs(10) + timeout);
        assert!(table.is_empty());
        assert_consistent(&table);
    }

    #[test]
    fn per_ip_limit_evicts_oldest_entry_of_that_ip() {
        let mut table = InitAssembler::new();
        let other = udp([203, 0, 113, 9], 9);
        table.insert(ms(0), other, 77, false, chunk(0));

        let ip = [198, 51, 100, 4];
        for i in 0..MAX_PART_ASSEMBLIES_PER_IP {
            let port = 5000 + i as u16;
            table.insert(ms(1 + i as u64), udp(ip, port), i as u32, false, chunk(0));
        }
        assert_eq!(table.len(), MAX_PART_ASSEMBLIES_PER_IP + 1);
        assert_eq!(
            ip_count(&table, IpAddr::from(ip)),
            MAX_PART_ASSEMBLIES_PER_IP
        );

        // A ninth entry from the same IP (any port) evicts that IP's oldest,
        // not the older entry of the other IP.
        table.insert(ms(100), udp(ip, 6000), 1000, true, chunk(0));
        assert_eq!(table.len(), MAX_PART_ASSEMBLIES_PER_IP + 1);
        assert_eq!(
            ip_count(&table, IpAddr::from(ip)),
            MAX_PART_ASSEMBLIES_PER_IP
        );
        assert!(has(&table, other, 77));
        assert!(!has(&table, udp(ip, 5000), 0));
        assert!(has(&table, udp(ip, 5001), 1));
        assert!(has(&table, udp(ip, 6000), 1000));

        // A part for an existing entry is not a new entry and evicts nothing.
        assert!(table
            .insert(ms(101), udp(ip, 5001), 1, true, chunk(0))
            .is_some());
        assert_eq!(
            ip_count(&table, IpAddr::from(ip)),
            MAX_PART_ASSEMBLIES_PER_IP - 1
        );
        assert_consistent(&table);
    }

    #[test]
    fn global_limit_evicts_oldest_entry_overall() {
        let mut table = InitAssembler::new();
        // 1024 distinct IPv6 addresses inside one /64: the limit is per exact
        // IP address, so none of them hits the per-IP limit.
        let v6 = |i: u16| {
            PeerAddr::Udp(SocketAddr::from((
                Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, i),
                443,
            )))
        };
        for i in 0..MAX_PART_ASSEMBLIES {
            let i16 = u16::try_from(i).unwrap();
            table.insert(ms(i as u64), v6(i16), 1, false, chunk(0));
        }
        assert_eq!(table.len(), MAX_PART_ASSEMBLIES);
        assert_eq!(table.per_ip.len(), MAX_PART_ASSEMBLIES);

        // A new IP below its own limit evicts the oldest entry overall.
        let newcomer = udp([192, 0, 2, 200], 1);
        table.insert(ms(5000 - 1), newcomer, 5, false, chunk(0));
        assert_eq!(table.len(), MAX_PART_ASSEMBLIES);
        assert!(!has(&table, v6(0), 1));
        assert!(has(&table, v6(1), 1));
        assert!(has(&table, newcomer, 5));

        // So does an IP that already has an entry but is below its limit.
        table.insert(ms(5000 - 1), v6(500), 2, false, chunk(0));
        assert_eq!(table.len(), MAX_PART_ASSEMBLIES);
        assert!(!has(&table, v6(1), 1));
        assert_eq!(ip_count(&table, v6(500).ip()), 2);
        assert_consistent(&table);
    }

    #[test]
    fn same_msg_id_from_different_addresses_does_not_mix() {
        let mut table = InitAssembler::new();
        let a = udp([198, 51, 100, 5], 1111);
        let b = udp([198, 51, 100, 6], 1111);
        let a_other_port = udp([198, 51, 100, 5], 2222);
        assert!(table.insert(ms(0), a, 42, false, chunk(1)).is_none());
        assert!(table.insert(ms(1), b, 42, true, chunk(2)).is_none());
        assert!(table
            .insert(ms(2), a_other_port, 42, true, chunk(3))
            .is_none());
        assert_eq!(table.len(), 3);

        let full = table.insert(ms(3), a, 42, true, chunk(4)).unwrap();
        assert!(full[..INIT2_CHUNK_LEN].iter().all(|&b| b == 1));
        assert!(full[INIT2_CHUNK_LEN..].iter().all(|&b| b == 4));
        assert_eq!(table.len(), 2);
        assert_consistent(&table);
    }

    #[test]
    fn udp_and_https_with_same_socket_addr_do_not_mix_but_share_ip_limit() {
        let mut table = InitAssembler::new();
        let sock = SocketAddr::from((Ipv4Addr::new(198, 51, 100, 8), 443));
        let over_udp = PeerAddr::Udp(sock);
        let over_https = PeerAddr::Https(sock);
        assert!(table.insert(ms(0), over_udp, 5, false, chunk(1)).is_none());
        assert!(table.insert(ms(1), over_https, 5, true, chunk(2)).is_none());
        assert_eq!(table.len(), 2);
        assert_eq!(ip_count(&table, sock.ip()), 2);

        // Both transports count against the same per-IP limit.
        for i in 0..(MAX_PART_ASSEMBLIES_PER_IP - 2) {
            table.insert(
                ms(2 + i as u64),
                over_https,
                100 + i as u32,
                false,
                chunk(0),
            );
        }
        assert_eq!(ip_count(&table, sock.ip()), MAX_PART_ASSEMBLIES_PER_IP);
        table.insert(ms(50), over_https, 999, false, chunk(0));
        assert_eq!(ip_count(&table, sock.ip()), MAX_PART_ASSEMBLIES_PER_IP);
        assert!(!has(&table, over_udp, 5));
        assert!(has(&table, over_https, 5));
        assert_consistent(&table);
    }

    #[test]
    fn flood_of_distinct_msg_ids_never_exceeds_limits() {
        // One IP, one port: never more than the per-IP limit.
        let mut table = InitAssembler::new();
        let addr = udp([198, 51, 100, 10], 4000);
        for i in 0..10_000u32 {
            table.insert(ms(u64::from(i) / 10), addr, i, i % 2 == 1, chunk(0));
            assert!(table.len() <= MAX_PART_ASSEMBLIES_PER_IP);
        }
        assert_consistent(&table);

        // Many IPs and ports: never more than the global limit, and a
        // legitimate Init2 whose parts arrive back to back still completes.
        let mut table = InitAssembler::new();
        let legit = udp([192, 0, 2, 1], 51820);
        for i in 0..10_000u32 {
            let [_, _, hi, lo] = i.to_be_bytes();
            let addr = udp([10, hi, lo % 64, 1], 1024 + (lo as u16 % 7));
            table.insert(ms(u64::from(i) / 10), addr, i, false, chunk(0));
            assert!(table.len() <= MAX_PART_ASSEMBLIES);
            assert!(ip_count(&table, addr.ip()) <= MAX_PART_ASSEMBLIES_PER_IP);
            if i % 1000 == 999 {
                assert_consistent(&table);
                let now = ms(u64::from(i) / 10);
                assert!(table.insert(now, legit, i, false, chunk(5)).is_none());
                assert!(table.insert(now, legit, i, true, chunk(6)).is_some());
            }
        }
        // The last legitimate Init2 evicted one flood entry and then
        // completed, which freed its own slot.
        assert_eq!(table.len(), MAX_PART_ASSEMBLIES - 1);
        assert_consistent(&table);
    }

    #[test]
    fn resp2_collector_keeps_first_copy_and_clears() {
        let mut collector = Resp2Collector::default();
        assert!(collector.insert(true, resp_chunk(0x11)).is_none());
        assert!(collector.insert(true, resp_chunk(0x22)).is_none());
        let full = collector.insert(false, resp_chunk(0x33)).unwrap();
        assert!(full[..RESP2_CHUNK_LEN].iter().all(|&b| b == 0x33));
        assert!(full[RESP2_CHUNK_LEN..].iter().all(|&b| b == 0x11));

        // Parts stay until cleared: repeats after completion are ignored.
        assert!(collector.insert(false, resp_chunk(0x44)).is_none());
        assert!(collector.insert(true, resp_chunk(0x55)).is_none());

        // After a failed verification the caller clears and collects anew.
        collector.clear();
        assert!(collector.insert(false, resp_chunk(0x66)).is_none());
        let full = collector.insert(true, resp_chunk(0x77)).unwrap();
        assert!(full[..RESP2_CHUNK_LEN].iter().all(|&b| b == 0x66));
        assert!(full[RESP2_CHUNK_LEN..].iter().all(|&b| b == 0x77));
    }
}
