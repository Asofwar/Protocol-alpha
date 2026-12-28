import test from 'node:test';
import assert from 'node:assert/strict';
import { compare } from './compare-cascade.mjs';
import { runPairs } from './bench-cascade-pair.mjs';

function session(mbps = 100) {
    return ['up', 'down'].map(direction => ({
        direction, streams: 3, target_bps: 399999999, per_stream_bps: 133333333,
        mbps, windows: 3, probes: 10, replies: 10, p95_ms: 20,
        relay: { received_bytes: 3 * 2 ** 28, warmup_bytes: 2 ** 28,
            total: { cpu_seconds: 2, cpu_seconds_per_gib: 2 } },
    }));
}
const text = rows => rows.map(r => JSON.stringify(r)).join('\r\n') + '\r\n';
const one = text(session());

test('pair runs in file order before computing medians, independently by direction', () => {
    const base = [100, 1000, 200].flatMap(session);
    const next = [150, 2000, 100].flatMap(session);
    for (const r of next.filter(r => r.direction === 'down')) r.mbps = 400;
    const result = compare(text(base), text(next));
    assert.equal(result.up.pairs, 3);
    assert.deepEqual(result.up.mbps, { valid_pairs: 3, change_pairs: 3,
        base_median: 200, candidate_median: 150, median_change_pct: 50 });
    assert.equal(result.down.mbps.median_change_pct, 100);
    assert.equal(result.down.cpu_seconds_per_gib.median_change_pct, 0);
    assert.equal(result.target_bps, 399999999);
});

test('keep zero values, omit missing values in pairs, never divide by zero', () => {
    const a = [...session(0), ...session(100)], b = [...session(5), ...session(80)];
    Object.assign(a[0], { p95_ms: 0, replies: 2 });
    Object.assign(b[2], { p95_ms: null, replies: 0 });
    delete b[0].relay; // Reports before relay counters.
    b[2].relay.warmup_bytes = null;
    b[2].relay.total.cpu_seconds_per_gib = null;
    const { up } = compare(text(a), text(b));
    assert.deepEqual(up.mbps, { valid_pairs: 2, change_pairs: 1,
        base_median: 50, candidate_median: 42.5, median_change_pct: -20 });
    assert.deepEqual(up.p95_ms, { valid_pairs: 1, change_pairs: 0,
        base_median: 0, candidate_median: 20, median_change_pct: null });
    assert.deepEqual(up.cpu_seconds_per_gib, { valid_pairs: 0, change_pairs: 0,
        base_median: null, candidate_median: null, median_change_pct: null });
    assert.deepEqual(up.echo, { base: { probes: 20, replies: 12 }, candidate: { probes: 20, replies: 10 } });
});

function splitRelay(user, system, warm = 2 ** 26) {
    // Half a GiB including warm-up.
    const cost = n => warm === null ? null : n * 2;
    const part = (u, s) => ({
        cpu_seconds: u + s, user_cpu_seconds: u, system_cpu_seconds: s,
        cpu_seconds_per_gib: cost(u + s), user_cpu_seconds_per_gib: cost(u), system_cpu_seconds_per_gib: cost(s),
    });
    return { received_bytes: 448 * 2 ** 20, warmup_bytes: warm,
        first_hop: part(user / 4, system / 2), second_hop: part(user * 3 / 4, system / 2),
        total: part(user, system) };
}

test('compare total user and system costs separately, keeping zero bases out of percentages', () => {
    const a = [...session(), ...session()], b = [...session(), ...session()];
    a[0].relay = splitRelay(1, 0);
    b[0].relay = splitRelay(2, 1);
    a[2].relay = splitRelay(2, 2);
    b[2].relay = splitRelay(1, 1);
    const { up, down } = compare(text(a), text(b));
    assert.deepEqual(up.user_cpu_seconds_per_gib, { valid_pairs: 2, change_pairs: 2,
        base_median: 3, candidate_median: 3, median_change_pct: 25 });
    assert.deepEqual(up.system_cpu_seconds_per_gib, { valid_pairs: 2, change_pairs: 1,
        base_median: 2, candidate_median: 2, median_change_pct: -50 });
    assert.equal(up.cpu_seconds_per_gib.median_change_pct, 75);
    assert.deepEqual(Object.keys(down), ['pairs', 'echo', 'mbps', 'p95_ms', 'cpu_seconds_per_gib']);
});

test('skip only unmatched CPU costs and allow rounding in process and relay sums', () => {
    const rows = session();
    rows[0].relay = splitRelay(0.1, 0.2);
    Object.assign(rows[0].relay.total, { cpu_seconds: 0.3, cpu_seconds_per_gib: 0.6 });
    rows[1].relay = splitRelay(1, 2, null);
    const split = text(rows);
    const { up, down } = compare(one + split, split + split);
    assert.equal(up.user_cpu_seconds_per_gib.valid_pairs, 1);
    assert.equal(up.system_cpu_seconds_per_gib.valid_pairs, 1);
    assert.equal(up.cpu_seconds_per_gib.valid_pairs, 2);
    assert.equal(down.user_cpu_seconds_per_gib.valid_pairs, 0);
    assert.equal(down.system_cpu_seconds_per_gib.base_median, null);
    assert.equal(down.mbps.valid_pairs, 2);
    assert.equal(compare(split, one).up.system_cpu_seconds_per_gib.valid_pairs, 0);
});

test('reject partial or inconsistent CPU splits even with a legacy counterpart', () => {
    for (const change of [
        r => delete r.first_hop, r => delete r.second_hop.user_cpu_seconds,
        r => delete r.total.system_cpu_seconds_per_gib, r => r.first_hop.cpu_seconds_per_gib++,
        r => r.total.user_cpu_seconds_per_gib += 1e-9, r => r.second_hop.system_cpu_seconds = '1',
        r => r.total = splitRelay(2, 1).total, r => r.first_hop = splitRelay(2, 2).first_hop,
        r => Object.assign(r, splitRelay(-1, 2)),
        r => Object.assign(r.total, { cpu_seconds: 4, cpu_seconds_per_gib: 8 }),
    ]) {
        const rows = session();
        rows[1].relay = splitRelay(1, 2);
        change(rows[1].relay);
        assert.throws(() => compare(one, text(rows)), /CPU/, String(change));
    }
    const rows = session();
    rows[0].relay.first_hop = { user_cpu_seconds_per_gib: 1 };
    assert.throws(() => compare(one, text(rows)), /CPU/);
    rows[0].relay = splitRelay(1, 2, null);
    rows[0].relay.first_hop.user_cpu_seconds_per_gib = 0;
    assert.throws(() => compare(text(rows), one), /CPU/);
    rows[0].relay = splitRelay(1, 2, null);
    rows[0].relay.second_hop.user_cpu_seconds++;
    assert.throws(() => compare(text(rows), one), /CPU/);
});

test('keep the longest echo gap within a phase only for fully measured sides', () => {
    const base = [...session(), ...session()].map(r => ({ ...r, max_consecutive_misses: 0 }));
    Object.assign(base[0], { replies: 2, max_consecutive_misses: 3 });
    Object.assign(base[2], { replies: 2, max_consecutive_misses: 8 });
    const candidate = base.map(r => ({ ...r }));
    delete candidate[2].max_consecutive_misses;
    delete base[1].max_consecutive_misses;
    const { up, down } = compare(text(base), text(candidate));
    assert.deepEqual(up.echo.base, { probes: 20, replies: 4, max_consecutive_misses: 8 });
    assert.deepEqual(up.echo.candidate, { probes: 20, replies: 4 });
    assert.deepEqual(down.echo.base, { probes: 20, replies: 20 });
    assert.deepEqual(down.echo.candidate, { probes: 20, replies: 20, max_consecutive_misses: 0 });
});

test('reject echo gaps inconsistent with the number of probes and replies', () => {
    const rows = session();
    const gap = (replies, max_consecutive_misses) => {
        Object.assign(rows[1], { replies, max_consecutive_misses, p95_ms: replies ? 20 : null });
        return compare(one, text(rows)).down.echo.candidate;
    };
    for (const bad of [-1, 2, 3.5, 9, '3', null]) assert.throws(() => gap(2, bad), /Invalid echo/);
    assert.throws(() => gap(10, 1), /Invalid echo/);
    assert.throws(() => gap(0, 9), /Invalid echo/);
    assert.equal(gap(0, 10).max_consecutive_misses, 10);
});

function latency(probes, replies, p95_ms, p95_all_probes_ms) {
    return text(session().map(r => ({ ...r, probes, replies, p95_ms, p95_all_probes_ms })));
}

test('compare the all-probe rank only when both runs reached it', () => {
    const exact = latency(20, 19, 20, 20); // Both ranks are 19.
    const higher = latency(21, 20, 20, 40); // Reply rank 19, all-probe rank 20.
    const short = latency(20, 18, 20, null);
    const { up } = compare(exact + exact, higher + short);
    assert.deepEqual(up.p95_all_probes_ms, { valid_pairs: 1, change_pairs: 1,
        base_median: 20, candidate_median: 40, median_change_pct: 100 });
    assert.equal(up.p95_ms.valid_pairs, 2);
    assert.equal(up.p95_ms.median_change_pct, 0);
    assert.equal(up.mbps.valid_pairs, 2);
});

test('keep measured zero distinct from legacy and missing all-probe values', () => {
    const zero = latency(1, 1, 0, 0);
    const measured = latency(21, 20, 20, 400);
    const idle = latency(0, 0, null, null);
    const lost = latency(20, 0, null, null);
    const { down } = compare(one + measured + zero + idle, measured + one + measured + lost);
    assert.deepEqual(down.p95_all_probes_ms, { valid_pairs: 1, change_pairs: 0,
        base_median: 0, candidate_median: 400, median_change_pct: null });
    assert.equal(down.p95_ms.valid_pairs, 3);
    assert.equal('p95_all_probes_ms' in compare(one, one).up, false);
    for (const { up } of [compare(one, measured), compare(measured, one), compare(lost, lost)]) {
        assert.deepEqual(up.p95_all_probes_ms, { valid_pairs: 0, change_pairs: 0,
            base_median: null, candidate_median: null, median_change_pct: null });
    }
});

test('reject all-probe values inconsistent with loss, ranks or the deadline', () => {
    for (const bad of [
        latency(0, 0, null, 0), latency(20, 18, 20, 20), latency(20, 19, 20, null),
        latency(20, 19, 20, 21), latency(21, 20, 20, 19), latency(21, 20, 20, 401),
        latency(21, 20, 20, '40'), latency(1, 1, 0, false),
    ]) {
        assert.throws(() => compare(bad, one), /Invalid.*RTT/);
        assert.throws(() => compare(one, bad), /Invalid.*RTT/);
    }
});

test('unlimited runs cannot mix with a target, even in later matching pairs', () => {
    const rows = session();
    for (const r of rows) { delete r.per_stream_bps; delete r.target_bps; }
    const free = text(rows);
    assert.equal(compare(free, free).target_bps, null);
    assert.throws(() => compare(one, free));
    assert.throws(() => compare(one + free, one + free));
});

test('reject reordered, partial, malformed and unequal sessions', () => {
    for (const bad of ['', '\n', one + one, one + '\n' + one, one + '{}\n{', text([session()[0]]),
        text(session().reverse()), text([session()[0], session()[0]])]) {
        assert.throws(() => compare(one, bad));
    }
    assert.throws(() => compare('', ''));
    assert.throws(() => compare(one + '\n' + one, one + '\n' + one));
});

test('reject inconsistent parameters and invalid measurements on either leg', () => {
    for (const change of [
        r => r.streams++, r => delete r.target_bps, r => r.per_stream_bps++,
        r => { r.target_bps = 12; r.per_stream_bps = 4; },
        r => r.mbps = '100', r => r.mbps = -1, r => r.windows = 0,
        r => r.probes = 2.5, r => r.replies++, r => r.replies = 0, r => r.p95_ms = null,
        r => r.p95_ms = 401, r => r.relay.warmup_bytes = null, r => r.relay.received_bytes = 0,
        r => r.relay.total.cpu_seconds_per_gib++, r => r.relay.total.cpu_seconds = -1,
    ]) {
        const rows = session();
        change(rows[1]);
        assert.throws(() => compare(text(rows), one), String(change));
    }
});

test('only compare matching transport and duration or two entirely legacy files', () => {
    const modern = (first_hop, seconds) => text(session().map(r => ({ ...r, first_hop, seconds })));
    const udp = modern('udp', 2), h2 = modern('h2', 180);
    assert.equal(compare(udp, udp).first_hop, 'udp');
    assert.equal(compare(h2, h2).seconds, 180);
    assert.equal(compare(one, one).first_hop, null);
    for (const bad of [modern('h2', 2), modern('udp', 3), one]) {
        assert.throws(() => compare(udp, bad));
        assert.throws(() => compare(udp + bad, udp + bad));
    }
    for (const bad of [modern('UDP', 5), modern('h2'), modern(undefined, 8), modern('h2', 1),
        modern('udp', 181), modern('udp', 2.5), modern(null, null)]) assert.throws(() => compare(bad, bad));
});

function fixedVolume(received, warm, mbps) {
    return session(mbps).map(r => ({
        ...r, first_hop: 'udp', seconds: 3, streams: 4, target_bps: 400e6, per_stream_bps: 100e6,
        relay: { received_bytes: received, warmup_bytes: warm,
            total: { cpu_seconds: 0, cpu_seconds_per_gib: warm === null ? null : 0 } },
    }));
}

test('compare the target volume including the one-second warm-up', () => {
    const base = fixedVolume(150e6, 50e6, 400);
    const next = fixedVolume(175e6, 25e6, 466.67);
    next[1].relay.warmup_bytes = 35e6;
    const { up, down } = compare(text(base), text(next));
    assert.equal(up.mbps.candidate_median, 466.67);
    assert.deepEqual(up.target_volume_pct, { valid_pairs: 1, change_pairs: 1,
        base_median: 100, candidate_median: 100, median_change_pct: 0 });
    assert.equal(down.target_volume_pct.candidate_median, 105);
    assert.equal(down.target_volume_pct.median_change_pct, 5);
});

test('skip target volume only where the rate, duration or byte counts are unknown', () => {
    const full = fixedVolume(150e6, 50e6, 400);
    const partial = fixedVolume(150e6, null, 400);
    delete partial[1].relay;
    const a = text(full);
    const { up, down } = compare(a + a, a + text(partial));
    assert.equal(up.target_volume_pct.valid_pairs, 1);
    assert.equal(down.target_volume_pct.valid_pairs, 1);
    assert.equal(down.mbps.valid_pairs, 2);
    assert.ok(!('target_volume_pct' in compare(one, one).up));
    for (const r of full) { delete r.target_bps; delete r.per_stream_bps; }
    const unlimited = text(full);
    assert.ok(!('target_volume_pct' in compare(unlimited, unlimited).up));
});

test('reject non-finite metrics and percentage or echo counter overflow', () => {
    assert.throws(() => compare(one.replace('"mbps":100', '"mbps":1e500'), one));
    assert.throws(() => compare(text(session(Number.MIN_VALUE)), one));
    const rows = [...session(), ...session()];
    rows[0].probes = Number.MAX_SAFE_INTEGER;
    assert.throws(() => compare(text(rows), text(rows)));
});

const trial = speed => session(speed).map(r => ({ ...r, first_hop: 'udp', seconds: 5 }));

test('older sessions and explicit relay dialing share the default output', () => {
    const implicit = text(trial(100));
    const dial = second_dialer => text(trial(100).map(r => ({ ...r, second_dialer })));
    const relay = dial('relay'), exit = dial('exit');
    const standard = compare(implicit, implicit);
    assert.ok(!('second_dialer' in standard));
    assert.deepEqual(compare(implicit, relay), standard);
    assert.deepEqual(compare(relay, implicit), standard);
    assert.deepEqual(compare(exit, exit), { ...standard, second_dialer: 'exit' });
    assert.throws(() => compare(relay, exit), /Different benchmark settings/);
});

test('reject a second-hop dialer change in either direction of any round', () => {
    for (const i of [0, 1, 2, 3]) {
        const rows = [...trial(100), ...trial(100)];
        rows[i].second_dialer = 'exit';
        const mixed = text(rows);
        assert.throws(() => compare(mixed, mixed), /Different benchmark settings/);
    }
    let calls = 0;
    const exit = text(trial(100).map(r => ({ ...r, second_dialer: 'exit' })));
    assert.throws(() => runPairs(2, () => ++calls === 3 ? text(trial(100)) : exit));
    assert.equal(calls, 3);
});

test('require a known transport and duration for an explicit second-hop dialer', () => {
    for (const second_dialer of ['', null, 'EXIT', 'server', false, 0, ['exit']]) {
        const bad = text(trial(100).map(r => ({ ...r, second_dialer })));
        assert.throws(() => compare(bad, bad), /Invalid second/);
    }
    for (const second_dialer of ['relay', 'exit']) {
        const legacy = text(session().map(r => ({ ...r, second_dialer })));
        assert.throws(() => compare(legacy, legacy), /Invalid second/);
    }
});

test('compare only runs with the same relay CPU setting on every row', () => {
    const pinned = relay_cpu => text(trial(100).map(r => ({ ...r, relay_cpu })));
    const free = text(trial(100)), zero = pinned(0), last = pinned(999999);
    assert.ok(!('relay_cpu' in compare(free, free)));
    assert.ok(!('relay_cpu' in compare(one, one)));
    assert.equal(compare(zero, zero).relay_cpu, 0);
    assert.equal(compare(last, last).relay_cpu, 999999);
    for (const other of [free, last]) {
        assert.throws(() => compare(zero, other));
        assert.throws(() => compare(zero + other, zero + other));
    }
    const rows = trial(100);
    rows[1].relay_cpu = 0;
    assert.throws(() => compare(text(rows), text(rows)));
});

test('reject invalid relay CPU settings even when both files agree', () => {
    for (const relay_cpu of ['', '0', -1, 1.5, null, false, 1000000]) {
        const bad = text(trial(100).map(r => ({ ...r, relay_cpu })));
        assert.throws(() => compare(bad, bad));
    }
    const legacy = text(session().map(r => ({ ...r, relay_cpu: 0 })));
    assert.throws(() => compare(legacy, legacy));
});

const core = {
    cpu: 0, elapsed_s: 4, busy_s: 2, user_s: 1, nice_s: 0.125, system_s: 0.25, idle_s: 1.5,
    iowait_s: 0.5, irq_s: 0.125, softirq_s: 0.5, steal_s: 0, rx_events: 5, tx_events: 0,
};
const pinned = relay_core => text(trial(100).map(r => ({ ...r, relay_cpu: 0, relay_core })));

test('normalize each pinned CPU sample by its own accounted time before pairing', () => {
    const next = { ...core, elapsed_s: 8, busy_s: 3, softirq_s: 1.5, steal_s: 1, idle_s: 3.5,
        rx_events: null, tx_events: null };
    const { up } = compare(pinned(core), pinned(next));
    assert.deepEqual(up.core_busy_pct, { valid_pairs: 1, change_pairs: 1,
        base_median: 50, candidate_median: 37.5, median_change_pct: -25 });
    assert.deepEqual(up.core_softirq_pct, { valid_pairs: 1, change_pairs: 1,
        base_median: 12.5, candidate_median: 18.75, median_change_pct: 50 });
    assert.deepEqual(up.core_steal_pct, { valid_pairs: 1, change_pairs: 0,
        base_median: 0, candidate_median: 12.5, median_change_pct: null });
    assert.equal(up.cpu_seconds_per_gib.median_change_pct, 0);
});

test('skip only unmeasured core pairs, preserving legacy output and rounding tolerance', () => {
    const old = pinned(), measured = pinned(core);
    assert.ok(!('core_busy_pct' in compare(old, old).up));
    const partial = trial(100).map(r => ({ ...r, relay_cpu: 0, relay_core: null }));
    partial[1].relay_core = { ...core, user_s: 0.1, nice_s: 0, system_s: 0.2, irq_s: 0,
        softirq_s: 0, busy_s: 0.3, elapsed_s: 2.3 };
    const { up, down } = compare(old + measured, measured + text(partial));
    assert.equal(up.core_busy_pct.valid_pairs, 0);
    assert.equal(up.mbps.valid_pairs, 2);
    assert.equal(down.core_softirq_pct.valid_pairs, 1);
    assert.equal(down.core_steal_pct.valid_pairs, 1);
    assert.equal(compare(pinned(null), old).down.core_busy_pct.base_median, null);
});

test('reject incomplete, unpinned or inconsistent core samples even without a matching sample', () => {
    for (const relay_core of [null, core]) {
        const free = text(trial(100).map(r => ({ ...r, relay_core })));
        assert.throws(() => compare(free, free), /CPU/);
    }
    for (const bad of [
        false, [], { ...core, cpu: 1 }, { ...core, user_s: undefined }, { ...core, system_s: '0.25' },
        { ...core, idle_s: -1, iowait_s: 3 }, { ...core, elapsed_s: 4.0001 }, { ...core, elapsed_s: { toString: null } },
        { ...core, busy_s: 2.01, idle_s: 1.49 }, { ...core, rx_events: null },
        { ...core, tx_events: -1 }, { ...core, rx_events: 2 ** 53 }, { ...core, tx_events: undefined },
        Object.fromEntries(Object.keys(core).map(k => [k, 0])),
    ]) assert.throws(() => compare(pinned(), pinned(bad)), /CPU/);
});

test('run in balanced blocks and keep original measurements with the correct side', () => {
    const ab = ['base', 'candidate'], ba = ['candidate', 'base'];
    for (const count of [2, 4, 16]) {
        const calls = [];
        const data = Array.from({ length: count * 2 }, (_, i) => trial(100 + i));
        const result = runPairs(count, side => {
            calls.push(side);
            return text(data[calls.length - 1]);
        });
        const expected = Array.from({ length: count }, (_, i) => {
            const order = [ab, ba, ba, ab][i % 4];
            return { order, [order[0]]: data[2 * i], [order[1]]: data[2 * i + 1] };
        });
        assert.deepEqual(calls, expected.flatMap(r => r.order));
        assert.deepEqual(result.rounds, expected);
        assert.deepEqual(result.comparison, compare(text(expected.flatMap(r => r.base)),
            text(expected.flatMap(r => r.candidate))));
    }
});

test('compare each launch order separately without changing the sign or re-pairing', () => {
    // AB, BA, BA, AB. The candidate is faster only when it starts last.
    const data = [100, 110, 80, 100, 60, 100, 200, 260].map(trial);
    data[2][1].relay.warmup_bytes = data[2][1].relay.total.cpu_seconds_per_gib = null;
    Object.assign(data[7][0], { replies: 0, p95_ms: null });
    const { by_order: { base_first: ab, candidate_first: ba } } = runPairs(4, () => text(data.shift()));
    assert.equal(ab.up.pairs, 2);
    assert.equal(ab.up.mbps.median_change_pct, 20);
    assert.equal(ba.up.mbps.median_change_pct, -30);
    assert.equal(ba.down.cpu_seconds_per_gib.valid_pairs, 1);
    assert.equal(ab.down.cpu_seconds_per_gib.valid_pairs, 2);
    assert.equal(ab.up.p95_ms.valid_pairs, 1);
    assert.equal(ba.up.p95_ms.valid_pairs, 2);
    assert.equal(ab.up.echo.candidate.replies, 10);
});

test('locate a consistently slow run even when none of its own windows dip', () => {
    const data = [1000, 900, 1050, 1000].map(trial);
    for (const pair of data) for (const r of pair) r.dips = [];
    data[2][1].mbps = 131.48;
    data[3][1].mbps = 0;
    const { slowest, by_order } = runPairs(2, () => text(data.shift()));
    assert.deepEqual(slowest.up.base, { pair: 1, mbps: 1000 });
    assert.deepEqual(slowest.up.candidate, { pair: 1, mbps: 900 });
    assert.deepEqual(slowest.down.base, { pair: 2, mbps: 0 });
    assert.deepEqual(slowest.down.candidate, { pair: 2, mbps: 131.48 });
    assert.equal(by_order.candidate_first.down.mbps.change_pairs, 0);
});

test('reject invalid round counts before either side starts', () => {
    let calls = 0;
    for (const n of [0, 1, 3, 4.5, 18, NaN, Infinity, '2', null, undefined]) {
        assert.throws(() => runPairs(n, () => { calls++; throw new Error('unexpected launch'); }));
    }
    assert.equal(calls, 0);
});

test('require exactly one complete modern session per run and matching settings', () => {
    const rows = trial(100), good = text(rows);
    for (const bad of [text(rows.slice(0, 1)), good + good, text(rows.slice().reverse()),
        text(rows.map(r => ({ ...r, seconds: 6 }))), text(rows.map(r => ({ ...r, first_hop: 'h2' })))]) {
        let calls = 0;
        assert.throws(() => runPairs(2, () => ++calls === 2 ? bad : good));
    }
    assert.throws(() => runPairs(2, () => one));
    for (const key of ['first_hop', 'seconds']) {
        const missing = trial(100);
        for (const row of missing) delete row[key];
        assert.throws(() => runPairs(2, () => text(missing)));
    }
});

test('stop on the first failed launch', () => {
    let calls = 0;
    assert.throws(() => runPairs(2, () => {
        if (++calls === 2) throw new Error('benchmark failed');
        return text(trial(100));
    }));
    assert.equal(calls, 2);
});
