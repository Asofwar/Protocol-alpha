import test from 'node:test';
import assert from 'node:assert/strict';
import { compare } from './compare-cascade.mjs';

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

test('reject non-finite metrics and percentage or echo counter overflow', () => {
    assert.throws(() => compare(one.replace('"mbps":100', '"mbps":1e500'), one));
    assert.throws(() => compare(text(session(Number.MIN_VALUE)), one));
    const rows = [...session(), ...session()];
    rows[0].probes = Number.MAX_SAFE_INTEGER;
    assert.throws(() => compare(text(rows), text(rows)));
});
