// Compare matching up/down runs in file order. For legacy files, the caller
// must verify the transport and duration independently.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const count = n => Number.isSafeInteger(n) && n >= 0;
const value = n => Number.isFinite(n) && n >= 0;
const close = (n, expected) => value(n) && value(expected) && Math.abs(n - expected) <= 1e-12 * expected;
const splitSeconds = ['user_cpu_seconds', 'system_cpu_seconds'];
const optionalMetrics = [...splitSeconds.map(key => key + '_per_gib'),
    'core_busy_pct', 'core_softirq_pct', 'core_steal_pct'];

function cpuCosts({ first_hop: first, second_hop: second, total }, bytes) {
    const parts = [first, second, total];
    // Legacy reports may contain only the relay total. Any split field requires the full breakdown.
    const split = parts.some(p => splitSeconds.some(k => p?.[k] !== undefined || p?.[k + '_per_gib'] !== undefined));
    const keys = split ? ['cpu_seconds', ...splitSeconds] : ['cpu_seconds'];
    const costs = {};
    for (const part of split ? parts : [total]) {
        for (const key of keys) {
            assert(value(part?.[key]), 'Invalid CPU seconds');
            const field = key + '_per_gib', cost = part[field];
            if (bytes === null) assert(cost === null, 'Unknown warm-up requires a null CPU cost');
            else assert(close(cost, part[key] * 2 ** 30 / bytes), 'Invalid CPU cost per GiB');
            if (part === total) costs[field] = cost;
        }
    }
    if (split) {
        // The collector adds ticks before converting to seconds. Allow floating-point roundoff.
        for (const suffix of bytes === null ? [''] : ['', '_per_gib']) {
            const [cpu, user, system] = keys.map(k => k + suffix);
            for (const p of parts) assert(close(p[cpu], p[user] + p[system]), 'Inconsistent CPU split');
            for (const k of [cpu, user, system]) assert(close(total[k], first[k] + second[k]), 'Invalid CPU sum');
        }
    }
    return costs;
}

function relayMetrics({ relay, seconds, target_bps: rate }) {
    const missing = { cpu_seconds_per_gib: null, target_volume_pct: null };
    if (relay === undefined) return missing; // Earlier versions had no relay counters.
    const { received_bytes: bytes, warmup_bytes: warm, total } = relay ?? {};
    assert(count(bytes) && bytes > 0 && value(total?.cpu_seconds), 'Invalid relay totals');
    assert(warm === null || (count(warm) && count(bytes + warm)), 'Invalid warm-up bytes');
    const payload = warm === null ? null : bytes + warm;
    // iperf3 omits one second. Bytes can move between the warm-up and the
    // measured windows, so compare their sum with the full planned volume.
    const volume = payload !== null && rate && seconds ? payload * 8 / (seconds + 1) / rate * 100 : null;
    return { ...cpuCosts(relay, payload), target_volume_pct: volume };
}

function coreMetrics({ relay_cpu, relay_core: core }, where) {
    if (core === undefined) return {}; // Older reports recorded only the CPU index.
    const invalid = 'Invalid pinned CPU counters in ' + where;
    assert(relay_cpu !== undefined, invalid);
    if (core === null) return { core_busy_pct: null, core_softirq_pct: null, core_steal_pct: null };

    const { cpu, elapsed_s, busy_s, user_s, nice_s, system_s, idle_s, iowait_s,
        irq_s, softirq_s, steal_s, rx_events, tx_events } = core;
    assert(cpu === relay_cpu && value(elapsed_s) && elapsed_s > 0 &&
        [user_s, nice_s, system_s, idle_s, iowait_s, irq_s, softirq_s, steal_s].every(value) &&
        close(busy_s, user_s + nice_s + system_s + irq_s + softirq_s) &&
        close(elapsed_s, busy_s + idle_s + iowait_s + steal_s) &&
        ((rx_events === null && tx_events === null) || (count(rx_events) && count(tx_events))), invalid);
    // All tasks on this CPU share the same denominator, independent of the relay process counters.
    return { core_busy_pct: busy_s / elapsed_s * 100, core_softirq_pct: softirq_s / elapsed_s * 100,
        core_steal_pct: steal_s / elapsed_s * 100 };
}

const p95Rank = n => n - Math.floor(n / 20);

function validAllProbeRTT({ probes, replies, p95_ms, p95_all_probes_ms: all }) {
    if (all === undefined) return true; // Legacy reports measured only replies.
    const rank = p95Rank(probes);
    if (!probes || replies < rank) return all === null;
    return value(all) && all <= 400 && (rank === p95Rank(replies) ? all === p95_ms : all >= p95_ms);
}

function parse(text, label) {
    const lines = text.trim().split(/\r?\n/);
    assert(lines.length % 2 === 0, 'Expected complete up/down runs in ' + label);
    return lines.map((line, i) => {
        let r;
        const where = label + ' line ' + (i + 1);
        try { r = JSON.parse(line); } catch { throw new Error('Invalid JSON in ' + where); }
        assert(r?.direction === (i % 2 ? 'down' : 'up'), 'Unexpected direction in ' + where);
        const { streams, per_stream_bps: per, target_bps: rate, probes, replies, p95_ms } = r;
        const { first_hop, seconds, relay_cpu, second_dialer } = r;
        assert(relay_cpu === undefined || (first_hop !== undefined && count(relay_cpu) &&
            relay_cpu <= 999999), 'Invalid relay CPU in ' + where);
        assert((first_hop === undefined && seconds === undefined) ||
            (['udp', 'h2'].includes(first_hop) && count(seconds) && seconds >= 2 && seconds <= 180),
            'Invalid transport or duration in ' + where);
        assert(second_dialer === undefined || (first_hop !== undefined &&
            ['relay', 'exit'].includes(second_dialer)), 'Invalid second-hop dialer in ' + where);
        assert(count(streams) && streams >= 1 && streams <= 8 &&
            ((rate === undefined && per === undefined) ||
                (count(rate) && rate > 0 && count(per) && rate === per * streams)), 'Invalid load in ' + where);
        assert(value(r.mbps) && count(r.windows) && r.windows > 0, 'Invalid throughput in ' + where);
        assert(count(probes) && count(replies) && replies <= probes &&
            (replies ? value(p95_ms) && p95_ms <= 400 : p95_ms === null), 'Invalid RTT in ' + where);
        assert(validAllProbeRTT(r), 'Invalid all-probe RTT in ' + where);
        const { max_consecutive_misses: gap } = r;
        const misses = probes - replies;
        // Replies split the misses into at most replies + 1 runs.
        assert(gap === undefined || (count(gap) && gap <= misses &&
            gap >= Math.ceil(misses / (replies + 1))), 'Invalid echo gap in ' + where);
        const settings = { streams, per_stream_bps: per ?? null, target_bps: rate ?? null,
            first_hop: first_hop ?? null, seconds: seconds ?? null,
            // Earlier reports always dialed the second hop from the relay.
            ...(second_dialer === 'exit' && { second_dialer }),
            ...(relay_cpu !== undefined && { relay_cpu }) };
        return { settings, probes, replies, gap, p95_ms, p95_all_probes_ms: r.p95_all_probes_ms,
            mbps: r.mbps, ...relayMetrics(r), ...coreMetrics(r, where) };
    });
}

function median(values) {
    if (!values.length) return null;
    values.sort((a, b) => a - b);
    const i = Math.floor(values.length / 2);
    return values.length % 2 ? values[i] : values[i - 1] + (values[i] - values[i - 1]) / 2;
}

function metric(pairs, key) {
    const valid = pairs.map(([a, b]) => [a[key] ?? null, b[key] ?? null])
        .filter(([a, b]) => a !== null && b !== null);
    const changes = valid.filter(([a]) => a > 0).map(([a, b]) => (b - a) / a * 100);
    assert(changes.every(Number.isFinite), 'Percentage overflow for ' + key);
    return {
        valid_pairs: valid.length, change_pairs: changes.length,
        base_median: median(valid.map(([a]) => a)), candidate_median: median(valid.map(([, b]) => b)),
        median_change_pct: median(changes),
    };
}

function echo(pairs, side) {
    const sum = key => pairs.reduce((total, pair) => total + pair[side][key], 0);
    const probes = sum('probes'), replies = sum('replies');
    assert(count(probes) && count(replies), 'Echo counter overflow');
    let longest = 0;
    for (const pair of pairs) {
        const { gap } = pair[side];
        if (gap === undefined) return { probes, replies };
        longest = Math.max(longest, gap);
    }
    return { probes, replies, max_consecutive_misses: longest };
}

/** Compare paired NDJSON reports. Missing values remove only the affected metric pair. */
export function compare(base, candidate) {
    const a = parse(base, 'base'), b = parse(candidate, 'candidate');
    assert(a.length === b.length, 'Different run counts');
    const result = { ...a[0].settings };
    for (const r of a.concat(b)) assert.deepEqual(r.settings, result, 'Different benchmark settings');
    for (const [offset, direction] of ['up', 'down'].entries()) {
        const pairs = Array.from({ length: a.length / 2 }, (_, i) => [a[2 * i + offset], b[2 * i + offset]]);
        result[direction] = {
            pairs: pairs.length, echo: { base: echo(pairs, 0), candidate: echo(pairs, 1) },
            mbps: metric(pairs, 'mbps'), p95_ms: metric(pairs, 'p95_ms'),
            cpu_seconds_per_gib: metric(pairs, 'cpu_seconds_per_gib'),
        };
        if (pairs.some(pair => pair.some(row => row.p95_all_probes_ms !== undefined))) {
            result[direction].p95_all_probes_ms = metric(pairs, 'p95_all_probes_ms');
        }
        if (result.target_bps && result.seconds) {
            result[direction].target_volume_pct = metric(pairs, 'target_volume_pct');
        }
        for (const field of optionalMetrics) {
            if (pairs.some(([a, b]) => field in a || field in b)) result[direction][field] = metric(pairs, field);
        }
    }
    return result;
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
    try {
        assert(process.argv.length === 4, 'Usage: node scripts/compare-cascade.mjs base.ndjson candidate.ndjson');
        console.log(JSON.stringify(compare(readFileSync(process.argv[2], 'utf8'), readFileSync(process.argv[3], 'utf8'))));
    } catch (error) {
        console.error(error.message);
        process.exitCode = 1;
    }
}
