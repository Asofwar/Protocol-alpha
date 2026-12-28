import test from 'node:test';
import assert from 'node:assert/strict';
import { closeSync, mkdtempSync, openSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { iperfArgs, readCoreStats, readLinkStats, RttSampler, summarize } from './bench-cascade.mjs';

function fixture(reverse = false) {
    const intervals = [100, 0, 50, 49, 100, 100, 100].map((mbps, start) => ({
        sum: { start, seconds: 1, sender: false, omitted: false, bits_per_second: mbps * 1e6 },
    }));
    intervals.unshift({ sum: { ...intervals[0].sum, omitted: true, bits_per_second: 0 } });
    intervals.push({ sum: { ...intervals[0].sum, omitted: false, seconds: 0.03 } });
    const sender = [{ sum: { ...intervals[1].sum, sender: true } }];
    return {
        start: { test_start: { reverse: Number(reverse), num_streams: 4 } },
        intervals: reverse ? intervals : sender,
        server_output_json: { intervals: reverse ? sender : intervals },
        end: { sum_received: { bits_per_second: 71e6 }, sum_sent: { retransmits: 12 } },
    };
}

test('no replies in a maximum run leave only outstanding probes', () => {
    const rtt = new RttSampler(1000, '180');
    for (let now = 1000; now < 182000; now += 50) {
        const msg = rtt.probe(now);
        assert.equal(Boolean(msg), now >= 2500);
        assert.ok(rtt.pending.size <= 8);
    }
    assert.equal(rtt.sent, 3590);
    assert.equal(rtt.maxConsecutiveMisses(), 3590);
    assert.equal(rtt.pending.size, 8);
    assert.equal(rtt.probe(182000), undefined);
    assert.equal(rtt.probe(182400), undefined);
    assert.equal(rtt.pending.size, 0);
    const result = summarize(fixture(), rtt.sent, rtt.replies);
    assert.equal(result.replies, 0);
    assert.equal(result.p95_ms, null);
    assert.equal(result.p95_all_probes_ms, null);
});

test('rank all probes including missed deadlines without assigning them an RTT', () => {
    assert.equal(summarize(fixture(), 0, []).p95_all_probes_ms, null);
    for (const [sent, received, replyP95, allP95] of [
        [19, 19, 400, 400], [19, 18, 400, null],
        [20, 19, 400, 400], [20, 18, 400, null], [21, 20, 19, 400],
    ]) {
        const rtt = new RttSampler(0, '2');
        const delayed = [];
        for (let i = 1; i <= sent; i++) {
            const now = 1500 + (i - 1) * 50;
            const msg = rtt.probe(now);
            if (i < received) rtt.echo(msg, now + i);
            else delayed.push(msg);
        }
        // Only the first reply beats the deadline, even though it rounds to 400 ms.
        const delays = [399.999, 400, 401];
        delayed.forEach((msg, i) => rtt.echo(msg, msg.readDoubleBE() + delays[i]));
        const result = summarize(fixture(), rtt.sent, rtt.replies);
        assert.deepEqual([result.probes, result.replies, result.p95_ms, result.p95_all_probes_ms],
            [sent, received, replyP95, allP95]);
    }
});

test('count missed probes in send order across gaps and delayed echoes', () => {
    for (let mask = 0; mask < 256; mask++) {
        const rtt = new RttSampler(0, '2');
        const probes = Array.from({ length: 8 }, (_, i) => rtt.probe(2610 + i * 50));
        // Deliver replies out of order, including duplicates, during the drain.
        for (let i = 7; i >= 0; i--) {
            if (mask & (1 << i)) {
                rtt.echo(probes[i], 3000);
                rtt.echo(probes[i], 3001);
            }
        }
        const runs = mask.toString(2).padStart(8, '0').split('1');
        assert.equal(rtt.maxConsecutiveMisses(), Math.max(...runs.map(r => r.length)));
    }
});

test('only the first valid echo of a live probe counts', () => {
    const rtt = new RttSampler(1000, '2');
    const first = rtt.probe(2500);
    const second = rtt.probe(2550);
    const third = rtt.probe(2600);
    assert.equal(first.length, 56);
    assert.equal(first.readDoubleBE(), 2500);
    rtt.echo(second.subarray(0, 8), 2610);
    rtt.echo(second, 2625);
    rtt.echo(second, 2626);
    rtt.echo(first, 2899.5);
    rtt.echo(third, 3000);
    const fourth = rtt.probe(3100);
    const last = rtt.probe(3900);
    rtt.echo(fourth, 3901);
    assert.deepEqual(rtt.replies, [75, 399.5]);
    assert.equal(rtt.pending.size, 1);
    assert.equal(rtt.probe(4000), undefined);
    rtt.echo(last, 4299);
    assert.deepEqual(rtt.replies, [75, 399.5, 399]);
    assert.equal(rtt.maxConsecutiveMisses(), 2);
});

test('report only receiver windows, excluding warm-up and partial results', () => {
    for (const reverse of [false, true]) {
        const samples = Array.from({ length: 20 }, (_, i) => 20 - i);
        assert.deepEqual(summarize(fixture(reverse), 21, samples), {
            direction: reverse ? 'down' : 'up', streams: 4, mbps: 71, retransmits: 12,
            probes: 21, replies: 20, p95_ms: 19, p95_all_probes_ms: 20, median_mbps: 100,
            windows: 7, dips: [{ start_s: 1, mbps: 0 }, { start_s: 3, mbps: 49 }],
        });
    }
});

test('report a missing RTT separately and reject missing receiver data', () => {
    assert.equal(summarize(fixture(), 8, []).p95_ms, null);
    const report = fixture();
    report.server_output_json.intervals = report.intervals;
    assert.throws(() => summarize(report, 4, []), /receiver/);
    report.server_output_json.intervals = [];
    assert.throws(() => summarize(report, 4, []), /receiver/);
    const incomplete = fixture();
    delete incomplete.end.sum_received.bits_per_second;
    assert.throws(() => summarize(incomplete, 4, []), /receiver/);
});

test('use the middle pair and still report a complete stop with a zero median', () => {
    const report = fixture(true);
    report.intervals = report.intervals.slice(1, 5);
    assert.equal(summarize(report, 1, []).median_mbps, 49.5);
    for (const { sum } of report.intervals) sum.bits_per_second = 0;
    assert.equal(summarize(report, 1, []).dips.length, 4);
});

const MiB = 2 ** 20;

function measured(reverse = false) {
    const report = fixture(reverse);
    const receiver = reverse ? report : report.server_output_json;
    report.start.test_start = { ...report.start.test_start, duration: 2, omit: 1 };
    receiver.intervals = [64, 192, 192, 64].map((mb, i) => {
        const seconds = i === 3 ? 0.2 : 1;
        const sum = {
            omitted: !i, sender: false, start: Math.max(i - 1, 0), seconds,
            bytes: mb * MiB, bits_per_second: mb * MiB * 8 / seconds,
        };
        return { sum };
    });
    report.end.sum_received = { bytes: 448 * MiB, seconds: 2.2, bits_per_second: 448 * MiB * 8 / 2.2 };
    if (!reverse) receiver.end = { sum_received: { ...report.end.sum_received } };
    return report;
}

test('store both settings for comparing like-for-like measurements', () => {
    for (const firstHop of ['h2', 'udp']) {
        for (const reverse of [false, true]) {
            const result = summarize(measured(reverse), 1, [10], { ...usage(), firstHop });
            assert.equal(result.first_hop, firstHop);
            assert.equal(result.seconds, 2);
            assert.ok(!('relay_cpu' in result));
        }
    }
    for (const firstHop of ['', 'tcp', 'auto', null]) {
        assert.throws(() => summarize(measured(), 1, [], { ...usage(), firstHop }), /FIRST_HOP/);
    }
    const old = summarize(measured(), 1, [], usage());
    assert.ok(!('first_hop' in old) && !('seconds' in old));
});

test('only an exit-initiated second hop adds metadata to either transfer direction', () => {
    for (const [firstHop, reverse] of [['udp', false], ['h2', true]]) {
        const report = measured(reverse);
        const settings = { ...usage(), firstHop, relayCpu: 0 };
        const original = summarize(report, 1, [10], settings);
        assert.ok(!('second_dialer' in original));
        assert.deepEqual(summarize(report, 1, [10], { ...settings, secondDialer: 'relay' }), original);
        assert.deepEqual(summarize(report, 1, [10], { ...settings, secondDialer: 'exit' }),
            { ...original, second_dialer: 'exit' });
    }
});

test('reject invalid second dialers and exit-initiated runs without hop metadata', () => {
    for (const secondDialer of ['', 'EXIT', 'unknown', null, false]) {
        assert.throws(() => summarize(measured(), 1, [], { ...usage(), firstHop: 'udp', secondDialer }),
            /SECOND_DIALER/);
    }
    assert.throws(() => summarize(measured(), 1, [], { ...usage(), secondDialer: 'exit' }), /SECOND_DIALER/);
    const report = measured();
    delete report.start.test_start.duration;
    assert.throws(() => summarize(report, 1, [], { ...usage(), firstHop: 'udp', secondDialer: 'exit' }));
});

test('pinned CPU includes other work, without double counting guest time', () => {
    const sample = (ticks, events) => readCoreStats(1, path => path === '/proc/stat' ?
        'cpu 90 80 70 60 50 40 30 20\ncpu10 1 2 3 4 5 6 7 8\ncpu1  ' + ticks + '\n' : events);
    const coreBefore = sample('100 20 30 90 10 2 6 1 60 4',
        '  CPU0 CPU10 CPU1\n NET_RX: 60 500 100\n NET_TX: 90 7 50\n');
    const coreAfter = sample('113 22 47 130 13 3 15 16 71 5',
        '  CPU1 CPU10 CPU0\n NET_TX: 54 90 7\n NET_RX: 121 300 144\n');
    for (const [reverse, firstHop] of [[true, 'h2'], [false, 'udp']]) {
        const settings = { ...usage(), hz: 100, firstHop, coreBefore, coreAfter };
        const unpinned = summarize(measured(reverse), 1, [5], settings);
        assert.ok(!('relay_core' in unpinned));
        const result = summarize(measured(reverse), 1, [5], { ...settings, relayCpu: 1 });
        assert.deepEqual(result.relay_core, {
            cpu: 1, elapsed_s: 1, user_s: 0.13, nice_s: 0.02, system_s: 0.17,
            idle_s: 0.4, iowait_s: 0.03, irq_s: 0.01, softirq_s: 0.09, steal_s: 0.15,
            busy_s: 0.42, rx_events: 21, tx_events: 4,
        });
        assert.deepEqual(result.relay, unpinned.relay);
    }
});

test('missing or reset softirq events preserve tick counters, including CPU zero', () => {
    const good = '   CPU1 CPU0\n NET_RX: 2 10\n NET_TX: 3 20\n';
    const snapshot = (idle, irq) => readCoreStats(0, path => {
        if (path === '/proc/stat') return 'cpu0 0 0 0 ' + idle + ' 0 0 0 0\n';
        if (!irq) throw new Error('unavailable');
        return irq;
    });
    for (const irq of [good, undefined, good.replace('CPU0', 'CPU1'), good.replace('CPU0', 'CPU2'),
        good.replace('3 20', '3'), good.replace('2 10', '2 9'), good.replace('20', '2e3'),
        good + ' NET_RX: 2 10\n']) {
        const result = summarize(measured(), 1, [], { ...usage(), firstHop: 'udp', relayCpu: 0,
            coreBefore: snapshot(10, good), coreAfter: snapshot(135, irq) });
        assert.equal(result.relay_core.elapsed_s, 0.5);
        assert.equal(result.relay_core.busy_s, 0);
        assert.equal(result.relay_core.rx_events, irq === good ? 0 : null);
        assert.equal(result.relay_core.tx_events, irq === good ? 0 : null);
    }
});

test('invalid CPU snapshots never turn into a zero load or discard throughput', () => {
    const start = 'cpu3 0 0 0 1 2 0 0 0\n';
    const snap = data => readCoreStats(3, () => data);
    const coreBefore = snap(start);
    let reads = 0;
    assert.equal(readCoreStats(undefined, () => { reads++; }), null);
    assert.equal(reads, 0);
    assert.equal(readCoreStats(3, () => { throw new Error('missing'); }), null);
    for (const coreAfter of [undefined, null, coreBefore, { ...coreBefore, cpu: 2 },
        snap(start + start), snap('cpu3 5 0 0 3 2 0 0 0'), snap('cpu3 1 2 3 4 5 6 7\n'), snap('cpu3 5 0 0 3 1 0 0 0\n'),
        snap('cpu3 9007199254740991 5 0 1 2 0 0 0\n'), snap('cpu3 9007199254740992 0 0 1 2 0 0 0\n')]) {
        const result = summarize(measured(), 1, [], { ...usage(), firstHop: 'udp', relayCpu: 3,
            coreBefore, coreAfter });
        assert.equal(result.relay_core, null);
        assert.equal(result.relay.total.cpu_seconds, 0.5);
        assert.ok(result.mbps > 0);
    }
});

test('record the optional relay CPU index, including zero, for either direction', () => {
    for (const [firstHop, reverse, relayCpu] of [['udp', false, 0], ['h2', true, 999999]]) {
        const result = summarize(measured(reverse), 1, [], { ...usage(), firstHop, relayCpu });
        assert.equal(result.relay_cpu, relayCpu);
    }
});

test('reject an invalid relay CPU index or one without a first hop', () => {
    for (const relayCpu of ['', '0', -1, 1.5, null, false, 1000000]) {
        assert.throws(() => summarize(measured(), 1, [], { ...usage(), firstHop: 'udp', relayCpu }));
    }
    assert.throws(() => summarize(measured(), 1, [], { ...usage(), relayCpu: 0 }));
});

function device(name, rx, tx) {
    return ` ${name}:${rx} 1 0 0 0 0 0 0 ${tx} 1 0 0 0 0 0 0\n`;
}

test('read both named devices twice at offset zero and reject partial snapshots', t => {
    const dir = mkdtempSync(join(tmpdir(), 'alpha-links-'));
    const file = join(dir, 'dev');
    const fd = openSync(file, 'wx+');
    t.after(() => { closeSync(fd); unlinkSync(file); rmdirSync(dir); });
    function read(text) {
        writeFileSync(file, text);
        return readLinkStats(fd);
    }
    assert.equal(readLinkStats(-1), null);
    const large = 2n ** 60n + 1n;
    const a = device('r1', large, 13);
    const b = device('l2', 27, 55);
    assert.deepEqual(read(b + device('r10', 7, 9) + a), { r1: [large, 13n], l2: [27n, 55n] });
    assert.equal(read(device('r1', large + 1n, 13) + b).r1[0], large + 1n);
    for (const invalid of ['', a, b, a + a + b, a + b.trimEnd(), a + ' l2: 1\n',
        a + device('l2', -1, 1), a + device('l2', 1, 2n ** 64n)]) {
        assert.equal(read(invalid), null);
    }
});

test('cost each leg once in the transfer direction including receiver warm-up', () => {
    const first = 600 * MiB, second = 550 * MiB, payload = 512 * MiB;
    const snapshot = usage();
    snapshot.netBefore = { r1: [1n, 2n], l2: [3n, 4n] };
    for (const reverse of [false, true]) {
        const r1 = [first, 40 * MiB], l2 = [10 * MiB, second];
        if (reverse) { r1.reverse(); l2.reverse(); }
        snapshot.netAfter = {
            r1: r1.map((n, i) => BigInt(n) + snapshot.netBefore.r1[i]),
            l2: l2.map((n, i) => BigInt(n) + snapshot.netBefore.l2[i]),
        };
        const report = measured(reverse);
        assert.deepEqual(summarize(report, 1, [], snapshot).links, {
            payload_bytes: payload,
            first_hop: { forward_bytes: first, return_bytes: 40 * MiB, extra_percent: 20 },
            second_hop: { forward_bytes: second, return_bytes: 10 * MiB, extra_percent: 8.57 },
        });
        const exit = summarize(report, 1, [], { ...snapshot, firstHop: 'udp', secondDialer: 'exit' });
        assert.deepEqual(exit.links, summarize(report, 1, [], snapshot).links);
        (reverse ? report : report.server_output_json).intervals.shift();
        assert.equal(summarize(report, 1, [], snapshot).links, null);
    }
});

test('unusable link counters do not discard throughput or CPU', () => {
    const start = { r1: [1n, 5n], l2: [6n, 3n] };
    const p = 512n * BigInt(MiB);
    for (const r1 of [null, [p, 9n], [p + 1n, 4n], [p + 1n, 5n], [2n ** 53n, 9n]]) {
        const end = r1 && { r1, l2: [50n, p + 4n] };
        const result = summarize(measured(), 1, [], { ...usage(), netBefore: start, netAfter: end });
        assert.equal(result.links, null);
        assert.ok(result.mbps > 0);
        assert.equal(result.relay.total.cpu_seconds, 0.5);
    }
    const end = { r1: [p + 9n, 9n], l2: [3n, p + 4n] };
    assert.equal(summarize(measured(), 1, [], { ...usage(), netBefore: start, netAfter: end }).links, null);
});

function parallelReport(reverse) {
    const report = measured(reverse);
    const receiver = reverse ? report : report.server_output_json;
    receiver.end.streams = [120, 112, 128, 88].map(mb => ({
        receiver: { bytes: mb * MiB, sender: false },
    }));
    for (const { sum } of receiver.intervals) sum.end = sum.start + sum.seconds;
    // iperf3 can account for several blocks between sampling and resetting
    // the per-interval counters. Stream totals still cover the whole transfer.
    receiver.intervals[1].sum.bytes -= 6 * 131072;
    return { report, receiver };
}

test('use the receiver total despite an interval counter race in either direction', () => {
    for (const reverse of [false, true]) {
        const { report } = parallelReport(reverse);
        const { relay } = summarize(report, 4, [], usage());
        assert.equal(relay.received_bytes, 448 * MiB);
        assert.equal(relay.total.cpu_seconds_per_gib, 1);
    }
});

test('identify the failed receiver check in either direction', () => {
    for (const reverse of [false, true]) {
        for (const [change, reason] of [
            [r => r.intervals.pop(), 'last interval misses the reported end'],
            [r => r.intervals.splice(1, 1), 'first interval starts late'],
            [r => r.intervals.splice(2, 1), 'intervals are not contiguous'],
            [r => { delete r.intervals[1].sum.end; }, 'invalid interval end'],
            [r => r.end.streams.pop(), 'missing or unexpected streams'],
            [r => { r.end.streams[0].receiver.bytes++; }, 'stream bytes disagree with total'],
            [r => { r.end.streams[0].receiver.sender = true; }, 'invalid stream counter'],
            [r => { r.end.streams[0].receiver.bytes = 'private'; }, 'invalid stream counter'],
            [r => { delete r.end.streams; }, 'missing or unexpected streams'],
        ]) {
            const { report, receiver } = parallelReport(reverse);
            change(receiver);
            assert.throws(() => summarize(report, 4, [], usage()), {
                message: `${reverse ? 'down' : 'up'} receiver: ${reason}`,
            });
        }
    }
});

function stat(pid, user, system, rss, born = 42) {
    // /proc/PID/stat fields 14, 15, 22, 24, with child CPU time as a decoy.
    return `${pid} (a ) relay) S 1 2 3 4 5 6 7 8 9 10 ${user} ${system} 901 902 0 0 0 0 ${born} 0 ${rss}\n`;
}

function usage() {
    return {
        hz: 250, pageSize: 16384,
        before: [stat(11, 100, 10, 2), stat(13, 80, 30, 3)],
        after: [stat(11, 124, 36, 6), stat(13, 145, 40, 7)],
    };
}

test('relay CPU includes system ticks, warm-up and the partial receiver interval', () => {
    for (const reverse of [false, true]) {
        const { relay } = summarize(measured(reverse), 1, [], usage());
        assert.deepEqual(relay, {
            received_bytes: 448 * MiB, warmup_bytes: 64 * MiB,
            first_hop: {
                cpu_seconds: 0.2, cpu_seconds_per_gib: 0.4, rss_kib: 96,
                user_cpu_seconds: 0.096, system_cpu_seconds: 0.104,
                user_cpu_seconds_per_gib: 0.192, system_cpu_seconds_per_gib: 0.208,
            },
            second_hop: {
                cpu_seconds: 0.3, cpu_seconds_per_gib: 0.6, rss_kib: 112,
                user_cpu_seconds: 0.26, system_cpu_seconds: 0.04,
                user_cpu_seconds_per_gib: 0.52, system_cpu_seconds_per_gib: 0.08,
            },
            total: {
                cpu_seconds: 0.5, cpu_seconds_per_gib: 1,
                user_cpu_seconds: 0.356, system_cpu_seconds: 0.144,
                user_cpu_seconds_per_gib: 0.712, system_cpu_seconds_per_gib: 0.288,
            },
        });
    }
});

test('a missing warm-up keeps measured speed and CPU but has no normalized cost', () => {
    const report = measured(true);
    report.intervals[0].sum.seconds = 0.4;
    assert.equal(summarize(report, 4, [], usage()).relay.warmup_bytes, null);
    report.intervals.shift();
    const { mbps, relay } = summarize(report, 4, [], usage());
    assert.ok(mbps > 0);
    assert.equal(relay.warmup_bytes, null);
    assert.equal(relay.first_hop.rss_kib, 96);
    assert.equal(relay.total.cpu_seconds, 0.5);
    for (const role of ['first_hop', 'second_hop', 'total']) {
        assert.equal(relay[role].cpu_seconds_per_gib, null);
        assert.equal(relay[role].user_cpu_seconds_per_gib, null);
        assert.equal(relay[role].system_cpu_seconds_per_gib, null);
    }
    assert.equal(relay.total.user_cpu_seconds, 0.356);
    assert.equal(relay.total.system_cpu_seconds, 0.144);
});

test('add relay CPU ticks before converting to seconds and preserve zeroes', () => {
    const snapshot = { ...usage(), hz: 10, after: [stat(11, 101, 12, 2), stat(13, 82, 30, 3)] };
    const { first_hop, second_hop, total } = summarize(measured(), 1, [], snapshot).relay;
    // Adding the converted seconds would give 0.1 + 0.2 instead of 3 / 10.
    assert.equal(first_hop.cpu_seconds, 0.3);
    assert.equal(total.user_cpu_seconds, 0.3);
    assert.equal(second_hop.system_cpu_seconds, 0);
    assert.equal(second_hop.system_cpu_seconds_per_gib, 0);
});

test('reject unsafe relay CPU counters and sums within or across processes', () => {
    const max = Number.MAX_SAFE_INTEGER;
    const before = [stat(11, 0, 0, 1), stat(13, 0, 0, 1)];
    const first = stat(11, max, 0, 1);
    for (const after of [
        [stat(11, max, 1, 1), before[1]], [first, stat(13, 0, 1, 1)],
        [first, stat(13, 1, 0, 1)], [before[0], stat(13, 0, max + 1, 1)],
    ]) {
        assert.throws(() => summarize(measured(), 1, [], { ...usage(), before, after }), /relay/i);
    }
});

test('reject a missing CPU sample or overflow including warm-up bytes', () => {
    const missing = usage();
    delete missing.after[1];
    assert.throws(() => summarize(measured(), 1, [], missing), /relay/i);
    const report = measured(true);
    report.intervals[0].sum.bytes = Number.MAX_SAFE_INTEGER;
    assert.throws(() => summarize(report, 1, [], usage()), /relay/i);
});

test('reject invalid relay snapshots and incomplete receiver totals', () => {
    for (const bad of [stat(12, 124, 36, 6), stat(11, 124, 36, 6, 99), stat(11, 99, 36, 6),
        stat(11, 124, 9, 6), stat(11, 124, 36, -1), 'truncated']) {
        const snapshot = usage();
        snapshot.after[0] = bad;
        assert.throws(() => summarize(measured(), 4, [], snapshot), /relay/i);
    }
    for (const bad of [{ hz: 0 }, { pageSize: NaN }]) {
        assert.throws(() => summarize(measured(), 4, [], { ...usage(), ...bad }), /relay/i);
    }
    const duplicate = usage();
    duplicate.before[1] = duplicate.before[0];
    assert.throws(() => summarize(measured(), 4, [], duplicate), /distinct/);
    const report = measured();
    report.server_output_json.intervals.pop();
    assert.throws(() => summarize(report, 4, [], usage()), /receiver/i);
    for (const bytes of [0, NaN, -1, 12]) {
        const wrong = measured();
        wrong.end.sum_received.bytes = bytes;
        assert.throws(() => summarize(wrong, 4, [], usage()), /receiver/i);
    }
});

test('report the configured aggregate in bits/s separately from measured throughput', () => {
    for (const reverse of [false, true]) {
        const report = fixture(reverse);
        report.start.test_start.target_bitrate = 0;
        assert.deepEqual(summarize(report, 1, []), summarize(fixture(reverse), 1, []));
        Object.assign(report.start.test_start, { num_streams: 3, target_bitrate: 133333333 });
        const summary = summarize(report, 1, []);
        assert.equal(summary.per_stream_bps, 133333333);
        assert.equal(summary.target_bps, 399999999);
        assert.equal(summary.mbps, 71);
    }
});

test('leave TCP unlimited by default and for RATE_MBIT=0', () => {
    for (const mode of ['up', 'down']) {
        const args = iperfArgs(mode, '30', '4');
        assert.equal(args.includes('-b'), false);
        assert.deepEqual(iperfArgs(mode, '30', '4', '0'), args);
    }
});

test('divide one aggregate limit across streams in either direction, rounding down', () => {
    for (const [rate, streams, bps] of [
        ['400', '1', '400000000'], ['400', '4', '100000000'], ['400', '8', '50000000'],
        ['400', '3', '133333333'], ['1', '6', '166666'],
    ]) {
        for (const mode of ['up', 'down']) {
            const args = iperfArgs(mode, '30', streams, rate);
            assert.ok(args.includes('-b'));
            assert.equal(args[args.indexOf('-b') + 1], bps);
            assert.equal(args[args.indexOf('-P') + 1], streams);
            assert.equal(args.includes('-R'), mode === 'down');
            assert.equal(args[args.indexOf('-c') + 1], 'fd77:2::1');
            assert.equal(args[args.indexOf('-B') + 1], 'fd77:1::2');
        }
    }
});

test('reject ambiguous, fractional and unsafe RATE_MBIT values before starting a measurement', () => {
    for (const rate of ['', '00', '01', '-1', '+1', '1.5', '1e3', '0x1', ' 1', '1\n', '1M',
        'NaN', 'Infinity', '9007199255', '1 -c example.org']) {
        assert.throws(() => iperfArgs('up', '30', '4', rate), /RATE_MBIT/, rate);
    }
});

test('keep the existing direction, duration and stream bounds when a limit is set', () => {
    for (const [mode, seconds, streams] of [
        ['other', '30', '4'], ['up', '1', '4'], ['down', '181', '4'],
        ['up', '30', '0'], ['down', '30', '9'],
    ]) {
        assert.throws(() => iperfArgs(mode, seconds, streams, '400'), /bench-cascade/);
    }
});
