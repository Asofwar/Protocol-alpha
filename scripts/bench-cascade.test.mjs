import test from 'node:test';
import assert from 'node:assert/strict';
import { iperfArgs, RttSampler, summarize } from './bench-cascade.mjs';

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
    assert.equal(rtt.pending.size, 8);
    assert.equal(rtt.probe(182000), undefined);
    assert.equal(rtt.probe(182400), undefined);
    assert.equal(rtt.pending.size, 0);
    const result = summarize(fixture(), rtt.sent, rtt.replies);
    assert.equal(result.replies, 0);
    assert.equal(result.p95_ms, null);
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
});

test('report only receiver windows, excluding warm-up and partial results', () => {
    for (const reverse of [false, true]) {
        const samples = Array.from({ length: 20 }, (_, i) => 20 - i);
        assert.deepEqual(summarize(fixture(reverse), 21, samples), {
            direction: reverse ? 'down' : 'up', streams: 4, mbps: 71, retransmits: 12,
            probes: 21, replies: 20, p95_ms: 19, median_mbps: 100,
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

test('reject a missing interval or inconsistent per-stream totals', () => {
    for (const change of [
        r => r.intervals.pop(),
        r => r.intervals.splice(1, 1),
        r => r.intervals.splice(2, 1),
        r => r.end.streams.pop(),
        r => { r.end.streams[0].receiver.bytes++; },
        r => { r.end.streams[0].receiver.sender = true; },
        r => { delete r.end.streams; },
    ]) {
        const { report, receiver } = parallelReport(true);
        change(receiver);
        assert.throws(() => summarize(report, 4, [], usage()), /receiver/i);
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
            first_hop: { cpu_seconds: 0.2, cpu_seconds_per_gib: 0.4, rss_kib: 96 },
            second_hop: { cpu_seconds: 0.3, cpu_seconds_per_gib: 0.6, rss_kib: 112 },
            total: { cpu_seconds: 0.5, cpu_seconds_per_gib: 1 },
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
    }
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
