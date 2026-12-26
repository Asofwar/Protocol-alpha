import test from 'node:test';
import assert from 'node:assert/strict';
import { summarize } from './bench-cascade.mjs';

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
