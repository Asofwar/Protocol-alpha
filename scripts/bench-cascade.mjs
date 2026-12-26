// For the private IPv6 namespaces in bench-cascade.sh. No configurable destinations.
import { execFile } from 'node:child_process';
import { createSocket } from 'node:dgram';
import { once } from 'node:events';
import { readFileSync, readSync } from 'node:fs';
import { performance } from 'node:perf_hooks';
import { setTimeout as sleep } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import { promisify } from 'node:util';

const client = 'fd77:1::2';
const exit = 'fd77:2::1';
const round = n => Math.round(n * 100) / 100;
const numeric = (a, b) => a - b;

// These descriptors belong to the two processes started by the namespace shell.
function relayStats() {
    return [3, 4].map(fd => {
        const data = Buffer.alloc(4096);
        const size = readSync(fd, data, 0, data.length, 0);
        return data.toString('utf8', 0, size);
    });
}

const count = n => Number.isSafeInteger(n) && n >= 0;
const fullWindow = w => w.seconds >= 0.9 && w.seconds <= 1.1;

function parseStat(line) {
    // comm can have spaces and parentheses. The remaining fields start at 3.
    const match = /^(\d+) \(.*\) ([^\n]+)$/s.exec(line?.trim() ?? '');
    const f = match?.[2].split(/\s+/) ?? [];
    const stats = [match?.[1], f[11], f[12], f[19], f[21]]; // pid, utime, stime, starttime, rss
    if (stats.some(s => !/^\d+$/.test(s) || !count(Number(s))) || ['Z', 'X'].includes(f[0])) {
        throw new Error('Invalid relay process counters');
    }
    const [pid, user, system, born, pages] = stats.map(Number);
    return { pid, user, system, born, pages };
}

// iperf3 3.16 samples each interval counter before resetting it. Data
// received in between is included in the final stream totals, but can be
// absent from the intervals (iperf_api.c, iperf_stats_callback).
function receiverBytes(receiver, numStreams, intervals) {
    const total = receiver.end?.sum_received;
    const windows = intervals.filter(w => !w.omitted);
    if (windows.reduce((sum, w) => sum + w.bytes, 0) === total?.bytes) return total.bytes;

    // For a mismatch, require complete, contiguous receiver windows and
    // confirmation by every receiving stream. Allow the same 0.1 s jitter at
    // the start as for full windows, including a merged warm-up interval.
    const streams = receiver.end?.streams;
    if (!Array.isArray(streams) || streams.length !== numStreams ||
        !streams.every(s => s?.receiver?.sender === false && count(s.receiver.bytes)) ||
        streams.reduce((sum, s) => sum + s.receiver.bytes, 0) !== total?.bytes ||
        !windows.length || windows[0].end - windows[0].seconds > 0.1 ||
        windows.at(-1).end !== total.seconds ||
        windows.some((w, i) => !Number.isFinite(w.end) || (i > 0 && w.start !== windows[i - 1].end))) {
        throw new Error('Incomplete receiver intervals or stream totals');
    }
    return total.bytes;
}

function relayCost(report, receiver, { before, after, hz, pageSize }) {
    const { duration, omit } = report.start.test_start;
    const received = receiver.end?.sum_received;
    const intervals = receiver.intervals.map(i => i.sum);
    const measured = receiverBytes(receiver, report.start.test_start.num_streams, intervals);
    if (omit !== 1 || !count(duration) || duration < 2 || !count(measured) || !measured ||
        measured !== report.end.sum_received.bytes ||
        !Number.isFinite(received.seconds) || Math.abs(received.seconds - duration) >= 1 ||
        intervals.some(w => w.sender !== false || typeof w.omitted !== 'boolean' ||
            !count(w.bytes) || !Number.isFinite(w.seconds) || w.seconds <= 0)) {
        throw new Error('Inconsistent receiver byte counts or duration');
    }
    // iperf3 can merge the warm-up boundary into the first measured interval.
    const warm = intervals.filter(w => w.omitted);
    const warmup = warm.length === 1 && warm[0] === intervals[0] && fullWindow(warm[0]) ? warm[0].bytes : null;
    if (!count(hz) || !hz || !count(pageSize) || !pageSize || pageSize % 1024 ||
        before.length !== 2 || after.length !== 2) throw new Error('Invalid relay measurement');
    function cost(ticks) {
        const seconds = ticks / hz;
        return {
            cpu_seconds: seconds,
            cpu_seconds_per_gib: warmup === null ? null : seconds * 2 ** 30 / (measured + warmup),
        };
    }
    let total = 0;
    const start = before.map(parseStat);
    if (start[0].pid === start[1].pid) throw new Error('Expected distinct relay processes');
    const hops = after.map(parseStat).map((end, i) => {
        const a = start[i];
        if (end.pid !== a.pid || end.born !== a.born || end.user < a.user || end.system < a.system) {
            throw new Error('Relay process changed or CPU counters decreased');
        }
        const ticks = (end.user - a.user) + (end.system - a.system);
        total += ticks;
        const rss_kib = end.pages * (pageSize / 1024);
        if (!count(total) || !count(rss_kib)) throw new Error('Invalid relay CPU or RSS');
        return { ...cost(ticks), rss_kib };
    });
    return {
        received_bytes: measured, warmup_bytes: warmup,
        first_hop: hops[0], second_hop: hops[1], total: cost(total),
    };
}

export function summarize(report, probes, replies, usage) {
    const { reverse, num_streams, target_bitrate } = report.start.test_start;
    // An iperf3 client normally reports *sent* intervals. Ask the receiver.
    const receiver = reverse ? report : report.server_output_json;
    const windows = receiver?.intervals?.map(i => i.sum)
        .filter(w => w.omitted === false && fullWindow(w));
    const rate = report.end?.sum_received?.bits_per_second;
    if (!windows?.length || !Number.isFinite(rate) ||
        windows.some(w => w.sender !== false || !Number.isFinite(w.start) || !Number.isFinite(w.bits_per_second))) {
        throw new Error('Expected full receiver intervals');
    }
    const rates = windows.map(w => w.bits_per_second).sort(numeric);
    const mid = Math.floor(rates.length / 2);
    const median = rates.length % 2 ? rates[mid] : (rates[mid - 1] + rates[mid]) / 2;
    const dips = windows.filter(w => w.bits_per_second === 0 || w.bits_per_second < median / 2);
    const rtt = replies.slice().sort(numeric);
    return {
        direction: reverse ? 'down' : 'up', streams: num_streams,
        ...(target_bitrate ? { per_stream_bps: target_bitrate, target_bps: target_bitrate * num_streams } : {}),
        ...(usage && { relay: relayCost(report, receiver, usage) }),
        mbps: round(rate / 1e6),
        retransmits: report.end.sum_sent.retransmits ?? null,
        probes, replies: rtt.length,
        p95_ms: rtt.length ? round(rtt[Math.ceil(0.95 * rtt.length) - 1]) : null,
        median_mbps: round(median / 1e6), windows: rates.length,
        dips: dips.map(w => ({ start_s: round(w.start), mbps: round(w.bits_per_second / 1e6) })),
    };
}

/** Build the iperf3 client invocation for the isolated cascade. */
export function iperfArgs(mode, seconds, streams, rateMbit = '0') {
    if (!['up', 'down'].includes(mode) || !/^[1-8]$/.test(streams) ||
        !Number.isInteger(Number(seconds)) || seconds < 2 || seconds > 180) {
        throw new Error('Use bench-cascade.sh to run the isolated benchmark');
    }
    const total = Number(rateMbit) * 1e6;
    if (!/^(0|[1-9]\d*)$/.test(rateMbit) || !Number.isSafeInteger(total)) {
        throw new Error('RATE_MBIT must be a nonnegative integer representable in bits/s');
    }
    const args = ['-6', '-c', exit, '-B', client, '-J', '--get-server-output',
        '-t', seconds, '-P', streams, '-O', '1', '--connect-timeout', '3000'];
    if (mode === 'down') args.push('-R');
    // iperf3 applies -b independently to every stream, including in reverse mode.
    if (total) args.push('-b', String(Math.floor(total / streams)));
    return args;
}

async function measure(socket, seconds, args) {
    const pending = new Set();
    const rtt = [];
    let sent = 0;
    socket.on('message', msg => {
        if (msg.length !== 56) return;
        const stamp = msg.readDoubleBE();
        const elapsed = performance.now() - stamp;
        if (pending.delete(stamp) && elapsed < 400) rtt.push(elapsed);
    });
    // Leave room for TCP setup and the one-second warm-up. Do not include
    // the time spent fetching the remote JSON in loaded samples.
    const start = performance.now();
    const timer = setInterval(() => {
        const now = performance.now();
        if (now - start < 1500 || now - start >= (1 + Number(seconds)) * 1000) return;
        const msg = Buffer.alloc(56);
        msg.writeDoubleBE(now);
        pending.add(now);
        socket.send(msg);
        sent++;
    }, 50);
    try {
        const [hz, pageSize] = readFileSync(0, 'ascii').trim().split(/\s+/).map(Number);
        const before = relayStats();
        const { stdout } = await promisify(execFile)('iperf3', args, {
            timeout: (Number(seconds) + 12) * 1000, maxBuffer: 16 * 1024 * 1024,
        });
        const after = relayStats();
        clearInterval(timer);
        await sleep(400);
        if (!sent) throw new Error('No RTT samples scheduled');
        const result = summarize(JSON.parse(stdout), sent, rtt, { before, after, hz, pageSize });
        if (result.relay.warmup_bytes === null) {
            console.error('Missing separate receiver warm-up interval. CPU seconds per GiB unavailable.');
        }
        console.log(JSON.stringify(result));
    } finally {
        clearInterval(timer);
        socket.close();
    }
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
    const [mode, seconds, streams] = process.argv.slice(2);
    const echo = mode === 'echo';
    const args = echo ? null : iperfArgs(mode, seconds, streams, process.env.RATE_MBIT);
    const socket = createSocket('udp6');
    socket.bind(echo ? 43129 : 43130, echo ? exit : client);
    await once(socket, 'listening');
    socket.connect(echo ? 43130 : 43129, echo ? client : exit);
    await once(socket, 'connect');
    if (echo) {
        socket.on('message', msg => { if (msg.length === 56) socket.send(msg); });
    } else {
        await measure(socket, seconds, args);
    }
}
