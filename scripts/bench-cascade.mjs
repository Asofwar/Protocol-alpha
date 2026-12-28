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

// Per-CPU counters include other tasks and interrupt handling on this CPU.
// They overlap process accounting; never add the two sets of seconds.
export function readCoreStats(cpu, read = readFileSync) {
    if (!count(cpu)) return null;
    function rows(path) {
        try {
            const text = read(path, 'utf8');
            if (text.endsWith('\n')) return text.trim().split('\n').map(row => row.trim().split(/\s+/));
        } catch { /* optional proc file */ }
        return [];
    }
    function counters(table, name) {
        const matches = table.filter(row => row[0] === name);
        if (matches.length !== 1) return null;
        const fields = matches[0].slice(1);
        return fields.every(s => /^\d+$/.test(s) && count(Number(s))) ? fields.map(Number) : null;
    }
    const ticks = counters(rows('/proc/stat'), 'cpu' + cpu);
    if (!ticks || ticks.length < 8 || ticks.length > 10) return null;
    // Offline CPUs can leave gaps in the column numbers.
    const [header = [], ...table] = rows('/proc/softirqs');
    const col = header.indexOf('CPU' + cpu);
    let events = null;
    if (col >= 0 && header.every(s => /^CPU(0|[1-9]\d*)$/.test(s)) && new Set(header).size === header.length) {
        const rx = counters(table, 'NET_RX:'), tx = counters(table, 'NET_TX:');
        if (rx?.length === header.length && tx?.length === header.length) events = [rx[col], tx[col]];
    }
    // guest and guest_nice are included in user and nice.
    return { cpu, ticks: ticks.slice(0, 8), events };
}

function coreCost({ relayCpu, coreBefore: a, coreAfter: b, hz }) {
    if (a?.cpu !== relayCpu || b?.cpu !== relayCpu) return null;
    const ticks = a.ticks.map((n, i) => b.ticks[i] - n);
    const elapsed = ticks.reduce((sum, n) => sum + n, 0);
    if (!ticks.every(count) || !count(elapsed) || !elapsed) return null;
    const [user, nice, system, idle, iowait, irq, softirq, steal] = ticks;
    const rx = b.events?.[0] - a.events?.[0], tx = b.events?.[1] - a.events?.[1];
    const complete = count(rx) && count(tx);
    return {
        cpu: relayCpu, elapsed_s: elapsed / hz,
        user_s: user / hz, nice_s: nice / hz, system_s: system / hz,
        idle_s: idle / hz, iowait_s: iowait / hz, irq_s: irq / hz,
        softirq_s: softirq / hz, steal_s: steal / hz,
        busy_s: (user + nice + system + irq + softirq) / hz,
        rx_events: complete ? rx : null, tx_events: complete ? tx : null,
    };
}

/** Read /proc/<relay pid>/net/dev from the beginning on every sample. */
export function readLinkStats(fd = 5) {
    const data = Buffer.alloc(8192);
    let size;
    try {
        size = readSync(fd, data, 0, data.length, 0);
    } catch {
        return null;
    }
    if (!size || size === data.length || data[size - 1] !== 10) return null;
    const links = {};
    for (const line of data.toString('utf8', 0, size).split('\n')) {
        const match = /^\s*(r1|l2):\s*(.*)$/.exec(line);
        if (!match) continue;
        const [, name, fields] = match;
        const values = fields.trim().split(/\s+/);
        if (links[name] || values.length !== 16 ||
            values.some(v => !/^\d{1,20}$/.test(v) || BigInt(v) >= 2n ** 64n)) return null;
        links[name] = [BigInt(values[0]), BigInt(values[8])]; // RX, TX
    }
    return links.r1 && links.l2 ? links : null;
}

function linkCost(reverse, relay, { netBefore, netAfter }) {
    if (!netBefore || !netAfter || relay.warmup_bytes === null) return null;
    const payload = relay.received_bytes + relay.warmup_bytes;
    if (!count(payload)) return null;
    function hop(dev, sending) {
        const [rx, tx] = netAfter[dev].map((n, i) => Number(n - netBefore[dev][i]));
        const [forward, back] = sending ? [tx, rx] : [rx, tx];
        const total = forward + back;
        if (!count(total) || forward < payload || back <= 0) return null;
        return {
            forward_bytes: forward, return_bytes: back,
            extra_percent: round(100 * (total - payload) / total),
        };
    }
    // Uploads enter the relay on r1 and leave it on l2. Count each leg once.
    const first = hop('r1', reverse), second = hop('l2', !reverse);
    return first && second ? { payload_bytes: payload, first_hop: first, second_hop: second } : null;
}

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
function receiverBytes(receiver, { num_streams, reverse }, intervals) {
    const total = receiver.end?.sum_received;
    const windows = intervals.filter(w => !w.omitted);
    if (windows.reduce((sum, w) => sum + w.bytes, 0) === total?.bytes) return total.bytes;

    // For a mismatch, require complete, contiguous receiver windows and
    // confirmation by every receiving stream. Allow the same 0.1 s jitter at
    // the start as for full windows, including a merged warm-up interval.
    function reject(reason) {
        throw new Error(`${reverse ? 'down' : 'up'} receiver: ${reason}`);
    }
    const streams = receiver.end?.streams;
    if (!Array.isArray(streams) || streams.length !== num_streams) reject('missing or unexpected streams');
    if (!streams.every(s => s?.receiver?.sender === false && count(s.receiver.bytes))) {
        reject('invalid stream counter');
    }
    if (streams.reduce((sum, s) => sum + s.receiver.bytes, 0) !== total?.bytes) {
        reject('stream bytes disagree with total');
    }
    if (!windows.length) reject('no measured intervals');
    if (windows.some(w => !Number.isFinite(w.end))) reject('invalid interval end');
    if (windows[0].end - windows[0].seconds > 0.1) reject('first interval starts late');
    if (windows.at(-1).end !== total.seconds) reject('last interval misses the reported end');
    if (windows.some((w, i) => i > 0 && w.start !== windows[i - 1].end)) {
        reject('intervals are not contiguous');
    }
    return total.bytes;
}

function relayCost(report, receiver, { before, after, hz, pageSize }) {
    const { duration, omit } = report.start.test_start;
    const received = receiver.end?.sum_received;
    const intervals = receiver.intervals.map(i => i.sum);
    const measured = receiverBytes(receiver, report.start.test_start, intervals);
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
    const bytes = warmup === null ? null : measured + warmup;
    if (!count(hz) || !hz || !count(pageSize) || !pageSize || pageSize % 1024 ||
        (bytes !== null && !count(bytes)) || !Array.isArray(before) || !Array.isArray(after) ||
        before.length !== 2 || after.length !== 2) throw new Error('Invalid relay measurement');
    const perGiB = seconds => bytes === null ? null : seconds * 2 ** 30 / bytes;
    function cost(user, system) {
        // Sum nonnegative ticks before converting to seconds, including across processes.
        const ticks = user + system;
        if (!count(ticks)) throw new Error('Invalid relay CPU total');
        const seconds = ticks / hz, userSeconds = user / hz, systemSeconds = system / hz;
        return {
            cpu_seconds: seconds, cpu_seconds_per_gib: perGiB(seconds),
            user_cpu_seconds: userSeconds, system_cpu_seconds: systemSeconds,
            user_cpu_seconds_per_gib: perGiB(userSeconds),
            system_cpu_seconds_per_gib: perGiB(systemSeconds),
        };
    }
    let totalUser = 0, totalSystem = 0;
    const start = Array.from(before, parseStat);
    if (start[0].pid === start[1].pid) throw new Error('Expected distinct relay processes');
    const hops = Array.from(after, parseStat).map((end, i) => {
        const a = start[i];
        if (end.pid !== a.pid || end.born !== a.born || end.user < a.user || end.system < a.system) {
            throw new Error('Relay process changed or CPU counters decreased');
        }
        const user = end.user - a.user, system = end.system - a.system;
        totalUser += user;
        totalSystem += system;
        const rss_kib = end.pages * (pageSize / 1024);
        if (!count(rss_kib)) throw new Error('Invalid relay RSS');
        return { ...cost(user, system), rss_kib };
    });
    return {
        received_bytes: measured, warmup_bytes: warmup,
        first_hop: hops[0], second_hop: hops[1], total: cost(totalUser, totalSystem),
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
    // Misses rank after every reply but have no measured latency.
    const allProbesRank = probes - Math.floor(probes / 20);
    const relay = usage && relayCost(report, receiver, usage);
    const { firstHop, relayCpu, secondDialer = 'relay' } = usage ?? {};
    if (relayCpu !== undefined && (firstHop === undefined || !count(relayCpu) || relayCpu > 999999)) {
        throw new Error('Invalid relay CPU setting');
    }
    if (firstHop !== undefined && firstHop !== 'h2' && firstHop !== 'udp') {
        throw new Error('FIRST_HOP must be h2 or udp');
    }
    if (secondDialer !== 'relay' && secondDialer !== 'exit') {
        throw new Error('SECOND_DIALER must be relay or exit');
    }
    if (secondDialer === 'exit' && firstHop === undefined) {
        throw new Error('SECOND_DIALER=exit requires FIRST_HOP');
    }
    return {
        direction: reverse ? 'down' : 'up', streams: num_streams,
        ...(firstHop && { first_hop: firstHop, seconds: report.start.test_start.duration }),
        ...(secondDialer === 'exit' && { second_dialer: secondDialer }),
        ...(relayCpu !== undefined && { relay_cpu: relayCpu, relay_core: coreCost(usage) }),
        ...(target_bitrate ? { per_stream_bps: target_bitrate, target_bps: target_bitrate * num_streams } : {}),
        ...(usage && { relay, links: linkCost(reverse, relay, usage) }),
        mbps: round(rate / 1e6),
        retransmits: report.end.sum_sent.retransmits ?? null,
        probes, replies: rtt.length,
        p95_ms: rtt.length ? round(rtt[Math.ceil(0.95 * rtt.length) - 1]) : null,
        p95_all_probes_ms: probes > 0 && rtt.length >= allProbesRank ? round(rtt[allProbesRank - 1]) : null,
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

const echoDeadlineMs = 400;

/** Track probes issued under load using monotonic times in milliseconds. */
export class RttSampler {
    pending = new Map();
    #received = [];
    replies = [];
    sent = 0;

    constructor(start, seconds) {
        // Allow for TCP setup and warm-up. Exclude fetching the remote JSON.
        this.first = start + 1500;
        this.end = start + (1 + Number(seconds)) * 1000;
    }

    /** Return an echo request only inside the sampling window. */
    probe(now) {
        // Map keys follow send order. Stop at the first live request.
        for (const stamp of this.pending.keys()) {
            if (now - stamp < echoDeadlineMs) break;
            this.pending.delete(stamp);
        }
        if (now < this.first || now >= this.end) return;
        const msg = Buffer.alloc(56);
        msg.writeDoubleBE(now);
        this.pending.set(now, ++this.sent);
        return msg;
    }

    /** Accept a single reply per probe, including replies during the drain. */
    echo(msg, now) {
        if (msg.length !== 56) return;
        const stamp = msg.readDoubleBE();
        const elapsed = now - stamp;
        const index = this.pending.get(stamp);
        if (index === undefined) return;
        this.pending.delete(stamp);
        if (elapsed < echoDeadlineMs) {
            this.replies.push(elapsed);
            this.#received.push(index);
        }
    }

    /** Count missing requests in send order, including both ends of the run. */
    maxConsecutiveMisses() {
        let previous = 0, longest = 0;
        for (const index of this.#received.slice().sort(numeric)) {
            longest = Math.max(longest, index - previous - 1);
            previous = index;
        }
        return Math.max(longest, this.sent - previous);
    }
}

async function measure(socket, seconds, args) {
    let timer;
    try {
        const [hz, pageSize] = readFileSync(0, 'ascii').trim().split(/\s+/).map(Number);
        const relayCpu = process.env.RELAY_CPU === undefined ? undefined : Number(process.env.RELAY_CPU);
        const coreBefore = readCoreStats(relayCpu);
        const before = relayStats(), netBefore = readLinkStats();
        const rtt = new RttSampler(performance.now(), seconds);
        socket.on('message', msg => rtt.echo(msg, performance.now()));
        timer = setInterval(() => {
            const msg = rtt.probe(performance.now());
            if (msg) socket.send(msg);
        }, 50);
        const { stdout } = await promisify(execFile)('iperf3', args, {
            timeout: (Number(seconds) + 12) * 1000, maxBuffer: 16 * 1024 * 1024,
        });
        const netAfter = readLinkStats(), after = relayStats();
        clearInterval(timer);
        const coreAfter = readCoreStats(relayCpu);
        await sleep(echoDeadlineMs);
        if (!rtt.sent) throw new Error('No RTT samples scheduled');
        const result = summarize(JSON.parse(stdout), rtt.sent, rtt.replies, {
            before, after, hz, pageSize, netBefore, netAfter, firstHop: process.env.FIRST_HOP,
            secondDialer: process.env.SECOND_DIALER,
            relayCpu, coreBefore, coreAfter,
        });
        if (result.relay.warmup_bytes === null) {
            console.error('Missing separate receiver warm-up interval. CPU seconds per GiB unavailable.');
        }
        result.max_consecutive_misses = rtt.maxConsecutiveMisses();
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
