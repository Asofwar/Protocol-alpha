// For the private IPv6 namespaces in bench-cascade.sh. No configurable destinations.
import { execFile } from 'node:child_process';
import { createSocket } from 'node:dgram';
import { once } from 'node:events';
import { performance } from 'node:perf_hooks';
import { setTimeout as sleep } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import { promisify } from 'node:util';

const client = 'fd77:1::2';
const exit = 'fd77:2::1';
const round = n => Math.round(n * 100) / 100;
const numeric = (a, b) => a - b;

export function summarize(report, probes, replies) {
    const { reverse, num_streams } = report.start.test_start;
    // An iperf3 client normally reports *sent* intervals. Ask the receiver.
    const receiver = reverse ? report : report.server_output_json;
    const windows = receiver?.intervals?.map(i => i.sum)
        .filter(w => w.omitted === false && w.seconds >= 0.9 && w.seconds <= 1.1);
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
        mbps: round(rate / 1e6),
        retransmits: report.end.sum_sent.retransmits ?? null,
        probes, replies: rtt.length,
        p95_ms: rtt.length ? round(rtt[Math.ceil(0.95 * rtt.length) - 1]) : null,
        median_mbps: round(median / 1e6), windows: rates.length,
        dips: dips.map(w => ({ start_s: round(w.start), mbps: round(w.bits_per_second / 1e6) })),
    };
}

async function measure(socket, mode, seconds, streams) {
    const args = ['-6', '-c', exit, '-B', client, '-J', '--get-server-output',
        '-t', seconds, '-P', streams, '-O', '1', '--connect-timeout', '3000'];
    if (mode === 'down') args.push('-R');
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
        const { stdout } = await promisify(execFile)('iperf3', args, {
            timeout: (Number(seconds) + 12) * 1000, maxBuffer: 16 * 1024 * 1024,
        });
        clearInterval(timer);
        await sleep(400);
        if (!sent) throw new Error('No RTT samples scheduled');
        console.log(JSON.stringify(summarize(JSON.parse(stdout), sent, rtt)));
    } finally {
        clearInterval(timer);
        socket.close();
    }
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
    const [mode, seconds, streams] = process.argv.slice(2);
    const echo = mode === 'echo';
    if (!echo && (!['up', 'down'].includes(mode) || !/^[1-8]$/.test(streams) ||
        !Number.isInteger(Number(seconds)) || seconds < 2 || seconds > 180)) {
        throw new Error('Use bench-cascade.sh to run the isolated benchmark');
    }
    const socket = createSocket('udp6');
    socket.bind(echo ? 43129 : 43130, echo ? exit : client);
    await once(socket, 'listening');
    socket.connect(echo ? 43130 : 43129, echo ? client : exit);
    await once(socket, 'connect');
    if (echo) {
        socket.on('message', msg => { if (msg.length === 56) socket.send(msg); });
    } else {
        await measure(socket, mode, seconds, streams);
    }
}
