// A block of four pairs tests both build orders twice (AB BA BA AB).
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { accessSync, constants, readFileSync, statSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { compare } from './compare-cascade.mjs';

/** Keep each complete lab run with its partner, including the original measurements. */
export function runPairs(count, run) {
    assert(Number.isInteger(count) && count >= 2 && count <= 16 && count % 2 === 0,
        'ROUNDS must be an even number from 2 to 16');
    const rounds = [];
    const files = { base: [], candidate: [] };
    for (let i = 0; i < count; i++) {
        const order = i % 4 === 0 || i % 4 === 3 ? ['base', 'candidate'] : ['candidate', 'base'];
        const pair = { order };
        for (const side of order) {
            const report = run(side).trim();
            // Reject a partial run or changed settings before starting the next one.
            const check = compare(files.base[0] ?? report, report);
            assert(check.up.pairs === 1 && check.first_hop && check.seconds,
                'Expected one up/down run with transport and duration');
            pair[side] = report.split(/\r?\n/).map(line => JSON.parse(line));
            files[side].push(report);
        }
        rounds.push(pair);
    }
    function summarize(first) {
        const select = side => files[side].filter((_, i) => !first || rounds[i].order[0] === first).join('\n');
        // Always compare candidate against base, even when the candidate ran first.
        return compare(select('base'), select('candidate'));
    }
    function slowest(offset) {
        function minimum(side) {
            let worst;
            for (const [i, round] of rounds.entries()) {
                const { mbps } = round[side][offset];
                if (!worst || mbps < worst.mbps) worst = { pair: i + 1, mbps };
            }
            return worst;
        }
        return { base: minimum('base'), candidate: minimum('candidate') };
    }
    return {
        rounds, comparison: summarize(),
        by_order: { base_first: summarize('base'), candidate_first: summarize('candidate') },
        slowest: { up: slowest(0), down: slowest(1) },
    };
}

function digest(file) {
    assert(statSync(file).isFile(), 'Expected a regular file');
    accessSync(file, constants.X_OK);
    return createHash('sha256').update(readFileSync(file)).digest('hex');
}

function main(args) {
    const relayOnly = args[0] === '--relay-only';
    const [base, candidate, ...rest] = relayOnly ? args.slice(1) : args;
    assert(base && candidate && !rest.length, 'Usage: node scripts/bench-cascade-pair.mjs [--relay-only] BASE CANDIDATE');
    const rounds = process.env.ROUNDS ?? '4';
    assert(/^[1-9]\d?$/.test(rounds), 'Invalid ROUNDS');
    const bench = fileURLToPath(new URL('./bench-cascade.sh', import.meta.url));
    const files = { base: resolve(base), candidate: resolve(candidate) };
    const sha256 = { base: digest(files.base), candidate: digest(files.candidate) };
    function check(side) {
        assert(digest(files[side]) === sha256[side], side + ' changed during the benchmark');
    }
    let index = 0;
    const result = runPairs(Number(rounds), side => {
        // In relay-only mode the candidate run uses both binaries.
        const active = relayOnly && side === 'candidate' ? ['base', side] : [side];
        active.forEach(check);
        console.error('Pair ' + (Math.floor(index++ / 2) + 1) + '/' + rounds + ' ' + side);
        const bins = relayOnly ? ['--relay-only', files.base, files[side]] : [files[side]];
        const child = spawnSync('bash', ['--', bench, ...bins], {
            encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'],
        });
        if (child.error) throw child.error;
        assert(child.status === 0, side + ' benchmark failed: ' + (child.signal ?? child.status));
        active.forEach(check);
        return child.stdout;
    });
    check('base');
    check('candidate');
    if (relayOnly) result.relay_only = true;
    console.log(JSON.stringify({ sha256, same_binary: sha256.base === sha256.candidate, ...result }));
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
    try {
        main(process.argv.slice(2));
    } catch (error) {
        console.error(error.message);
        process.exitCode = 1;
    }
}
