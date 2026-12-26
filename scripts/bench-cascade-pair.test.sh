#!/usr/bin/env bash
# Exercise the paired CLI with a local stand-in for the lab. No root or network.
set -euo pipefail
cd "$(dirname "$0")"
work=$(mktemp -d)
work=$(cd "$work" && pwd -P)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/scripts"
cp bench-cascade-pair.mjs compare-cascade.mjs "$work/scripts/"
cd "$work"
printf '#!/bin/sh\necho A\n' >'base alpha'
printf '#!/bin/sh\necho B\n' >'candidate alpha'
chmod +x 'base alpha' 'candidate alpha'
cat >scripts/bench-cascade.sh <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
[[ $0 == /* && $# == 1 && $1 == /* && -x $1 ]]
cd "$(dirname "$0")/.."
case "$1" in
    "$PWD/base alpha") id=A; rate=100 ;;
    "$PWD/candidate alpha") id=B; rate=120 ;;
    *) exit 2 ;;
esac
printf %s "$id" >>calls
[[ $FIRST_HOP == udp && $STREAMS == 3 && $SECS == 3 ]]
if [[ -e change ]]; then echo '# modified' >>"$1"; fi
for dir in up down; do
    echo "{\"direction\":\"$dir\",\"first_hop\":\"udp\",\"seconds\":3,\"streams\":3,\"mbps\":$rate,\"windows\":3,\"probes\":10,\"replies\":10,\"p95_ms\":20}"
done
# Even a complete report is unusable when the lab exits unsuccessfully.
if [[ -e fail && $id == B ]]; then exit 17; fi
STUB
export FIRST_HOP=udp STREAMS=3 SECS=3 RATE_MBIT=0
run() {
    : >calls
    ROUNDS="$1" node scripts/bench-cascade-pair.mjs 'base alpha' 'candidate alpha' >out 2>err
}
reject() {
    if run "$1" || [[ -s out || ! -s err || $(<calls) != "$2" ]]; then
        echo "Unexpected success, output or call sequence for ROUNDS=$1" >&2
        exit 1
    fi
}

run 4
[[ $(<calls) == ABBABAAB ]]
node --input-type=module <<'JS'
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
const { sha256, rounds, comparison } = JSON.parse(readFileSync('out', 'utf8'));
for (const name of ['base', 'candidate']) {
    assert.equal(sha256[name], createHash('sha256').update(readFileSync(name + ' alpha')).digest('hex'));
}
const ab = ['base', 'candidate'], ba = ['candidate', 'base'];
assert.deepEqual(rounds.map(r => r.order), [ab, ba, ba, ab]);
for (const { base, candidate } of rounds) {
    assert.deepEqual(base.map(r => r.mbps), [100, 100]);
    assert.deepEqual(candidate.map(r => r.mbps), [120, 120]);
}
for (const leg of [comparison.up, comparison.down]) {
    assert.equal(leg.pairs, 4);
    assert.equal(leg.mbps.median_change_pct, 20);
}
assert.equal(comparison.seconds, 3);
assert.equal(comparison.first_hop, 'udp');
JS

for rounds in 0 -1 1.5 4x; do reject "$rounds" ''; done
touch fail
reject 4 AB
rm fail
touch change
reject 4 A
