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
[[ $0 == /* ]]
cd "$(dirname "$0")/.."
if [[ -e relay ]]; then
    [[ $# == 3 && $1 == --relay-only && $2 == "$PWD/base alpha" && -x $2 ]]
    shift 2
fi
[[ $# == 1 && $1 == /* && -x $1 ]]
case "$1" in
    "$PWD/base alpha") id=A; rate=100 ;;
    "$PWD/candidate alpha") id=B; rate=120 ;;
    *) exit 2 ;;
esac
printf %s "$id" >>calls
[[ $FIRST_HOP == udp && $STREAMS == 3 && $SECS == 3 ]]
if [[ -e change ]]; then echo '# modified' >>"$1"; fi
if [[ -e change_base && $id == B ]]; then
    echo '# modified edge' >>'base alpha'
    rm change_base
fi
for dir in up down; do
    echo "{\"direction\":\"$dir\",\"first_hop\":\"udp\",\"seconds\":3,\"streams\":3,\"mbps\":$rate,\"windows\":3,\"probes\":10,\"replies\":10,\"p95_ms\":20}"
done
# Even a complete report is unusable when the lab exits unsuccessfully.
if [[ -e fail && $id == B ]]; then exit 17; fi
STUB
export FIRST_HOP=udp STREAMS=3 SECS=3 RATE_MBIT=0
run() {
    : >calls
    ROUNDS="$1" node scripts/bench-cascade-pair.mjs "${@:2}" 'base alpha' 'candidate alpha' >out 2>err
}
reject() {
    if run "$1" "${@:3}" || [[ -s out || ! -s err || $(<calls) != "$2" ]]; then
        echo "Unexpected success, output or call sequence for ROUNDS=$1" >&2
        exit 1
    fi
}

run 4
[[ $(<calls) == ABBABAAB ]]
cp out normal
touch relay
run 2 --relay-only
[[ $(<calls) == ABBA ]]
node --input-type=module <<'JS'
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
const normal = JSON.parse(readFileSync('normal', 'utf8'));
const relay = JSON.parse(readFileSync('out', 'utf8'));
const { sha256, rounds, comparison } = normal;
assert.equal(Object.hasOwn(normal, 'relay_only'), false);
assert.equal(relay.relay_only, true);
assert.deepEqual(relay.sha256, sha256);
assert.deepEqual(relay.rounds, rounds.slice(0, 2));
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

# During the first candidate run the base binary still serves both edges.
cp -p 'base alpha' original
touch change_base
reject 2 AB --relay-only
[[ ! -e change_base ]]
cp -p original 'base alpha'
rm relay

for rounds in 0 -1 1.5 4x; do reject "$rounds" ''; done
touch fail
reject 4 AB
rm fail
touch change
reject 4 A
