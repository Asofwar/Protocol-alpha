#!/usr/bin/env bash
# CLI and archive tests without root, namespaces or an Alpha binary.
set -euo pipefail
unset RELAY_CPU
cd "$(dirname "$0")"
check() {
    local expected=$1 value=$2 msg rc=0
    shift 2
    msg=$(FIRST_HOP="$value" bash ./bench-cascade.sh "$@" 2>&1) || rc=$?
    if [[ $rc != 2 || $msg != "$expected"* ]]; then
        printf 'unexpected validation for FIRST_HOP=%q RELAY_CPU=%q (status %d): %s\n' \
            "$value" "${RELAY_CPU-unset}" "$rc" "$msg" >&2
        return 1
    fi
}
for value in '' auto UDP 'udp ' 'h2;udp'; do
    check 'FIRST_HOP must be h2 or udp' "$value"
done
for value in h2 udp; do
    check 'Usage:' "$value"
done
check 'Usage:' h2 --pgo
check 'Usage:' h2 --pgo --pgo
check 'Usage:' h2 --pgo one two
for cpu in '' +1 -1 ' 1' '1 ' 00 01 1,2 1-2 '1 2' 1.5 1000000; do
    RELAY_CPU="$cpu" check 'RELAY_CPU' h2
done
for cpu in 0 7 999999; do
    RELAY_CPU="$cpu" check 'Usage:' h2
done

# Substitute the lab only. A failed run must not publish even a complete set.
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
lab() { echo measurement; return "${status:-0}"; }
{
    declare -f lab
    sed -n '/^run_lab() {/,/^}/p' bench-cascade.sh
    echo run_lab
} >"$work/run"
cd "$work"
run() { pgo=$1 status=${2:-0} bash -euo pipefail run >out 2>err; }
reject() {
    if run 1 "${1:-0}" || [[ -s out ]]; then
        echo "Unexpected PGO archive" >&2
        exit 1
    fi
}
run 0
[[ $(<out) == measurement && ! -s err ]]
printf '%s\n' r1.profraw l1.profraw r2.profraw l2.profraw >expected
for file in r1.profraw l1.profraw r2.profraw helper-test.profraw config.toml; do echo sample >"$file"; done
reject
: >l2.profraw
reject
ln -sf config.toml l2.profraw
reject
rm l2.profraw
ln config.toml l2.profraw
reject
rm l2.profraw
echo sample >l2.profraw
reject 1
run 1
[[ $(<err) == measurement ]]
tar -tf out | diff -u expected -
