#!/usr/bin/env bash
# CLI validation only. Omitting the binary prevents setup even on a root host.
set -euo pipefail
cd "$(dirname "$0")"
check() {
    local expected=$1 value=$2 msg rc=0
    msg=$(FIRST_HOP="$value" bash ./bench-cascade.sh 2>&1) || rc=$?
    if [[ $rc != 2 || $msg != "$expected"* ]]; then
        printf 'unexpected validation for FIRST_HOP=%q (status %d): %s\n' "$value" "$rc" "$msg" >&2
        return 1
    fi
}
for value in '' auto UDP 'udp ' 'h2;udp'; do
    check 'FIRST_HOP must be h2 or udp' "$value"
done
for value in h2 udp; do
    check 'Usage:' "$value"
done
