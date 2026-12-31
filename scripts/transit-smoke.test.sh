#!/usr/bin/env bash
# Offline validation only. Rejected options must not start any namespaces.
set -euo pipefail
cd "$(dirname "$0")/.."
bad() {
    local output status=0
    output=$(bash scripts/transit-smoke.sh relay /no-such-bin "$@" 2>&1) || status=$?
    [[ $status == 2 && $output == "Usage:"* ]] || { echo "$output"; return 1; }
}
bad --measure
bad --measure -1
bad --measure 1,2
bad --measure 00
bad --measure 7 --udp-receive-mib 0
bad --measure 7 --udp-receive-mib 5
bad --measure 7 --rate-mbps 1M
bad --measure 7 --rate-mbps 0
bad --measure 7 --rate-mbps 40 --rate-mbps 80
bad --measure 7 --udp-receive-mib 2 --udp-receive-mib 3
bad --measure 7 --unknown value
bad --rate-mbps 40
if [[ $EUID != 0 ]]; then
    status=0
    error=$(bash scripts/transit-smoke.sh relay /no-such-bin --measure 0 --rate-mbps 40 2>&1) || status=$?
    [[ $status == 2 && $error == 'Root required for network namespaces' ]] || { echo "$error"; exit 1; }
else
    work=$(mktemp -d)
    trap 'rmdir "$work"' EXIT
    status=0
    error=$(bash scripts/transit-smoke.sh relay "$work" --measure 0 --udp-receive-mib 2 --rate-mbps 40 2>&1) || status=$?
    [[ $status == 2 && $error == "Missing $work/alpha" ]]
fi
echo 'Measurement option validation OK'
