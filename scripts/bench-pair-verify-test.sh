#!/usr/bin/env bash
# Exercise verify() on private loopback, without a tunnel or named namespaces.
set -euo pipefail
cd "$(dirname "$0")"
WORKDIR=$(mktemp -d "${TMPDIR:-/tmp}/alpha-verify.XXXXXXXX")
export WORKDIR
trap 'rm -rf -- "$WORKDIR"' EXIT

# Run both endpoints in the same namespace. Delay both listeners and, on
# the second run, fail before the reverse listener opens its socket.
sed -n '/^verify() {/,/^}/p' bench-pair.sh | sed \
    -e 's/ip netns exec "\$[rt]x_ns" python3/python3/g' \
    -e '/^s = socket.create_server/i import os, time\nif sys.argv[1] == os.getenv("FAIL_RX"): sys.exit(23)\ntime.sleep(0.9)' \
    -e '/^c = socket.create_connection/i print("connect", sys.argv[1], file=sys.stderr)' \
    >"$WORKDIR/verify"
if grep -q 'ip netns' "$WORKDIR/verify"; then exit 1; fi
user_ns=()
if (( EUID != 0 )); then user_ns=(--user --map-root-user); fi
run() {
    timeout -k 1 15 unshare "${user_ns[@]}" --net --pid --fork bash -seu <<'CHECK'
ip link set lo up
NS_SRV=server VERIFY_MB=1
cli_ns() { echo client; }
source "$WORKDIR/verify"
verify fixture 127.0.0.1
CHECK
}
run
if FAIL_RX=127.0.1.2 run >"$WORKDIR/failure" 2>&1; then exit 1; fi
grep -Fq 'SHA-256 receiver (down)' "$WORKDIR/failure"
grep -Fxq 'connect 127.0.0.1' "$WORKDIR/failure"
if grep -Fxq 'connect 127.0.1.2' "$WORKDIR/failure"; then exit 1; fi
