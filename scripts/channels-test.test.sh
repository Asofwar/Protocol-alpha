#!/usr/bin/env bash
# Exercise just the ss parser, without root, sockets or namespaces.
set -euo pipefail
cd "$(dirname "$0")"
# shellcheck source=/dev/null
source <(sed -n '/^snapshot() {/,/^}/p' channels-test.sh)

# Break one side at a time. A successful cli read must not mask a srv failure.
ip() {
    local server='[2001:db8::1]:8443' client='[2001:db8::2]' field=bytes_received:97000
    case "$3" in
        srv)
            case "$scenario" in
                empty) return 0 ;;
                missing) field='' ;;
                duplicate) field='bytes_received:97 bytes_received:98' ;;
                invalid) field=bytes_received:97x ;;
            esac
            echo "0 0 $server $client:1234 cubic bytes_sent:7 $field segs_in:6"
            if [[ $scenario == short ]]; then return 0; fi
            echo "0 0 $server $client:1235 cubic bytes_received:0"
            ;;
        cli)
            field=bytes_received:600
            if [[ $scenario == cli-missing ]]; then field=''; fi
            echo "0 0 $client:1234 $server cubic $field"
            echo "0 0 $client:1235 $server cubic bytes_received:800"
            ;;
        *) return 2 ;;
    esac
}

scenario=ok
rows=$(lanes=2 snapshot)
diff -u - <(printf '%s\n' "$rows") <<'EXPECTED'
srv [2001:db8::2]:1234 97000
srv [2001:db8::2]:1235 0
cli [2001:db8::2]:1234 600
cli [2001:db8::2]:1235 800
EXPECTED

for scenario in missing cli-missing duplicate invalid empty short; do
    expected=bytes_received
    if [[ $scenario == empty || $scenario == short ]]; then expected=established; fi
    if err=$(lanes=2 snapshot 2>&1 >/dev/null) || [[ $err != *"$expected"* ]]; then
        printf 'expected %s failure for %s, got: %s\n' "$expected" "$scenario" "$err" >&2
        exit 1
    fi
done
