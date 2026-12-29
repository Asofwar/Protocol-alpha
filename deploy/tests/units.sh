#!/usr/bin/env bash
# Every service of the console runs in a sandbox: systemd itself rates how
# much of the system a unit can reach (0 to 100, lower is better). Nothing is
# started, no root needed.
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
bad=0
for unit in "$repo"/deploy/units/*.service; do
    name=${unit##*/}
    case "$name" in
        # Opens /dev/net/tun and sets /proc/sys/net as root.
        alpha-managed@.service|alpha-network.service) limit=30 ;;
        # Change the firewall as root.
        alpha-agent.service|alpha-exit.service|alpha-transport@.service) limit=25 ;;
        *) limit=20 ;;
    esac
    if ! report=$(systemd-analyze security --offline=true --no-pager --threshold="$limit" "$unit" 2>&1); then
        echo "FAIL $name is rated above $limit: ${report##*$'\n'}" >&2
        bad=1
    fi
    for line in SystemCallArchitectures=native 'SystemCallFilter=@system-service' NoNewPrivileges=yes; do
        grep -qxF "$line" "$unit" || { echo "FAIL $name has no $line" >&2; bad=1; }
    done
done
((bad == 0)) || exit 1
bash "$repo/deploy/tests/affinity.sh"
echo 'units ok'
