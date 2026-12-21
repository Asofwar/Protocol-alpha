#!/usr/bin/env bash
# A Type=simple worker may take longer to bind than the local HTTP listener.
# No root access, live unit or host interface is used by this test.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
root=$(mktemp -d /tmp/alpha-upgrade.XXXXXXXXXX)
pid=
trap 'if [[ -n $pid ]]; then kill "$pid" 2>/dev/null || :; wait "$pid" || :; fi; rm -rf --one-file-system -- "$root"' EXIT
printf 'alpha-network\nalpha-managed@pa-users\nalpha-agent\nalpha-web\n' >"$root/services"
touch "$root/domain"
sed -e "s|^conf=.*|conf=$root|" -e "s|/run/alpha-console/control.sock|$root/control|g" deploy/runtime.sh >"$root/runtime"
# shellcheck source=deploy/runtime.sh
source "$root/runtime"
systemctl() {
    echo "$*" >>"$root/log"
    [[ $* != "is-active --quiet $broken.service" ]]
}
curl() {
    [[ -S $root/control ]]
}
broken=
selected=(alpha-agent alpha-web)
stop
node -e 'setTimeout(()=>require("node:net").createServer().listen(process.argv[1]),300)' "$root/control" &
pid=$!
start
cat >"$root/expected" <<'ORDER'
stop alpha-web.service
stop alpha-agent.service
start alpha-agent.service
start alpha-web.service
is-active --quiet alpha-network.service
is-active --quiet alpha-managed@pa-users.service
is-active --quiet alpha-agent.service
is-active --quiet alpha-web.service
ORDER
cmp "$root/log" "$root/expected"
broken=alpha-network
if healthy; then exit 1; fi
echo 'Delayed client socket, selected restart and full service check OK'
