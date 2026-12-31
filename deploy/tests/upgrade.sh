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
# A moving branch, short SHA or option appended to it must never start a build.
echo 'server 10.84.0.0/24 fd00::/64 0 0 0' >"$root/network"
printf 'a%.0s' {1..40} >"$root/version"
touch "$root/install.sh"
chmod 700 "$root/install.sh"
sed -e "s|^conf=.*|conf=$root|" -e "s|^lib=.*|lib=$root|" \
    -e "s|/run/lock/alpha-console.lock|$root/lock|g" -e '/^((EUID==0))/d' -e '/^export PATH=/d' \
    -e 's/^terminal() .*/terminal() { :; }/' -e 's| </dev/tty||' deploy/alphactl.sh >"$root/cli"
printf '#!/bin/sh\necho "$@" >>"%s/build"\n' "$root" >"$root/systemd-run"
chmod 700 "$root/systemd-run"
cmd() { PATH="$root:$PATH" bash "$root/cli" "$@" <<<"${reply-да}"; }
for arg in latest main 0123456 "$(cat "$root/version")-suffix" '--help'; do
    if cmd update "$arg" >/dev/null 2>&1; then exit 1; fi
done
cmd update "$(cat "$root/version")" >/dev/null
test ! -e "$root/build"
sha=$(printf 'b%.0s' {1..40})
cmd update "$sha"
grep -Fq -- "--unit=alpha-build $root/install.sh $sha --update" "$root/build"
echo 'Pinned commit, no-op, invalid revisions OK'
# Only the local staging command accepts a path. The worker gets just the ID.
printf '#!/bin/bash\nprintf "%%s\\n" "$@" >"%s/stage"\n' "$root" >"$root/upgrade.sh"
chmod 700 "$root/upgrade.sh"
for arg in relative 'https://example.org/build' --help; do
    if cmd stage-package "$arg" >/dev/null 2>&1; then exit 1; fi
done
if cmd unstage-package extra >/dev/null 2>&1; then exit 1; fi
if cmd apply-prepared "$sha" >/dev/null 2>&1; then exit 1; fi
test ! -e "$root/stage"
reply=нет cmd stage-package "$root/new bundle" >"$root/prompt"
grep -Fq 'с правами root' "$root/prompt"
test ! -e "$root/stage"
cmd stage-package "$root/new bundle"
printf '%s\n' stage-package "$root/new bundle" | cmp - "$root/stage"
cmd unstage-package
echo unstage-package | cmp - "$root/stage"
id=$(printf 'd%.0s' {1..64})
cmd apply-prepared "$id"
grep -Fq -- "--unit=alpha-upgrade $root/upgrade.sh apply-prepared $id" "$root/build"
echo 'Local preparation and exact apply ID OK'
# Isolation of the legacy format conversion from the live configuration.
sed -n '/^convert() {/,/^}/p' deploy/migrate.sh >"$root/converter"
# shellcheck source=/dev/null
source "$root/converter"
bundle=$root
conf=$root/old
copy=$root/copy
mkdir "$conf" "$copy"
ln -s /bin/true "$bundle/alpha-admin"
echo 'entry 10.84.0.0/24 fd00::/64 0 9443' >"$conf/network"
printf 'alpha-network\nalpha-managed@pa-down\nalpha-agent\n' >"$conf/services"
convert
[[ $(<"$copy/network") == "$(<"$conf/network") 0" && $(<"$copy/probe") == off ]]
printf 'alpha-network\nalpha-managed@pa-down\nalpha-echo\nalpha-agent\nalpha-observer\n' | cmp - "$copy/services"
echo 'alpha-network' >"$conf/services"
convert
printf 'alpha-network\nalpha-observer\n' | cmp - "$copy/services"
echo 'Legacy service and port conversion OK'
bash deploy/tests/web-upgrade.sh
