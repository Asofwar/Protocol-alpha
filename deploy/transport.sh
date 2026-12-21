#!/usr/bin/env bash
# Change one managed link. A new upstream profile is temporary until a
# confirmation arrives across that very profile. systemd also runs cleanup
# on timeout or abnormal termination, independent of the CLI connection.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
conf=/etc/alpha-console
run=/run/alpha-network
admin=/usr/local/lib/alpha-console/alpha-admin
case "$1" in up-tcp|up-udp|down-tcp|down-udp) ;; *) exit 1 ;; esac
side=${1%-*}
mode=${1#*-}
owner="$run/$side.owner"
profile="$conf/pa-up-$mode.toml"
trial="$run/pa-up.toml"
ready="$run/ready-$mode"

filter() {
    local deny=udp
    if [[ $1 == udp ]]; then deny=tcp; fi
    nft -f - <<NFT
flush chain inet pa_console link_filter
add rule inet pa_console link_filter $deny dport $port drop
NFT
}
parameters() {
    read -r role pool subnet6 previous blocked_udp blocked_tcp <"$conf/network"
    [[ $role == entry || $role == relay ]]
    if ((blocked_udp)); then current=tcp; port=$blocked_udp
    else current=udp; port=$blocked_tcp; fi
    [[ $port =~ ^[1-9][0-9]{0,4}$ && $port -lt 65536 ]]
}

cleanup() {
    [[ -s $owner && $(<"$owner") == "$1" ]] || return 0
    if [[ $side == up ]]; then
        # Serialize the last timeout check with the handler that commits
        # pa-up.toml. Do not start a tunnel during machine shutdown.
        exec 9<"$run"
        flock 9
        rm -f "$ready" "$trial"
        if ! cmp -s "$profile" "$conf/pa-up.toml"; then
            systemctl try-restart --no-block alpha-managed@pa-up.service
        fi
    else
        rm -f "$conf/.transport-next"
        parameters
        filter "$current"
    fi
    rm -f "$owner"
}

if [[ ${2:-} == cleanup ]]; then cleanup "$1"; exit 0; fi
exec 8>"$run/$side.lock"
flock -n 8
[[ ! -e $owner ]]

if [[ $side == up ]]; then
    [[ -s $profile && -f $conf/delegated ]]
    if cmp -s "$profile" "$conf/pa-up.toml"; then exit 0; fi
    echo "$1" >"$owner"
    # Allow the acknowledgement on the old tunnel to reach the caller.
    sleep 0.8
    cp "$profile" "$trial"
    systemctl restart alpha-managed@pa-up.service
    touch "$ready"
    for _ in {1..100}; do
        if cmp -s "$profile" "$conf/pa-up.toml"; then exit 0; fi
        sleep 0.25
    done
    echo 'Нет подтверждения со стороны предыдущего узла. Возвращаем прежний профиль.' >&2
    exit 1
fi

parameters
if [[ $current == "$mode" ]]; then exit 0; fi
echo "$1" >"$owner"
udp=0 tcp=0
if [[ $mode == tcp ]]; then udp=$port; else tcp=$port; fi
printf '%s %s %s %s %s %s\n' "$role" "$pool" "$subnet6" "$previous" "$udp" "$tcp" >"$conf/.transport-next"
timeout 6 "$admin" link-request "prepare-$mode"
filter "$mode"
end=$((SECONDS+17))
while ((SECONDS<end)); do
    sleep 0.4
    if timeout 2 "$admin" link-request "confirm-$mode" 2>/dev/null; then
        mv -f "$conf/.transport-next" "$conf/network"
        systemctl restart alpha-observer.service
        exit 0
    fi
done
echo 'Узел не ответил по новому каналу. Возвращаем прежнее правило.' >&2
exit 1
