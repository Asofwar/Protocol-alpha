#!/usr/bin/env bash
# Shared by root-only installation transactions. Stop only the selected
# workers, then require all services on this node to be healthy.
conf=/etc/alpha-console
mapfile -t services <"$conf/services"
selected=("${services[@]}")
# The service that copies the certificate for the tunnel exists only while
# the tunnel has port 443, so it is not a file of the package. The program
# that it runs also knows what it looks like.
unit=/etc/systemd/system/alpha-certificate.service
with_certificate() { grep -qx alpha-certificate "$conf/services"; }
certificate_unit() {
    local next=$unit.alpha-next
    "$1" certificate --unit >"$next" || return 1
    # Not a bare `return`: in an EXIT trap, where the way back runs, it would
    # give the status of the failure that started the trap.
    if cmp -s "$next" "$unit"; then rm -f -- "$next"; return 0; fi
    # Without a sync a power cut could leave an empty file under this name.
    chmod 644 "$next" && sync -- "$next" && mv -fT -- "$next" "$unit"
}
stop() {
    local i
    for ((i=${#selected[@]}-1; i>=0; i--)); do
        systemctl stop "${selected[i]}.service" || return 1
    done
}
start() {
    local svc
    for svc in "${selected[@]}"; do
        systemctl start "$svc.service" || return 1
    done
    healthy
}
healthy() {
    local svc
    local -a headers=()
    if [[ -f $conf/domain ]]; then
        # Type=simple reports started before the registry binds its socket.
        for _ in {1..80}; do
            if [[ -S /run/alpha-console/control.sock ]]; then break; fi
            sleep 0.1
        done
        [[ -S /run/alpha-console/control.sock ]] || return 1
        if [[ -s $conf/domain ]]; then
            headers=(-H "Host: $(<"$conf/domain")" -H 'X-Forwarded-Proto: https')
        fi
        curl -qfsS --noproxy '*' --connect-timeout 2 --max-time 5 --retry 5 --retry-delay 1 \
            --retry-connrefused "${headers[@]}" http://127.0.0.1:8787/ >/dev/null || return 1
    fi
    for svc in "${services[@]}"; do
        systemctl is-active --quiet "$svc.service" || return 1
    done
}
