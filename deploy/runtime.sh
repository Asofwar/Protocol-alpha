#!/usr/bin/env bash
# Shared by root-only installation transactions. Stop only the selected
# workers, then require all services on this node to be healthy.
conf=/etc/alpha-console
mapfile -t services <"$conf/services"
selected=("${services[@]}")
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
