#!/usr/bin/env bash
# Run only through alphactl after confirmation. The old tree stays private
# and intact until every local service is ready.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
conf=/etc/alpha-console
lib=/usr/local/lib/alpha-console
admin=$lib/alpha-admin
fail() { echo "$*" >&2; exit 1; }
((EUID==0)) || fail 'Запустите через sudo.'
exec 9>/run/lock/alpha-console.lock
flock -n 9 || fail 'Узел уже обновляется.'
mapfile -t services <"$conf/services"
original=$(stat -c %d:%i "$conf")
work=$(mktemp -d /etc/.alpha-restore.XXXXXXXXXX)
copy=$work/copy
stopping=false

stop() {
    local i
    for ((i=${#services[@]}-1; i>=0; i--)); do
        systemctl stop "${services[i]}.service" || return 1
    done
}
start() {
    local svc
    local -a headers=()
    for svc in "${services[@]}"; do
        systemctl start "$svc.service" || return 1
    done
    if [[ -f $conf/domain ]]; then
        if [[ -s $conf/domain ]]; then
            headers=(-H "Host: $(<"$conf/domain")" -H 'X-Forwarded-Proto: https')
        fi
        curl -qfsS --noproxy '*' --connect-timeout 2 --max-time 5 --retry 5 --retry-delay 1 \
            --retry-connrefused "${headers[@]}" http://127.0.0.1:8787/ >/dev/null || return 1
        [[ -S /run/alpha-console/control.sock ]] || return 1
    fi
    for svc in "${services[@]}"; do
        systemctl is-active --quiet "$svc.service" || return 1
    done
}
rollback() {
    if [[ $(stat -c %d:%i "$conf") != "$original" ]]; then
        stop || return 1
        "$admin" swap-archive "$copy" || return 1
    fi
    [[ $(stat -c %d:%i "$conf") == "$original" ]] && start
}
finish() {
    local rc=$?
    trap - EXIT
    trap '' INT TERM HUP
    if $stopping; then
        if ! rollback; then
            echo "Проверьте службы Alpha. Оба каталога сохранены — $conf и $copy." >&2
            exit 2
        fi
        echo 'Запуск не удался. Возвращены прежние настройки и ключи.' >&2
        rc=1
    fi
    if [[ $work == /etc/.alpha-restore.?????????? && ! -L $work ]]; then
        rm -rf --one-file-system -- "$work"
    fi
    exit "$rc"
}
trap finish EXIT
trap 'exit 1' INT TERM HUP
mkdir -m 700 "$copy"
"$lib/archive.sh" stage "$1" "${2:-}" "$copy"
# Reject a copy meant for a different endpoint, role or key pair.
for name in version node.json services pa-{up,down,users}.{key,pq} reserve/{port,pa-down.key,pa-down.pq}; do
    if [[ -f $conf/$name || -f $copy/$name ]]; then
        cmp -s "$conf/$name" "$copy/$name" || fail "Копия относится к другой установке или версии. Отличается $name."
    fi
done
if [[ -f $copy/domain ]]; then "$admin" check-archive "$copy" --tokens; fi
if [[ -e /run/alpha-network/up.owner || -e /run/alpha-network/down.owner ]]; then
    fail 'Дождитесь завершения смены транспорта.'
fi
stopping=true
stop
echo 'Резервная копия текущих настроек'
"$lib/archive.sh" seal
"$admin" swap-archive "$copy"
start
stopping=false
echo 'Настройки восстановлены. Состояние каскада покажет sudo alphactl doctor.'
if [[ -e $conf/domain ]]; then
    echo 'Получите новые ключи через sudo alphactl login и sudo alphactl metrics-key.'
fi
