#!/usr/bin/env bash
# Run only through alphactl after confirmation. The old tree stays private
# and intact until every local service is ready.
#   restore.sh ARCHIVE [IDENTITY]  settings and keys from a backup
#   restore.sh --https PORT        the tunnel takes port 443, the panel PORT
#   restore.sh --https off         the panel gets port 443 back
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
# shellcheck source=deploy/runtime.sh
source "$lib/runtime.sh"
"$lib/upgrade.sh" check-web
move=
if [[ $1 == --https ]]; then move=$2; fi
original=$(stat -c %d:%i "$conf")
work=$(mktemp -d /etc/.alpha-restore.XXXXXXXXXX)
copy=$work/copy
stopping=false

rollback() {
    if [[ $(stat -c %d:%i "$conf") != "$original" ]]; then
        stop || return 1
        "$admin" swap-archive "$copy" || return 1
    fi
    [[ $(stat -c %d:%i "$conf") == "$original" ]] || return 1
    if [[ -n $move ]]; then use_services || return 1; fi
    start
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

enable_certificate() {
    certificate_unit "$admin" && systemctl daemon-reload && systemctl enable --quiet alpha-certificate.service
}
use_services() {
    mapfile -t services <"$conf/services"
    selected=("${services[@]}")
    if with_certificate; then
        enable_certificate
    elif [[ -e $unit ]]; then
        systemctl disable --quiet alpha-certificate.service || return 1
        rm -f -- "$unit"
        rm -rf --one-file-system -- /var/lib/alpha-certificate
        systemctl daemon-reload
    fi
}
# $1 is the port of the panel in the copy, or off.
move_in_copy() {
    local -a port=()
    if [[ $1 != off ]]; then port=(--port "$1"); fi
    "$admin" move-panel "$copy" "${port[@]}"
    "$admin" check-archive "$copy"
}
moved_copy() {
    rm -rf --one-file-system -- "$copy"
    cp -a -- "$conf" "$copy"
    move_in_copy "$move"
}
# Both ports have a listener once Caddy and the tunnel are up.
listening() {
    local port ok
    for _ in {1..40}; do
        ok=true
        for port in 443 "$@"; do
            if [[ -z $(ss -H -lnt "sport = :$port") ]]; then ok=false; fi
        done
        if $ok; then return 0; fi
        sleep 0.25
    done
    return 1
}
move_panel() {
    local proto name
    # Everything that can be refused is checked while the services still run.
    moved_copy
    if [[ $move != off ]]; then
        for proto in t u; do
            if [[ -n $(ss -H -ln"$proto" "sport = :$move") && $(<"$conf/domain") != *":$move" ]]; then
                fail "Порт $move уже занят. Выберите другой, например sudo alphactl https on 9443."
            fi
        done
    fi
    stopping=true
    stop
    # The agent could still change the list of clients until it stopped.
    moved_copy
    echo 'Резервная копия текущих настроек'
    "$lib/archive.sh" seal
    if [[ $move != off ]]; then enable_certificate; fi
    "$admin" swap-archive "$copy"
    use_services
    start
    if [[ $move == off ]]; then listening; else listening "$move"; fi
    stopping=false
}
trap finish EXIT
trap 'exit 1' INT TERM HUP
if [[ -n $move ]]; then
    if [[ -e /run/alpha-network/up.owner || -e /run/alpha-network/down.owner ]]; then
        fail 'Дождитесь завершения смены транспорта.'
    fi
    move_panel
    exit 0
fi
mkdir -m 700 "$copy"
"$lib/archive.sh" stage "$1" "${2:-}" "$copy"
# A copy made before `https on` or `off` brings the rest back and leaves the
# ports as they are now.
if [[ -s $conf/domain && -s $copy/domain ]]; then
    address=$(<"$conf/domain")
    saved=$(<"$copy/domain")
    if [[ $address != "$saved" && ${address%:*} == "${saved%:*}" ]]; then
        port=off
        if [[ $address == *:* ]]; then port=${address##*:}; fi
        move_in_copy "$port"
    fi
fi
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
