#!/usr/bin/env bash
# Import the first console layout (#112) once. Only a trusted, locally
# built package can do this. No remote management or probe is opted in.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
bundle=$(cd "$(dirname "$0")" && pwd -P)
lib=/usr/local/lib/alpha-console
ctl=/usr/local/sbin/alphactl
conf=/etc/alpha-console
units=/etc/systemd/system
fail() { echo "$*" >&2; exit 1; }
((EUID == 0)) || fail 'Запустите через sudo.'
exec 9>/run/lock/alpha-console.lock
flock -n 9 || fail 'Установка уже запущена.'
(cd "$bundle" && sha256sum --check --quiet SHA256SUMS)
"$bundle/upgrade.sh" check-web
[[ -x $ctl && -f $conf/services && ! -e $lib/upgrade.sh && ! -e $conf/probe ]] ||
    fail 'Нужна первая версия панели без команды update.'
[[ -z $(find "$conf" "$lib" -type l -print -quit) ]] || fail 'Проверьте ссылки в каталогах узла.'
[[ $(awk 'NR == 1 {print NF}' "$conf/network") == 5 ]] || fail 'Неизвестная версия сети.'
for name in alpha-{observer,echo,transport@,links,exit}.service; do
    if [[ -e $units/$name || -L $units/$name ]] || systemctl cat "$name" &>/dev/null; then
        fail "Служба $name уже существует."
    fi
done
if ! command -v age >/dev/null; then
    export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
    apt-get -o Acquire::Retries=3 update
    apt-get install -y --no-install-recommends age
fi
# shellcheck source=deploy/runtime.sh
source "$bundle/runtime.sh"
previous=("${services[@]}")
extra=(alpha-observer)
if [[ -f $conf/pa-down.toml ]]; then extra+=(alpha-echo); fi
old_id=$(stat -c %d:%i "$conf")
work=$(mktemp -d /etc/.alpha-restore.XXXXXXXXXX)
copy=$work/copy
stopping=false
changed=false

convert() {
    sed 's/$/ 0/' "$conf/network" >"$copy/network"
    printf 'off\n' >"$copy/probe"
    sed '/^alpha-managed@pa-down$/a alpha-echo' "$conf/services" >"$copy/services"
    echo alpha-observer >>"$copy/services"
    install -m 600 "$bundle/version" "$copy/version"
    "$bundle/alpha-admin" check-archive "$copy"
}

undo() {
    if $changed; then
        for name in "${extra[@]}"; do systemctl disable --now "$name.service" >/dev/null 2>&1 || :; done
        if [[ $(stat -c %d:%i "$conf") != "$old_id" ]]; then
            "$bundle/alpha-admin" swap-archive "$copy" || return 1
        fi
        for f in "$bundle"/units/*.service; do
            name=${f##*/}
            if [[ -e $work/$name ]]; then
                install -m 644 "$work/$name" "$units/$name" || return 1
            else
                rm -f -- "$units/$name" || return 1
            fi
        done
        for name in "${programs[@]}"; do
            if [[ -e $work/$name ]]; then
                install -m 755 "$work/$name" "$lib/$name" || return 1
            else
                rm -f -- "$lib/$name" || return 1
            fi
        done
        install -m 755 "$work/alphactl" "$ctl" || return 1
        systemctl daemon-reload || return 1
    fi
    services=("${previous[@]}")
    selected=("${services[@]}")
    start
}
finish() {
    local rc=$?
    trap - EXIT
    trap '' HUP TERM INT
    if $stopping; then
        if $changed; then stop || :; fi
        if ! undo; then
            echo "Проверьте журнал служб. Исходные файлы сохранены в $work или $conf." >&2
            exit 2
        fi
        echo 'Возвращена прежняя версия.' >&2
        rc=1
    fi
    if [[ $work == /etc/.alpha-restore.?????????? && ! -L $work ]]; then
        rm -rf --one-file-system -- "$work"
    fi
    exit "$rc"
}
trap finish EXIT
trap 'exit 1' HUP TERM INT
programs=(alpha alpha-admin install.sh network.sh transport.sh archive.sh runtime.sh upgrade.sh restore.sh)
for name in "${programs[@]}"; do
    if [[ -f $lib/$name ]]; then cp -p "$lib/$name" "$work/"; fi
done
cp -p "$ctl" "$work/alphactl"
for f in "$bundle"/units/*.service; do
    name=${f##*/}
    if [[ -f $units/$name ]]; then cp -p "$units/$name" "$work/"; fi
done
stopping=true
stop
cp -a "$conf" "$copy"
convert
changed=true
for name in "${programs[@]}"; do install -m 755 "$bundle/$name" "$lib/$name"; done
install -m 755 "$bundle/alphactl.sh" "$ctl"
install -m 644 "$bundle"/units/*.service "$units/"
"$bundle/alpha-admin" swap-archive "$copy"
mapfile -t services <"$conf/services"
selected=("${services[@]}")
"$lib/archive.sh" seal
systemctl daemon-reload
for name in "${extra[@]}"; do systemctl enable "$name.service"; done
start
sleep 1
healthy
stopping=false
echo 'Установка перенесена. Проверьте каскад командой sudo alphactl doctor.'
