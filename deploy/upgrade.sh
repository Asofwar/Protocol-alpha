#!/usr/bin/env bash
# Keep an independent copy of the running code, never of the client registry.
# Restoring software must not undo client revocations.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
lib=/usr/local/lib/alpha-console
store=/var/lib/alpha-releases
units=/etc/systemd/system
fail() { echo "$*" >&2; exit 1; }
((EUID==0)) || fail 'Запустите через sudo.'
exec 9>/run/lock/alpha-console.lock
flock -n 9 || fail 'Узел уже обновляется.'
# shellcheck source=deploy/runtime.sh
source "$lib/runtime.sh"

files=(alpha alpha-admin network.sh alphactl.sh transport.sh archive.sh restore.sh runtime.sh upgrade.sh
       units/alpha-{agent,echo,exit,links,managed@,network,observer,tls,transport@,web}.service version)
if [[ -f $lib/install.sh ]]; then files+=(install.sh); fi
location() {
    case "$1" in
        units/*) echo "$units/${1#units/}" ;;
        alphactl.sh) echo /usr/local/sbin/alphactl ;;
        version) echo "$conf/version" ;;
        *) echo "$lib/$1" ;;
    esac
}
trusted() {
    local name=$1 perm
    [[ $name == /* && ! -L $name && $(stat -c %u -- "$name") == 0 ]] || return 1
    perm=$(stat -c %a -- "$name") || return 1
    (( (8#$perm & 022) == 0 ))
}
verify() {
    # Never execute a build from an unprivileged account's writable tree.
    local dir=$1 f rev
    [[ $dir == /* && $(realpath -e -- "$dir") == "$dir" ]] || fail 'Укажите полный путь без ссылок.'
    f=$dir
    while [[ $f != / ]]; do
        trusted "$f" || fail "Проверьте права на $f. Каталог пакета должен принадлежать root."
        f=$(dirname "$f")
    done
    trusted "$dir/units" || fail 'Проверьте каталог со службами.'
    for f in "${files[@]}" SHA256SUMS; do
        if [[ ! -f $dir/$f ]] || ! trusted "$dir/$f"; then fail "Проверьте файл пакета $f."; fi
    done
    rev=$(<"$dir/version")
    [[ $rev =~ ^[a-f0-9]{40}$ ]] || fail 'Неверная версия.'
    # Only hash regular files from our fixed list. A checksum file cannot
    # make the privileged updater read paths outside the package.
    (cd "$dir"
        for f in "${files[@]}"; do
            if ! grep -Fxq -- "$(sha256sum "$f")" SHA256SUMS &&
               ! grep -Fxq -- "$(sha256sum "./$f")" SHA256SUMS; then
                fail "Не совпадает контрольная сумма $f."
            fi
        done
    )
}
snapshot() {
    local dir=$1 f
    mkdir -m 700 "$dir" "$dir/units"
    for f in "${files[@]}"; do cp -p -- "$(location "$f")" "$dir/$f"; done
    (cd "$dir" && sha256sum "${files[@]}" >SHA256SUMS)
    verify "$dir"
}
apply() {
    local dir=$1 f dst mode
    for f in "${files[@]}"; do
        dst=$(location "$f") || return 1
        cmp -s "$dir/$f" "$dst" && continue
        case "$f" in
            units/*) mode=644 ;;
            version) mode=600 ;;
            *) mode=755 ;;
        esac
        install -m "$mode" -- "$dir/$f" "$dst.alpha-next" || return 1
        mv -fT -- "$dst.alpha-next" "$dst" || return 1
    done
    systemctl daemon-reload
}
choose_services() {
    local f svc
    # If a tunnel, routing or unit definition changes the whole dependency
    # graph must be restarted in dependency order.
    for f in alpha network.sh; do
        cmp -s "$target/$f" "$(location "$f")" || return 0
    done
    for f in "${files[@]}"; do
        [[ $f == units/* ]] || continue
        cmp -s "$target/$f" "$(location "$f")" || return 0
    done
    selected=()
    if ! cmp -s "$target/alpha-admin" "$lib/alpha-admin"; then
        for svc in "${services[@]}"; do
            case "$svc" in alpha-agent|alpha-web|alpha-links|alpha-observer|alpha-exit) selected+=("$svc");; esac
        done
    fi
}
finish() {
    local rc=$?
    trap - EXIT
    trap '' HUP INT TERM
    if ! $changing && [[ -f $store/pending && $(<"$store/pending") == "${work##*/}" ]]; then
        echo 'Обновление было прервано. Выполните sudo alphactl rollback.' >&2
        exit 2
    fi
    if $changing; then
        if ! (stop && apply "$before" && start); then
            echo 'Не удалось запустить прежнюю сборку. Проверьте журнал и выполните sudo alphactl rollback.' >&2
            exit 2
        fi
        rm -f -- "$store/pending"
        echo 'Обновление отменено. Вновь работает прежняя версия.' >&2
        rc=1
    fi
    if [[ $work == "$store"/work.?????????? && ! -L $work ]]; then rm -rf --one-file-system -- "$work"; fi
    exit "$rc"
}

if [[ ! -e $store ]]; then mkdir -m 700 -- "$store"; fi
if ! trusted "$store" || [[ $(stat -c %a "$store") != 700 ]]; then fail 'Проверьте каталог версий Alpha.'; fi
if [[ -e $store/pending ]]; then
    [[ $1 == rollback ]] || fail 'Предыдущее обновление прервано. Выполните sudo alphactl rollback.'
    old=$(<"$store/pending")
    [[ $old =~ ^work\.[a-zA-Z0-9]{10}$ ]] || fail 'Проверьте запись о незавершённом обновлении.'
    verify "$store/$old/before"
    stop
    apply "$store/$old/before"
    start
    rm -f "$store/pending"
    if [[ ! -L $store/$old ]]; then rm -rf --one-file-system -- "${store:?}/${old:?}"; fi
    echo 'Возвращена сборка до прерванного обновления.'
    exit 0
fi
case "$1" in
    rollback) target=$store/previous ;;
    update) target=${2:-} ;;
    *) fail 'Выберите update или rollback.' ;;
esac
if [[ -n ${3:-} && ${3} != "$(<"$conf/version")" ]]; then
    fail 'Во время сборки версия на узле изменилась. Проверьте её через sudo alphactl status.'
fi
[[ -d $target ]] || fail 'Не найден пакет для смены версии.'
verify "$target"
if cmp -s "$conf/version" "$target/version"; then echo 'Эта версия уже установлена.'; exit 0; fi
[[ ! -e /run/alpha-network/up.owner && ! -e /run/alpha-network/down.owner ]] || fail 'Дождитесь окончания смены транспорта.'
work=$(mktemp -d "$store/work.XXXXXXXXXX")
before=$work/before
changing=false
trap finish EXIT
trap 'exit 1' HUP INT TERM
snapshot "$before"
choose_services
printf 'Версия %s → %s. Служб к перезапуску — %s.\n' "$(cut -c1-12 "$conf/version")" "$(cut -c1-12 "$target/version")" "${#selected[@]}"
"$target/alpha-admin" check-archive "$conf"
echo "${work##*/}" >"$store/pending.new"
mv -T "$store/pending.new" "$store/pending"
changing=true
stop
"$lib/archive.sh" seal
"$target/alpha-admin" check-archive "$conf"
apply "$target"
start
sleep 1
healthy
cp -al "$before" "$work/candidate"
if [[ -e $store/previous ]]; then mv -T "$store/previous" "$work/retired"; fi
mv -T "$work/candidate" "$store/previous"
rm -f -- "$store/pending"
changing=false
echo "Работает версия $(cut -c1-12 "$conf/version"). Для проверки каскада выполните sudo alphactl doctor."
