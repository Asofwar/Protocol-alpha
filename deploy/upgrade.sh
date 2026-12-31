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

# alpha-web-state-guard: 1
# Check only the existence of local credentials. They belong to DynamicUser
# and must never be read by, copied to or restored from a software package.
web_compatible() {
    local dir=$1 service=$2 phase=${3:-} state kind caps field
    local -a required=()
    for kind in totp passkeys; do
        for state in /var/lib/alpha-web /var/lib/private/alpha-web; do
            if [[ -e $state/$kind.json || -L $state/$kind.json ]]; then
                if [[ $phase == fresh ]]; then
                    fail "Сохранились данные входа прежней панели. Проверьте $state/$kind.json перед установкой."
                fi
                required+=("$kind-v1")
                break
            fi
        done
    done
    # Legacy binaries do not know this subcommand. They can still run if
    # there is no second factor and the whole package predates the guard.
    if ! caps=$("$dir/alpha-admin" web-capabilities 2>/dev/null); then caps=; fi
    if [[ -z $caps && ${#required[@]} == 0 && $phase != fresh ]] &&
        ! grep -Fxq '# alpha-web-state-guard: 1' "$dir/upgrade.sh"; then
        return 0
    fi
    if [[ -z $caps ]] || ! grep -Fxq '# alpha-web-state-guard: 1' "$dir/upgrade.sh"; then
        fail 'Сборка не поддерживает защиту входа в панель. Выберите совместимый пакет.'
    fi
    for kind in "${required[@]}"; do
        grep -Fxq "$kind" <<<"$caps" || fail "Сборка не поддерживает способ входа в панель ($kind)."
    done
    for field in DynamicUser=yes StateDirectory=alpha-web StateDirectoryMode=0700; do
        [[ $(grep -E "^[[:space:]]*${field%%=*}[[:space:]]*=" "$service") == "$field" ]] ||
            fail 'Проверьте службу панели. Сборка должна сохранять закрытый каталог данных входа.'
    done
}

# The caller already owns the node lock during setup, migration or restore.
if [[ ${1:-} == check-web ]]; then
    package=$(cd "$(dirname "$0")" && pwd -P)
    if [[ $package == "$lib" ]]; then
        web_compatible "$lib" "$units/alpha-web.service"
    else
        web_compatible "$package" "$package/units/alpha-web.service" fresh
    fi
    exit 0
fi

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
trusted_path() {
    local f=$1
    [[ $f == /* && $(realpath -e -- "$f") == "$f" ]] || fail 'Укажите полный путь без ссылок.'
    while [[ $f != / ]]; do
        trusted "$f" || fail "Проверьте права на $f. Каталог пакета должен принадлежать root."
        f=$(dirname "$f")
    done
}
verify() {
    # Never execute a build from an unprivileged account's writable tree.
    local dir=$1 f
    trusted_path "$dir"
    trusted "$dir/units" || fail 'Проверьте каталог со службами.'
    for f in "${files[@]}" SHA256SUMS; do
        if [[ ! -f $dir/$f ]] || ! trusted "$dir/$f"; then fail "Проверьте файл пакета $f."; fi
    done
    if [[ -n ${2:-} ]]; then
        mkdir -m 700 "$2" "$2/units"
        for f in "${files[@]}" SHA256SUMS; do cp -p -- "$dir/$f" "$2/$f"; done
        dir=$2
    fi
    # Exactly the same two encodings the release reader accepts.
    if [[ $(stat -c %s "$dir/version") -gt 41 ]] || ! head -n 1 "$dir/version" | LC_ALL=C grep -axEq '[0-9a-f]{40}'; then
        fail 'Неверная версия.'
    fi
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
    # Only keep checksums of the fixed list, before running any program.
    if [[ -n ${2:-} ]]; then (cd "$dir" && sha256sum "${files[@]}" >SHA256SUMS); fi
    web_compatible "$dir" "$dir/units/alpha-web.service"
    if with_certificate && ! "$dir/alpha-admin" certificate --unit >/dev/null 2>&1; then
        fail 'В этой версии нет HTTPS для клиентов. Сначала выключите его командой sudo alphactl https off.'
    fi
}
snapshot() {
    local dir=$1 f src
    for f in "$lib" "$conf" "$units" "$(dirname "$(location alphactl.sh)")"; do trusted_path "$f"; done
    mkdir -m 700 "$dir" "$dir/units"
    for f in "${files[@]}"; do
        src=$(location "$f")
        if [[ ! -f $src ]] || ! trusted "$src"; then fail "Проверьте установленный файл $f."; fi
        cp -p -- "$src" "$dir/$f"
    done
    (cd "$dir" && sha256sum "${files[@]}" >SHA256SUMS)
    verify "$dir"
}
apply() {
    local dir=$1 f dst mode
    # Enrollment may have completed after preflight but before the web stop.
    web_compatible "$dir" "$dir/units/alpha-web.service"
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
    if with_certificate; then certificate_unit "$lib/alpha-admin" || return 1; fi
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
    if with_certificate; then
        "$target/alpha-admin" certificate --unit | cmp -s - "$unit" || return 0
    fi
    selected=()
    if ! cmp -s "$target/alpha-admin" "$lib/alpha-admin"; then
        for svc in "${services[@]}"; do
            case "$svc" in alpha-certificate|alpha-agent|alpha-web|alpha-links|alpha-observer|alpha-exit) selected+=("$svc");; esac
        done
    fi
}
# The approval belongs to this node and this exact copy. Never retain a
# user-supplied path, copy a registry or reuse an ID after a failed update.
prepared=$store/prepared
retire_prepared() {
    if [[ -e $prepared || -L $prepared ]]; then
        if [[ ! -d $prepared ]] || ! trusted "$prepared"; then fail 'Проверьте каталог подготовленного пакета.'; fi
        mv -T -- "$prepared" "$work/prepared"
    fi
}
stage_package() {
    local dir=$work/new id base rev digest
    [[ $# == 1 && $1 == /* && -d $1 ]] || fail 'Укажите полный путь к доверенному локальному пакету.'
    snapshot "$before"
    base=$(<"$before/version")
    verify "$1" "$dir"
    rev=$(<"$dir/version")
    [[ $base != "$rev" ]] || fail 'Эта версия уже установлена.'
    digest=$(sha256sum <"$dir/SHA256SUMS")
    "$dir/alpha-admin" check-archive "$conf"
    id=$(od -An -v -N32 -tx1 /dev/urandom | tr -d ' \n')
    [[ $id =~ ^[0-9a-f]{64}$ ]] || fail 'Не удалось создать идентификатор пакета.'
    printf '%s %s %s %s\n' "$id" "$base" "$rev" "${digest%% *}" >"$dir/metadata"
    retire_prepared
    mv -T -- "$dir" "$prepared"
    printf 'Подготовлен пакет %s. Идентификатор %s\n' "$rev" "$id"
}
# A receipt describes only the last claimed approval. Never let reporting
# errors abort a running transaction or its rollback.
record_update() {
    local stamp tmp
    [[ -n $approval ]] || return 0
    if stamp=$(date +%s) && [[ $stamp =~ ^[0-9]{10}$ ]] &&
        tmp=$(mktemp "$work/last-update.XXXXXXXXXX") &&
        printf '%s %s %s\n' "$approval" "$stamp" "$1" >"$tmp"; then
        mv -fT -- "$tmp" "$store/last-update" || :
    fi
}
claim_prepared() {
    local metadata=$prepared/metadata id base
    [[ $# == 1 && $1 =~ ^[0-9a-f]{64}$ ]] || fail 'Укажите полный идентификатор подготовленного пакета.'
    if [[ ! -d $prepared || ! -f $metadata ]] || ! trusted "$prepared" || ! trusted "$metadata" ||
        [[ $(stat -c %a "$prepared") != 700 || $(stat -c %a:%s "$metadata") != 600:212 ]]; then
        fail 'Нет доступного подготовленного пакета.'
    fi
    if ! read -r id base approved_rev approved_digest <"$metadata" ||
        [[ $id != "$1" || ! $base =~ ^[0-9a-f]{40}$ || ! $approved_rev =~ ^[0-9a-f]{40}$ || ! $approved_digest =~ ^[0-9a-f]{64}$ ]] ||
        ! printf '%s %s %s %s\n' "$id" "$base" "$approved_rev" "$approved_digest" | cmp -s - "$metadata"; then
        fail 'Подготовленный пакет изменился. Проверьте идентификатор.'
    fi
    retire_prepared
    target=$work/prepared
    [[ -d $target ]] || fail 'Нет доступного подготовленного пакета.'
    approval="$id $base $approved_rev"
    record_update started
    [[ $base == "$(<"$conf/version")" && $base != "$approved_rev" ]] || fail 'Версия на узле изменилась. Подготовьте пакет заново.'
}
verify_prepared() {
    if [[ ! -f $target/SHA256SUMS ]] || ! trusted "$target/SHA256SUMS" ||
        [[ $(sha256sum <"$target/SHA256SUMS") != "$approved_digest  -" ]]; then
        fail 'Манифест подготовленного пакета изменился.'
    fi
    verify "$target"
    [[ $approved_rev == "$(<"$target/version")" ]] || fail 'Версия подготовленного пакета изменилась.'
}

finish() {
    local rc=$?
    trap - EXIT
    trap '' HUP INT TERM
    if ! $changing && [[ -f $store/pending && $(<"$store/pending") == "${work##*/}" ]]; then
        record_update recovery
        echo 'Обновление было прервано. Выполните sudo alphactl rollback.' >&2
        exit 2
    fi
    if $changing; then
        if ! (web_compatible "$before" "$before/units/alpha-web.service" && stop && apply "$before" && start) ||
            ! rm -f -- "$store/pending"; then
            record_update recovery
            echo 'Не удалось запустить прежнюю сборку. Проверьте журнал и выполните sudo alphactl rollback.' >&2
            exit 2
        fi
        record_update rolled_back
        echo 'Обновление отменено. Вновь работает прежняя версия.' >&2
        rc=1
    else
        record_update "$outcome"
    fi
    if [[ $work == "$store"/work.?????????? && ! -L $work ]]; then rm -rf --one-file-system -- "$work"; fi
    exit "$rc"
}

if [[ ! -e $store ]]; then mkdir -m 700 -- "$store"; fi
trusted_path "$store"
if [[ ! -d $store ]] || [[ $(stat -c %a "$store") != 700 ]]; then fail 'Проверьте каталог версий Alpha.'; fi
if [[ -e $store/pending || -L $store/pending ]]; then
    if [[ ! -f $store/pending ]] || ! trusted "$store/pending"; then fail 'Проверьте запись о незавершённом обновлении.'; fi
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
work=$(mktemp -d "$store/work.XXXXXXXXXX")
before=$work/before
changing=false
approval=
outcome=rejected
trap finish EXIT
trap 'exit 1' HUP INT TERM
case "$1" in
    stage-package) shift; stage_package "$@"; exit 0 ;;
    unstage-package)
        [[ $# == 1 ]] || fail 'Команда unstage-package не принимает параметры.'
        if [[ -e $prepared || -L $prepared ]]; then
            retire_prepared
            echo 'Подготовка пакета отменена.'
        else
            echo 'Подготовленных пакетов нет.'
        fi
        exit 0
        ;;
    apply-prepared) claim_prepared "${@:2}" ;;
    rollback) target=$store/previous ;;
    update)
        target=${2:-}
        [[ $target != "$prepared" ]] || fail 'Для подготовленного пакета используйте apply-prepared.'
        ;;
    *) fail 'Неизвестная команда обновления.' ;;
esac
if [[ -n ${3:-} && ${3} != "$(<"$conf/version")" ]]; then
    fail 'Во время сборки версия на узле изменилась. Проверьте её через sudo alphactl status.'
fi
[[ -d $target ]] || fail 'Не найден пакет для смены версии.'
if [[ $1 == apply-prepared ]]; then verify_prepared; else verify "$target"; fi
if cmp -s "$conf/version" "$target/version"; then echo 'Эта версия уже установлена.'; exit 0; fi
[[ ! -e /run/alpha-network/up.owner && ! -e /run/alpha-network/down.owner ]] || fail 'Дождитесь окончания смены транспорта.'
snapshot "$before"
choose_services
printf 'Версия %s → %s. Служб к перезапуску — %s.\n' "$(cut -c1-12 "$conf/version")" "$(cut -c1-12 "$target/version")" "${#selected[@]}"
"$target/alpha-admin" check-archive "$conf"
retire_prepared
echo "${work##*/}" >"$store/pending.new"
mv -T "$store/pending.new" "$store/pending"
changing=true
stop
"$lib/archive.sh" seal
if [[ $1 == apply-prepared ]]; then verify_prepared; fi
"$target/alpha-admin" check-archive "$conf"
apply "$target"
start
sleep 1
healthy
cp -al "$before" "$work/candidate"
if [[ -e $store/previous ]]; then mv -T "$store/previous" "$work/retired"; fi
mv -T "$work/candidate" "$store/previous"
rm -f -- "$store/pending"
changing=false outcome=installed
echo "Работает версия $(cut -c1-12 "$conf/version"). Для проверки каскада выполните sudo alphactl doctor."
