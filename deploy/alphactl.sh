#!/usr/bin/env bash
# Local root-only administration. Credentials never appear in argv.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
conf=/etc/alpha-console
lib=/usr/local/lib/alpha-console
fail() { echo "$*" >&2; exit 1; }
((EUID==0)) || fail 'Запустите через sudo.'
case ${1:-status} in
    status|doctor|login|metrics-key|restore|update|rollback|stage-package|unstage-package|apply-prepared|https) ;;
    *)
        exec 7>/run/lock/alpha-console.lock
        if [[ $1 == remove || $1 == reset-access || $1 == update-caddy ]]; then flock -n 7; else flock -sn 7; fi || fail 'Узел уже обновляется.'
        ;;
esac
read -r role pool _ previous _ <"$conf/network"
mapfile -t services <"$conf/services"

terminal() { [[ -t 1 ]] || fail 'Откройте интерактивный терминал SSH.'; }
confirm() {
    local answer
    terminal
    printf '%s Введите «да» для подтверждения. ' "$1"
    IFS= read -r answer </dev/tty
    [[ $answer == да ]] || exit 0
}
panel() {
    [[ -f $conf/domain ]] || fail "На этом узле нет панели."
    local domain
    domain=$(<"$conf/domain")
    if [[ -n $domain ]]; then
        echo "Панель — https://$domain/"
        if [[ $domain == *:* ]]; then echo "Клиенты подключаются по UDP и по HTTPS через ${domain%:*}:443."; fi
    else
        echo 'На компьютере откройте туннель, подставив свой логин и адрес сервера.'
        echo 'ssh -N -L 127.0.0.1:8787:127.0.0.1:8787 user@server'
        echo 'Затем откройте http://127.0.0.1:8787/'
    fi
}

# DynamicUser may expose /var/lib/private/alpha-web via the systemd link.
# Never resolve a caller-controlled path or assume the service has a fixed UID.
access_state() {
    local base=/var/lib public private dir file target owner
    public=$base/alpha-web
    private=$base/private/alpha-web
    [[ ! -L $base && ! -L $base/private && ! -L $private ]] || return 1
    if [[ -e $base/private ]]; then
        [[ -d $base/private && $(stat -c %u:%a "$base/private") == "$EUID:700" ]] || return 1
    fi
    dir=$private
    if [[ -L $public ]]; then
        target=$(readlink -- "$public") || return 1
        [[ $target == private/alpha-web || $target == "$private" ]] || return 1
    elif [[ -e $public ]]; then
        [[ ! -e $private ]] || return 1
        dir=$public
    fi
    if [[ -e $dir ]]; then
        [[ -d $dir && $(stat -c %a "$dir") == 700 ]] || return 1
    fi
    for file in "$dir"/{totp,passkeys}.json "$conf"/{admin,metrics}.token; do
        [[ ! -L $file ]] || return 1
        if [[ -e $file ]]; then
            owner=$EUID
            if [[ $file == "$dir/"* ]]; then owner=$(stat -c %u "$dir") || return 1; fi
            [[ -f $file && $(stat -c %u:%h:%a "$file") =~ ^$owner:1:[46]00$ ]] || return 1
        fi
    done
    printf %s "$dir"
}

start_panel() {
    local -a headers=()
    if [[ -s $conf/domain ]]; then
        headers=(-H "Host: $(<"$conf/domain")" -H 'X-Forwarded-Proto: https')
    fi
    # A broken factor file may have exhausted the service restart limit.
    systemctl reset-failed alpha-web.service 2>/dev/null || :
    systemctl start alpha-web.service &&
        curl -qfs --noproxy '*' --connect-timeout 2 --max-time 5 --retry 5 --retry-delay 1 \
            --retry-connrefused "${headers[@]}" http://127.0.0.1:8787/ >/dev/null &&
        systemctl is-active --quiet alpha-web.service
}

undo_reset() {
    if $starting; then systemctl stop alpha-web.service || return 1; fi
    if $rotating; then
        [[ $(access_state) == "$state" ]] || return 1
        for name in totp.json passkeys.json; do
            [[ -f $work/$name ]] || continue
            [[ ! -e $state/$name ]] || return 1
            chown --reference="$state" "$work/$name" || return 1
            mv -T "$work/$name" "$state/$name" || return 1
        done
        for name in admin.token metrics.token; do
            if [[ -f $work/$name ]]; then
                mv -fT "$work/$name" "$conf/$name" || return 1
            else
                rm -f -- "$conf/$name" || return 1
            fi
        done
    fi
    start_panel
}

finish_reset() {
    local rc=$?
    trap - EXIT
    trap '' HUP INT TERM
    if $stopped; then
        if ! undo_reset; then
            echo "Проверьте alpha-web и файлы в $conf, $state и $work. Сброс не завершён." >&2
            exit 2
        fi
        echo 'Сброс отменён. Панель снова работает с прежними настройками входа.' >&2
        rc=1
    fi
    rm -f -- "$work"/{totp.json,passkeys.json,admin.token,metrics.token}
    rmdir -- "$work"
    exit "$rc"
}

reset_access() (
    [[ ! -L $conf && $(stat -c %u:%a "$conf") == "$EUID:700" ]] || fail 'Проверьте каталог настроек панели.'
    state=$(access_state) || fail 'Проверьте права и ссылки в каталоге данных входа.'
    work=$(mktemp -d "$conf/.access.XXXXXXXXXX")
    declare -A previous_ids=()
    rotating=false
    starting=false
    stopped=true
    trap finish_reset EXIT
    trap 'exit 1' HUP INT TERM
    systemctl stop alpha-web.service || fail 'Не удалось остановить панель.'
    [[ $(access_state) == "$state" ]] || fail 'Данные входа изменились во время остановки.'
    # The two token files are replaced one at a time. Keep both until the
    # panel has bound its listener and accepted a local request.
    for name in admin.token metrics.token; do
        if [[ -f $conf/$name ]]; then
            previous_ids[$name]=$(stat -c %i "$conf/$name")
            cp -p -- "$conf/$name" "$work/"
        fi
    done
    rotating=true
    "$lib/alpha-admin" reset-tokens >/dev/null 2>&1 || fail 'Не удалось сменить ключи доступа.'
    for name in admin.token metrics.token; do
        # alpha-admin uses atomic rename. Both files must be fresh before
        # removing a factor, including when an older binary returned success.
        [[ ! -L $conf/$name && -f $conf/$name &&
           $(stat -c %u:%a:%h:%s "$conf/$name") == "$EUID:600:1:43" &&
           $(stat -c %i "$conf/$name") != "${previous_ids[$name]:-}" ]] ||
            fail 'Проверьте новые ключи доступа.'
    done
    for name in totp.json passkeys.json; do
        if [[ -f $state/$name ]]; then mv -T "$state/$name" "$work/$name"; fi
    done
    starting=true
    start_panel || fail 'Не удалось запустить панель после смены ключей.'
    stopped=false
)

# The panel domain is served by a copy of Caddy that apt does not know of,
# so apt never updates it. The package comes from the repositories of this
# server and apt checks its signature, as during the installation.
caddy_ready() {
    local address domain reply port=443
    address=$(<"$conf/domain")
    domain=${address%:*}
    if [[ $address == *:* ]]; then port=${address##*:}; fi
    reply=$(curl -qfsS --noproxy '*' --resolve "$domain:80:127.0.0.1" --connect-timeout 2 --max-time 5 \
        --retry 8 --retry-delay 1 --retry-connrefused --output /dev/null \
        --write-out '%{http_code} %{redirect_url}' "http://$domain/") || return 1
    [[ $reply == "308 https://$domain/" && -n $(ss -H -lnt "sport = :$port") ]] || return 1
    systemctl is-active --quiet alpha-tls.service
}
finish_caddy() {
    local rc=$?
    trap - EXIT
    trap '' HUP INT TERM
    if $replaced; then
        if ! { mv -fT -- "$lib/caddy.previous" "$lib/caddy" && systemctl restart alpha-tls.service && caddy_ready; }; then
            echo 'Прежняя версия Caddy тоже не отвечает. Проверьте журнал alpha-tls.' >&2
            exit 2
        fi
        echo 'Новая версия Caddy не ответила. Вновь работает прежняя.' >&2
        rc=1
    fi
    rm -f -- "$lib/caddy.next" "$lib/caddy.previous"
    rm -rf --one-file-system -- "$download"
    exit "$rc"
}
update_caddy() (
    download=$(mktemp -d /var/tmp/alpha-caddy.XXXXXXXXXX)
    replaced=false
    trap finish_caddy EXIT
    trap 'exit 1' HUP INT TERM
    apt-get -o Acquire::Retries=3 update
    (cd "$download" && apt-get download caddy && dpkg-deb -x ./caddy_*.deb ./pkg) || fail 'Не удалось загрузить пакет caddy.'
    if cmp -s "$download/pkg/usr/bin/caddy" "$lib/caddy"; then
        echo "В репозиториях сервера нет более новой сборки Caddy. Установлена $("$lib/caddy" version | cut -d' ' -f1)."
        exit 0
    fi
    install -m 755 "$download/pkg/usr/bin/caddy" "$lib/caddy.next"
    "$lib/caddy.next" validate --config "$conf/Caddyfile" --adapter caddyfile >/dev/null 2>&1 ||
        fail 'Новая версия Caddy не принимает настройки сайта. Прежняя продолжает работать.'
    echo "Caddy $("$lib/caddy" version | cut -d' ' -f1) → $("$lib/caddy.next" version | cut -d' ' -f1)"
    cp -p -- "$lib/caddy" "$lib/caddy.previous"
    replaced=true
    mv -fT -- "$lib/caddy.next" "$lib/caddy"
    if ! systemctl restart alpha-tls.service || ! caddy_ready; then exit 1; fi
    replaced=false
    echo 'Панель открывается через новую версию Caddy.'
)

tcp_buffers() {
    local ms='' name direction
    local usage='Укажите RTT от 0,001 до 60000 мс, например sudo alphactl doctor --rtt-ms 40.'
    if (($#)); then
        [[ $# == 2 && $1 == --rtt-ms && $2 =~ ^(0|[1-9][0-9]{0,4})([.,][0-9]{1,3})?$ ]] || fail "$usage"
        ms=${2/,/.}
        LC_ALL=C awk -v ms="$ms" 'BEGIN { exit !(ms > 0 && ms <= 60000) }' || fail "$usage"
    fi
    echo 'Буферы TCP на этом узле в байтах · минимум / начальный размер / максимум автонастройки'
    if [[ -n $ms ]]; then
        echo "Ориентир для одного соединения при RTT ${ms/./,} мс, если окно равно максимуму буфера."
        echo 'Скорость не измерялась. На неё влияют автонастройка, служебные расходы и второй узел.'
    fi
    for name in tcp_rmem tcp_wmem; do
        if [[ $name == tcp_rmem ]]; then direction=приём; else direction=отправка; fi
        printf '  %s · %s · ' "$name" "$direction"
        LC_ALL=C awk -v ms="$ms" '
            END {
                if (NR != 1 || NF != 3) exit 1
                for (i = 1; i <= 3; i++)
                    if ($i !~ /^[0-9]+$/ || length($i) > 10 || $i < 1 || $i > 2147483647) exit 1
                printf "%s / %s / %s", $1, $2, $3
                if (ms == "") exit
                if ($1 > $2 || $2 > $3) { printf " · расчёт недоступен"; exit }
                # RFC 7323 §2.3 limits the advertised window to 16 bits shifted by 14.
                limit = 65535 * 16384
                bytes = $3 < limit ? $3 : limit
                rate = bytes * 8 / (ms * 1000)
                value = sprintf("%.2f", rate)
                sub(/[.]/, ",", value)
                printf " · %s Мбит/с", rate < 0.01 ? "< 0,01" : value
                if ($3 > limit) printf " (предел окна TCP)"
            }' 2>/dev/null <"/proc/sys/net/ipv4/$name" || printf 'нет данных'
        printf '\n'
    done
}

routes() (
    local source=$1 dir
    [[ $role == entry ]] || fail "Прямые маршруты настраивают на входе в каскад."
    exec 8>/run/lock/alpha-routes.lock
    flock -n 8 || fail "Обновление маршрутов уже идёт."
    dir=$(mktemp -d "$conf/.routes.XXXXXXXXXX")
    trap 'rm -f -- "$dir/ripe" "$dir/new" "$dir/check"; rmdir "$dir"' EXIT
    case "$source" in
        off) "$lib/alpha-admin" prefixes --empty >"$dir/new" ;;
        ru)
            curl -fSsL --proto '=https' --max-time 120 --retry 2 --max-filesize 33554432 \
                https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-latest -o "$dir/ripe"
            "$lib/alpha-admin" prefixes <"$dir/ripe" >"$dir/new"
            ;;
        *) [[ -f $source ]] || fail "Укажите путь к списку CIDR, ru или off."
            "$lib/alpha-admin" prefixes <"$source" >"$dir/new"
            ;;
    esac
    {
        echo 'flush set inet pa_console direct4'
        echo 'flush set inet pa_console direct6'
        echo 'table inet pa_console {'
        cat "$dir/new"
        echo '}'
    } >"$dir/check"
    nft --check --file "$dir/check"
    # One kernel transaction for both families. If it fails the files
    # and running sets stay untouched. No restart of any tunnel.
    nft --file "$dir/check"
    mv -f "$dir/new" "$conf/direct.nft"
    echo 'Прямые маршруты обновлены.'
)
backup() {
    "$lib/archive.sh" seal
}
ticket() {
    case "$1" in
        "") file=$conf/next.invite ;;
        reserve) file=$conf/reserve/next.invite ;;
        *) fail 'Для резервного выхода укажите reserve.' ;;
    esac
}
case "${1:-status}" in
    status)
        echo "Protocol Alpha · $role · $pool · $(cut -c1-12 "$conf/version")"
        for item in "${services[@]}"; do
            printf '%-28s ' "$item"
            systemctl is-active "$item.service" || :
        done
        if [[ -e /run/alpha-network/exit ]]; then echo "Текущий маршрут — $(</run/alpha-network/exit)"; fi
        if ((previous)); then
            if ping -q -I pa-up -c 2 -W 2 "10.253.$previous.1" >/dev/null; then
                echo 'Предыдущий узел отвечает через Alpha.'
            else
                echo 'Предыдущий узел пока не отвечает через Alpha.'
            fi
        fi
        if [[ -e $conf/domain ]]; then panel; fi
        ;;
    speedtest)
        (( $# <= 2 )) || [[ $2 == chain && $# == 3 && $3 =~ ^[1-8]$ ]] ||
            fail 'Укажите номер участка от 1 до 8, primary, reserve, allow или chain с числом участков от 1 до 8.'
        case "${2:-primary}" in
            chain)
                [[ $role == entry && -s $conf/pa-down.toml ]] || fail 'Проверить весь каскад можно только на входе.'
                "$lib/alpha-admin" speedtest --chain "${@:3}" ||
                    fail 'Проверьте длину каскада, связь и версии узлов. На промежуточных серверах нужно управление, на выходе без управления выполните sudo alphactl speedtest allow. Между замерами нужна минута.'
                ;;
            allow)
                ((previous > 0)) || fail 'У этого узла нет предыдущего соседа.'
                # Publish one boot-relative timestamp for the unprivileged observer.
                read -r uptime _ </proc/uptime
                [[ $uptime =~ ^[0-9]+\.[0-9]{2}$ ]] || fail 'Не удалось узнать время работы узла.'
                grant=$(mktemp /run/.alpha-speedtest.XXXXXXXXXX)
                trap 'rm -f -- "$grant"' EXIT
                printf '%s\n' "$uptime" >"$grant"
                chmod 0644 "$grant"
                mv -fT -- "$grant" /run/alpha-speedtest.allow
                trap - EXIT
                echo 'Предыдущий узел может начать замер в течение двух минут.'
                ;;
            primary|reserve|[1-8])
                flags=()
                if [[ ${2:-} == reserve ]]; then
                    [[ -s $conf/reserve/pa-down.toml ]] || fail 'Резервный выход не настроен.'
                    flags+=(--reserve)
                else
                    [[ -s $conf/pa-down.toml ]] || fail 'К этому узлу не подключён следующий сервер.'
                    if [[ ${2:-} =~ ^[1-8]$ ]]; then
                        [[ $role == entry ]] || fail 'Выбрать номер участка можно только на входе.'
                        flags+=(--segment "$2")
                    fi
                fi
                "$lib/alpha-admin" speedtest "${flags[@]}" ||
                    fail 'Проверьте связь и версию узлов. На соседнем узле без управления выполните sudo alphactl speedtest allow. Между замерами нужна минута.'
                ;;
            *) fail 'Укажите номер участка от 1 до 8, primary, reserve, chain или allow.' ;;
        esac
        ;;
    doctor)
        tcp_buffers "${@:2}"
        for item in "${services[@]}"; do
            systemctl is-active --quiet "$item.service" || fail "Не работает служба $item."
        done
        "$lib/alpha-admin" doctor
        ;;
    exit)
        case "${2:-}" in primary|reserve|auto) ;; *) fail "Укажите primary, reserve или auto." ;; esac
        "$lib/alpha-admin" choose-exit "$2"
        echo "Режим $2. Прямые сети по-прежнему выходят здесь."
        ;;
    transport)
        case "${2:-}" in tcp|udp) ;; *) fail "Укажите tcp или udp." ;; esac
        [[ -s $conf/pa-down.toml ]] || fail 'К этому узлу не подключён следующий сервер.'
        if ! systemctl start "alpha-transport@down-$2.service"; then
            fail 'Переключить транспорт не удалось. Проверьте командой sudo alphactl doctor.'
        fi
        echo "Транспорт до следующего узла — ${2^^}."
        ;;
    affinity)
        case "$role" in
            entry) incoming=pa-users ;;
            relay) incoming=pa-up ;;
            *) fail 'Настройка доступна на входе и промежуточных узлах каскада.' ;;
        esac
        (( $# <= 2 )) || fail 'Укажите on, off или status.'
        flag=$conf/relay-affinity
        [[ ! -L $flag && ( ! -e $flag || ( -f $flag && ! -s $flag ) ) ]] || fail "Проверьте файл $flag."
        case "${2-status}" in
            on) touch "$flag" ;;
            off) rm -f -- "$flag" ;;
            status) ;;
            *) fail 'Укажите on, off или status.' ;;
        esac
        if [[ -f $flag ]]; then
            echo 'При следующем запуске службы попробуют занять разные ядра.'
        else
            echo 'При следующем запуске ядра выберет Linux.'
        fi
        for dev in "$incoming" pa-down; do
            cpus=
            pid=$(systemctl show -p MainPID --value "alpha-managed@$dev.service") || pid=
            if [[ $pid =~ ^[1-9][0-9]*$ ]]; then
                cpus=$(awk '$1 == "Cpus_allowed_list:" {print $2}' "/proc/$pid/status" 2>/dev/null) || cpus=
            fi
            echo "$dev · разрешённые CPU сейчас · ${cpus:-нет данных}"
        done
        ;;
    probe)
        exec 8>/run/lock/alpha-probe.lock
        flock -n 8 || fail "Проверку уже настраивают."
        host=${3:-api64.ipify.org}
        case "${2:-}" in
            off) printf "off\n" >"$conf/probe.new" ;;
            v4|v6|both)
                [[ ${#host} -le 253 && $host =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$ ]] || fail "Укажите домен сервиса без пути и порта."
                printf "%s %s\n" "$2" "$host" >"$conf/probe.new"
                ;;
            *) fail "Укажите v4, v6, both или off. Без домена запросы пойдут к api64.ipify.org." ;;
        esac
        mv -f "$conf/probe.new" "$conf/probe"
        systemctl restart alpha-observer.service
        ;;
    login)
        terminal
        panel
        printf 'Ключ входа\n%s\n' "$(<"$conf/admin.token")"
        ;;
    metrics-key)
        terminal
        [[ -e $conf/metrics.token ]] || fail "На этом узле нет метрик."
        printf 'Ключ Prometheus для /metrics\n%s\n' "$(<"$conf/metrics.token")"
        ;;
    reset-access)
        [[ $# == 1 ]] || fail 'Команда reset-access не принимает параметры.'
        [[ ! -L $conf/domain && -f $conf/domain ]] || fail 'На этом узле нет панели.'
        confirm 'Все сеансы завершатся. Панель удалит настройки одноразовых кодов и ключи доступа, заменит ключ администратора и ключ метрик.'
        reset_access
        echo 'Получите новые ключи через sudo alphactl login и sudo alphactl metrics-key. Заново настройте защиту входа.'
        ;;
    reset-tokens)
        [[ -e $conf/domain ]] || fail "На этом узле нет панели."
        confirm 'Все сеансы завершатся. Ключ администратора и ключ метрик изменятся. Ключи доступа устройств и одноразовые коды продолжат действовать. Если ключ администратора узнал посторонний, откажитесь и выполните sudo alphactl reset-access.'
        "$lib/alpha-admin" reset-tokens
        systemctl restart alpha-web.service
        echo 'Получите новые ключи через sudo alphactl login и sudo alphactl metrics-key.'
        ;;
    invite)
        terminal
        ticket "${2:-}"
        [[ -s $file ]] || fail 'Приглашения нет или копия уже удалена.'
        echo 'Скопируйте строку целиком. Она содержит закрытый ключ следующего узла.'
        cat "$file"
        echo
        echo "Когда узел подключится, удалите эту копию командой sudo alphactl forget-invite ${2:-}."
        ;;
    forget-invite)
        confirm "Копия приглашения будет удалена. Действующее соединение сохранится."
        ticket "${2:-}"
        if [[ -z ${2:-} ]]; then rm -f /run/alpha-links/available; fi
        rm -f "$file"
        ;;
    routes) routes "${2:-}" ;;
    stage-package)
        [[ $# == 2 && $2 == /* ]] || fail 'Укажите полный путь к доверенному локальному пакету.'
        confirm 'При проверке программа из пакета запустится с правами root. Прежняя подготовка будет отменена. Доверяете пакету и разрешаете установить его один раз на этом узле?'
        exec "$lib/upgrade.sh" "$@"
        ;;
    unstage-package)
        [[ $# == 1 ]] || fail 'Команда unstage-package не принимает параметры.'
        exec "$lib/upgrade.sh" "$@"
        ;;
    update|rollback|apply-prepared)
        if [[ $1 == update && $# == 2 && $2 =~ ^[a-f0-9]{40}$ ]]; then
            [[ -x $lib/install.sh ]] || fail 'Для этой установки используйте deploy/install.sh с полным SHA и параметром --update.'
            if [[ $(<"$conf/version") == "$2" ]]; then echo 'Эта версия уже установлена.'; exit 0; fi
            confirm "Собрать и установить коммит $2 с GitHub? Будут выполнены код сборки и программы из этого коммита. При обновлении туннеля связь ненадолго прервётся."
            systemd-run --quiet --wait --pipe --collect --unit=alpha-build "$lib/install.sh" "$2" --update
            exit
        fi
        [[ ( $1 == rollback && $# == 1 ) || ( $1 == update && $# == 2 && $2 == /* ) ||
           ( $1 == apply-prepared && $# == 2 && $2 =~ ^[0-9a-f]{64}$ ) ]] ||
            fail 'Укажите полный SHA, путь к пакету, идентификатор для apply-prepared или выполните rollback без параметров.'
        confirm 'Сохранить копию и сменить версию Alpha? При обновлении туннеля связь ненадолго прервётся.'
        systemd-run --quiet --wait --pipe --collect --unit=alpha-upgrade "$lib/upgrade.sh" "$@"
        ;;
    update-caddy)
        [[ $# == 1 ]] || fail 'Команда update-caddy не принимает параметры.'
        [[ -s $conf/domain && -x $lib/caddy ]] || fail 'На этом узле нет панели со своим доменом.'
        confirm 'Загрузить Caddy из репозиториев apt и перезапустить HTTPS панели? Туннели продолжат работать.'
        update_caddy
        ;;
    https)
        [[ -e $conf/domain ]] || fail 'На этом узле нет панели.'
        address=$(<"$conf/domain")
        [[ -n $address ]] || fail 'Для HTTPS нужен домен. Панель этого узла открывается через SSH.'
        case "${2:-}" in
            '')
                (($#<2)) || fail 'Укажите on или off.'
                if [[ $address == *:* ]]; then
                    echo "HTTPS для клиентов включён на порту 443. Панель — https://$address/"
                else
                    echo "HTTPS для клиентов выключен. Порт 443 занимает панель. Включить — sudo alphactl https on"
                fi
                ;;
            on)
                port=${3:-8443}
                [[ $# -le 3 && $port =~ ^[1-9][0-9]{3,4}$ && $port -ge 1024 && $port -lt 65536 ]] || fail 'Выберите порт панели от 1024 до 65535.'
                [[ $address != *":$port" ]] || fail "HTTPS уже включён, панель открывается на порту $port."
                confirm "Порт 443 займёт VPN, панель переедет на https://${address%:*}:$port/. Сначала откройте TCP $port в правилах хостинга. Соединения клиентов ненадолго прервутся. Выданные профили продолжат работать по UDP."
                systemd-run --quiet --wait --pipe --collect --unit=alpha-restore "$lib/restore.sh" --https "$port"
                echo "HTTPS включён. Панель — https://${address%:*}:$port/"
                echo 'Чтобы клиент мог подключаться по HTTPS, выдайте ему новый профиль.'
                ;;
            off)
                [[ $# == 2 ]] || fail 'Команда https off не принимает другие параметры.'
                [[ $address == *:* ]] || fail 'HTTPS для клиентов уже выключен.'
                confirm "Панель вернётся на https://${address%:*}/. Соединения клиентов ненадолго прервутся. Профили с HTTPS продолжат работать по UDP, клиенты в режиме «только HTTPS» отключатся."
                systemd-run --quiet --wait --pipe --collect --unit=alpha-restore "$lib/restore.sh" --https off
                echo "HTTPS выключен. Панель — https://${address%:*}/"
                ;;
            *) fail 'Укажите on или off.' ;;
        esac
        ;;
    restore)
        [[ ${2:-} == /* && $# -le 3 ]] || fail 'Укажите полный путь к архиву и при необходимости путь к ключу.'
        confirm 'На время восстановления соединения прервутся. Доступ получат все клиенты, активные на дату копии, даже если их позже отключили. Ключи входа и метрик изменятся.'
        systemd-run --quiet --wait --pipe --collect --unit=alpha-restore "$lib/restore.sh" "$2" "${3:-}"
        ;;
    verify)
        [[ -n ${2:-} ]] || fail 'Укажите полный путь к архиву.'
        "$lib/archive.sh" verify "$2" "${3:-}"
        ;;
    backup-recipient) "$lib/archive.sh" recipient "${2:-}" ;;
    backup) backup ;;
    remove)
        [[ ! -e /var/lib/alpha-releases/pending ]] || fail 'Прервано обновление. Выполните sudo alphactl rollback.'
        for f in /var/lib/{,private/}alpha-web/{totp,passkeys}.json; do
            if [[ -e $f || -L $f ]]; then
                echo "Данные входа в панель останутся в ${f%/*}. Перед новой установкой их нужно перенести в закрытое место." >&2
                break
            fi
        done
        confirm "Остановить и удалить управляемые службы и конфигурацию этого узла? Резервная копия останется в /var/backups."
        backup
        for ((i=${#services[@]}-1;i>=0;i--)); do systemctl disable --now "${services[i]}.service"; done
        # An interrupted `https off` may have left this one out of the list.
        if [[ -e /etc/systemd/system/alpha-certificate.service ]]; then systemctl disable --now alpha-certificate.service; fi
        rm -f /etc/systemd/system/alpha-{agent,web,tls,certificate,network,managed@,observer,echo,links,transport@,exit}.service
        systemctl daemon-reload
        if [[ -e $conf/domain ]]; then groupdel alpha-console; fi
        rm -rf --one-file-system "$conf" "$lib" /var/lib/alpha-certificate
        if [[ -d /var/lib/alpha-releases && ! -L /var/lib/alpha-releases && -f /var/lib/alpha-releases/previous/SHA256SUMS ]]; then
            rm -rf --one-file-system -- /var/lib/alpha-releases/previous
        fi
        rm -f /usr/local/sbin/alphactl
        echo "Управляемые службы удалены."
        ;;
    *) fail 'Команды — status, doctor, speedtest, exit, transport, affinity, probe, login, metrics-key, reset-tokens, reset-access, invite, forget-invite, routes, backup, verify, restore, https, stage-package, unstage-package, apply-prepared, update, update-caddy, rollback, backup-recipient, remove.' ;;
esac
