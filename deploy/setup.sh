#!/usr/bin/env bash
# Provision a clean VPS from the verified local bundle.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
bundle=$(cd "$(dirname "$0")" && pwd -P)
lib=/usr/local/lib/alpha-console
ctl=/usr/local/sbin/alphactl
conf=/etc/alpha-console
units=/etc/systemd/system
role=
domain=
# With a port other than 443 the panel leaves 443 to the tunnel over HTTPS.
panel_port=8443
endpoint=
next=
reserve=
pool=10.84.0.0/24
dns=1.1.1.1
link=https
invite=
managed=no
join=
code_file=
direct=
archive=
identity=
copy=
interactive=false
services=(alpha-network)
installed=()
made_group=false
started=false
temp=
recovery=
fail() { echo "$*" >&2; exit 1; }

ask() {
    local prompt=$1 default=$2 reply
    printf '%s [%s] ' "$prompt" "$default" >/dev/tty
    IFS= read -r reply </dev/tty
    printf '%s' "${reply:-$default}"
}

# The panel's address in the settings: the domain and a port other than 443.
address() {
    if [[ -n $domain && $panel_port != 443 ]]; then echo "$domain:$panel_port"; else echo "$domain"; fi
}

dialog() {
    interactive=true
    cat >/dev/tty <<'MENU'

Protocol Alpha
  1  Сервер. Клиенты выходят в интернет здесь.
  2  Вход в каскад. Здесь выдают профили и выбирают маршруты.
  3  Промежуточный узел. Пересылает трафик следующему серверу.
  4  Выход из каскада. Выпускает трафик в интернет.

MENU
    case "$(ask 'Режим' 1)" in
        1) role=server ;;
        2) role=entry ;;
        3) role=relay ;;
        4) role='exit' ;;
        *) fail "Выберите режим от 1 до 4." ;;
    esac
    if [[ $role == server || $role == entry ]]; then
        endpoint=$(ask "Внешний IP и порт для клиентов, например 203.0.113.5:51830 или [2001:db8::5]:51830" "")
        pool=$(ask 'Свободная частная подсеть /24' "$pool")
        dns=$(ask 'Публичный DNS для профилей' "$dns")
        domain=$(ask 'Домен панели без https://. Оставьте пустым для входа через SSH' "")
        domain=${domain,,}
        if [[ -n $domain ]]; then
            echo 'Если панель откроется на своём порту, клиенты смогут подключаться и по HTTPS через порт 443. Это нужно в сетях, где режут UDP.' >/dev/tty
            panel_port=$(ask 'Порт панели. Укажите 443, если HTTPS для клиентов не нужен' "$panel_port")
        fi
        if [[ $role == entry ]]; then
            echo "Прямой выход через этот сервер для отдельных сетей IPv4 и IPv6" >/dev/tty
            case "$(ask '1 — выключить, 2 — сети RU по данным RIPE, 3 — файл со списком CIDR' 1)" in
                1) ;;
                2) direct=ru ;;
                3) direct=$(ask 'Полный путь к файлу' ''); [[ -n $direct ]] || fail 'Укажите путь к файлу.' ;;
                *) fail "Выберите вариант от 1 до 3." ;;
            esac
        fi
    else
        echo "Вставьте приглашение с предыдущего узла и нажмите Enter. Ввод скрыт." >/dev/tty
        IFS= read -rs invite </dev/tty
        echo >/dev/tty
    fi
    if [[ $role == entry || $role == relay ]]; then
        next=$(ask 'Адрес этого узла для следующего сервера, например [2001:db8::5]:9443' "")
        link=$(ask 'Транспорт между серверами, https (HTTP/2 поверх TCP) или udp' https)
    fi
    if [[ $role == entry ]]; then
        reserve=$(ask 'Адрес входа с отдельным портом для резервного выхода. Если резерв не нужен, нажмите Enter' "")
    fi
    echo "Режим $role. Будет включена пересылка IP и добавлены отдельные правила nftables." >/dev/tty
    if [[ -n $domain ]]; then echo "Панель откроется на https://$(address)/. Снаружи должны быть доступны TCP $(printf '%s\n' 80 443 "$panel_port" | sort -nu | paste -sd ' ')." >/dev/tty; fi
    case "$(ask 'Установить? [да/нет]' да)" in да|y|yes) ;; *) exit 0 ;; esac
}

options() {
    if (($#==0)); then dialog; return; fi
    if [[ $1 == --restore ]]; then
        [[ ${2:-} == /* && ( $# == 2 || ( $# == 4 && $3 == --identity && $4 == /* ) ) ]] ||
            fail 'Укажите --restore /путь/к/архиву и при необходимости --identity /путь/к/ключу.'
        archive=$2
        identity=${4:-}
        return
    fi
    while (($#)); do
        (($#>=2)) || fail "Нужно значение параметра $1."
        case "$1" in
            --role) role=$2 ;;
            --endpoint) endpoint=$2 ;;
            --pool) pool=$2 ;;
            --dns) dns=$2 ;;
            --domain) domain=${2,,} ;;
            --panel-port) panel_port=$2 ;;
            --reserve) reserve=$2 ;;
            --next) next=$2 ;;
            --link) link=$2 ;;
            --direct) direct=$2 ;;
            --managed) managed=$2 ;;
            --join) join=$2 ;;
            --code-file) code_file=$2 ;;
            --invite-file)
                [[ -f $2 && ! -L $2 && $(stat -c %s "$2") -le 4002 && $(stat -c %a "$2") =~ ^[46]00$ ]] || fail "Закройте доступ к приглашению командой chmod 600."
                invite=$(<"$2")
                ;;
            *) fail "Неизвестный параметр $1." ;;
        esac
        shift 2
    done
}

redeem() {
    local origin code
    if [[ $join =~ ^127\.0\.0\.1:([1-9][0-9]{0,4})$ && ${BASH_REMATCH[1]} -lt 65536 ]]; then
        origin="http://$join"
    elif [[ ${#join} -le 259 && $join =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}(:[1-9][0-9]{3,4})?$ ]]; then
        origin="https://$join"
    else
        fail "Укажите домен панели или порт локального SSH-туннеля на 127.0.0.1."
    fi
    if [[ -n $code_file ]]; then
        [[ -f $code_file && ! -L $code_file && $(stat -c %s "$code_file") -le 44 && $(stat -c %a "$code_file") =~ ^[46]00$ ]] || fail "Укажите файл с кодом и правами 600."
        code=$(<"$code_file")
    else
        printf 'Введите одноразовый код из раздела «Сеть» и нажмите Enter. ' >/dev/tty
        IFS= read -rs code </dev/tty
        echo >/dev/tty
    fi
    [[ $code =~ ^[A-Za-z0-9_-]{43}$ ]] || fail "Проверьте длину кода и раскладку клавиатуры."
    # Keep a local recovery copy until all units are healthy. Neither a
    # timeout nor a lost response may trigger a second automatic redemption.
    recovery=$(mktemp /root/alpha-join.XXXXXXXXXX)
    printf '%s' "$code" | curl -qfsS --noproxy '*' --connect-timeout 5 --max-time 15 --max-filesize 4002 \
        --header "Origin: $origin" --header 'Content-Type: text/plain' \
        --data-binary @- --output "$recovery" "$origin/join" || fail "Проверьте адрес панели и срок действия кода."
    invite=$(<"$recovery")
    [[ $invite =~ ^pa1\.[A-Za-z0-9_-]+$ && ${#invite} -le 4000 ]] || fail "Сервер вернул некорректное приглашение."
}

panel_port_fits() {
    [[ $1 =~ ^[1-9][0-9]{2,4}$ ]] && (($1 == 443 || ($1 >= 1024 && $1 < 65536 && $1 != 8787))) || return 1
    # Browsers refuse to open these, see node.rs.
    case $1 in 1719|1720|1723|2049|3659|4045|4190|5060|5061|6000|6566|666[5-9]|6679|6697|10080) return 1 ;; esac
}

port_free() {
    local proto=$1 port=$2
    [[ $port =~ ^[1-9][0-9]{0,4}$ && $port -lt 65536 ]] || fail "Проверьте порт."
    if [[ -n $(ss -H -ln"$proto" "sport = :$port") ]]; then fail "Порт $port уже занят."; fi
}

packages() {
    local tools=(curl ca-certificates iproute2 iputils-ping nftables openssl age) missing=() p
    if [[ -n $endpoint ]]; then tools+=(qrencode); fi
    for p in "${tools[@]}"; do
        if ! dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -qx 'install ok installed'; then missing+=("$p"); fi
    done
    if ((${#missing[@]})) || [[ -n $domain ]]; then
        apt-get -o Acquire::Retries=3 update
        if ((${#missing[@]})); then apt-get install -y --no-install-recommends "${missing[@]}"; fi
    fi
    if [[ -n $domain ]]; then
        # Extract the signed distribution package without enabling or
        # replacing a system-wide Caddy service or its configuration.
        (cd "$temp" && apt-get download caddy && dpkg-deb -x ./caddy_*.deb ./pkg)
    fi
}

from_archive() {
    local a b
    copy=$(mktemp -d /run/alpha-recover.XXXXXXXXXX)
    "$bundle/archive.sh" stage "$archive" "$identity" "$copy"
    cmp -s "$copy/version" "$bundle/version" || fail 'Установите ту же версию, в которой сделана копия.'
    "$bundle/alpha-admin" check-archive "$copy" --ports >"$temp/ports"
    read -r a b <"$temp/ports"
    read -r role _ <"$copy/network"
    if [[ $a != 0 ]]; then
        endpoint=":$a"
        domain=$(<"$copy/domain")
        panel_port=443
        if [[ $domain == *:* ]]; then panel_port=${domain##*:}; fi
        domain=${domain%:*}
    fi
    if [[ $b != 0 ]]; then next=":$b"; fi
    if [[ -e $copy/reserve/port ]]; then reserve=":$(<"$copy/reserve/port")"; fi
    if [[ -e $copy/delegated ]]; then managed=yes; fi
}

check() {
    local f
    [[ ! -e $lib && ! -L $lib && ! -e $conf && ! -L $conf && ! -e $ctl && ! -L $ctl ]] ||
        fail "Найдены файлы другой установки. Проверьте /etc/alpha-console и /usr/local/lib/alpha-console."
    for f in "$bundle"/units/*.service; do
        f=${f##*/}
        if [[ -e $units/$f || -L $units/$f ]] || systemctl cat "$f" &>/dev/null; then fail "Уже есть служба $f."; fi
    done
    [[ $managed == no || ( $managed == yes && ( $role == exit || $role == relay ) ) ]] ||
        fail "Управление с предыдущего узла можно включить на выходе или промежуточном сервере."
    [[ -z $code_file || -n $join ]] || fail "Для кода укажите --join."
    if [[ -n $join ]]; then
        [[ ( $role == relay || $role == exit ) && -z $invite ]] || fail "Код нужен только для нового узла без файла приглашения."
    fi
    case "$role" in
        server|entry) [[ -n $endpoint && -z $invite ]] || fail "Укажите адрес для клиентов." ;;
        relay|exit) [[ ( -n $invite || -n $join || -n $copy ) && -z $endpoint && -z $domain ]] || fail "Нужно приглашение с предыдущего узла." ;;
        *) fail "Неизвестный режим." ;;
    esac
    if [[ -n $reserve ]]; then
        [[ $role == entry ]] || fail "Резервный выход можно добавить только на входе."
        port_free u "${reserve##*:}"
        port_free t "${reserve##*:}"
    fi
    [[ -z $direct || $role == entry ]] || fail "Прямые маршруты задают на входе в каскад."
    if [[ -n $endpoint ]]; then
        port_free u "${endpoint##*:}"
        port_free t 8787
        if getent group alpha-console >/dev/null || getent passwd alpha-panel >/dev/null; then fail "Имя alpha-console или alpha-panel занято."; fi
    fi
    if [[ -n $next ]]; then
        port_free u "${next##*:}"
        port_free t "${next##*:}"
    fi
    if [[ -n $domain ]]; then
        [[ $domain != *:* ]] || fail 'Укажите домен без порта, а порт панели в --panel-port.'
        panel_port_fits "$panel_port" || fail 'Для панели подойдёт порт 443 или любой от 1024, кроме 8787 и портов, которые не открывают браузеры, например 5060, 6000 и 10080.'
        for f in "$endpoint" "$next" "$reserve"; do
            [[ -z $f || ${f##*:} != "$panel_port" ]] || fail "Порт $panel_port нужен панели. Для серверов и клиентов выберите другой или смените порт панели в --panel-port."
        done
        port_free t 80; port_free t 443; port_free t "$panel_port"; port_free u "$panel_port"
        if getent passwd alpha-tls >/dev/null; then fail "Имя alpha-tls занято."; fi
    fi
}

cleanup() {
    local status=$? f
    set +e
    if ((status!=0)) && $started; then
        echo "Установка прервана. Останавливаю созданные службы и возвращаю настройки сети." >&2
        for ((i=${#services[@]}-1;i>=0;i--)); do
            systemctl disable --now "${services[i]}.service" >/dev/null 2>&1
        done
        for f in "${installed[@]}"; do rm -f -- "$f"; done
        systemctl daemon-reload
        if $made_group; then groupdel alpha-console; fi
        rm -f -- "$ctl"
        rm -rf --one-file-system -- "$conf" "$lib" /var/lib/alpha-certificate
    fi
    if [[ -n $recovery ]]; then
        if ((status!=0)) && [[ -s $recovery ]]; then
            echo "Файл для повторной установки сохранён в $recovery. Передайте его с --invite-file и удалите после установки." >&2
        else
            rm -f -- "$recovery"
        fi
    fi
    if [[ $copy == /run/alpha-recover.?????????? && ! -L $copy ]]; then rm -rf --one-file-system -- "$copy"; fi
    if [[ $temp == /var/tmp/alpha-setup.?????????? && ! -L $temp ]]; then rm -rf --one-file-system -- "$temp"; fi
}

# Verify the Caddy site locally, before DNS propagation or ACME issuance.
# Never pass a panel credential to the HTTP listener in a health check.
check_redirect() {
    local redirect
    redirect=$(curl -qfsS --noproxy '*' --resolve "$domain:80:127.0.0.1" \
        --connect-timeout 2 --max-time 5 --retry 8 --retry-delay 1 --retry-connrefused \
        --output /dev/null --write-out '%{http_code} %{redirect_url}' "http://$domain/") ||
        fail "Служба HTTPS не отвечает. Проверьте журнал alpha-tls."
    [[ $redirect == "308 https://$domain/" && -n $(ss -H -lnt "sport = :$panel_port") ]] ||
        fail "Проверьте перенаправление на HTTPS и порт $panel_port в журнале alpha-tls."
    [[ -n $(ss -H -lnt 'sport = :443') ]] || fail 'Порт 443 не открылся. Проверьте журнал alpha-managed@pa-users.'
}

provision() {
    local f unit
    local args=(init --role "$role" --pool "$pool" --dns "$dns" --link "$link")
    if [[ -n $endpoint ]]; then args+=(--endpoint "$endpoint"); fi
    if [[ -n $reserve ]]; then args+=(--reserve "$reserve"); fi
    if [[ -n $next ]]; then args+=(--next "$next" --dual); fi
    if [[ -n $domain ]]; then args+=(--domain "$(address)"); fi
    mkdir -m 700 "$conf"
    started=true
    install -d -m 755 "$lib"
    install -m 755 "$bundle"/{alpha,alpha-admin,install.sh,network.sh,transport.sh,archive.sh,restore.sh,runtime.sh,upgrade.sh} "$lib/"
    install -m 755 "$bundle/alphactl.sh" "$ctl"
    if [[ -n $copy ]]; then
        cp -a -- "$copy/." "$conf/"
        if [[ -n $endpoint ]]; then "$lib/alpha-admin" reset-tokens; fi
    else
        printf '%s' "$invite" | "$lib/alpha-admin" "${args[@]}" >"$temp/invite"
        unset invite
        if [[ -n $next ]]; then install -m 600 "$temp/invite" "$conf/next.invite"; fi
    fi
    if [[ -n $next ]]; then
        services+=(alpha-managed@pa-down alpha-echo)
    fi
    if [[ -n $reserve ]]; then services+=(alpha-managed@pa-spare); fi
    if [[ -n $direct ]]; then
        if [[ $direct == ru ]]; then
            curl -fSsL --proto '=https' --max-time 120 --retry 2 --max-filesize 33554432 \
                https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-latest -o "$temp/ripe"
            direct=$temp/ripe
        fi
        "$lib/alpha-admin" prefixes <"$direct" >"$conf/direct.nft"
    fi
    if [[ -e $conf/pa-up.toml ]]; then services+=(alpha-managed@pa-up); fi
    if [[ -n $endpoint ]]; then
        groupadd --system alpha-console
        made_group=true
        if [[ -n $domain && $panel_port != 443 ]]; then services+=(alpha-certificate); fi
        services+=(alpha-managed@pa-users alpha-agent alpha-web)
    fi
    if [[ -n $domain ]]; then
        install -m 755 "$temp/pkg/usr/bin/caddy" "$lib/caddy"
        "$lib/caddy" validate --config "$conf/Caddyfile" --adapter caddyfile >/dev/null
        services+=(alpha-tls)
    fi
    if [[ $managed == yes ]] && [[ $(awk '{print $4}' "$conf/network") != 9 ]]; then
        touch "$conf/delegated"
        services+=(alpha-links)
    fi
    services+=(alpha-observer)
    if [[ -n $reserve ]]; then services+=(alpha-exit); fi
    for f in "$bundle"/units/*.service; do
        unit=$units/${f##*/}
        # `alphactl https on` adds this one when it is needed.
        if [[ $f == */alpha-certificate.service && " ${services[*]} " != *' alpha-certificate '* ]]; then continue; fi
        install -m 644 "$f" "$unit"
        installed+=("$unit")
    done
    systemctl daemon-reload
    for unit in "${services[@]}"; do
        systemctl enable --now "$unit.service"
    done
    if [[ -n $endpoint ]]; then
        for _ in {1..80}; do
            if [[ -S /run/alpha-console/control.sock ]]; then break; fi
            sleep 0.1
        done
        [[ -S /run/alpha-console/control.sock ]] || fail "Не запустилась служба alpha-agent."
        local headers=()
        if [[ -n $domain ]]; then headers=(-H "Host: $(address)" -H "X-Forwarded-Proto: https"); fi
        curl -qfsS --noproxy '*' --connect-timeout 2 --max-time 5 --retry 8 --retry-delay 1 --retry-connrefused "${headers[@]}" http://127.0.0.1:8787/ >/dev/null
    fi
    if [[ -n $domain ]]; then check_redirect; fi
    for unit in "${services[@]}"; do systemctl is-active --quiet "$unit.service" || fail "Не запустилась служба $unit."; done
    printf '%s\n' "${services[@]}" >"$conf/services"
    install -m 600 "$bundle/version" "$conf/version"
    started=false
    "$ctl" status
    if [[ -n $endpoint ]]; then
        echo "Первый вход и ключ администратора — sudo alphactl login"
        if $interactive; then "$ctl" login >/dev/tty; fi
    fi
    if [[ -n $copy ]]; then
        echo 'Узел восстановлен. Проверьте отключённых после копирования клиентов и выполните sudo alphactl doctor.'
        return
    fi
    if [[ $role == entry ]]; then
        if [[ -n $reserve ]]; then echo "Для резервного выхода выполните sudo alphactl invite reserve."; fi
        echo 'Откройте «Сеть» → «Подключить узел» в панели или выполните sudo alphactl invite.'
    elif [[ $role == relay ]]; then
        echo 'Выполните sudo alphactl invite и передайте приглашение следующему узлу.'
    fi
}

((EUID==0)) || fail "Запустите через sudo."
[[ -d /run/systemd/system && -c /dev/net/tun && -d /proc/sys/net/ipv6 ]] || fail "Нужны systemd, TUN и поддержка IPv6 в ядре Linux."
exec 9>/run/lock/alpha-console.lock
flock -n 9 || fail "Установка уже запущена."
if [[ -f $conf/version && -x $ctl ]]; then
    [[ ${1:-} != --restore ]] || fail 'Установка уже есть. Используйте sudo alphactl restore.'
    "$ctl" status
    exit 0
fi
(cd "$bundle" && sha256sum --check --quiet SHA256SUMS)
"$bundle/upgrade.sh" check-web
options "$@"
temp=$(mktemp -d /var/tmp/alpha-setup.XXXXXXXXXX)
trap cleanup EXIT
packages
if [[ -n $archive ]]; then
    from_archive
    packages
fi
check
if [[ -n $join ]]; then redeem; fi
provision
