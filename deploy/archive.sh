#!/usr/bin/env bash
# Root-only snapshots. Never put a plaintext tarball on disk. The local
# recovery identity and operator-supplied recipient live outside backups.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
unset TAR_OPTIONS GZIP
conf=/etc/alpha-console
vault=/var/lib/alpha-backup
out=/var/backups
fail() { echo "$*" >&2; exit 1; }
((EUID==0)) || fail 'Запустите через sudo.'
if ! command -v age >/dev/null || ! command -v age-keygen >/dev/null; then
    fail 'Установите системный пакет age.'
fi
if [[ ! -e $vault ]]; then mkdir -m 700 -- "$vault"; fi
[[ -d $vault && ! -L $vault && $(stat -c %u:%a "$vault") == "$EUID:700" ]] || fail "Проверьте владельца и права каталога $vault."
exec 8>"$vault/lock"
flock -w 10 8 || fail 'Уже идёт работа с архивом.'
key=$vault/identity
tmp=
trap 'if [[ -n $tmp ]]; then rm -f -- "$tmp"; fi' EXIT

check_recipient() {
    if [[ ! $1 =~ ^age1[a-z0-9]{58}$ ]] || ! age -e -r "$1" </dev/null >/dev/null 2>&1; then
        fail 'Укажите открытый ключ age1, полученный с помощью age-keygen.'
    fi
}

recipient() {
    if [[ -f $vault/recipient ]]; then
        public=$(<"$vault/recipient")
        check_recipient "$public"
        return
    fi
    if [[ ! -e $key ]]; then
        # age-keygen refuses to overwrite an existing identity.
        age-keygen -o "$key" 2>/dev/null || fail 'Не удалось создать ключ восстановления.'
    fi
    [[ -f $key && ! -L $key && $(stat -c %u:%a "$key") == "$EUID:600" ]] || fail "Проверьте права на $key."
    public=$(age-keygen -y "$key")
    check_recipient "$public"
}

seal() {
    local public file name
    local -a members=()
    recipient
    [[ -s $conf/version && -s $conf/node.json && -s $conf/network ]] || fail 'Нет полной конфигурации узла.'
    [[ -d $out && ! -L $out ]] || fail "Проверьте каталог $out."
    # Exclude temporary writes, tokens that are rotated on restore and
    # invitation copies which may already have been redeemed by a peer.
    for name in node.json network version services clients.json labels.json domain Caddyfile \
        direct.nft probe exit delegated upstream.pem link-ca.pem link.pem link.key \
        pa-up{,-tcp,-udp}.toml pa-{up,down,users}.{key,pq} pa-{users,down}.toml \
        reserve/{port,link-ca.pem,link.pem,link.key,pa-down.toml,pa-down.key,pa-down.pq}; do
        if [[ ! -e $conf/$name && ! -L $conf/$name ]]; then continue; fi
        [[ -f $conf/$name && ! -L $conf/$name && ! -L $conf/reserve && $(stat -c '%u:%h' "$conf/$name") == "$EUID:1" ]] ||
            fail "Необычный тип файла или владелец у $name."
        members+=("alpha-console/$name")
    done
    tmp=$(mktemp "$out/.alpha-console-$(date -u +%Y%m%dT%H%M%SZ)-XXXXXXXXXX")
    file="$out/${tmp##*/.}.tar.gz.age"
    tar --format=ustar --no-recursion -C "${conf%/*}" -czf - -- "${members[@]}" |
        age -e -r "$public" >"$tmp"
    if [[ ! -e $vault/recipient ]]; then
        age --decrypt -i "$key" "$tmp" | gzip -t
        echo "Сохраните ключ восстановления $key отдельно от архива." >&2
    else
        echo "Получатель архива — $public" >&2
    fi
    # A partial write never gets the final name, nor can it replace another file.
    ln -- "$tmp" "$file"
    echo "$file"
}

case "${1:-}" in
    seal) seal ;;
    recipient)
        case "${2:-}" in
            local) rm -f -- "$vault/recipient" ;;
            "") ;;
            *) check_recipient "$2"
               echo "$2" >"$vault/recipient.next"
               mv -f "$vault/recipient.next" "$vault/recipient" ;;
        esac
        recipient
        echo "Открытый ключ для новых архивов — $public"
        ;;
    *) exit 1 ;;
esac
