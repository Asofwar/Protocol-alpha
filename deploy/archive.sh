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

admin=$(cd "$(dirname "$0")" && pwd -P)/alpha-admin
allowed=(node.json network version services clients.json usage.json labels.json domain Caddyfile \
        direct.nft probe exit delegated upstream.pem link-ca.pem link.pem link.key \
        pa-up{,-tcp,-udp}.toml pa-{up,down,users}.{key,pq} pa-{users,down}.toml \
        reserve/{port,link-ca.pem,link.pem,link.key,pa-down.toml,pa-down.key,pa-down.pq})

seal() {
    local public file name
    local -a members=()
    recipient
    [[ -s $conf/version && -s $conf/node.json && -s $conf/network ]] || fail 'Нет полной конфигурации узла.'
    [[ -d $out && ! -L $out ]] || fail "Проверьте каталог $out."
    # Exclude temporary writes, tokens that are rotated on restore and
    # invitation copies which may already have been redeemed by a peer.
    for name in "${allowed[@]}"; do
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
    # A partial write never gets the final name, nor can it replace another
    # file. The caller may delete what is in the archive right after this.
    sync -- "$tmp"
    ln -- "$tmp" "$file"
    sync -- "$out"
    echo "$file"
}

# Inspect a fully decrypted archive in a private /run directory. Ask tar
# only for stdout bytes of literal names from our list. Never extract paths,
# permissions, owners or links supplied by an archive.
unpack() {
    local src=$1 identity=$2 dest=$3 attr size name item
    local -a files=()
    local -A seen=()
    export LC_ALL=C
    [[ $src == /* && -f $src && ! -L $src && $(stat -c %u "$src") == "$EUID" ]] || fail 'Укажите полный путь к своему файлу архива.'
    [[ $(stat -c %a "$src") =~ ^[46]00$ ]] || fail 'Закройте доступ к архиву для других пользователей.'
    [[ $identity == /* && -f $identity && ! -L $identity && $(stat -c %u:%a "$identity") =~ ^$EUID:[46]00$ ]] || fail 'Проверьте путь к ключу, владельца и права доступа.'
    [[ -d $dest && ! -L $dest && -z $(ls -A "$dest") ]] || fail 'Нужен пустой каталог проверки.'
    if grep -qEv '^(#.*|AGE-SECRET-KEY-1[A-Z0-9]+|)$' "$identity"; then fail 'Нужен обычный ключ age-keygen.'; fi
    # At most 64 MiB uncompressed. No output of a failed decrypt is trusted.
    (ulimit -f 65536; age -d -i "$identity" "$src" | gzip -dc >"$work/archive.tar") ||
        fail 'Не удалось открыть архив. Проверьте ключ, размер и целостность файла.'
    (ulimit -f 64; tar --quoting-style=escape --numeric-owner -tvf "$work/archive.tar" >"$work/manifest")
    while read -r attr _ size _ _ name; do
        [[ $attr == -* && $size =~ ^[0-9]{1,8}$ && $name =~ ^alpha-console/(reserve/)?[a-zA-Z0-9.-]+$ ]] ||
            fail 'Неверный тип или имя файла в архиве.'
        item=${name#alpha-console/}
        [[ " ${allowed[*]} " == *" $item "* && -z ${seen[$item]:-} ]] || fail 'Неизвестный или повторный файл в архиве.'
        ((10#$size<=16777216)) || fail 'Слишком большой файл в архиве.'
        seen[$item]=1
        files+=("$item")
    done <"$work/manifest"
    mkdir -m 700 "$dest/reserve"
    for item in "${files[@]}"; do
        (ulimit -f 16384; tar --no-wildcards --no-recursion -xOf "$work/archive.tar" -- "alpha-console/$item" >"$dest/$item")
        [[ $(stat -c %h "$dest/$item") == 1 ]] || fail 'Неверный файл в архиве.'
    done
    if [[ ! -e $dest/reserve/port ]]; then rmdir "$dest/reserve"; fi
    "$admin" check-archive "$dest"
}

inspect() {
    work=$(mktemp -d /run/alpha-inspect.XXXXXXXXXX)
    trap 'if [[ $work == /run/alpha-inspect.?????????? && ! -L $work ]]; then rm -rf --one-file-system -- "$work"; fi' EXIT
    local dest=${4:-$work/copy}
    if [[ $1 == verify ]]; then
        dest="$work/copy"
        mkdir -m 700 "$dest"
    fi
    unpack "$2" "${3:-$key}" "$dest"
    echo "Проверены файлы узла $(cut -d' ' -f1 "$dest/network"), версия $(cut -c1-12 "$dest/version")."
}

case "${1:-}" in
    verify|stage) inspect "$@" ;;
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
