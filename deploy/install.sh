#!/usr/bin/env bash
# Public bootstrap. Keep the call to main last so a truncated pipe cannot
# begin an installation. The dialog always reads the controlling terminal.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
project=https://github.com/Asofwar/Protocol-alpha.git
work=
worker=
staging=

cleanup() {
    if [[ -n $worker ]]; then userdel "$worker" 2>/dev/null || :; fi
    if [[ $staging == /root/alpha-update.?????????? && ! -L $staging ]]; then
        rm -rf --one-file-system -- "$staging"
    fi
    if [[ $work == /var/tmp/alpha-build.?????????? && -d $work && ! -L $work ]]; then
        rm -rf --one-file-system -- "$work"
    fi
}

build() {
    local rev=$1 host
    case "$(uname -m)" in
        x86_64) host=x86_64-unknown-linux-gnu ;;
        aarch64) host=aarch64-unknown-linux-gnu ;;
        *) echo "Для этой архитектуры соберите пакет через deploy/build.sh." >&2; return 1 ;;
    esac
    export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
    apt-get -o Acquire::Retries=3 update
    apt-get install -y --no-install-recommends git curl ca-certificates build-essential
    work=$(mktemp -d /var/tmp/alpha-build.XXXXXXXXXX)
    trap cleanup EXIT
    local account=pa-build-$$
    useradd -r -U -M -d "$work" -s /usr/sbin/nologin "$account"
    worker=$account
    chown "$worker:$worker" "$work"
    echo "Собираю Protocol Alpha. На небольшом сервере это займёт несколько минут."
    runuser -u "$worker" -- env -i PATH="$PATH" HOME="$work" HOST_TRIPLE="$host" PROJECT="$project" REV="$rev" \
        CARGO_BUILD_JOBS=2 CARGO_HOME="$work/.cargo" RUSTUP_HOME="$work/.rustup" bash -euo pipefail <<'BUILD'
cd "$HOME"
# GitHub also serves commits of forks and of unmerged pull requests by their
# SHA from this address. Only the commits of main are fetched, without files.
git init -q --bare history
git -C history remote add origin "$PROJECT"
git -C history -c protocol.version=2 fetch -q --no-tags --filter=tree:0 origin refs/heads/main
if ! git -C history merge-base --is-ancestor "$REV" FETCH_HEAD 2>/dev/null; then
    echo "Коммита $REV нет в ветке main. Проверьте SHA. Пробную сборку можно поставить из пакета deploy/build.sh." >&2
    exit 1
fi
git init -q source
cd source
git -c protocol.version=2 fetch -q --no-tags --depth=1 "$PROJECT" "$REV"
git -c advice.detachedHead=false checkout -q --detach FETCH_HEAD
test "$(git rev-parse HEAD)" = "$REV"
toolchain=$(sed -n 's/^channel = "\([0-9.]*\)"/\1/p' rust-toolchain.toml)
test -n "$toolchain"
for file in rustup-init rustup-init.sha256; do
    curl -fSsL --proto '=https' --retry 3 -o "$HOME/$file" "https://static.rust-lang.org/rustup/dist/$HOST_TRIPLE/$file"
done
(cd "$HOME" && sha256sum -c rustup-init.sha256)
chmod 700 "$HOME/rustup-init"
"$HOME/rustup-init" -y --no-modify-path --default-toolchain "$toolchain" --profile minimal
export PATH="$CARGO_HOME/bin:$PATH"
bash deploy/build.sh "$HOME/bundle"
BUILD
}

main() {
    if ((EUID!=0)); then echo "Запустите установщик через sudo." >&2; return 1; fi
    if [[ ! -d /run/systemd/system || ! -x /usr/bin/apt-get || ! -c /dev/net/tun ]]; then
        echo "Нужен сервер Debian или Ubuntu с systemd и доступом к /dev/net/tun." >&2
        return 1
    fi
    if [[ ! ${1:-} =~ ^[a-f0-9]{40}$ ]]; then echo "Укажите полный SHA коммита." >&2; return 1; fi
    if [[ ${2:-} == --update || ${2:-} == --migrate ]]; then
        local lib=/usr/local/lib/alpha-console rev=$1
        if [[ $# != 2 || ! -s /etc/alpha-console/version ||
            ( $2 == --update && ! -x $lib/upgrade.sh ) || ( $2 == --migrate && -e $lib/upgrade.sh ) ]]; then
            echo 'Проверьте установку. Для первой версии используйте --migrate, для последующих версий --update.' >&2
            return 1
        fi
        if [[ $(</etc/alpha-console/version) == "$rev" ]]; then
            echo 'Эта версия уже установлена.'
            return
        fi
        exec 6>/run/lock/alpha-build.lock
        flock -n 6 || { echo 'На узле уже идёт сборка.' >&2; return 1; }
        local current
        current=$(</etc/alpha-console/version)
        build "$rev"
        # Re-enter the privileged updater only through a private, root-owned
        # copy. The installer must never execute scripts out of the build home.
        staging=$(mktemp -d /root/alpha-update.XXXXXXXXXX)
        cp -R -- "$work/bundle/." "$staging/"
        [[ $(<"$staging/version") == "$rev" ]] || { echo 'Версия пакета не совпадает с запросом.' >&2; return 1; }
        if [[ $2 == --migrate ]]; then
            "$staging/migrate.sh"
            return
        fi
        "$lib/upgrade.sh" update "$staging" "$current"
        return
    fi
    if [[ -f /etc/alpha-console/version && -x /usr/local/sbin/alphactl ]]; then
        if [[ ${2:-} == --restore ]]; then echo 'Используйте sudo alphactl restore на установленном узле.' >&2; return 1; fi
        echo "Установка уже есть. Сохранены настройки и ключи."
        /usr/local/sbin/alphactl status
        return
    fi
    local rev=$1
    shift
    build "$rev"
    bash "$work/bundle/setup.sh" "$@"
}

main "$@"
