#!/usr/bin/env bash
# Exercise the real update transaction in a temporary filesystem. No changes
# to installed services, network, credentials or the host's /var/lib.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
root=$(mktemp -d /tmp/alpha-guard.XXXXXXXXXX)
trap 'rm -rf --one-file-system -- "$root"' EXIT
export guard_root=$root
lib=$root/lib
store=$root/releases
mkdir -p "$lib/units" "$store" "$root/var/private/alpha-web" "$root/bin"
ln -s private/alpha-web "$root/var/alpha-web"
state=$root/var/private/alpha-web

cat >"$root/bin/systemctl" <<'SERVICE'
#!/bin/sh
echo "$*" >>"$guard_root/actions"
if [ "$*" = "is-active --quiet alpha-web.service" ]; then
    if [ -f "$guard_root/unhealthy" ]; then exit 1; fi
    if [ -f "$guard_root/releases/last-update" ]; then cp "$guard_root/releases/last-update" "$guard_root/observed"; fi
fi
if [ "$*" = "stop alpha-web.service" ] && [ -f "$guard_root/change-during-stop" ]; then
    echo changed >>"$guard_root/releases/$(cat "$guard_root/releases/pending")/prepared/alpha"
fi
if [ "$*" = "start alpha-web.service" ] && [ -f "$guard_root/fail-once" ]; then
    rm "$guard_root/fail-once"
    exit 1
fi
if [ "$*" = 'stop alpha-web.service' ] && [ -f "$guard_root/during-stop" ]; then
    touch "$guard_root/var/alpha-web/totp.json"
fi
if [ "$*" = 'start alpha-web.service' ] && [ -f "$guard_root/during-start" ]; then
    touch "$guard_root/var/alpha-web/passkeys.json"
    exit 1
fi
SERVICE
chmod 700 "$root/bin/systemctl"
sed -e "s|^conf=.*|conf=$lib|" deploy/runtime.sh >"$lib/runtime.sh"
sed -e '/^((EUID==0))/d' -e "s|^export PATH=.*|export PATH=$root/bin:\$PATH|" \
    -e "s|^lib=.*|lib=$lib|" -e "s|^store=.*|store=$store|" -e "s|^units=.*|units=$lib/units|" \
    -e "s|/usr/local/sbin/alphactl|$lib/alphactl.sh|g" -e "s|/var/lib/|$root/var/|g" \
    -e "s|/run/lock/alpha-console.lock|$root/lock|" -e "s|/run/alpha-network|$root/network|g" \
    -e "s|== 0 ]]|== $EUID ]]|" -e "s|while \[\[ .f != / \]\]|while [[ \$f != $root ]]|" \
    deploy/upgrade.sh >"$lib/upgrade.sh"
chmod 700 "$lib/upgrade.sh"
# Never touch a live service, even if the paths or updater layout change.
grep -Fxq "export PATH=$root/bin:\$PATH" "$lib/upgrade.sh"
grep -Fxq "lib=$lib" "$lib/upgrade.sh"
grep -Fxq "store=$store" "$lib/upgrade.sh"
grep -Fxq "units=$lib/units" "$lib/upgrade.sh"
grep -Fq "$root/lock" "$lib/upgrade.sh"
echo alpha-web >"$lib/services"
printf 'a%.0s' {1..40} >"$lib/version"
touch "$lib"/{alpha,network.sh,transport.sh,alphactl.sh,restore.sh}
cat >"$lib/archive.sh" <<'ARCHIVE'
#!/bin/sh
if [ "$1" = stage ]; then cp "$guard_root/lib/version" "$guard_root/lib/services" "$4/"; fi
ARCHIVE
sed -e '/^((EUID==0))/d' -e "s|^export PATH=.*|export PATH=$root/bin:\$PATH|" \
    -e "s|^lib=.*|lib=$lib|" -e "s|^conf=.*|conf=$lib|" \
    -e "s|/run/lock/alpha-console.lock|$root/lock|" -e "s|/run/alpha-network|$root/network|g" \
    -e "s|/etc/.alpha-restore|$root/.alpha-restore|g" deploy/restore.sh >"$lib/restore.sh"
grep -Fxq "export PATH=$root/bin:\$PATH" "$lib/restore.sh"
grep -Fxq "lib=$lib" "$lib/restore.sh"
grep -Fxq "conf=$lib" "$lib/restore.sh"
grep -Fq "$root/.alpha-restore" "$lib/restore.sh"
chmod 700 "$lib/restore.sh" "$lib/archive.sh"
for unit in deploy/units/*.service; do touch "$lib/units/${unit##*/}"; done
printf '%s\n' DynamicUser=yes StateDirectory=alpha-web StateDirectoryMode=0700 >"$lib/units/alpha-web.service"

build_admin() {
    local dir=$1
    shift
    {
        cat <<'ADMIN'
#!/bin/sh
if [ "$1" = check-archive ]; then test ! -f "$guard_root/invalid-archive"; exit; fi
if [ "$1" = swap-archive ]; then touch "$guard_root/swap"; exit 0; fi
[ "$1" = web-capabilities ] || exit 2
ADMIN
        if (($#)); then printf 'echo %s\n' "$@"; else echo 'exit 2'; fi
    } >"$dir/alpha-admin"
    chmod 700 "$dir/alpha-admin"
}
seal() { (cd "$1" && sha256sum alpha alpha-admin ./*.sh version units/*.service >SHA256SUMS); }
build_admin "$lib" totp-v1 passkeys-v1
cp -a "$lib" "$root/current"
printf '%040d\n' 2 >"$root/current/version"
echo '# newer binary' >>"$root/current/alpha-admin"
seal "$root/current"
cp -a "$root/current" "$root/legacy"
build_admin "$root/legacy"
sed -i '/^# alpha-web-state-guard:/d' "$root/legacy/upgrade.sh"
echo DynamicUser=yes >"$root/legacy/units/alpha-web.service"
seal "$root/legacy"
reject() {
    : >"$root/actions"
    if "$@" >"$root/output" 2>&1; then echo "Unexpected success: $*" >&2; exit 1; fi
    grep -Fq 'панел' "$root/output" || { cat "$root/output"; exit 1; }
    test ! -s "$root/actions"
}

# Preparation is separate from previous and pending. Only the approved files
# and exact generation may be applied, even if the original directory moves.
prepared=$store/prepared
receipt=$store/last-update
expect_result() {
    local file=${2:-$receipt} stamp
    [[ -f $file && ! -L $file && $(stat -c %u:%a "$file") == "$EUID:600" ]] || {
        echo "Missing or unsafe update result: $1" >&2; exit 1
    }
    read -r _ _ _ stamp _ <"$file"
    [[ $stamp =~ ^[0-9]{10}$ ]]
    printf '%s %s %s %s %s\n' "$id" "$base" "$target" "$stamp" "$1" | cmp - "$file"
}
upgrade() { "$lib/upgrade.sh" "$@"; }
refuse() {
    : >"$root/actions"
    if upgrade "$@" >"$root/output" 2>&1; then echo "Unexpected success: $*" >&2; exit 1; fi
    test ! -s "$root/actions"
}
stage() {
    : >"$root/actions"
    upgrade stage-package "$root/current" >"$root/output"
    test ! -s "$root/actions"
    read -r id base target checksum <"$prepared/metadata"
    [[ $id =~ ^[a-f0-9]{64}$ && $base == "$(<"$lib/version")" && $target == "$(<"$root/current/version")" ]]
    [[ $(stat -c %a "$prepared") == 700 && $(stat -c %a "$prepared/metadata") == 600 ]]
    [[ $(stat -c %s "$prepared/metadata") == 212 && $(sha256sum "$prepared/SHA256SUMS") == "$checksum  "* ]]
    grep -Fq "$id" "$root/output"
}
refuse apply-prepared "$(printf '0%.0s' {1..64})"
touch "$root/current/not-part-of-software"
stage
[[ ! -e $prepared/not-part-of-software && ! -e $store/pending && ! -e $store/previous ]]
first=$id
refuse update "$prepared"
printf '%s\n\n' "$target" >"$root/current/version"
seal "$root/current"
refuse stage-package "$root/current"
printf '\n%s' "$target" >"$root/current/version"
seal "$root/current"
refuse stage-package "$root/current"
printf '%s' "$target" >"$root/current/version"
seal "$root/current"
ln -s "$root/current" "$root/alias"
refuse stage-package "$root/alias"
chmod g+w "$root/current/units"
refuse stage-package "$root/current"
chmod g-w "$root/current/units"
echo broken >>"$root/current/alpha"
refuse stage-package "$root/current"
: >"$root/current/alpha"
touch "$root/invalid-archive"
refuse stage-package "$root/current"
rm "$root/invalid-archive"
grep -Fq "$first" "$prepared/metadata"
stage
[[ $id != "$first" ]]
refuse apply-prepared "$first"
refuse apply-prepared "$id" extra
(exec 8>"$root/lock"; flock -n 8; refuse apply-prepared "$id")
touch "$store/pending"
refuse unstage-package
refuse apply-prepared "$id"
rm "$store/pending"
grep -Fq "$id" "$prepared/metadata"
upgrade unstage-package >/dev/null
[[ ! -e $prepared && ! -s $root/actions ]]
refuse apply-prepared "$id"
test ! -e "$receipt"
stage
printf 'c%.0s' {1..40} >"$lib/version"
refuse apply-prepared "$id"
expect_result rejected
ln "$receipt" "$root/first-result"
printf 'a%.0s' {1..40} >"$lib/version"
refuse apply-prepared "$id"
stage
echo broken >>"$prepared/alpha"
refuse apply-prepared "$id"
expect_result rejected
test ! "$receipt" -ef "$root/first-result"
stage
echo broken >>"$prepared/alpha"
seal "$prepared"
refuse apply-prepared "$id"
stage
touch "$root/invalid-archive"
refuse apply-prepared "$id"
rm "$root/invalid-archive"
mv "$lib/alpha" "$root/installed-alpha"
ln -s "$root/installed-alpha" "$lib/alpha"
refuse stage-package "$root/current"
rm "$lib/alpha"
mv "$root/installed-alpha" "$lib/alpha"
touch "$state/totp.json"
refuse stage-package "$root/legacy"
rm "$state/totp.json"
upgrade stage-package "$root/legacy" >/dev/null
read -r legacy_id _ <"$prepared/metadata"
touch "$state/totp.json"
refuse apply-prepared "$legacy_id"
rm "$state/totp.json"
stage
chmod o+w "$prepared/alpha"
refuse apply-prepared "$id"
stage
echo extra >>"$prepared/metadata"
cp "$receipt" "$root/unchanged"
refuse apply-prepared "$id"
cmp "$receipt" "$root/unchanged"
stage
touch "$root/change-during-stop"
if upgrade apply-prepared "$id" >"$root/output" 2>&1; then exit 1; fi
rm "$root/change-during-stop"
[[ $(<"$lib/version") == "$base" && ! -e $store/pending && ! -e $prepared ]]
stage
touch "$root/fail-once"
if upgrade apply-prepared "$id" >"$root/output" 2>&1; then exit 1; fi
[[ $(<"$lib/version") == "$base" && ! -e $store/pending && ! -e $prepared ]]
[[ $(grep -c '^start alpha-web.service$' "$root/actions") == 2 ]]
expect_result rolled_back
refuse apply-prepared "$id"
expect_result rolled_back
# Running services are insufficient if the health check fails on both builds.
stage
touch "$root/unhealthy"
if upgrade apply-prepared "$id" >"$root/output" 2>&1; then exit 1; fi
test -s "$store/pending"
expect_result recovery
rm "$root/unhealthy"
upgrade rollback >/dev/null
expect_result recovery
# A failed result write must not interrupt the rollback trap.
rm "$receipt"
mkdir "$receipt"
stage
touch "$root/fail-once"
if upgrade apply-prepared "$id" >"$root/output" 2>&1; then exit 1; fi
[[ $(<"$lib/version") == "$base" && ! -e $store/pending && ! -e $root/fail-once ]]
rmdir "$receipt"
rm -f "$root/observed"
stage
mv "$root/current" "$root/moved"
upgrade apply-prepared "$id" >/dev/null
expect_result started "$root/observed"
expect_result installed
mv "$root/moved" "$root/current"
cmp "$lib/version" "$root/current/version"
[[ ! -e $prepared && ! -e $store/pending && $(<"$store/previous/version") == "$base" ]]
refuse apply-prepared "$id"
upgrade stage-package "$store/previous" >/dev/null
upgrade rollback >/dev/null
[[ ! -e $prepared && $(<"$lib/version") == "$base" ]]
expect_result installed
mv "$store/previous" "$root/saved"
echo 'Isolated preparation, stale approvals, cancellation, replacement and automatic rollback OK'

"$root/current/upgrade.sh" check-web
touch "$state/totp.json"
reject "$root/current/upgrade.sh" check-web
grep -Fq /alpha-web/totp.json "$root/output"
reject "$lib/upgrade.sh" update "$root/legacy"
"$lib/restore.sh" fixture >/dev/null
test -f "$root/swap"
test -f "$state/totp.json"
build_admin "$lib"
reject "$lib/restore.sh" fixture
reject "$lib/upgrade.sh" update "$root/current"
build_admin "$lib" totp-v1 passkeys-v1
cp -a "$root/legacy" "$store/previous"
reject "$lib/upgrade.sh" rollback
echo work.1234567890 >"$store/pending"
mkdir "$store/work.1234567890"
cp -a "$root/legacy" "$store/work.1234567890/before"
reject "$lib/upgrade.sh" rollback
test -s "$store/pending"
rm "$store/pending"

cp -a "$root/current" "$root/partial"
build_admin "$root/partial" totp-v1
seal "$root/partial"
touch "$state/passkeys.json"
rm "$root/var/alpha-web"
reject "$lib/upgrade.sh" update "$root/partial"
ln -s private/alpha-web "$root/var/alpha-web"
rm "$state/passkeys.json"
echo StateDirectory=elsewhere >>"$root/partial/units/alpha-web.service"
seal "$root/partial"
reject "$lib/upgrade.sh" update "$root/partial"
cp "$root/current/units/alpha-web.service" "$root/partial/units/"
rm "$state/totp.json"
sed -i '/^# alpha-web-state-guard:/d' "$root/partial/upgrade.sh"
seal "$root/partial"
reject "$lib/upgrade.sh" update "$root/partial"

# An administrator completed enrollment while the stop was in flight.
touch "$root/during-stop"
if "$lib/upgrade.sh" update "$root/legacy" >"$root/output" 2>&1; then exit 1; fi
test -f "$state/totp.json"
test ! -e "$store/pending"
grep -Fxq 'start alpha-web.service' "$root/actions"
"$lib/upgrade.sh" check-web
rm "$root/during-stop"
touch "$state/passkeys.json"
"$lib/upgrade.sh" update "$root/current" >/dev/null
cmp "$lib/version" "$root/current/version"
"$lib/upgrade.sh" rollback >/dev/null
test -f "$state/totp.json"
test -f "$state/passkeys.json"
# If the new service registered a passkey before failing, do not undo
# the update by running older code that would ignore the new factor.
rm "$state/passkeys.json"
build_admin "$lib" totp-v1
touch "$root/during-start"
: >"$root/actions"
if "$lib/upgrade.sh" update "$root/current" >"$root/output" 2>&1; then exit 1; fi
[[ $(grep -c '^stop alpha-web.service$' "$root/actions") == 1 ]]
cmp "$lib/alpha-admin" "$root/current/alpha-admin"
test -s "$store/pending"
test -f "$state/passkeys.json"
reject "$lib/upgrade.sh" rollback
rm "$root/during-start" "$state/passkeys.json"
"$lib/upgrade.sh" rollback >/dev/null
test ! -e "$store/pending"
rm "$state/totp.json"
"$lib/upgrade.sh" update "$root/legacy" >/dev/null
cmp "$lib/alpha-admin" "$root/legacy/alpha-admin"
echo 'Web authentication survives local updates and rollback. Incompatible packages rejected before stop.'
