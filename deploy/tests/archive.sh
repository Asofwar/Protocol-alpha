#!/usr/bin/env bash
# Uses a temporary node and ephemeral age identities, no system services.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
dir=$(mktemp -d /tmp/alpha-archive.XXXXXXXXXX)
trap 'rm -rf --one-file-system -- "$dir"' EXIT
mkdir "$dir/out" "$dir/alpha-console" "$dir/alpha-console/reserve"
sed -e "s|^conf=.*|conf=$dir/alpha-console|" -e "s|^vault=.*|vault=$dir/vault|" \
    -e "s|^out=.*|out=$dir/out|" -e "s|/run/alpha-inspect|$dir/alpha-inspect|g" -e 's|^admin=.*|admin=/bin/true|' -e '/^export PATH=/d' -e '/^((EUID==0))/d' deploy/archive.sh >"$dir/run"
# Load just the installer's argument parser. A restore must never accept
# new credentials, endpoints or a role override from the command line.
sed -n '/^options() {/,/^}/p' deploy/setup.sh >"$dir/options"
(
    archive=''
    identity=''
    fail() { exit 1; }
    # shellcheck source=/dev/null
    source "$dir/options"
    options --restore /root/node.age --identity /root/offsite
    [[ $archive == /root/node.age && $identity == /root/offsite ]] || fail
    for option in --role --invite-file --domain; do
        if (options --restore /root/node.age "$option" entry); then exit 1; fi
    done
    if (options --restore relative); then exit 1; fi
    if (options --restore /root/node.age --identity); then exit 1; fi
)
cd "$dir"
for f in network version node.json pa-users.key clients.json reserve/port next.invite admin.token metrics.token totp.json passkeys.json; do
    printf 'test field %s\n' "$f" >"alpha-console/$f"
done
one=$(bash run seal)
[[ $one == "$dir"/out/alpha-console-*.tar.gz.age && $(stat -c %a "$one") == 600 ]]
[[ $(stat -c %a vault/identity) == 600 ]]
age -d -i vault/identity "$one" | tar -tzf - >members
grep -qx 'alpha-console/pa-users.key' members
grep -qx 'alpha-console/reserve/port' members
if grep -Eq 'invite|token|identity|totp|passkeys' members; then exit 1; fi
age -d -i vault/identity "$one" | tar -xOzf - alpha-console/clients.json | cmp - alpha-console/clients.json
# verify the file selection separately from the Rust schema checks
bash run verify "$one" >/dev/null
for f in next.invite node.json link.key totp.json passkeys.json; do
    names=(alpha-console/node.json)
    if [[ $f == link.key ]]; then ln -s "$one" alpha-console/link.key; fi
    tar --format=ustar -czf - "${names[@]}" "alpha-console/$f" |
        age -r "$(age-keygen -y vault/identity)" >bad.age
    if bash run verify "$dir/bad.age" >/dev/null 2>&1; then exit 1; fi
    if [[ $f == link.key ]]; then rm alpha-console/link.key; fi
done
age-keygen -o offline 2>/dev/null
bash run recipient "$(age-keygen -y offline)" >/dev/null
if bash run recipient 'age1invalid' 2>/dev/null; then exit 1; fi
two=$(bash run seal 2>notice)
age -d -i offline "$two" | gzip -t
if age -d -i vault/identity "$two" >/dev/null 2>&1; then exit 1; fi
if bash run verify "$two" >/dev/null 2>&1; then exit 1; fi
bash run verify "$two" "$dir/offline" >/dev/null
bash run recipient local >/dev/null
ln -s "$dir/offline" alpha-console/link.key
if bash run seal >/dev/null 2>&1; then exit 1; fi
test "$(find out -type f | wc -l)" -eq 2
echo 'Encrypted backups, recipient, local key, file exclusions, invalid input OK'
