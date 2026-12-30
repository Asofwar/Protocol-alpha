#!/bin/bash
# Installer runs this file twice as root. Only the postinstall phase changes launchd.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
umask 022
fail() { echo "Protocol Alpha: $*" >&2; exit 1; }
[[ $EUID == 0 && ${3:-} == / && $(uname -m) == arm64 ]] ||
    fail "Install on the running Apple silicon Mac's startup volume."

label=io.github.asofwar.protocolalpha
plist="/Library/LaunchDaemons/$label.plist"
base="/Library/Application Support/ProtocolAlpha"
daemon="$base/bin/alpha"
socket=/var/run/alpha/control.sock

# Check before writing files, and again before executing the installed binary.
# Never take a privileged executable from inside the user-movable app bundle.
for path in /Library "/Library/Application Support" "$base" "$base/bin" "$daemon" \
            /Library/LaunchDaemons "$plist"; do
    [[ ! -L $path ]] || fail "Unexpected symbolic link at $path"
    [[ -e $path ]] || continue
    [[ $(stat -f %u "$path") == 0 ]] || fail "Expected root to own $path"
    mode=$(stat -f %Lp "$path")
    (( (8#$mode & 022) == 0 )) || fail "Unsafe permissions on $path"
done
if [[ -e $plist ]]; then
    # A manual setup may use a different executable. Leave that job alone.
    [[ -f $plist && $(/usr/libexec/PlistBuddy -c 'Print :Label' "$plist") == "$label" &&
        $(/usr/libexec/PlistBuddy -c 'Print :ProgramArguments:0' "$plist") == "$daemon" ]] ||
        fail "The installed job uses another binary. Uninstall that service before migrating."
fi
case ${0##*/} in
    preinstall) exit 0 ;;
    postinstall) ;;
    *) fail "Run from the installer" ;;
esac

[[ -f $daemon && -x $daemon ]] || fail "Missing service binary"
version=$("$daemon" --version)
version=${version#alpha }
if [[ ! -e $plist ]]; then
    "$daemon" service install
else
    # Keep the existing access group and profiles. Restart only after the
    # payload has been installed so an interrupted copy leaves the job running.
    if launchctl print "system/$label" >/dev/null 2>&1; then
        launchctl bootout "system/$label"
        for ((attempt=0; attempt<20; attempt++)); do
            launchctl print "system/$label" >/dev/null 2>&1 || break
            sleep 1
        done
    fi
    launchctl bootstrap system "$plist"
fi
# The socket may still exist after an earlier crash. Require a live reply.
for ((attempt=0; attempt<20; attempt++)); do
    if [[ -S $socket ]]; then
        reply=$(printf '%s\n' '{"id":1,"method":"hello"}' | nc -w 1 -U "$socket" 2>/dev/null || true)
        if [[ -n $reply ]] && /bin/bash "$(dirname "$0")/check-hello.sh" "$version" <<< "$reply"; then
            exit 0
        fi
    fi
    sleep 1
done
fail "The service did not respond. See /var/log/alpha-service.log."
