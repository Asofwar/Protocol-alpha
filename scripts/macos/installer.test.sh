#!/bin/bash
# Run only on a disposable ARM64 macOS runner. Never replace a real installation.
set -euo pipefail
pkg=${1:?path to the macOS package}
version=${2:?expected service version}
app=/Applications/ProtocolAlpha.app
base="/Library/Application Support/ProtocolAlpha"
daemon="$base/bin/alpha"
label=io.github.asofwar.protocolalpha
plist="/Library/LaunchDaemons/$label.plist"
socket=/var/run/alpha/control.sock
if [[ $(uname -s) != Darwin || $(uname -m) != arm64 || ${RUNNER_ENVIRONMENT:-} != github-hosted || $EUID == 0 ]]; then
    echo "Use a clean GitHub-hosted Apple silicon runner" >&2
    exit 1
fi
for item in "$app" "$base" "$plist" /var/run/alpha; do
    if [[ -e $item || -L $item ]]; then
        echo "Refusing to replace $item" >&2
        exit 1
    fi
done

# Exercise the installer's reply check independently of the real daemon.
check="$(dirname "$0")/check-hello.sh"
bash "$check" 0.1.4 <<< '{"result": {"version": "0.1.4", "protocol": 1}, "id": 1}'
for reply in 'not JSON' '{"id":1,"result":{"protocol":1,"version":"0.1.3"}}' \
             '{"id":2,"result":{"protocol":1,"version":"0.1.4"}}' \
             '{"id":1,"result":{"protocol":2,"version":"0.1.4"}}' \
             '{"id":1,"error":{"protocol":1,"version":"0.1.4"}}'; do
    if bash "$check" 0.1.4 <<< "$reply"; then
        echo "Accepted an invalid service response" >&2
        exit 1
    fi
done

install_and_check() {
    sudo /usr/sbin/installer -pkg "$pkg" -target /
    test -x "$app/Contents/MacOS/ProtocolAlpha"
    test -x "$daemon"
    test "$(stat -f '%u:%Lp' "$daemon")" = 0:755
    test "$(stat -f '%u' "$plist")" = 0
    sudo /bin/launchctl print "system/$label" >/dev/null
    # Run the packaged app's client from its installed JARs, without sudo.
    test -S "$socket" && test -w "$socket" || return 1
    "$JAVA_HOME/bin/java" -cp "$app/Contents/app/*" "$(dirname "$0")/ServiceProbe.java" "$version"
}

install_and_check
# The store must survive repair, service removal and a missing daemon.
sudo touch "$base/profiles/.pkg-preserve"
sudo "$daemon" service uninstall
sudo "$daemon" service install --group admin
before=$(sudo shasum -a 256 "$plist")
install_and_check
test "$(sudo shasum -a 256 "$plist")" = "$before"
sudo "$daemon" service uninstall
sudo test ! -f "$plist"
install_and_check
sudo test -f "$base/profiles/.pkg-preserve"
sudo "$daemon" service uninstall
echo "Fresh install, upgrade with custom group, repair and service removal passed"
