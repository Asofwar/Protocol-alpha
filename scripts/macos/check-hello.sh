#!/bin/bash
# The hello reply is JSON. Use the system parsers even on macOS 11, before
# plutil could extract raw values. Never treat a field in an error as success.
set -euo pipefail
umask 077
expected=${1:?expected service version}
plist=$(mktemp -t alpha-hello)
trap 'rm -f "$plist"' EXIT
/usr/bin/plutil -convert xml1 -o - - > "$plist" 2>/dev/null
field() { /usr/libexec/PlistBuddy -c "Print :$1" "$plist" 2>/dev/null; }
[[ $(field id) == 1 && $(field result:protocol) == 1 && $(field result:version) == "$expected" ]]
