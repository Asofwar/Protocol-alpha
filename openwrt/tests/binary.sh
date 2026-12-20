#!/bin/sh
# Linux host. Pass the static binary, optionally preceded by a QEMU user-mode runner.
set -eu
[ "$#" -gt 0 ] || { echo "usage: $0 [qemu-ARCH [-cpu MODEL]] path/to/alpha" >&2; exit 64; }
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
for binary do :; done
readelf -l "$binary" >"$work/elf"
if grep -q INTERP "$work/elf"; then echo 'Expected a static binary' >&2; exit 1; fi

"$@" --version
"$@" openwrt rpc list >"$work/rpc"
jq -e 'has("status") and has("public") and has("psk") and has("store") and has("import")' "$work/rpc" >/dev/null
"$@" genkey >"$work/client"
"$@" genpqkey >"$work/client.pq"
"$@" genpsk >"$work/psk"
"$@" genkey >"$work/server"
"$@" genpqkey >"$work/server.pq"
public=$("$@" pubkey <"$work/server")
pq=$("$@" pqpubkey <"$work/server.pq")
if [ -n "${ALPHA_REFERENCE:-}" ]; then
	[ "$public" = "$("$ALPHA_REFERENCE" pubkey <"$work/server")" ]
	[ "$pq" = "$("$ALPHA_REFERENCE" pqpubkey <"$work/server.pq")" ]
fi
cat >"$work/client.toml" <<EOF
[interface]
private_key_file = "$work/client"
pq_private_key_file = "$work/client.pq"
address = ["10.77.0.2/32", "fd77::2/128"]
[[peer]]
public_key = "$public"
pq_public_key = "$pq"
psk_file = "$work/psk"
allowed_ips = ["0.0.0.0/0", "::/0"]
endpoint = "192.0.2.1:51820"
https_endpoint = "vpn.example.org:443"
transport = "auto"
EOF
"$@" check-config "$work/client.toml"
