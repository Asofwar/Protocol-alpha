#!/bin/sh
# Exercise both package managers without networking or touching the real system.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
lab=$(mktemp -d)
trap 'rm -rf -- "$lab"' EXIT
mkdir "$lab/bin"
for tool in dirname basename grep awk sha256sum; do
	ln -s "$(command -v "$tool")" "$lab/bin/$tool"
done
sed 's|/etc/apk/arch|./apk-arch|g' "$root/install.sh" >"$lab/install.sh"
cd "$lab"

run() {
	PATH=$lab/bin /bin/sh ./install.sh
}
reject() {
	: >actions
	if run >/dev/null 2>&1; then echo 'unexpected installation'; exit 1; fi
	[ ! -s actions ]
}
test_arch() {
	package=$1
	runtime=$2
	ui=$3
	cat >"bin/$package" <<'EOF'
#!/bin/sh
case "$1" in
	--print-arch) echo mipsel ;;
	print-architecture) printf 'arch all 1\narch noarch 1\narch generic 5\narch %s 10\n' "$MOCK_ARCH" ;;
	status|--no-network) exit 1 ;;
	add|install) echo "$*" >>actions ;;
	*) exit 2 ;;
esac
EOF
	chmod +x "bin/$package"
	printf '#!/bin/sh\nexit 0\n' >bin/alpha
	chmod +x bin/alpha
	echo runtime >"$runtime"
	echo frontend >"$ui"
	sha256sum "$runtime" >"$runtime.sha256"
	sha256sum "$ui" >"$ui.sha256"
	export MOCK_ARCH=unknown
	echo "$MOCK_ARCH" >apk-arch
	reject
	MOCK_ARCH=mipsel_24kc
	echo "$MOCK_ARCH" >apk-arch
	echo damaged >>"$runtime"
	reject
	echo runtime >"$runtime"
	echo damaged >>"$ui"
	reject
	echo frontend >"$ui"
	run >/dev/null
	grep -qxE '(install|add) kmod-tun' actions
	grep -Fq "$runtime" actions
	grep -Fq "$ui" actions
	rm "bin/$package"
}
test_arch apk alpha-openwrt-0.1.0-r1.mipsel_24kc.apk luci-proto-alpha-0.1.0-r1.noarch.apk
test_arch opkg alpha-openwrt_0.1.0-r1_mipsel_24kc.ipk luci-proto-alpha_0.1.0-r1_all.ipk
echo 'APK and IPK installer checks passed'
