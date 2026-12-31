#!/bin/sh
# Compile the static runtime with the SDK or the standalone OpenWrt toolchain.
# Run from the repository root. $1 is a private absolute build directory.
# $2 selects the router integration. Existing builds default to OpenWrt.
set -eu
work=$1
platform=${2:-openwrt}
case "$platform" in openwrt|keenetic|routeros) ;; *) echo 'Invalid router integration' >&2; exit 1 ;; esac
tool=$(cd "${OPENWRT_TOOLCHAIN:-$OPENWRT_SDK}" && pwd)
if [ -d "$tool/staging_dir" ]; then tool=$tool/staging_dir; fi
export STAGING_DIR="$tool"
set -- "$tool"/toolchain-*/bin/*-openwrt-linux-musl*gcc
if [ "$#" != 1 ] || [ ! -x "$1" ]; then echo 'Expected one OpenWrt musl toolchain' >&2; exit 1; fi
cc=$1
arch=${cc%/bin/*}
arch=${arch##*/toolchain-}
arch=${arch%_gcc-*}
case "$arch" in mips64*_64) arch=${arch%_64} ;; esac
# OpenWrt uses "+" for CPU_SUBTYPE in staging paths, "_" in package names.
arch=$(printf %s "$arch" | tr + _)
case "$arch" in ''|*[!A-Za-z0-9_.-]*) echo 'Invalid OpenWrt architecture' >&2; exit 1 ;; esac
cpu=${arch%%_*}
"$cc" -dM -E - </dev/null >"$work/macros"
nightly=0
features=+crt-static
extra=
case "$cpu" in
	aarch64) target=aarch64-unknown-linux-musl ;;
	arm|armeb)
		level=$(awk '$2 == "__ARM_ARCH" {print $3}' "$work/macros")
		abi=eabi
		if grep -q '^#define __ARM_PCS_VFP ' "$work/macros"; then abi=eabihf; fi
		case "$cpu:$level" in
			arm:7|arm:8) target=armv7-unknown-linux-musl$abi ;;
			arm:6) target=arm-unknown-linux-musl$abi ;;
			arm:5) target=armv5te-unknown-linux-musleabi ;;
			armeb:5)
				nightly=1
				target=${cpu}v$level-unknown-linux-musleabi
				;;
			arm:4) echo 'The current ring ARM implementation requires ARMv5TE or later' >&2; exit 1 ;;
			*) echo "Unsupported ARM ABI for $arch" >&2; exit 1 ;;
		esac
		;;
	i386)
		case "$arch" in
			*pentium4) target=i686-unknown-linux-musl ;;
			*) echo 'The current ring x86 implementation requires SSE2' >&2; exit 1 ;;
		esac
		;;
	x86) target=x86_64-unknown-linux-musl ;;
	loongarch64) target=loongarch64-unknown-linux-musl ;;
	riscv64) target=riscv64gc-unknown-linux-musl ;;
	powerpc64)
		# The generic Rust standard library uses instructions absent on e5500.
		nightly=1
		target=powerpc64-unknown-linux-musl
		extra=-Ctarget-cpu=e5500
		;;
	powerpc)
		nightly=1
		target=powerpc-unknown-linux-musl
		if grep -q '^#define _SOFT_FLOAT ' "$work/macros"; then features=$features,-hard-float,-fpu; fi
		;;
	mips|mipsel)
		nightly=1
		target=$cpu-unknown-linux-musl
		case "$arch" in
			*_mips32) extra=-Ctarget-cpu=mips32; features=$features,-mips32r2,+mips32 ;;
		esac
		if grep -q '^#define __mips_hard_float ' "$work/macros"; then features=$features,-soft-float; fi
		;;
	mips64|mips64el)
		nightly=1
		target=$cpu-unknown-linux-muslabi64
		if grep -q '^#define __mips_soft_float ' "$work/macros"; then features=$features,+soft-float; fi
		;;
	*) echo "Unsupported OpenWrt CPU: $cpu" >&2; exit 1 ;;
esac
envkey=$(printf %s "$target" | tr - _)
upper=$(printf %s "$envkey" | tr '[:lower:]' '[:upper:]')
export "CC_$envkey=$cc" "AR_$envkey=${cc%gcc}ar" "CARGO_TARGET_${upper}_LINKER=$cc"
if [ "$cpu" = armeb ] && grep -q '^#define __SIZEOF_POINTER__ 4$' "$work/macros"; then
	# The armeb GCC toolchain does not advertise the ILP32 data model.
	export "CFLAGS_$envkey=-D__ILP32__=1"
fi
export CARGO_PROFILE_RELEASE_STRIP=symbols CARGO_PROFILE_RELEASE_OPT_LEVEL=s
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-target}"
echo "OpenWrt $arch -> $target"
set -- --release --locked -p alpha-cli --bin alpha
if [ "$platform" = routeros ]; then
	[ "$cpu" = aarch64 ] || { echo 'Expected ARM64 for RouterOS' >&2; exit 1; }
else
	set -- "$@" --features "$platform"
fi
if [ "$nightly" = 0 ]; then
	case "$cpu" in
		riscv64|loongarch64)
			export RUSTFLAGS='--cfg poly1305_force_soft -Ctarget-feature=+crt-static'
			;;
	esac
	cargo build "$@" --target "$target"
else
	# These targets need a source build of rust-std. Keep the workspace cfg from
	# .cargo/config.toml when selecting the ABI and the SDK's static musl CRT.
	# build-std uses rust-src's own Cargo.lock. libc 0.2.190 and 0.2.191
	# select non-MIPS socket options on MIPS64 (rust-lang/libc#5651).
	tc=${OPENWRT_NIGHTLY:-nightly-2026-09-01}
	export RUSTFLAGS="--cfg poly1305_force_soft -Ctarget-feature=$features -Clink-self-contained=no $extra"
	spec=$target
	case "$target" in
		armebv5-*)
			# The built-in ARMv5 musl triple is little-endian only.
			spec=$work/$target.json
			rustc "+$tc" -Zunstable-options --print target-spec-json --target armv5te-unknown-linux-musleabi |
				jq --arg triple "$target" '."llvm-target" = $triple |
					."target-endian" = "big" | ."data-layout" |= sub("^e"; "E")' >"$spec"
			set -- -Zjson-target-spec "$@"
			;;
	esac
	# OpenWrt ships GCC's unwinder under its GCC name. The static Rust CRT
	# requests -lunwind. Use a private linker script, never modify the SDK.
	printf 'INPUT(-lgcc_eh)\n' >"$work/libunwind.a"
	set -- "$@" --target "$spec" --
	case "$cpu" in
		# Keep the N64 calling convention consistent with PIC dependencies.
		# Mixing in non-PIC code breaks the global pointer in worker threads.
		mips64*) set -- "$@" -Crelocation-model=pic -Clink-arg=-no-pie -Clink-arg=-static ;;
		*) set -- "$@" -Crelocation-model=static ;;
	esac
	set -- "$@" -L "native=$work"
	case "$cpu" in
		# GCC supplies ARMv5's 32-bit atomic builtins.
		armeb) set -- "$@" -Clink-arg=-lgcc ;;
		# Keep MIPS64 static addresses within the small code model.
		mips64*) set -- "$@" -Clink-arg=-Wl,-Ttext-segment=0x10000000 ;;
	esac
	cargo "+$tc" rustc -Zbuild-std=std,panic_abort "$@"
fi
if "${cc%gcc}readelf" -l "$CARGO_TARGET_DIR/$target/release/alpha" | grep -q INTERP; then
	echo "Expected a static OpenWrt binary for $arch" >&2
	exit 1
fi
install -m755 "$CARGO_TARGET_DIR/$target/release/alpha" "$work/alpha"
printf '%s\n' "$arch" >"$work/arch"
