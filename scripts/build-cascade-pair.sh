#!/usr/bin/env bash
# Build two trusted local commits for bench-cascade-pair.mjs without switching branches.
set -euo pipefail
umask 077
die() { echo "$1" >&2; exit 1; }
[[ $# == 3 && -n $3 && ! -L $3 && $3 != *[$'\r\n']* ]] ||
    die 'Usage: bash scripts/build-cascade-pair.sh BASE CANDIDATE NEW_DIR'
repo=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
export LC_ALL=C CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 GIT_NO_LAZY_FETCH=1
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_RUSTFLAGS RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER
unset RUSTC CARGO_BUILD_RUSTC CARGO_BUILD_RUSTC_WRAPPER CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER

# Resolve both revisions before spending time on a build. Branches may move later.
base=$(git -C "$repo" rev-parse --verify --end-of-options "$1^{commit}")
candidate=$(git -C "$repo" rev-parse --verify --end-of-options "$2^{commit}")
[[ $base != "$candidate" ]] || die 'For a control run, pass one binary twice to bench-cascade-pair.mjs'
mkdir -- "$3"
out=$(cd -- "$3" && pwd -P)
work=$(mktemp -d "$out/.build.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT

build() (
    local name=$1 revision=$2 source="$work/build-$1/src" target="$work/build-$1/target"
    mkdir -p "$source"
    git -C "$repo" archive --format=tar "$revision" | tar -xf - -C "$source"
    cd "$source"
    rust=$(rustc -vV)
    host=$(awk '/^host:/ {print $2}' <<<"$rust")
    pin=$(awk -F'"' '/^channel *=/ {print $2}' rust-toolchain.toml)
    [[ $host == *-linux-* && -n $pin ]] || die 'Expected a pinned Linux toolchain'
    grep -Fxq "release: $pin" <<<"$rust" || die 'Use the pinned Rust release'
    { printf '%s\n' "$rust"; cargo -V; } > "$work/$name.toolchain"
    key=${host^^}
    unset "CARGO_TARGET_${key//-/_}_RUSTFLAGS"

    # A user-wide build.build-dir can reuse intermediates across target directories.
    export CARGO_BUILD_BUILD_DIR="$target"
    args=(--frozen --release --target "$host" --target-dir "$target" -p alpha-cli --bin alpha)
    cargo rustc "${args[@]}" -- --print cfg | sort > "$work/$name.cfg"
    grep -Fxq poly1305_force_soft "$work/$name.cfg" || die 'Missing the workspace build flags'
    if [[ $name == candidate ]]; then
        cmp -s "$work/base.toolchain" "$work/candidate.toolchain" || die 'Different toolchains'
        cmp -s "$work/base.cfg" "$work/candidate.cfg" || die 'Different build cfg'
    fi
    cargo build "${args[@]}"
    install -m 700 "$target/$host/release/alpha" "$work/$name"
)
build base "$base"
build candidate "$candidate"
(
    cd "$work"
    printf 'base\t%s\ncandidate\t%s\n' "$base" "$candidate" > revisions.tsv
    sha256sum base candidate > builds.sha256
    if cmp -s base candidate; then die 'The two binaries are identical'; fi
    mv -- base candidate base.toolchain base.cfg revisions.tsv builds.sha256 "$out/"
)
